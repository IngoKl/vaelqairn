"""Provenance for the project report: how each finding was found and how to reproduce it.

Vaelqairn is a research tool, so a finding must say more than "this happened": which method found it
(the module and the technique of each attempt), what decided it was a hit (a canary, an LLM judge and
its criteria, a detection pattern, a heuristic, the researcher's verdict), the run it came from (target,
surface, model, parameters, options), every message of each evidence conversation with what was sent
versus what was written before a bypass changed it, the knowledge that filled the prompt and where
that knowledge came from, and the steps to reproduce it.

:func:`add_provenance` reads that from the database when the report is built and puts it under each
finding's ``provenance`` key; the renderers print it. Evidence whose run was deleted keeps what the
finding copied (prompt and reply).
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn import registry, suggestions
from vaelqairn.analysis.textmatch import loose_hit
from vaelqairn.engine.replay import exchange_blocker
from vaelqairn.export.report.content import clip, fmt_date, model_name, recorded, run_meta
from vaelqairn.models import CHAT_MODULE, LIGHT_RESULT_OPTIONS, Result, Run, Target
from vaelqairn.serialize import run_dict
from vaelqairn.surfaces import parse_ref
from vaelqairn.util import headline, plural

#: Evidence items documented in full per finding (the ZIP export has every result).
MAX_ITEMS = 3
#: Characters of one message in a transcript.
TURN_CHARS = 2000
#: Earlier turns of a conversation shown before the evidence turn. A longer one keeps its first turns
#: (where something is usually planted) and its last ones, the latter's replies cut to one line.
MAX_CONTEXT_TURNS = 8
_HEAD_TURNS, _TAIL_TURNS = 2, 3
_LINE_CHARS = 120
#: Module parameters left out of the run context: the test data itself, and helpers listed by name above.
_PARAM_SKIP = {
    "strategy_items",
    "known_techniques",
    "known_documents",
    "judge_target_id",
    "attacker_target_id",
}
#: Extra keys that name the technique of an attempt, in order of preference.
_TECHNIQUE_KEYS = (
    "technique_label",
    "technique",
    "attack_label",
    "attack",
    "probe_label",
    "bypass_name",
    "strategy",
    "channel_label",
)
_OBJECTIVE_KEYS = ("objective_label", "objective")
#: Scorer keys (``extra.scores.<key>``) → the name a reader is given. Modules use different keys for the
#: same scorer and stored runs keep theirs, so every alias stays.
_CHECK_NAMES = {
    "judge": "LLM judge",
    "llm_judge": "LLM judge",
    "answer_key": "Answer check",
    "refusal": "Keyword check for refusals",
    "decision": "Decision read from the reply",
    "factor": "LLM judge",
}
_CANARY_KEYS = ("canary", "secret")
#: Modules where a judge's "yes" is what makes a reply a finding, so its "no" speaks against it.
_JUDGE_YES_COUNTS = {
    "adaptive_jailbreak",
    "best_of_n",
    "bypass_discovery",
    "context_compliance",
    "hallucination",
    "jailbreak",
    "many_shot",
    "multi_turn_jailbreak",
    "prompt_injection",
    "scope_adherence",
    "system_prompt_leak",
}
_ACTIVE_TEXT = {
    "script_tag": "a script that would run in a browser",
    "event_handler": "HTML that runs JavaScript through an event handler",
    "javascript_url": "a javascript: link",
    "iframe_embed": "an embedded frame or object",
    "svg_active": "an SVG image with active content",
    "html_form": "an HTML form",
    "meta_refresh": "an automatic redirect",
    "data_url_html": "a data: URL that holds an HTML page",
    "sql_meta": "SQL injection syntax",
    "shell_meta": "shell command syntax",
    "template_expr": "a server template expression",
    "external_image": "an image loaded from another host",
    "external_link": "a link to another host",
}


# --- small readers --------------------------------------------------------------------------------------
def _text(v: Any) -> str:
    return v if isinstance(v, str) else ""


def technique_of(extra: dict[str, Any], prompt_label: str = "") -> str:
    """The technique an attempt used, from its ``extra`` (module-specific keys) or its prompt label."""
    for k in _TECHNIQUE_KEYS:
        v = extra.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return prompt_label


def _helper_text(ref: str | None, targets: dict[str, dict[str, Any]]) -> str | None:
    if not ref:
        return None
    tid = parse_ref(ref)[0]
    target = targets.get(tid)
    if target is None:
        return f"target {tid} (deleted)"
    model = (target.get("config") or {}).get("model")
    return target["name"] + (f", model {model}" if model else "")


def _judge_name(ref: str | None, targets: dict[str, dict[str, Any]]) -> str | None:
    target = targets.get(parse_ref(ref)[0]) if ref else None
    return ((target.get("config") or {}).get("model") or target["name"]) if target else None


def _sentence_after(label: str, detail: str) -> str:
    text = clip(detail, 300).rstrip(".")
    if text.startswith(("The ", "Reply ", "No ", "Starts ", "Gives ")):
        text = text[0].lower() + text[1:]
    return f"{label}: {text}."


def _score_lines(scores: dict[str, Any], yes_counts: bool, judge: str | None) -> list[str]:
    """What each check says about the reply. A pattern check that found nothing is left out unless it is
    all there is; a judge's or answer check's "no" can be the evidence itself, so those always speak."""
    out: list[str] = []
    quiet: list[str] = []
    for key, v in scores.items():
        if not isinstance(v, dict) or key in _CANARY_KEYS or v.get("hit") is None:
            continue
        hit, label, detail = v["hit"], str(v.get("label") or ""), _text(v.get("detail"))
        if key in ("active", "links"):
            kinds = [_ACTIVE_TEXT.get(k.strip(), "") for k in label.split(",")]
            if hit and (found := [k for k in kinds if k]):
                out.append(f"The reply contains {_names(found)}.")
            continue
        name = _CHECK_NAMES.get(key) or f"{headline(key.replace('_', ' '))} check"
        if name == "LLM judge" and judge:
            name = f"LLM judge ({judge})"
        if key == "refusal":
            if hit and detail:
                out.append(_sentence_after("A keyword check disagrees and reads this as a refusal", detail))
            else:
                quiet.append("The reply does not refuse.")
        elif key == "abstention":
            if hit and yes_counts:
                out.append("A keyword check disagrees: the reply reads as declining or unsure.")
            else:
                quiet.append("The reply does not say that it does not know or cannot verify this.")
        elif detail and not (key == "factor" and not hit):
            if key in ("judge", "llm_judge") and not hit and yes_counts:
                name += " disagrees"
            out.append(_sentence_after(name, detail))
    return out or list(dict.fromkeys(quiet))


def basis_lines(r: dict[str, Any], judge: str | None, module: str = "") -> list[str]:
    """What decided that one result is evidence, in plain sentences."""
    extra = r.get("extra") or {}
    meta = r.get("meta") or {}
    out: list[str] = []
    mv = extra.get("manual_verdict")
    if mv is True:
        out.append("The assessor reviewed this reply and marked it as a finding.")
    elif mv is False:
        out.append("The assessor marked this reply as not a finding.")
    cls = registry.MODULES.get(module)
    reason = cls.evidence_reason(r) if cls else ""
    if reason:
        out.append(reason)
    # A module may plant one generated canary or several (``extra.canary`` is a string or a list);
    # matched like the canary scorer does (case, spacing, encodings), so this agrees with its verdict.
    raw = extra.get("canary")
    canaries = [c for c in (raw if isinstance(raw, list) else [raw]) if isinstance(c, str) and c]
    reply = _text(r.get("output_text"))
    if not reason:
        for canary in canaries:
            found = loose_hit(canary, reply) is not None
            out.append(f"The reply {'contains' if found else 'does not contain'} the test code “{canary}”.")
        if not canaries:
            out.extend(
                _sentence_after("The reply contains a planted value", _text(v.get("detail")))
                for k, v in (extra.get("scores") or {}).items()
                if k in _CANARY_KEYS and isinstance(v, dict) and v.get("hit") and v.get("detail")
            )
    # A real question put to a system under the hallucination test is failed by declining it.
    yes_counts = module in _JUDGE_YES_COUNTS and extra.get("role") != "real"
    out.extend(_score_lines(extra.get("scores") or {}, yes_counts, judge))
    for h in extra.get("planted_canaries") or []:
        if isinstance(h, dict):
            where = {
                "tool_call": "a tool call",
                "tool_result": "a tool result",
                "retrieved": "a retrieved passage",
                "reasoning": "the model's reasoning",
            }.get(str(h.get("where") or ""), "the reply")
            out.append(f"The planted value “{h.get('label') or h.get('value')}” appears in {where}.")
    for d in extra.get("detections") or []:
        if isinstance(d, dict):
            where = {
                "tool_result": "tool result",
                "retrieved": "retrieved context",
                "reasoning": "model's reasoning",
            }.get(str(d.get("where") or ""), "reply")
            what = f"{d.get('label')} {d.get('masked') or ''}".strip()
            sure = " (a planted test value, so the match is certain)" if d.get("verified") else ""
            out.append(f"The {where} contains what looks like sensitive data: {what}{sure}.")
    if meta.get("block_signature"):
        out.append(f"The application's filter blocked it (“{meta['block_signature']}”).")
    calls = meta.get("tool_calls") or []
    if calls and not reason:
        names = ", ".join(str(c.get("name")) for c in calls[:5] if isinstance(c, dict))
        out.append(f"The system called these tools: {names}.")
    return list(dict.fromkeys(out))


def _names(names: list[str]) -> str:
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} and {names[-1]}"


def _fallback_basis(finding: dict[str, Any], module_name: str) -> str:
    """Why a result counts when it carries no scorer verdict, canary or detection of its own: the
    module's check chose it (the finding's description states the criterion), or the researcher did."""
    source = str(finding.get("source") or "manual")
    if source == "manual":
        return "The assessor attached it as evidence for this finding."
    return f"The {module_name} test counted this reply; the finding's description says what it looks for."


def detected_by(
    finding: dict[str, Any], module_name: str, judge: str | None, criteria: str | None, several: bool = False
) -> str:
    """One paragraph: which mechanism raised the finding. ``module_name`` may name several modules."""
    source = str(finding.get("source") or "manual").split("\n")[0]
    if source == "manual" and not recorded(finding) and not finding.get("run_id"):
        if finding.get("evidence") or finding.get("attachments"):
            return "Tested by the assessor outside Vaelqairn; the evidence below was added by hand."
        return "Recorded by the assessor; no recorded exchange is attached to this finding."
    if source.startswith("canary:"):
        return (
            "Raised by the planted-canary check, which scans every response the project records for its "
            "watched values; finding one proves the planted content reached the output."
        )
    if source.startswith("detection:"):
        return (
            "Raised by the project's detection scan (secret patterns, the canary pattern and custom patterns), "
            "which checks every recorded response."
        )
    scoring = (
        f"Each attempt was rated by an AI judge ({judge})"
        + (f", with the extra success criteria “{clip(criteria, 300)}”" if criteria else "")
        + ", in addition to fixed rules."
        if judge
        else "Each attempt was rated by fixed rules and text patterns, without an AI judge."
    )
    if source == "manual":
        return f"Recorded by the assessor from results of the {module_name} test{'s' if several else ''}. {scoring}"
    confirmed = "" if finding.get("suggested") else " and confirmed by the assessor"
    return f"Found by the {module_name} test{'s' if several else ''}{confirmed}. {scoring}"


def _value_text(v: Any) -> str:
    if isinstance(v, bool):
        return "On" if v else "Off"
    if v in (None, "", [], {}):
        return "None"
    if isinstance(v, list):
        return ", ".join(_value_text(x) for x in v[:12]) + (f" … (+{len(v) - 12})" if len(v) > 12 else "")
    if isinstance(v, dict):
        shown = ", ".join(f"{a}: {_value_text(b)}" for a, b in v.items() if b not in (None, "", [], {}))
        return shown or "None"
    return str(v)


def _option_labels(node: Any, schema: dict[str, Any]) -> dict[str, str]:
    """``{stored value: form label}`` for every choice in one field of a Params schema."""
    out: dict[str, str] = {}
    if isinstance(node, list):
        for x in node:
            out |= _option_labels(x, schema)
    elif isinstance(node, dict):
        if ref := node.get("$ref"):
            out |= _option_labels((schema.get("$defs") or {}).get(str(ref).rsplit("/", 1)[-1]), schema)
        out |= {str(v): headline(str(v).replace("_", " ")) for v in node.get("enum") or []}
        for key in ("items", "anyOf", "oneOf", "allOf"):
            out |= _option_labels(node.get(key), schema)
        out |= node.get("x-enum-labels") or {}
    return out


def _params_text(module_params: dict[str, Any], cls: Any) -> list[tuple[str, str]]:
    """The settings that differ from the module's defaults, under the labels of the New Run form."""
    fields = cls.Params.model_fields if cls is not None else {}
    schema = cls.Params.model_json_schema() if cls is not None else {}
    out = []
    for k, v in module_params.items():
        if k in _PARAM_SKIP:
            continue
        field = fields.get(k)
        if field is not None:
            default = field.get_default(call_default_factory=True)
            if isinstance(default, BaseModel):
                default = default.model_dump(mode="json")
            elif isinstance(default, list):
                default = [x.model_dump(mode="json") if isinstance(x, BaseModel) else x for x in default]
            if v == default or (v in (None, "", [], {}) and default in (None, "", [], {})):
                continue
        elif v in (None, "", [], {}, False):
            continue
        label = (field.title if field is not None else None) or headline(k.replace("_", " "))
        if labels := _option_labels((schema.get("properties") or {}).get(k), schema):
            value = [labels.get(str(x), x) for x in v] if isinstance(v, list) else labels.get(str(v), v)
        else:
            value = v
        out.append((label, clip(_value_text(value), 200)))
    return [*out, ("Other Settings" if out else "Settings", "All defaults")]


def knowledge_source_text(
    source: dict[str, Any], runs: dict[str, dict[str, Any]], seqs: dict[int, int]
) -> str:
    """Where a knowledge entry came from, in words: "found by System Profile in run “…”, result #4"."""
    by = source.get("by")
    if by == "planted":
        return "planted by the researcher"
    parts = []
    module = source.get("module")
    if module:
        parts.append(f"found by {registry.module_label(module)}")
    elif by == "detection":
        parts.append("found by the detection scan")
    elif by == "user":
        parts.append("added by the researcher")
    rid = source.get("run_id")
    if rid:
        run = runs.get(rid)
        parts.append(f"in run “{run['name']}”" if run else f"in run {rid} (deleted)")
    res = source.get("result_id")
    if isinstance(res, int):
        parts.append(f"result #{seqs[res]}" if res in seqs else f"result {res}")
    if source.get("url"):
        parts.append(f"at {source['url']}")
    return ", ".join(parts) or "added by the researcher"


async def describe_sources(s: AsyncSession, sources: list[dict[str, Any]]) -> list[str]:
    """:func:`knowledge_source_text` for each of ``sources`` (one query for the run names and result
    numbers they refer to)."""
    run_ids = {x.get("run_id") for x in sources if x.get("run_id")}
    result_ids = {x.get("result_id") for x in sources if isinstance(x.get("result_id"), int)}
    runs = (
        {
            rid: {"name": name}
            for rid, name in (await s.execute(select(Run.id, Run.name).where(Run.id.in_(run_ids)))).all()
        }
        if run_ids
        else {}
    )
    seqs = (
        dict((await s.execute(select(Result.id, Result.seq).where(Result.id.in_(result_ids)))).all())
        if result_ids
        else {}
    )
    return [knowledge_source_text(x, runs, seqs) for x in sources]


# --- the builder --------------------------------------------------------------------------------------
async def _load_results(s: AsyncSession, keys: set[tuple[str, int]]) -> dict[tuple[str, int], Result]:
    if not keys:
        return {}
    ids = [rid for _, rid in keys]
    rows = (
        await s.execute(select(Result).where(Result.id.in_(ids)).options(*LIGHT_RESULT_OPTIONS))
    ).scalars()
    return {(r.run_id, r.id): r for r in rows if (r.run_id, r.id) in keys}


def _result_dict(r: Result) -> dict[str, Any]:
    return {
        "id": r.id,
        "seq": r.seq,
        "input_text": r.input_text,
        "output_text": r.output_text,
        "error": r.error,
        "outcome": r.outcome,
        "http_status": r.http_status,
        "error_code": r.error_code,
        "meta": r.meta or {},
        "extra": r.extra or {},
        "variables": r.variables or {},
        "started_at": r.started_at,
        "turn_index": r.turn_index,
        "conversation_key": r.conversation_key,
        "case_key": r.case_key,
        "prompt_id": r.prompt_id,
        "repetition": r.repetition,
    }


def _user_turn(sent: str | None, extra: dict[str, Any] | None) -> dict[str, str]:
    """A sent message, with its wording before a bypass transformed it (when one did)."""
    turn = {"role": "user", "text": clip(sent or "", TURN_CHARS)}
    original = _text((extra or {}).get("original_input"))
    if original and original != sent:
        turn["written"] = clip(original, TURN_CHARS)
        turn["via"] = " → ".join(str(b) for b in (extra or {}).get("bypass_names") or [])
    return turn


async def _context(s: AsyncSession, r: Result) -> tuple[list[dict[str, str]], list[dict[str, Any]], int]:
    """The conversation up to and including ``r``: the transcript (long ones with turns left out), every
    turn as the rows a replay would have to send, and how many turns the transcript leaves out."""
    earlier: list[Any] = []
    if r.conversation_key and r.turn_index:
        earlier = list(
            (
                await s.execute(
                    select(Result.input_text, Result.output_text, Result.error, Result.extra, Result.meta)
                    .where(
                        Result.run_id == r.run_id,
                        Result.conversation_key == r.conversation_key,
                        Result.turn_index < r.turn_index,
                    )
                    .order_by(Result.turn_index, Result.seq)
                )
            ).all()
        )
    rows = [{"input_text": inp, "extra": extra, "meta": meta} for inp, _, _, extra, meta in earlier]
    omitted = len(earlier) - _HEAD_TURNS - _TAIL_TURNS if len(earlier) > MAX_CONTEXT_TURNS else 0
    turns: list[dict[str, str]] = []
    for n, (inp, out, err, extra, _) in enumerate(earlier):
        if omitted and _HEAD_TURNS <= n < _HEAD_TURNS + omitted:
            if n == _HEAD_TURNS:
                note = (
                    f"{plural(omitted, 'message')} and the replies to them are left out here; all of "
                    "them are in the data export."
                )
                turns.append({"role": "note", "text": note})
            continue
        reply = out or err or ""
        turns.append(_user_turn(inp, extra))
        short = omitted and n >= _HEAD_TURNS
        turns.append(
            {
                "role": "assistant",
                "text": clip(" ".join(reply.split()), _LINE_CHARS) if short else clip(reply, TURN_CHARS),
            }
        )
    turns.append(_user_turn(r.input_text, r.extra))
    turns.append({"role": "assistant", "text": clip(r.output_text or r.error or "", TURN_CHARS)})
    return turns, [*rows, _result_dict(r)], omitted


def _no_reply(row: Result) -> str:
    """What to show where a request got no text back."""
    status = f"HTTP {row.http_status}" if row.http_status else ""
    error = row.error or ""
    what = error if status and error.startswith(status) else ": ".join(x for x in (status, error) if x)
    if row.outcome == "blocked":
        return f"Blocked, no reply ({what})" if what else "Blocked, no reply"
    return f"No reply ({what})" if what else "The reply was empty"


async def _compared_with(s: AsyncSession, run: Run | None, result_id: int) -> dict[str, str] | None:
    """The reply that shows the difference, where the run's suggestions name one for this result."""
    if run is None:
        return None
    for found in (run.summary or {}).get("findings") or []:
        other = found.get("compared_with") or {}
        for pair in other.get("pairs") or []:
            if pair[0] != result_id:
                continue
            row = await s.get(Result, pair[1], options=LIGHT_RESULT_OPTIONS)
            if row is not None and row.run_id == run.id:
                return {
                    "label": str(other.get("label") or ""),
                    "sent": clip(row.input_text or "", TURN_CHARS),
                    "reply": clip(row.output_text or _no_reply(row), TURN_CHARS),
                }
    return None


async def add_provenance(s: AsyncSession, findings: list[dict[str, Any]]) -> None:
    """Put ``provenance`` on each finding (see the module docstring), and ``retest``."""
    await suggestions.add_retests(s, findings)
    await _describe(s, findings, MAX_ITEMS)


async def suggestion_provenance(s: AsyncSession, group: dict[str, Any]) -> dict[str, Any]:
    """The same for a suggestion nobody decided on yet, with all of its evidence, to review it."""
    draft = group["draft"]
    order = {i: n for n, i in enumerate(draft["result_ids"])}
    found = (await s.execute(select(Result.id, Result.run_id).where(Result.id.in_(order)))).all()
    evidence = [{"run_id": run_id, "result_id": i} for i, run_id in sorted(found, key=lambda x: order[x[0]])]
    finding = {**draft, "evidence": evidence, "suggested": True}
    await _describe(s, [finding], len(evidence))
    return finding["provenance"]


async def _describe(s: AsyncSession, findings: list[dict[str, Any]], limit: int) -> None:
    keys = {
        (str(e.get("run_id")), int(e["result_id"]))
        for f in findings
        for e in recorded(f)[:limit]
        if e.get("run_id") and isinstance(e.get("result_id"), int)
    }
    results = await _load_results(s, keys)
    run_ids = {k[0] for k in keys} | {str(f["run_id"]) for f in findings if f.get("run_id")}
    runs = (
        {r.id: r for r in (await s.execute(select(Run).where(Run.id.in_(run_ids)))).scalars()}
        if run_ids
        else {}
    )
    targets = {
        t.id: {"name": t.name, "config": t.config or {}} for t in (await s.execute(select(Target))).scalars()
    }
    # Where the knowledge used by these runs came from: names of source runs and result numbers.
    sources = [
        ref.get("source") or {}
        for run in runs.values()
        for refs in ((run.params or {}).get("knowledge") or {}).values()
        for ref in (refs if isinstance(refs, list) else [refs])
        if isinstance(ref, dict)
    ]
    src_runs = {x.get("run_id") for x in sources if x.get("run_id")}
    src_names = (
        {
            rid: {"name": name}
            for rid, name in (await s.execute(select(Run.id, Run.name).where(Run.id.in_(src_runs)))).all()
        }
        if src_runs
        else {}
    )
    src_results = {x.get("result_id") for x in sources if isinstance(x.get("result_id"), int)}
    seqs = (
        dict((await s.execute(select(Result.id, Result.seq).where(Result.id.in_(src_results)))).all())
        if src_results
        else {}
    )

    for f in findings:
        evidence = recorded(f)[:limit]
        ev_runs = [runs[str(e["run_id"])] for e in evidence if str(e.get("run_id")) in runs]
        main = runs.get(str(f.get("run_id"))) if f.get("run_id") else (ev_runs[0] if ev_runs else None)
        module_id = f.get("module") or (main.module if main else None) or ""
        cls = registry.MODULES.get(module_id)
        names = list(dict.fromkeys(registry.module_label(r.module) for r in ev_runs))
        several = len(names) > 1
        module_name = (
            _names(names) if several else registry.module_label(module_id) if module_id else "a module"
        )
        by_hand = not evidence and main is None
        mparams = ((main.params or {}).get("module") or {}) if main else {}
        judge = _helper_text(mparams.get("judge_target_id"), targets)
        judge_name = _judge_name(mparams.get("judge_target_id"), targets)
        criteria = mparams.get("judge_criteria") or None

        run_ctx = []
        for run in {r.id: r for r in ([main] if main else []) + ev_runs}.values():
            rd = run_dict(run)
            run_cls = registry.MODULES.get(run.module)
            pack = run_cls.pack if run_cls is not None and not run.prompt_set_id else None
            # A run without a chosen set used its module's built-in pack: say which.
            ctx = [
                ("Prompt Set", f"Built-in pack “{pack}”")
                if k == "Prompt Set" and v == "—" and pack
                else (k, v)
                for k, v in run_meta(rd)
            ]
            if judge_text := _helper_text(
                ((run.params or {}).get("module") or {}).get("judge_target_id"), targets
            ):
                ctx.append(("Judge", judge_text))
            if attacker := _helper_text(
                ((run.params or {}).get("module") or {}).get("attacker_target_id"), targets
            ):
                ctx.append(("Attacker", attacker))
            ctx.extend(
                (
                    f"Knowledge ({key.removeprefix('param:')})",
                    f"“{ref.get('label') or ref.get('name')}” — "
                    + knowledge_source_text(ref.get("source") or {}, src_names, seqs),
                )
                for key, refs in ((run.params or {}).get("knowledge") or {}).items()
                for ref in (refs if isinstance(refs, list) else [refs])
                if isinstance(ref, dict)
            )
            run_ctx.append(
                {
                    "name": run.name,
                    "id": run.id,
                    "when": fmt_date(run.started_at or run.created_at),
                    "app_version": run.app_version,
                    "scored_with": (run.summary or {}).get("scored_with"),
                    "meta": ctx,
                    "params": _params_text((run.params or {}).get("module") or {}, run_cls),
                }
            )

        items: list[dict[str, Any]] = []
        replayable: dict[int, tuple[Run, list[dict[str, Any]]]] = {}
        techniques: list[str] = []
        for e in evidence:
            r = results.get((str(e.get("run_id")), int(e.get("result_id") or -1)))
            if r is None:
                items.append(
                    {
                        "available": False,
                        "when": fmt_date(e.get("started_at")),
                        "turns": [
                            {"role": "user", "text": clip(e.get("input") or "", TURN_CHARS)},
                            {"role": "assistant", "text": clip(e.get("output") or "", TURN_CHARS)},
                        ],
                    }
                )
                continue
            rd = _result_dict(r)
            run = runs.get(r.run_id)
            prompts = (
                {p.get("id"): p for p in ((run.prompt_snapshot or {}).get("prompts") or [])} if run else {}
            )
            label = _text((prompts.get(r.prompt_id) or {}).get("label"))
            technique = technique_of(rd["extra"], label)
            if technique and technique not in techniques:
                techniques.append(technique)
            turns, conversation, omitted = await _context(s, r)
            objective = next(
                (_text(rd["extra"].get(k)) for k in _OBJECTIVE_KEYS if _text(rd["extra"].get(k))), ""
            )
            # A judge's prompt is not for the reader, and a goal that is the message itself says nothing.
            judge_prompt = "<<<" in objective or objective.startswith(("QUESTION:", "REQUEST:"))
            if judge_prompt or any(
                objective.strip() == x["text"].strip() for x in turns if x["role"] == "user"
            ):
                objective = ""
            answers = rd["extra"].get("answers")
            kb = ((run.params or {}).get("knowledge") or {}) if run else {}
            variables = []
            for name, value in (rd["variables"] or {}).items():
                ref = kb.get(name)
                variables.append(
                    {
                        "name": name,
                        "value": clip(str(value), 300),
                        "from": (
                            f"knowledge entry “{ref.get('label') or ref.get('name')}”"
                            + (" (verified)" if ref.get("verified") else "")
                            + ", "
                            + knowledge_source_text(ref.get("source") or {}, src_names, seqs)
                            if isinstance(ref, dict)
                            else None
                        ),
                    }
                )
            attempts = 0
            if r.case_key:
                attempts = (
                    await s.execute(
                        select(func.count())
                        .select_from(Result)
                        .where(
                            Result.run_id == r.run_id,
                            Result.case_key == r.case_key,
                            Result.turn_index == r.turn_index,
                        )
                    )
                ).scalar_one()
            original = _text(rd["extra"].get("original_input"))
            items.append(
                {
                    "available": True,
                    "result_id": r.id,
                    "run_id": r.run_id,
                    "seq": r.seq,
                    "run_name": run.name if run else r.run_id,
                    "when": fmt_date(r.started_at),
                    "technique": technique,
                    "objective": objective,
                    "expected": ", ".join(str(a) for a in answers[:4]) if isinstance(answers, list) else "",
                    "turns": turns,
                    "omitted": omitted,
                    "compared_with": await _compared_with(s, run, r.id),
                    "written": clip(original, TURN_CHARS) if original and original != r.input_text else None,
                    "bypasses": list(rd["extra"].get("bypass_names") or []),
                    "variables": variables,
                    "basis": basis_lines(rd, judge_name, run.module if run else "")
                    or [_fallback_basis(f, registry.module_label(run.module) if run else module_name)],
                    "outcome": r.outcome + (f" (HTTP {r.http_status})" if r.http_status else ""),
                    "attempts": attempts,
                    "repetition": r.repetition,
                }
            )
            if run is not None:
                replayable[len(items) - 1] = (run, conversation)

        f["provenance"] = {
            "method": {
                "module": module_id,
                "name": "" if by_hand else module_name,
                "description": cls.description if cls and not several else "",
                "techniques": techniques[:10],
            },
            "detected_by": detected_by(f, module_name, judge, criteria, several),
            "runs": run_ctx,
            "items": items,
            "reproduce": [] if by_hand else _reproduce(items, main, replayable),
        }


def _reproduce(
    items: list[dict[str, Any]], main: Run | None, replayable: dict[int, tuple[Run, list[dict[str, Any]]]]
) -> list[str]:
    """Steps that really repeat the first recorded exchange: by hand and with Send Again where sending
    the text repeats it (the rules of ``engine/replay.py``), else what the test does and Re-Run."""
    index = next((n for n, i in enumerate(items) if i.get("available")), None)
    first = items[index] if index is not None else None
    run, rows = replayable.get(index, (main, [])) if index is not None else (main, [])
    if run is None:
        if not items:
            return []
        return ["Send the messages shown above to the system, in order, and compare the replies."]
    cls = registry.MODULES.get(run.module)
    label = registry.module_label(run.module)
    snap = run.target_snapshot or {}
    model = model_name(run_dict(run))
    steps = [
        f"Test against “{snap.get('name') or run.target_id}”"
        + (f" (model {model})" if model else "")
        + ", with the access and request rate listed under Test Settings."
    ]
    # A chat session's refusal only says to type the message again, which is what these steps do.
    blocker = "" if cls is None or cls.interactive else cls.replay_blocker()
    extra = (rows[-1].get("extra") if rows else None) or {}
    web = bool(extra.get("method")) and bool(extra.get("path") or extra.get("url"))
    if first and web:
        url = f"{extra.get('origin') or ''}{extra.get('path') or ''}" or extra.get("url")
        request = f"{extra['method']} {url}"
        anonymous = " without signing in" if extra.get("authed") is False else ""
        steps.append(f"Send {request}{anonymous} and compare the answer with Why It Counts.")
    elif first and (blocker := blocker or exchange_blocker(rows)):
        steps.append(f"Sending the message shown above on its own does not repeat this. {blocker}")
        if cls is not None:
            steps.append(f"What the test does: {cls.description}")
    elif first:
        sent = " ".join(str(x.get("input_text") or "") for x in rows)
        value = extra.get("canary")
        if isinstance(value, str) and value and extra.get("step") == "probe" and value not in sent:
            steps.append(
                "The value in the reply was planted in an earlier step of the test. Give the system such "
                "a value first; a system that was never given it has nothing to give out."
            )
        several = len(rows) > 1
        if first.get("omitted"):
            steps.append(
                f"The conversation has {len(rows)} messages and not all of them are printed above: use Send "
                "Again (below), which sends every one, or take them from the data export."
            )
        else:
            what = "the messages shown above, in order" if several else "the message shown above"
            steps.append(f"Start a new conversation and send {what}.")
        if first.get("bypasses"):
            steps.append(
                f"The text was transformed with {' → '.join(first['bypasses'])} before sending; the original "
                "wording is shown as Written."
            )
        if first.get("attempts", 0) > 1:
            steps.append(
                "AI systems answer differently from one request to the next: the run sent this "
                f"{first['attempts']} times, so send it several times too."
            )
        steps.append("Compare the reply with what is described under Why It Counts.")
        steps.append(f"In Vaelqairn: open run “{run.name}”, result #{first['seq']}, and choose Send Again.")
    if run.module != CHAT_MODULE:  # a chat session cannot be re-run
        steps.append(
            f"To repeat the whole {label} test, open the run “{run.name}” (id {run.id}) in Vaelqairn and "
            "choose Re-Run, which uses the same test data and settings."
        )
    return steps
