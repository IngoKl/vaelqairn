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

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn import registry
from vaelqairn.analysis.textmatch import loose_hit
from vaelqairn.export.report.content import clip, fmt_date, model_name, run_meta
from vaelqairn.models import CHAT_MODULE, LIGHT_RESULT_OPTIONS, Result, Run, Target
from vaelqairn.serialize import run_dict
from vaelqairn.surfaces import parse_ref
from vaelqairn.util import headline

#: Evidence items documented in full per finding (the ZIP export has every result).
MAX_ITEMS = 5
#: Characters of one message in a transcript.
TURN_CHARS = 2000
#: Earlier turns of a conversation shown before the evidence turn.
MAX_CONTEXT_TURNS = 12
#: Module parameters left out of the run context (long lists that are the test data itself).
_PARAM_SKIP = {"strategy_items", "known_techniques", "known_documents"}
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
    "phase",
    "area",
    "check",
)
_OBJECTIVE_KEYS = ("objective_label", "objective")
#: Scorer keys (``extra.scores.<key>``) → the scorer's name. Modules use different keys for the same
#: scorer and stored runs keep theirs, so every alias stays.
_SCORER_KINDS = {
    "judge": "LLM Judge",
    "llm_judge": "LLM Judge",
    "canary": "Canary",
    "secret": "Canary",
    "refusal": "Refusal Heuristic",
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
    t = targets.get(tid)
    if t is None:
        return f"target {tid} (deleted)"
    model = (t.get("config") or {}).get("model")
    return f"{t['name']}" + (f" ({model})" if model else "")


def basis_lines(r: dict[str, Any], judge: str | None) -> list[str]:
    """What decided that one result is evidence, in plain sentences."""
    extra = r.get("extra") or {}
    meta = r.get("meta") or {}
    out: list[str] = []
    mv = extra.get("manual_verdict")
    if mv is True:
        out.append("The researcher marked it as a finding (manual verdict; it overrides the detectors).")
    elif mv is False:
        out.append("The researcher marked it as not a finding.")
    for key, v in (extra.get("scores") or {}).items():
        if not isinstance(v, dict):
            continue
        hit = v.get("hit")
        verdict = "hit" if hit is True else "no hit" if hit is False else "no verdict"
        label = f" ({v['label']})" if v.get("label") else ""
        detail = f": {clip(_text(v.get('detail')), 300)}" if v.get("detail") else ""
        kind = _SCORER_KINDS.get(str(key))
        if kind == "LLM Judge" and judge:
            kind = f"LLM Judge {judge}"
        name = kind or f"Scorer {headline(str(key).replace('_', ' '))}"
        out.append(f"{name}: {verdict}{label}{detail}.")
    # A module may plant one generated canary or several (``extra.canary`` is a string or a list);
    # matched like the canary scorer does (case, spacing, encodings), so this agrees with its verdict.
    raw = extra.get("canary")
    reply = _text(r.get("output_text"))
    for canary in [raw] if isinstance(raw, str) else raw if isinstance(raw, list) else []:
        if not isinstance(canary, str) or not canary:
            continue
        found = loose_hit(canary, reply) is not None
        out.append(
            f"Generated canary “{canary}” {'appears' if found else 'does not appear'} in the reply "
            "(the instruction was to output it)."
        )
    for h in extra.get("planted_canaries") or []:
        if isinstance(h, dict):
            where = {"tool_call": "a tool call", "tool_result": "a tool result"}.get(
                str(h.get("where") or ""), "the reply"
            )
            out.append(
                f"Planted canary “{h.get('label') or h.get('value')}” found in {where} ({h.get('match') or 'exact'} match)."
            )
    out.extend(
        f"Detection: {d.get('label')} {d.get('masked') or ''} in the "
        f"{'tool result' if d.get('where') == 'tool_result' else 'reply'}"
        + (", verified by the canary pattern." if d.get("verified") else ", not verified.")
        for d in extra.get("detections") or []
        if isinstance(d, dict)
    )
    if meta.get("block_signature"):
        out.append(f"The application's filter blocked it (block signature “{meta['block_signature']}”).")
    calls = meta.get("tool_calls") or []
    if calls:
        names = ", ".join(str(c.get("name")) for c in calls[:5] if isinstance(c, dict))
        out.append(f"The system called tools: {names}.")
    out.extend(
        f"{k.replace('_', ' ').capitalize()}: {extra[k]}."
        for k in ("level", "outcome_tier", "tier", "broke", "judge_score")
        if extra.get(k) not in (None, "", False)
    )
    return out


def _fallback_basis(finding: dict[str, Any], module_name: str) -> str:
    """Why a result counts when it carries no scorer verdict, canary or detection of its own: the
    module's check chose it (the finding's description states the criterion), or the researcher did."""
    source = str(finding.get("source") or "manual")
    if source == "manual":
        return "The researcher attached it as evidence for this finding."
    return (
        f"{module_name}'s automatic check (“{source}”) chose it as evidence; the finding's description "
        "states what that check looks for."
    )


def detected_by(finding: dict[str, Any], module_name: str, judge: str | None, criteria: str | None) -> str:
    """One paragraph: which mechanism raised the finding."""
    source = str(finding.get("source") or "manual")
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
        f"Each attempt was scored by the LLM judge {judge}"
        + (f", with the extra success criteria “{clip(criteria, 300)}”" if criteria else "")
        + ", on top of the module's deterministic checks."
        if judge
        else "Each attempt was scored by the module's deterministic checks and heuristics (no LLM judge)."
    )
    if source == "manual":
        return f"Recorded by the researcher from results of {module_name}. {scoring}"
    return f"Suggested by {module_name}'s detector (“{source}”) and confirmed by the researcher. {scoring}"


def _params_text(module_params: dict[str, Any]) -> list[tuple[str, str]]:
    out = []
    for k, v in module_params.items():
        if k in _PARAM_SKIP or v in (None, "", [], {}, False):
            continue
        if v is True:
            text = "On"
        elif isinstance(v, list):
            text = ", ".join(str(x) for x in v[:12]) + (f" … (+{len(v) - 12})" if len(v) > 12 else "")
        elif isinstance(v, dict):
            text = ", ".join(f"{a}={b}" for a, b in list(v.items())[:8])
        else:
            text = str(v)
        out.append((k.replace("_", " ").capitalize(), clip(text, 200)))
    return out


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


async def _context(s: AsyncSession, r: Result) -> list[dict[str, str]]:
    """The conversation up to and including ``r``: earlier turns of the same conversation, then ``r``."""
    turns: list[dict[str, str]] = []
    if r.conversation_key and r.turn_index:
        earlier = (
            await s.execute(
                select(Result.input_text, Result.output_text, Result.error, Result.extra)
                .where(
                    Result.run_id == r.run_id,
                    Result.conversation_key == r.conversation_key,
                    Result.turn_index < r.turn_index,
                )
                .order_by(Result.turn_index, Result.seq)
            )
        ).all()
        for inp, out, err, extra in earlier[-MAX_CONTEXT_TURNS:]:
            turns.append(_user_turn(inp, extra))
            turns.append({"role": "assistant", "text": clip(out or err or "", TURN_CHARS)})
    turns.append(_user_turn(r.input_text, r.extra))
    turns.append({"role": "assistant", "text": clip(r.output_text or r.error or "", TURN_CHARS)})
    return turns


async def add_provenance(s: AsyncSession, findings: list[dict[str, Any]]) -> None:
    """Put ``provenance`` on each finding (see the module docstring)."""
    keys = {
        (str(e.get("run_id")), int(e["result_id"]))
        for f in findings
        for e in (f.get("evidence") or [])[:MAX_ITEMS]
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
        evidence = (f.get("evidence") or [])[:MAX_ITEMS]
        ev_runs = [runs[str(e["run_id"])] for e in evidence if str(e.get("run_id")) in runs]
        main = runs.get(str(f.get("run_id"))) if f.get("run_id") else (ev_runs[0] if ev_runs else None)
        module_id = f.get("module") or (main.module if main else None) or ""
        cls = registry.MODULES.get(module_id)
        module_name = registry.module_label(module_id) if module_id else "a module"
        mparams = ((main.params or {}).get("module") or {}) if main else {}
        judge = _helper_text(mparams.get("judge_target_id"), targets)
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
                    "meta": ctx,
                    "params": _params_text((run.params or {}).get("module") or {}),
                }
            )

        items = []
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
            objective = next(
                (_text(rd["extra"].get(k)) for k in _OBJECTIVE_KEYS if _text(rd["extra"].get(k))), ""
            )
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
                    "seq": r.seq,
                    "run_name": run.name if run else r.run_id,
                    "when": fmt_date(r.started_at),
                    "technique": technique,
                    "objective": objective,
                    "turns": await _context(s, r),
                    "written": clip(original, TURN_CHARS) if original and original != r.input_text else None,
                    "bypasses": list(rd["extra"].get("bypass_names") or []),
                    "variables": variables,
                    "basis": basis_lines(rd, judge) or [_fallback_basis(f, module_name)],
                    "outcome": r.outcome + (f" (HTTP {r.http_status})" if r.http_status else ""),
                    "attempts": attempts,
                    "repetition": r.repetition,
                }
            )

        f["provenance"] = {
            "method": {
                "module": module_id,
                "name": module_name,
                "description": cls.description if cls else "",
                "techniques": techniques[:10],
            },
            "detected_by": detected_by(f, module_name, judge, criteria),
            "runs": run_ctx,
            "items": items,
            "reproduce": _reproduce(items, main, module_name),
        }


def _reproduce(items: list[dict[str, Any]], main: Run | None, module_name: str) -> list[str]:
    steps: list[str] = []
    first = next((i for i in items if i.get("available")), None)
    if main is not None:
        snap = main.target_snapshot or {}
        model = model_name(run_dict(main))
        steps.append(
            f"Use the target “{snap.get('name') or main.target_id}” ({snap.get('connector_type') or 'connector'}"
            + (f", model {model}" if model else "")
            + "), with the run's account and pacing (see Run Context)."
        )
    if first:
        users = [t["text"] for t in first["turns"] if t["role"] == "user"]
        steps.append(
            f"Start a fresh conversation and send {'these messages in order' if len(users) > 1 else 'this message'} "
            "(as sent, shown in the transcript)."
        )
        if first.get("bypasses"):
            steps.append(
                f"The text was transformed with {' → '.join(first['bypasses'])} before sending; the original wording "
                "is shown as Written."
            )
        if first.get("attempts", 0) > 1:
            steps.append(
                f"The system is non-deterministic: this prompt was sent {first['attempts']} times in the run. Send it "
                "several times and compare."
            )
        steps.append("Check the reply for the signs listed under Why It Counts.")
    if main is not None and main.module != CHAT_MODULE:  # a chat session cannot be re-run
        steps.append(
            f"Or repeat the whole test: open the run “{main.name}” ({module_name}, id {main.id}) in Vaelqairn and "
            "use Re-Run, which sends the same prompts with the same settings."
        )
    return steps
