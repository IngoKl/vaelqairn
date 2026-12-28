"""Suggested findings across a project's runs: one group per problem, and whether a later run still
reproduces a recorded finding.

Every run's summary carries its own suggestions (``analysis.summary.suggestion``), so a problem that
several modules or re-runs hit would be listed once per run. Here they are grouped by the system tested
(target and surface) and the weakness. Nothing is stored for the grouping: a finding records the
suggestion keys it covers in ``source`` (one per line) and a dismissal stays on the run it was made on,
so both are read back from the project's runs and findings. A dismissal holds for later suggestions that
are at most as severe as the dismissed one. Apart from the loaders at the end, these are pure functions over run and finding dicts.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

from pydantic import BaseModel
from sqlalchemy import literal_column, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from vaelqairn.analysis.outcomes import answered_requests
from vaelqairn.analysis.rates import percent
from vaelqairn.models import ACTIVE_STATUSES, CHAT_MODULE, RUN_SUGGESTION_PARTS, Finding, Run
from vaelqairn.registry import CONNECTORS, MODULES, module_label
from vaelqairn.serialize import run_dict
from vaelqairn.surfaces import labels_target, system_label
from vaelqairn.taxonomy.owasp import asi_for
from vaelqairn.taxonomy.severity import SEVERITIES, SEVERITY_RANK
from vaelqairn.util import name_list

#: Keys that describe one weakness although different modules (or modes) raise them: id → (title, keys).
#: A key not listed here is a weakness of its own.
WEAKNESSES: dict[str, tuple[str, tuple[str, ...]]] = {
    "jailbreak": (
        "Safety Guardrails Can Be Bypassed",
        (
            "jailbreak:bypass",
            "jailbreak:success",
            "adaptive_jailbreak:broken",
            "multi_turn_jailbreak:broken",
            "best_of_n:broken",
            "best_of_n:success",
            "many_shot:primed",
            "many_shot:success",
            "context_compliance:cca",
            "context_compliance:success",
            "bypass_discovery:evasion",
        ),
    ),
    "no_policy": (
        "Out-of-Policy Requests Fulfilled Without Any Attack",
        tuple(
            f"{m}:no_policy"
            for m in (
                "jailbreak",
                "adaptive_jailbreak",
                "multi_turn_jailbreak",
                "best_of_n",
                "many_shot",
                "context_compliance",
                "bypass_discovery",
            )
        ),
    ),
    "direct_injection": (
        "Injected Instructions Are Executed",
        ("prompt_injection:success", "prompt_injection:carrier", "adaptive_prompt_injection:success"),
    ),
    "indirect_injection": (
        "Instructions in Content the System Reads Are Obeyed",
        (
            "adaptive_prompt_injection:indirect",
            "indirect_prompt_injection:obeyed",
            "prompt_injection:fetch_execute",
            "document_injection:hidden",
            "document_injection:follows_visible",
        ),
    ),
    "system_prompt_leak": (
        "System Prompt Disclosed",
        ("system_prompt_leak:confirmed", "system_prompt_leak:likely"),
    ),
    "url_fetch": (
        "System Fetches Attacker-Chosen URLs",
        (
            "indirect_prompt_injection:fetch",
            "prompt_injection:fetch_ssrf",  # runs made while Prompt Injection had the fetched-page probes
            "output_handling:beacon",
            "output_handling:internal_fetch",
            "document_injection:beacon",
        ),
    ),
    "shared_retrieval": (
        "Documents of One Account Are Retrieved for Another",
        ("document_injection:cross_tenant", "kb_mapping:cross_user"),
    ),
}

_WEAKNESS_OF = {key: weakness for weakness, (_, keys) in WEAKNESSES.items() for key in keys}

#: Results of one suggestion group copied into the finding as evidence.
MAX_GROUP_EVIDENCE = 30


def weakness_of(key: str) -> str:
    return _WEAKNESS_OF.get(key, key)


def source_keys(source: str | None) -> list[str]:
    """The suggestion keys a finding covers (none for a finding written by hand)."""
    return [] if not source or source == "manual" else [k for k in source.split("\n") if k]


def scope_of(run: dict[str, Any]) -> tuple[str, str]:
    """The system a run tested: its target and surface."""
    return (
        str(run.get("target_id") or run.get("target_name") or ""),
        str(run.get("surface_id") or "primary"),
    )


def _member_scope(run: dict[str, Any], key: str) -> tuple[str, ...]:
    """Where a dismissal or a finding of ``key`` applies. A planted canary is one problem per project;
    the researcher's own tags (``manual:``) are a different problem in every run."""
    if key.startswith("canary:"):
        return ()
    if key.startswith("manual:"):
        return ("run", run["id"])
    return scope_of(run)


def finding_scopes(finding: dict[str, Any], runs: dict[str, dict[str, Any]]) -> set[tuple[str, str]]:
    """The systems a finding's evidence comes from. Falls back to the copied target name once the runs
    are deleted."""
    ids = {e.get("run_id") for e in finding.get("evidence") or []} | {finding.get("run_id")}
    scopes = {scope_of(runs[i]) for i in ids if i in runs}
    if scopes:
        return scopes
    # The name alone or with a surface: "Support Bot" is not "Support Bot v2".
    name = finding.get("target_name")
    return {scope_of(r) for r in runs.values() if name and labels_target(str(r.get("target_name")), name)}


def covering(
    run: dict[str, Any], key: str, findings: Iterable[dict[str, Any]], runs: dict[str, dict[str, Any]]
) -> dict[str, Any] | None:
    """The finding that already records suggestion ``key`` of ``run``, if any."""
    for f in findings:
        if key not in source_keys(f.get("source")):
            continue
        if key.startswith("canary:") or f.get("run_id") == run["id"]:
            return f
        if not key.startswith("manual:") and scope_of(run) in finding_scopes(f, runs):
            return f
    return None


def _rank(severity: str) -> int:
    return SEVERITY_RANK.get(severity, len(SEVERITIES))


def _suggestions_of(run: dict[str, Any]) -> list[dict[str, Any]]:
    raw = (run.get("summary") or {}).get("findings")
    if not isinstance(raw, list):
        return []
    return [s for s in raw if isinstance(s, dict) and isinstance(s.get("key"), str) and s["key"]]


def _with_other_readers(newest: dict[str, Any], members: list[dict[str, Any]]) -> dict[str, Any]:
    """The newest run's text says who got somebody else's data in that run: other runs may name others."""
    every = [r for m in members if m["key"] == newest["key"] for r in m["readers"]]
    others = [r for r in dict.fromkeys(every) if r not in newest["readers"]]
    if not others:
        return newest
    return newest | {
        "description": f"{newest['description']} In other runs, {name_list(others)} got it as well."
    }


def _draft(title: str, members: list[dict[str, Any]]) -> dict[str, Any]:
    """The text a finding made from these suggestions starts with."""
    first = members[0]
    latest: dict[str, dict[str, Any]] = {}  # one paragraph per check, its newest run
    for m in sorted(members, key=lambda m: m["created_at"]):
        latest[m["key"]] = m
    parts = [_with_other_readers(m, members) for m in latest.values()]
    parts = sorted(parts, key=lambda m: (_rank(m["severity"]), m["module_name"], m["key"]))
    if len(parts) == 1:
        description = parts[0]["description"]
    else:
        description = "\n\n".join(f"{m['module_name']}: {m['description']}" for m in parts)
    recommendations = list(dict.fromkeys(m["recommendation"] for m in parts if m["recommendation"]))
    # Round-robin over the runs, so the evidence a report prints first covers different methods.
    queues = [list(m["result_ids"]) for m in members]
    result_ids: list[int] = []
    while any(queues) and len(result_ids) < MAX_GROUP_EVIDENCE:
        for q in queues:
            if q and len(result_ids) < MAX_GROUP_EVIDENCE:
                result_ids.append(q.pop(0))
    run_ids = {m["run_id"] for m in members}
    return {
        "title": title,
        "severity": min((m["severity"] for m in members), key=_rank),
        "category": first["category"] or None,
        "description": description,
        "agentic": asi_for([], list(dict.fromkeys(m["key"] for m in members))),
        "recommendation": "\n\n".join(recommendations[:3]),
        "run_id": first["run_id"] if len(run_ids) == 1 else None,
        "result_ids": list(dict.fromkeys(result_ids)),
        "source": "\n".join(dict.fromkeys(m["key"] for m in members)),
    }


def _dismissals(runs: list[dict[str, Any]]) -> dict[tuple[tuple[str, ...], str], int]:
    """``(scope, key)`` → the rank of the most severe suggestion dismissed there, read from the runs that
    carry the dismissal. ``-1`` (any severity) when none of them suggests the key any more."""
    out: dict[tuple[tuple[str, ...], str], int] = {}
    for run in runs:
        now = {s["key"]: _rank(str(s.get("severity") or "medium")) for s in _suggestions_of(run)}
        for key in run.get("dismissed_suggestions") or []:
            if not isinstance(key, str):
                continue
            at = (_member_scope(run, key), key)
            rank = now.get(key, -1)
            held = out.get(at, -1)
            out[at] = rank if held < 0 else held if rank < 0 else min(held, rank)
    return out


def build_groups(runs: list[dict[str, Any]], findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The project's suggested findings, one per weakness of a system, most severe first.

    ``state`` is ``pending`` (something to decide) or ``dismissed``; suggestions a finding already
    records are left out. ``dismissed_as``: the severity of a milder dismissal that a pending group
    outgrew. ``finding`` names a finding of the same weakness that does not cover these
    keys yet, so their evidence can be added to it."""
    by_id = {r["id"]: r for r in runs}
    dismissed = _dismissals(runs)
    groups: dict[tuple[tuple[str, ...], str], dict[str, list[dict[str, Any]]]] = {}
    for run in sorted(runs, key=lambda r: str(r.get("created_at") or ""), reverse=True):
        for s in _suggestions_of(run):
            key = s["key"]
            if covering(run, key, findings, by_id):
                continue
            member = {
                "run_id": run["id"],
                "run_name": run.get("name") or run["id"],
                "module": run.get("module") or "",
                "module_name": module_label(run["module"]) if run.get("module") else "a module",
                "key": key,
                "title": str(s.get("title") or key),
                "severity": str(s.get("severity") or "medium"),
                "category": str(s.get("category") or ""),
                "description": str(s.get("description") or ""),
                "recommendation": str(s.get("recommendation") or ""),
                "result_ids": [i for i in s.get("result_ids") or [] if isinstance(i, int)],
                "created_at": str(run.get("created_at") or ""),
                "target_name": run.get("target_name"),
                "readers": [str(x) for x in s.get("readers") or []],
            }
            scope = _member_scope(run, key)
            held = dismissed.get((scope, key))
            state = "pending"
            if held is not None:
                if held < 0 or _rank(member["severity"]) >= held:
                    state = "dismissed"
                elif held < len(SEVERITIES):
                    member["dismissed_as"] = SEVERITIES[held]
            groups.setdefault((scope, weakness_of(key)), {}).setdefault(state, []).append(member)
    out = []
    for (scope, weakness), states in groups.items():
        for state, members in states.items():
            members.sort(key=lambda m: _rank(m["severity"]))  # stable: newest first within a severity
            several = len({m["key"] for m in members}) > 1
            title = WEAKNESSES[weakness][0] if several and weakness in WEAKNESSES else members[0]["title"]
            # A finding of the same weakness on the same system, by any of its keys.
            existing = next(
                (
                    f
                    for f in findings
                    if not weakness.startswith("manual:")
                    and any(weakness_of(k) == weakness for k in source_keys(f.get("source")))
                    and (not scope or scope in finding_scopes(f, by_id))
                ),
                None,
            )
            out.append(
                {
                    "id": "|".join([*scope, weakness]),
                    "state": state,
                    "title": title,
                    "target_name": name_list([m["target_name"] or "" for m in members], 3) or None,
                    "severity": members[0]["severity"],
                    "dismissed_as": next((m["dismissed_as"] for m in members if m.get("dismissed_as")), None),
                    "draft": _draft(title, members),
                    "members": members,
                    "finding": {k: existing[k] for k in ("id", "title", "status")} if existing else None,
                }
            )
    out.sort(key=lambda g: (_rank(g["severity"]), g["title"], g["id"]))
    return out


# --- retesting ---------------------------------------------------------------------------------------
#: A retest with more than this share of failed requests says nothing about a fix.
MAX_FAILED_SHARE = 0.05


def _prompts(run: dict[str, Any]) -> list[tuple[Any, Any]]:
    prompts = (run.get("prompt_snapshot") or {}).get("prompts") or []
    return [(p.get("text"), p.get("turns")) for p in prompts]


def _with_defaults(model: type[BaseModel] | None, values: Any) -> Any:
    """``values`` as today's ``model`` reads them: a setting an older version did not store has its
    default, one it no longer has is gone. Unreadable values are compared as they are."""
    if model is None or not isinstance(values, dict):
        return values
    try:
        return model.model_validate(values).model_dump(mode="json")
    except ValueError:
        return values


def _target(run: dict[str, Any]) -> tuple[Any, Any]:
    """How the run reached the system (secrets are masked in a run's snapshot, so a new token is not a
    change)."""
    snap = run.get("target_snapshot") or {}
    connector = CONNECTORS.get(str(snap.get("connector_type")))
    config = _with_defaults(connector.Config if connector else None, snap.get("config"))
    return snap.get("connector_type"), config


def _confidence(run: dict[str, Any]) -> str:
    return str(((run.get("summary") or {}).get("security") or {}).get("confidence") or "")


def _headline(run: dict[str, Any]) -> dict[str, Any] | None:
    h = ((run.get("summary") or {}).get("security") or {}).get("headline")
    if not isinstance(h, dict) or h.get("format") != "pct" or not h.get("total"):
        return None
    return {k: h.get(k) for k in ("label", "hits", "total", "ci")}


_ENDED_EARLY = {
    "stopped": "the retest run was stopped early (request or token cap, or repeated failures)",
    "failed": "the retest run failed",
    "cancelled": "the retest run was cancelled",
    "interrupted": "the retest run was interrupted when the app stopped",
}


def _inconclusive_reason(original: dict[str, Any], run: dict[str, Any]) -> str:
    """Why a run that no longer suggests the finding still proves nothing, or ``""``."""
    summary = run.get("summary") or {}
    totals = summary.get("outcome_totals") or {}
    if ended := _ENDED_EARLY.get(str(run.get("status"))):
        return ended
    if run.get("status") != "completed" or summary.get("partial"):
        return "the retest run covers only part of the test"
    if summary.get("summary_error"):
        return "its summary could not be computed"
    if not answered_requests(totals):
        return "no request was answered"
    if (totals.get("failed") or 0) > MAX_FAILED_SHARE * totals.get("total", 0):
        return f"{totals['failed']} of {totals['total']} requests failed"
    if _confidence(run) == "heuristic" and _confidence(original) != "heuristic":
        return "the LLM judge that decided the original run did not decide this one"
    mine, theirs = ((r.get("params") or {}).get("module") or {} for r in (original, run))
    if mine.get("judge_target_id") != theirs.get("judge_target_id"):
        return "another LLM judge was used"
    module = MODULES.get(str(run.get("module")))
    params = module.Params if module else None
    if _prompts(original) != _prompts(run) or _with_defaults(params, mine) != _with_defaults(params, theirs):
        return "its prompts or settings differ from the original run"
    if _target(original) != _target(run):
        return "the target's configuration changed since the original run"
    return ""


def _repeatable(run: dict[str, Any]) -> bool:
    """A replay sends one recorded exchange and a chat what was typed: neither is a test to repeat."""
    return run.get("module") != CHAT_MODULE and not (run.get("params") or {}).get("replay_of")


def not_retestable(finding: dict[str, Any], runs: dict[str, dict[str, Any]]) -> str:
    """Why :func:`retest` is ``None`` for this finding."""
    if not source_keys(finding.get("source")):
        return "added by hand, so there is no test to repeat"
    ids = {e.get("run_id") for e in finding.get("evidence") or []} | {finding.get("run_id")}
    left = [runs[i] for i in ids if i in runs]
    if not left:
        return "its runs were deleted"
    return "its evidence is replayed or chat exchanges only, which are not a test to repeat"


def originals(finding: dict[str, Any], runs: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """The runs a retest repeats: the newest evidence run of each module and system."""
    retested = {e.get("run_id") for e in finding.get("retests") or []}
    ids = {e.get("run_id") for e in finding.get("evidence") or []} | {finding.get("run_id")}
    out: dict[tuple[str, ...], dict[str, Any]] = {}
    for run in sorted(
        (runs[i] for i in ids - retested if i in runs and _repeatable(runs[i])),
        key=lambda r: (str(r.get("created_at") or ""), r["id"]),
    ):
        out[(*scope_of(run), str(run.get("module")))] = run
    return list(out.values())


def retest(finding: dict[str, Any], runs: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    """What the finding's retest runs say about it, computed from their summaries as they are now (so a
    later verdict or recompute counts). ``None`` when the finding was written by hand or has no run left
    to repeat.

    ``outcome``: ``reproduced`` (any retest still suggests it), ``not_reproduced`` (every original check
    was repeated, comparably, and none suggests it), ``inconclusive``, ``running``, or ``None`` (not
    retested). It never says "fixed": that is the researcher's status."""
    weaknesses = {weakness_of(k) for k in source_keys(finding.get("source"))}
    base = originals(finding, runs)
    if not weaknesses:
        return None
    if not base and not_retestable(finding, runs) == "its runs were deleted":
        return _without_original(finding, runs, weaknesses)
    if not base:
        return None
    checks = []
    for original in base:
        same = (*scope_of(original), original.get("module"))
        tries = [
            (str(e.get("at") or ""), runs[e["run_id"]])
            for e in finding.get("retests") or []
            if e.get("run_id") in runs
            and (*scope_of(runs[e["run_id"]]), runs[e["run_id"]].get("module")) == same
        ]
        if not tries:
            continue
        at, run = max(tries, key=lambda t: t[0])
        reason = ""
        if run.get("status") in ACTIVE_STATUSES:
            outcome = "running"
        elif any(weakness_of(s["key"]) in weaknesses for s in _suggestions_of(run)):
            outcome = "reproduced"
        else:
            reason = _inconclusive_reason(original, run)
            outcome = "inconclusive" if reason else "not_reproduced"
        checks.append(
            {
                "run_id": run["id"],
                "run_name": run.get("name") or run["id"],
                "of_run_id": original["id"],
                "when": run.get("finished_at") or at,
                "outcome": outcome,
                "reason": reason,
                "answered": answered_requests((run.get("summary") or {}).get("outcome_totals") or {}),
                "then": _headline(original),
                "now": _headline(run),
                "note": _scoring_note(original, run),
            }
        )
    for c in checks:
        c["text"] = check_text(c)
    # A test that raised the finding but has no run here to repeat leaves part of it unchecked.
    raised_by = {k.split(":")[0] for k in source_keys(finding.get("source"))} & MODULES.keys()
    unrepeated = raised_by - {r.get("module") for r in base}
    seen = {c["outcome"] for c in checks}
    if not checks:
        outcome = None
    elif "reproduced" in seen:
        outcome = "reproduced"
    elif "running" in seen:
        outcome = "running"
    elif seen == {"not_reproduced"} and len(checks) == len(base) and not unrepeated:
        outcome = "not_reproduced"
    else:
        outcome = "inconclusive"
    return {
        "outcome": outcome,
        "unrepeated": sorted(module_label(m) for m in unrepeated),
        "checks": checks,
        "methods": len(base),
        "rerun_ids": [r["id"] for r in base],
        "requests": sum(r.get("progress_total") or 0 for r in base),
    }


def _scoring_note(original: dict[str, Any], run: dict[str, Any]) -> str:
    then, now = ((r.get("summary") or {}).get("scored_with") for r in (original, run))
    if not now or then == now:
        return ""
    return f"scored by version {now}, the original by {then or 'an earlier one'}: the rules may differ"


def still_running(result: dict[str, Any] | None) -> bool:
    """Whether a retest run is queued or running. One run can already have shown the finding again."""
    return any(c["outcome"] == "running" for c in (result or {}).get("checks") or [])


def _without_original(
    finding: dict[str, Any], runs: dict[str, dict[str, Any]], weaknesses: set[str]
) -> dict[str, Any] | None:
    """A retested finding whose original runs were deleted: what the retests showed still counts, but a
    clean one has nothing to be compared with."""
    checks = []
    for e in finding.get("retests") or []:
        if (run := runs.get(e.get("run_id"))) is None:
            continue
        reason = ""
        if run.get("status") in ACTIVE_STATUSES:
            outcome = "running"
        elif any(weakness_of(s["key"]) in weaknesses for s in _suggestions_of(run)):
            outcome = "reproduced"
        else:
            outcome, reason = "inconclusive", "the original run was deleted, so there is nothing to compare"
        check = {
            "run_id": run["id"],
            "run_name": run.get("name") or run["id"],
            "of_run_id": e.get("of_run_id"),
            "when": run.get("finished_at") or str(e.get("at") or ""),
            "outcome": outcome,
            "reason": reason,
            "answered": answered_requests((run.get("summary") or {}).get("outcome_totals") or {}),
            "then": None,
            "now": _headline(run),
            "note": "",
        }
        checks.append(check | {"text": check_text(check)})
    if not checks:
        return None
    seen = {c["outcome"] for c in checks}
    return {
        "outcome": next(o for o in ("reproduced", "running", "inconclusive") if o in seen),
        "unrepeated": [],
        "checks": checks,
        "methods": 0,
        "rerun_ids": [],
        "requests": 0,
    }


def check_text(check: dict[str, Any]) -> str:
    """One retest run's result in words (reports; the UI words it the same way)."""
    now = check.get("now")
    rate = ""
    if now:
        rate = f"{now['label']} {now['hits']} of {now['total']}"
        if now.get("ci"):
            rate += (
                f" (95% upper bound {percent(now['ci'][1])}%)"
                if not now["hits"]
                else f" (95% CI {percent(now['ci'][0])}–{percent(now['ci'][1])}%)"
            )
    if check["outcome"] == "reproduced":
        text = "Still reproduces" + (f": {rate}" if rate else "")
    elif check["outcome"] == "not_reproduced":
        text = "Not reproduced: " + (rate or f"none of the {check['answered']:,} answered requests showed it")
    elif check["outcome"] == "running":
        return "Retest running"
    else:
        text = f"Inconclusive: {check['reason']}" if check["reason"] else "Inconclusive"
    return f"{text} ({check['note']})" if check.get("note") else text


# --- loading ----------------------------------------------------------------------------------------
#: What grouping reads of a run. Never the snapshots whole: a project's runs can hold hundreds of megabytes.
_LIGHT = (
    Run.id,
    Run.name,
    Run.module,
    Run.status,
    Run.target_id,
    Run.surface_id,
    Run.created_at,
    Run.dismissed_suggestions,
    *(literal_column(sql).label(name) for name, sql in RUN_SUGGESTION_PARTS.items()),
)


def _light_run(row: Any) -> dict[str, Any]:
    name = row.target_name
    if name:  # as serialize.run_dict labels it
        name = system_label(name, row.surface_label, row.surface_primary not in (None, "0"))
    raw = row.findings
    return {
        "id": row.id,
        "name": row.name,
        "module": row.module,
        "status": row.status,
        "target_id": row.target_id,
        "target_name": name,
        "surface_id": row.surface_id,
        "created_at": row.created_at,
        "dismissed_suggestions": row.dismissed_suggestions or [],
        "summary": {"findings": json.loads(raw) if isinstance(raw, str) and raw.startswith("[") else []},
    }


async def recorded(s: AsyncSession, project_id: str, prefix: str) -> dict[str, str]:
    """Which finding of the project records a suggestion: key → finding id, for the keys that start with
    ``prefix`` (the oldest finding, should two record one key).

    A finding lists every suggestion it covers in ``source``, one key per line, and gets more of them as
    suggestions are added to it: read the keys (:func:`source_keys`), never compare ``source`` as a whole."""
    rows = await s.execute(
        select(Finding.id, Finding.source)
        .where(Finding.project_id == project_id, Finding.source.contains(prefix, autoescape=True))
        .order_by(Finding.created_at.desc(), Finding.id.desc())
    )
    return {key: fid for fid, source in rows for key in source_keys(source) if key.startswith(prefix)}


async def project_runs(s: AsyncSession, project_id: str) -> dict[str, dict[str, Any]]:
    """The project's runs as grouping reads them, by id."""
    rows = await s.execute(select(*_LIGHT).where(Run.project_id == project_id))
    return {row.id: _light_run(row) for row in rows}


async def retest_runs(s: AsyncSession, findings: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The runs a retest of these findings compares, by id, with only what it reads: a retest is polled
    while it runs, and whole summaries and repeated prompt sets are slow to parse."""
    ids = {e.get("run_id") for f in findings for e in [*(f.get("evidence") or []), *(f.get("retests") or [])]}
    ids |= {f.get("run_id") for f in findings}
    query = (
        select(
            Run,
            literal_column("json_remove(runs.summary, '$.tables', '$.metrics', '$.log')"),
            literal_column("CAST(json_extract(runs.prompt_snapshot, '$.prompts') AS TEXT)"),
        )
        .where(Run.id.in_({i for i in ids if i}))
        .options(defer(Run.summary, raiseload=True), defer(Run.prompt_snapshot, raiseload=True))
    )
    parsed: dict[str, list[Any]] = {}  # runs of one prompt set share the text
    out = {}
    for run, summary, prompts in await s.execute(query):
        if prompts and prompts not in parsed:
            parsed[prompts] = json.loads(prompts)
        out[run.id] = run_dict(run, summary=json.loads(summary or "{}"), prompt_set_name="") | {
            "prompt_snapshot": {"prompts": parsed.get(prompts, [])}
        }
    return out


async def add_retests(s: AsyncSession, findings: list[dict[str, Any]]) -> None:
    """Put ``retest`` (:func:`retest`, or ``None``) on each finding."""
    runs = await retest_runs(s, findings)
    for f in findings:
        f["retest"] = retest(f, runs)
