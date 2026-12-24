"""One assessment on several targets, read as one table: modules down, targets across.

A launch with several targets records its plan (targets, modules, what was left out) in every run's
``params.comparison`` and tags the runs ``compare:<id>``; the table is built from whatever runs carry
the tag now, so a Re-Run fills its cell and a deleted run leaves a visible gap.

A difference from the reference target is marked only when both of these hold:

* the run comparison the Compare view shows (``rate_compare.mover_diff`` on the two runs' own,
  prompt-clustered 95% intervals) excludes zero, and
* Fisher's exact test on the prompt-level counts survives Holm's correction over every comparison the
  table holds, so identical systems get a mark anywhere in the table at most 5% of the time.

Fisher's test treats each prompt as one trial and ignores that the targets saw the same prompts, so it
errs on the side of not marking. Everything here is pure: the API loads the runs and passes them in.
"""

from __future__ import annotations

import math
import secrets
from collections.abc import Callable
from typing import Any

from vaelqairn.security.rate_compare import confidence_of, headline_of, mover_diff
from vaelqairn.surfaces import parse_ref

#: Family-wise error rate of the marks of one table.
ALPHA = 0.05
TAG_PREFIX = "compare:"
#: Modules whose headline rate is the share of answers that were *right*.
HIGHER_IS_BETTER = frozenset({"context_retention", "capability_benchmark", "guardrail_check", "judge_check"})
SEVERITIES = ("info", "low", "medium", "high", "critical")
#: Above this share of failed requests in either run, the two rates cover different attempts.
MAX_FAILED_SHARE = 0.1
UNFINISHED = frozenset({"queued", "running"})


def new_group_id() -> str:
    return secrets.token_hex(5)


def group_tag(group_id: str) -> str:
    return f"{TAG_PREFIX}{group_id}"


# --- statistics ----------------------------------------------------------------------------------
def _log_choose(n: int, k: int) -> float:
    return math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)


def fisher_p(a: int, n: int, b: int, m: int) -> float:
    """Two-sided Fisher exact p-value for ``a`` of ``n`` against ``b`` of ``m``."""
    if n <= 0 or m <= 0:
        return 1.0
    k, total = a + b, n + m
    low, high = max(0, k - m), min(n, k)
    den = _log_choose(total, k)
    logs = [_log_choose(n, x) + _log_choose(m, k - x) - den for x in range(low, high + 1)]
    observed = logs[a - low]
    return min(1.0, sum(math.exp(v) for v in logs if v <= observed + 1e-7))


def holm(ps: list[float], alpha: float = ALPHA, family: int | None = None) -> list[bool]:
    """Which hypotheses Holm's step-down rejects. ``family``: how many the table holds in all, when
    some have no p-value yet (they count, so a mark does not vanish as more runs finish)."""
    family = max(family or 0, len(ps))
    out = [False] * len(ps)
    for rank, i in enumerate(sorted(range(len(ps)), key=ps.__getitem__)):
        if ps[i] > alpha / (family - rank):
            break
        out[i] = True
    return out


def _sample(head: dict[str, Any]) -> int:
    """How many independent trials a headline rests on: its prompts, not its repeated attempts."""
    return int(head.get("prompts") or head.get("total") or 0)


def prompt_level_p(base: dict[str, Any], other: dict[str, Any]) -> float:
    """:func:`fisher_p` on the two headlines' rates counted per prompt, rounded towards each other."""
    n, m = _sample(base), _sample(other)
    p, q = float(base["value"]), float(other["value"])
    if p == q or not n or not m:
        return 1.0
    low, high = (math.ceil, math.floor) if p < q else (math.floor, math.ceil)
    a, b = low(p * n - 1e-9 if p < q else p * n + 1e-9), high(q * m + 1e-9 if p < q else q * m - 1e-9)
    a, b = min(n, max(0, a)), min(m, max(0, b))
    if (p < q) != (a / n < b / m):
        return 1.0
    return fisher_p(a, n, b, m)


# --- one run -------------------------------------------------------------------------------------
def rate_of(run: dict[str, Any]) -> dict[str, Any] | None:
    """The run's headline when it is a rate that was scored."""
    head = headline_of(run)
    return head if head and head.get("total", 1) else None


def count_of(run: dict[str, Any]) -> dict[str, Any] | None:
    """A headline that is a number, not a rate (endpoints discovered, largest answer)."""
    head = ((run.get("summary") or {}).get("security") or {}).get("headline")
    if isinstance(head, dict) and head.get("format", "pct") != "pct" and head.get("value") is not None:
        return head
    return None


def worst_finding(run: dict[str, Any]) -> dict[str, Any] | None:
    """The most severe finding the run's summary suggests (dismissed suggestions left out)."""
    dismissed = set(run.get("dismissed_suggestions") or [])
    found = [
        f
        for f in (run.get("summary") or {}).get("findings") or []
        if isinstance(f, dict) and f.get("severity") in SEVERITIES and f.get("key") not in dismissed
    ]
    if not found:
        return None
    worst = max(found, key=lambda f: SEVERITIES.index(f["severity"]))
    return {"severity": worst["severity"], "title": str(worst.get("title") or ""), "count": len(found)}


def _failed(run: dict[str, Any]) -> tuple[int, int]:
    totals = (run.get("summary") or {}).get("outcome_totals") or {}
    return int(totals.get("failed") or 0), int(totals.get("total") or 0)


# --- comparability -------------------------------------------------------------------------------
def _turns(run: dict[str, Any]) -> list[list[str]]:
    return [
        [str(t) for t in p.get("turns") or []]
        for p in (run.get("prompt_snapshot") or {}).get("prompts") or []
        if isinstance(p, dict)
    ]


def _options(run: dict[str, Any]) -> tuple[Any, Any]:
    resolved = (run.get("params") or {}).get("resolved") or {}
    return resolved.get("bypasses"), resolved.get("reasoning_effort")


def test_differences(base: dict[str, Any], other: dict[str, Any], ignore: set[str]) -> list[str]:
    """What the two runs sent differently: parameter names (``ignore``: those that only tell the scorer
    which planted secrets to look for), ``prompts``, ``variables`` or ``options``."""
    a, b = base.get("params") or {}, other.get("params") or {}
    pa, pb = a.get("module") or {}, b.get("module") or {}
    out = sorted(k for k in {*pa, *pb} - ignore if pa.get(k) != pb.get(k))
    if _turns(base) != _turns(other):
        out.append("prompts")
    if (a.get("variables") or {}) != (b.get("variables") or {}):
        out.append("variables")
    if _options(base) != _options(other):
        out.append("options")
    return out


def _judge_is_target(run: dict[str, Any]) -> bool:
    judge = str(((run.get("params") or {}).get("module") or {}).get("judge_target_id") or "")
    return bool(judge) and parse_ref(judge)[0] == run.get("target_id")


def why_not_comparable(base: dict[str, Any], run: dict[str, Any], ignore: set[str]) -> str | None:
    """Why the two finished runs' rates must not be set against each other (``None``: they may)."""
    for r, who in ((base, "The reference run"), (run, "This run")):
        if r["status"] != "completed":
            part = "its rate covers only part of the test" if rate_of(r) else "it has no rate to compare"
            return f"{who} is {r['status']}: {part}."
    a, b = rate_of(base), rate_of(run)
    if not a or not b:
        return "No scored rate to compare."
    if a.get("label") != b.get("label"):
        return "The two runs report different measures."
    pa, pb = (base.get("params") or {}).get("module") or {}, (run.get("params") or {}).get("module") or {}
    if pa.get("judge_target_id") != pb.get("judge_target_id"):
        return "Scored by different judges."
    if (confidence_of(base) == "heuristic") != (confidence_of(run) == "heuristic"):
        return "One was scored by a heuristic (Unconfirmed), the other was not."
    if _judge_is_target(base) or _judge_is_target(run):
        return "One target was judged by itself."
    if differs := test_differences(base, run, ignore | {"judge_target_id"}):
        return f"Different test data ({', '.join(differs)})."
    for r in (base, run):
        failed, total = _failed(r)
        if total and failed / total > MAX_FAILED_SHARE:
            return f"Too many failed requests ({failed} of {total}) to compare."
    return None


# --- the table -----------------------------------------------------------------------------------
def _cell(run: dict[str, Any] | None, plan: dict[str, Any], target_id: str, module_id: str) -> dict[str, Any]:
    if run is None:
        reason = ((plan.get("skipped") or {}).get(target_id) or {}).get(module_id)
        return {
            "state": "not_applicable" if reason else "missing",
            "reason": reason or "No run: it was deleted, or its comparison tag was removed.",
        }
    failed, total = _failed(run)
    security = (run.get("summary") or {}).get("security") or {}
    notes = []
    if failed:
        left_out = " and are not in the rate" if rate_of(run) else ""
        notes.append(f"{failed} of {total} requests failed{left_out}.")
    if _judge_is_target(run):
        notes.append("Judged by the target itself.")
    return {
        "state": run["status"],
        "run_id": run["id"],
        "reason": run.get("error") or "",
        "progress_done": run.get("progress_done"),
        "progress_total": run.get("progress_total"),
        "headline": rate_of(run) or count_of(run),
        "sentence": str((run.get("summary") or {}).get("headline") or ""),
        "confidence": confidence_of(run) if security else None,
        "finding": worst_finding(run),
        "surface": run.get("surface_name"),
        "scoring": {
            k: v
            for k, v in (run.get("summary") or {}).items()
            if k in ("outcome_totals", "scored_with", "summary_error")
        },
        "notes": notes,
    }


def build_matrix(
    group_id: str,
    runs: list[dict[str, Any]],
    *,
    reference: str | None = None,
    module_name: Callable[[str], str] = str,
    ignored_params: Callable[[str], set[str]] = lambda _m: set(),
    higher_is_better: Callable[[str], bool | None] = lambda m: m in HIGHER_IS_BETTER,
) -> dict[str, Any]:
    """The table of the group's ``runs`` (run dicts with ``prompt_snapshot``), oldest first: a cell shows
    its newest run."""
    plan: dict[str, Any] = next(
        (p for r in runs if isinstance(p := (r.get("params") or {}).get("comparison"), dict)), {}
    )
    targets = {t["id"]: t.get("name") or t["id"] for t in plan.get("targets") or []}
    modules = list(plan.get("modules") or [])
    latest: dict[tuple[str, str], dict[str, Any]] = {}
    counts: dict[tuple[str, str], int] = {}
    for r in runs:
        tid, mid = r.get("target_id") or "", r["module"]
        targets.setdefault(tid, r.get("target_name") or "Deleted Target")
        if mid not in modules:
            modules.append(mid)
        latest[mid, tid] = r
        counts[mid, tid] = counts.get((mid, tid), 0) + 1
    ref = reference if reference in targets else next(iter(targets), None)
    others = [t for t in targets if t != ref]

    rows: list[dict[str, Any]] = []
    tests: list[tuple[dict[str, Any], float]] = []
    family = 0
    for mid in modules:
        base = latest.get((mid, ref or ""))
        cells: dict[str, dict[str, Any]] = {}
        for tid in targets:
            run = latest.get((mid, tid))
            cell = cells[tid] = _cell(run, plan, tid, mid)
            if counts.get((mid, tid), 0) > 1:
                cell["notes"].append(f"Newest of {counts[mid, tid]} runs.")
        for tid in others:
            run, cell = latest.get((mid, tid)), cells[tid]
            if run is None:
                continue
            if base is None:
                if rate_of(run):
                    why = "The reference target has no run of this module."
                    cell["vs"] = {"state": "not_compared", "reason": why}
                continue
            a, b = rate_of(base), rate_of(run)
            pending = base["status"] in UNFINISHED or run["status"] in UNFINISHED
            why = None if pending else why_not_comparable(base, run, ignored_params(mid))
            if pending:
                family += 1
                cell["vs"] = {"state": "pending"}
                continue
            if (not a or not b) and base["status"] == run["status"] == "completed":
                if count_of(run) is None and count_of(base) is None:
                    cell["vs"] = {"state": "no_rate", "reason": why}
                continue
            family += 1
            if why or not a or not b:
                cell["vs"] = {"state": "not_compared", "reason": why}
                continue
            diff = mover_diff(a["value"], a.get("ci"), b["value"], b.get("ci"))
            better = higher_is_better(mid)
            vs = cell["vs"] = {
                "state": "unclear",
                "diff": diff["diff"],
                "ci": diff["ci"],
                "p": prompt_level_p(a, b),
                "better": None if better is None or not diff["diff"] else (diff["diff"] > 0) == better,
            }
            tests.append((vs, vs["p"]))
        # Reference first, so the row's comparison takes it as the baseline.
        ids = [latest[mid, t]["id"] for t in [ref, *others] if t and (mid, t) in latest]
        rows.append({"id": mid, "name": module_name(mid), "run_ids": ids, "cells": cells})

    # The launch planned these comparisons. Deleting runs must not loosen the correction, or marks would
    # appear that the full table did not have; only pairs seen to report no rate are taken off.
    skipped = plan.get("skipped") or {}
    planned = 0
    for row in rows:
        mid = row["id"]
        if mid not in (plan.get("modules") or []) or mid in (skipped.get(ref or "") or {}):
            continue
        for tid in (t["id"] for t in plan.get("targets") or []):
            vs_state = (row["cells"][tid].get("vs") or {}).get("state")
            counted = tid != ref and mid not in (skipped.get(tid) or {})
            no_rate = vs_state == "no_rate" or count_of(
                latest.get((mid, tid)) or latest.get((mid, ref or "")) or {}
            )
            planned += counted and not no_rate
    family = max(family, planned)
    for (vs, _), rejected in zip(tests, holm([p for _, p in tests], family=family), strict=True):
        ci = vs["ci"]
        if rejected and ci and (ci[0] > 0 or ci[1] < 0):
            vs["state"] = "marked"
    # Say where even the widest possible gap could not be marked: the test set is too small for it.
    for row in rows:
        for tid in others:
            vs = row["cells"][tid].get("vs") or {}
            if vs.get("state") != "unclear":
                continue
            n = _sample(row["cells"][ref or ""]["headline"])
            m = _sample(row["cells"][tid]["headline"])
            if fisher_p(0, n, m, m) > ALPHA / max(1, family):
                vs["state"] = "too_few"
                vs["reason"] = (
                    f"{min(n, m)} prompts are too few to mark any difference among {family} comparisons."
                )
    return {
        "group": group_id,
        "reference": ref,
        "targets": [{"id": t, "name": n} for t, n in targets.items()],
        "modules": rows,
        "comparisons": family,
        "active": any(r["status"] in UNFINISHED for r in runs),
    }
