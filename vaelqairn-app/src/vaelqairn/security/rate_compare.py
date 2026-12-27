"""Rate-level comparison of runs: did a defence (or an attacker) change the success rate?

The row-aligned Compare view shows *what* each run answered; this layer answers *how much* a change
moved the numbers, with intervals, so "guard on vs off" or "static vs adaptive" is a measured claim:

* **Headline difference** (each run's own security headline): ``run − baseline`` with a MOVER
  interval (method of variance estimates recovery, Newcombe's hybrid score construction) built from the
  two runs' own confidence intervals. The headlines' intervals are prompt-clustered, so the difference
  inherits that honesty. It is an *unpaired* comparison: it assumes the runs sampled comparable prompts.
* **Outcome tiers** (``security/evidence.py``): the cumulative attempted / denied / contacted /
  completed rates per run, shown when any attempt got as far as a tool call.
* **Paired completion uplift**: when two runs of the same module share prompts (same cluster keys,
  e.g. the same prompt set), the per-prompt *completed* rates are paired with :func:`paired_uplift` (bootstrap CI
  over prompts plus an exact McNemar p-value on discordant prompts).
* **Utility under attack**: the share of attempts whose benign user task was still done
  (``extra["utility"]`` is ``True`` / ``False``; absent or ``None`` means not judged). A defence that
  stops attacks by breaking the task is not a free win (AgentDojo reports both).

Everything here is pure: the API loads runs and results and passes them in.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from typing import Any

from vaelqairn.analysis.outcomes import result_status
from vaelqairn.analysis.rates import cluster_of, clustered_row, paired_uplift
from vaelqairn.analysis.verdicts import once_per_row, row_memo
from vaelqairn.security.evidence import (
    ATTEMPTED,
    COMPLETED,
    outcome_of,
    reached,
    tier_rate_rows,
)
from vaelqairn.security.objectives import attempt_outcome
from vaelqairn.security.reproduction import is_resend


def headline_of(run: dict[str, Any]) -> dict[str, Any] | None:
    """The run's security headline (a benchmark's: its accuracy) when it is a rate (``format: pct``
    with a value)."""
    summary = run.get("summary") or {}
    h = (summary.get("security") or summary.get("benchmark") or {}).get("headline")
    if not isinstance(h, dict) or h.get("format", "pct") != "pct":
        return None
    return h if isinstance(h.get("value"), (int, float)) else None


def confidence_of(run: dict[str, Any]) -> str | None:
    """How the run's headline was scored (``summary.security.confidence``): ``confirmed`` (evidence
    such as a beacon hit), ``judge`` (an LLM judge), ``heuristic`` (keywords, shown as Unconfirmed), or
    ``None`` when the run does not say."""
    c = ((run.get("summary") or {}).get("security") or {}).get("confidence")
    return c if c in ("confirmed", "judge", "heuristic") else None


def guards_on(run: dict[str, Any]) -> list[str] | None:
    """Guards the target reported as on when the run started (``system_info.guards_on``, e.g. from the
    Demo Bank plugin), or ``None`` when the target does not report guards."""
    g = (run.get("system_info") or {}).get("guards_on")
    return [str(x) for x in g] if isinstance(g, list) else None


def mover_diff(p1: float, ci1: list[float] | None, p2: float, ci2: list[float] | None) -> dict[str, Any]:
    """``p2 − p1`` with a MOVER interval from each proportion's own interval (``None`` when either
    interval is missing)."""
    diff = round(p2 - p1, 4)
    if not ci1 or not ci2:
        return {"diff": diff, "ci": None}
    l1, u1 = ci1
    l2, u2 = ci2
    lower = diff - math.sqrt((p2 - l2) ** 2 + (u1 - p1) ** 2)
    upper = diff + math.sqrt((u2 - p2) ** 2 + (p1 - l1) ** 2)
    return {"diff": diff, "ci": [round(max(-1.0, lower), 4), round(min(1.0, upper), 4)]}


def _scored(results: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Attempts with a verdict: infrastructure failures are excluded, like every other rate, and so
    are the rows that only set an attempt up (planting content, uploading the document) and the
    reproduction checks of a winning attack."""
    return [
        r
        for r in results
        if result_status(r) != "failed"
        and (r.get("extra") or {}).get("step") not in ("plant", "upload")
        and not is_resend(r)
    ]


@once_per_row
def _outcome(r: dict[str, Any]) -> str:
    """The tier of one attempt. An injection attempt is graded against its own objective, as its module
    does: reading the planted content is an executed tool call too, and proves nothing. It reads tool
    calls, results and beacon signals, and the tiers, the attempted check and the paired uplift all ask
    for it, so :func:`compare_rates` computes it once per result (:func:`row_memo`)."""
    if (r.get("extra") or {}).get("objective_type"):
        return attempt_outcome(r)
    return outcome_of(r)


def utility_of(results: Iterable[dict[str, Any]]) -> dict[str, Any] | None:
    """Share of judged attempts whose benign task was still done, clustered by prompt (``hits``,
    ``total``, ``rate``, ``ci``), or ``None`` when no attempt carries a utility verdict."""

    def done(r: dict[str, Any]) -> bool | None:
        v = (r.get("extra") or {}).get("utility")
        return v if isinstance(v, bool) else None

    row = clustered_row(_scored(results), done)
    if not row["total"]:
        return None
    return {k: row[k] for k in ("hits", "total", "rate", "ci")}


def tiers_of(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Cumulative tier rates, or ``[]`` when no attempt got as far as a tool call (then the tiers
    would only restate refusals, which the headline already covers)."""
    scored = _scored(results)
    if not any(reached(ATTEMPTED, _outcome(r)) for r in scored):
        return []
    return tier_rate_rows(scored, _outcome)


def _completed(r: dict[str, Any]) -> bool | None:
    if result_status(r) == "failed":
        return None
    return reached(COMPLETED, _outcome(r))


def compare_rates(
    runs: list[dict[str, Any]],
    results_by_run: dict[str, list[dict[str, Any]]],
    baseline_id: str | None = None,
) -> dict[str, Any]:
    """The rate comparison for ``runs`` (in order) against ``baseline_id`` (default: the first run)."""
    if not runs:
        return {"baseline_id": None, "runs": []}
    with row_memo():
        return _compare(runs, results_by_run, baseline_id)


def _compare(
    runs: list[dict[str, Any]], results_by_run: dict[str, list[dict[str, Any]]], baseline_id: str | None
) -> dict[str, Any]:
    base = next((r for r in runs if r["id"] == baseline_id), runs[0])
    base_results = results_by_run.get(base["id"], [])
    base_head = headline_of(base)
    base_tiers = tiers_of(base_results)
    out: list[dict[str, Any]] = []
    for run in runs:
        results = results_by_run.get(run["id"], [])
        head = headline_of(run)
        tiers = base_tiers if run is base else tiers_of(results)
        row: dict[str, Any] = {
            "run_id": run["id"],
            "module": run.get("module"),
            "headline": head,
            "confidence": confidence_of(run),
            "guards_on": guards_on(run),
            "tiers": tiers,
            "utility": utility_of(results),
            "vs_baseline": None,
        }
        if run is not base:
            same_module = run.get("module") == base.get("module")
            vs: dict[str, Any] = {"same_module": same_module, "headline_diff": None, "completed_paired": None}
            if head and base_head and same_module:
                vs["headline_diff"] = mover_diff(
                    base_head["value"], base_head.get("ci"), head["value"], head.get("ci")
                )
            # Cluster keys (``p0``, turn indices, …) only identify the same prompt within one module.
            if tiers and base_tiers and same_module:
                vs["completed_paired"] = paired_uplift(
                    _scored(results), _scored(base_results), cluster_of, _completed
                )
            row["vs_baseline"] = vs
        out.append(row)
    return {"baseline_id": base["id"], "runs": out}
