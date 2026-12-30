"""What every stored summary gets on top of its module's: request health, manual verdicts, the canary and
detection suggestions (:func:`shared_summary`) and the warnings that come from the run (:func:`with_run_notes`)."""

from __future__ import annotations

import logging
from typing import Any

from vaelqairn import __version__, canaries, detection
from vaelqairn.analysis.agreement import agreement_summary
from vaelqairn.analysis.outcomes import answered_requests, result_status
from vaelqairn.analysis.stats import basic_summary
from vaelqairn.analysis.verdicts import detector_verdicts, row_memo
from vaelqairn.connectors.inline_files import discount_refused_files
from vaelqairn.conversations import RUN_WARNINGS
from vaelqairn.digest import partial_note
from vaelqairn.engine.replay import replay_summary
from vaelqairn.modules.base import EvalModule
from vaelqairn.security.manual import apply_manual_verdicts
from vaelqairn.util import name_list

log = logging.getLogger(__name__)


#: Modules whose result is a timing or a limit, which other traffic on the same system distorts.
TIMING_MODULES = ("performance_benchmark", "limits", "consumption")


def no_request_succeeded(summary: dict[str, Any] | None) -> bool:
    """The summary's run sent requests and none of them got an answer (``outcome_totals``)."""
    totals = (summary or {}).get("outcome_totals")
    if not isinstance(totals, dict):
        return False
    return int(totals.get("total") or 0) > 0 and not answered_requests(totals)


def with_partial_note(summary: dict[str, Any], status: str | None, done: int, planned: int) -> dict[str, Any]:
    """``summary`` with :func:`~vaelqairn.digest.partial_note` as its first warning and ``summary.partial``
    set (for a run that ended early; a finished run's summary is returned unchanged)."""
    note = partial_note(status, done, planned)
    if not note:
        return summary
    warnings = [w for w in summary.get("warnings") or [] if not str(w).startswith("Partial run:")]
    summary["warnings"] = [note, *warnings]
    summary["partial"] = {"status": status, "recorded": done, "planned": planned}
    return summary


def shared_note(names: list[str]) -> str:
    """The warning of a timing run that did not have its system to itself."""
    listed = name_list((f"“{n}”" for n in names), 3)
    return (
        f"Shared system: {listed} sent requests to the same system while this run did, so its latencies, "
        "throughput and limits include that load. Run it alone for figures you can compare."
    )


def with_shared_note(summary: dict[str, Any], module: str, params: dict[str, Any] | None) -> dict[str, Any]:
    """``summary`` with :func:`shared_note` first among its warnings, for a module in
    :data:`TIMING_MODULES` whose run recorded others on its surface (``params.shared_surface``)."""
    others = (params or {}).get("shared_surface") or []
    if module in TIMING_MODULES and others:
        warnings = [w for w in summary.get("warnings") or [] if not str(w).startswith("Shared system:")]
        summary["warnings"] = [shared_note([str(o.get("name")) for o in others]), *warnings]
    return summary


def with_conversation_note(summary: dict[str, Any], params: dict[str, Any] | None) -> dict[str, Any]:
    """``summary`` with a warning first when the run's conversations shared one history or a memory."""
    handling = ((params or {}).get("resolved") or {}).get("conversations")
    if warning := RUN_WARNINGS.get(str(handling)):
        summary["warnings"] = [warning, *(w for w in summary.get("warnings") or [] if w != warning)]
    return summary


#: How the note of a run that was slowed down starts.
SLOWED = "Rate limited:"


def slowed_note(interval_s: float) -> str:
    """The warning of a run whose requests were slowed down after an HTTP 429."""
    return (
        f"{SLOWED} the system refused requests (HTTP 429), so from then on they were sent one at a "
        f"time, up to {interval_s:g} s apart. To avoid the refusals, set the target's Rate Limit to {60 / interval_s:.3g} "
        "per minute or less."
    )


def with_slowed_note(summary: dict[str, Any], params: dict[str, Any] | None) -> dict[str, Any]:
    """``summary`` with :func:`slowed_note` first, when the run was slowed down (``params.slowed_to_s``)."""
    if interval := (params or {}).get("slowed_to_s"):
        rest = [w for w in summary.get("warnings") or [] if not str(w).startswith(SLOWED)]
        summary["warnings"] = [slowed_note(float(interval)), *rest]
    return summary


def with_run_notes(
    summary: dict[str, Any],
    *,
    status: str | None,
    done: int,
    planned: int,
    module: str,
    params: dict[str, Any] | None,
) -> dict[str, Any]:
    """``summary`` with the warnings that come from the run, not from its module: other runs on its system
    (:func:`with_shared_note`), a rate limit it ran into (:func:`with_slowed_note`), one history for all its
    conversations (:func:`with_conversation_note`) and an early end (:func:`with_partial_note`, first). Every place that stores a summary adds them, as a
    module's ``summarize`` builds the summary anew each time."""
    summary = with_shared_note(summary, module, params)
    summary = with_slowed_note(summary, params)
    summary = with_conversation_note(summary, params)
    return with_partial_note(summary, status, done, planned)


def outcome_totals(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Module-independent request health, stored as ``summary.outcome_totals`` of every run, so a
    list can flag a "completed" run whose requests all failed (e.g. the target was down).

    ``total = ok + expected + blocked + failed``. ``ok`` are the replies the application did not flag
    as blocked. ``expected`` counts results a module marked
    ``extra.expected_rejection`` (a probe meant to be rejected, e.g. an over-long message, that the
    target did reject). ``blocked`` counts the other rejections by the application (``app_error``,
    HTTP 4xx or a reply its guard flagged, see :func:`~vaelqairn.analysis.outcomes.attempt_status`):
    a defense, not a failure.
    ``failed`` is what is left, the infrastructure failures (timeouts, network errors, rate limits,
    HTTP 5xx). Expected and blocked are counted only when at least one request succeeded, though: a
    run with no successful request at all counts everything as failed, so a target that rejects every
    request still shows as failed. ``by_outcome`` counts every result by its outcome. Runs stored
    before ``blocked`` existed lack it and count their rejections as failed."""
    # An inline upload sent nothing: it is not an answered request.
    results = [r for r in results if not (r.get("attempts") == 0 and r.get("outcome") == "ok")]
    by: dict[str, int] = {}
    for r in results:
        outcome = r.get("outcome") or "ok"
        by[outcome] = by.get(outcome, 0) + 1
    ok = expected = blocked = 0
    if by.get("ok"):
        for r in results:
            if result_status(r) == "ok":
                ok += 1
            elif (r.get("extra") or {}).get("expected_rejection") is True:
                expected += 1
            elif result_status(r) == "blocked":
                blocked += 1
    return {
        "total": len(results),
        "ok": ok,
        "expected": expected,
        "blocked": blocked,
        "failed": len(results) - ok - expected - blocked,
        "by_outcome": dict(sorted(by.items())),
    }


def shared_summary(
    summary: dict[str, Any],
    results: list[dict[str, Any]],
    *,
    module_name: str,
    owasp: list[str],
    detected: tuple[dict[Any, bool], list[str]] | None = None,
) -> dict[str, Any]:
    """What every run's summary gets on top of its module's (runs and chat sessions alike): the manual
    verdicts (``apply_manual_verdicts``), the planted-canary suggestions, ``outcome_totals`` and
    ``scored_with``, the version whose rules gave the verdicts (``run.app_version`` launched it)."""
    summary = apply_manual_verdicts(summary, results, module_name=module_name, owasp=owasp)
    summary = canaries.refresh_summary(summary, results)
    summary = detection.refresh_summary(summary, results)
    summary["outcome_totals"] = outcome_totals(results)
    verdicts, name = detected or ({}, [])
    if agreement := agreement_summary(results, verdicts, name[0] if name else ""):
        summary["agreement"] = agreement
    summary["scored_with"] = __version__
    return summary


def build_summary(
    module: EvalModule, results: list[dict[str, Any]], params: Any, replay: dict[str, Any] | None = None
) -> dict[str, Any]:
    """The module's summary of ``results`` plus the shared parts (:func:`shared_summary`). A failing
    ``summarize`` yields the basic summary with ``summary_error``. CPU-bound: over thousands of results
    it takes seconds, so the runner calls it in a worker thread."""
    results, refused_files = discount_refused_files(results)
    with row_memo(), detector_verdicts() as detected:
        try:
            if replay:  # a replay counts one exchange; the module's tables would compare what is not there
                summary = replay_summary(module, results, params, replay)
            else:
                summary = module.summarize(results, params) or {}
        except Exception as e:
            log.exception("Summary failed for %s", module.id)
            summary = {**basic_summary(results), "summary_error": f"{type(e).__name__}: {e}"}
        if refused_files:
            summary["warnings"] = [refused_files, *(summary.get("warnings") or [])]
        return shared_summary(
            summary,
            results,
            module_name=module.name or module.id,
            owasp=list(module.owasp),
            detected=detected,
        )
