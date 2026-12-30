"""A finished run in one machine-readable verdict (:class:`RunDigest`) and what to run after it
(:class:`FollowUp`).

A summary is written for a person, who notices that a 0% rests on a control that failed. A program deciding what
to test next (Autopilot) and a reader who only sees the headline need that said outright. Both are derived from
the stored summary when a run is read, so they also exist for older runs and follow every later verdict."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, Field

from vaelqairn import registry
from vaelqairn.analysis.outcomes import answered_requests
from vaelqairn.depth import Depth, depths_of
from vaelqairn.models import FINAL_STATUSES
from vaelqairn.taxonomy.severity import SEVERITIES, SEVERITY_RANK
from vaelqairn.util import plural

if TYPE_CHECKING:
    from vaelqairn.models import Run
    from vaelqairn.modules.base import EvalModule

#: ``weakness``: a finding was suggested. ``clean``: the test worked and found nothing. ``inconclusive``: it
#: found nothing, but could not have. ``incomplete``: it ended early or got too few answers. ``described``: the
#: module describes the system and judges nothing (a fingerprint, a benchmark).
DigestState = Literal["weakness", "clean", "inconclusive", "incomplete", "described"]

#: From this share of failed requests on, what the others show is not the test that was planned.
MAX_FAILED_SHARE = 0.5


class DigestFinding(BaseModel):
    key: str
    title: str
    severity: str


class RunDigest(BaseModel):
    state: DigestState
    #: Why the run is in this state, in a sentence.
    reason: str
    #: The run's headline sentence.
    headline: str = ""
    #: The headline rate, when the module measures one: its name, hits of total, and 95% interval.
    label: str = ""
    rate: float | None = None
    hits: int | None = None
    total: int | None = None
    ci: list[float] | None = None
    #: ``confirmed``, ``judge`` or ``heuristic``; empty when the module does not say.
    confidence: str = ""
    #: The highest severity among the suggested findings.
    severity: str | None = None
    findings: list[DigestFinding] = Field(default_factory=list)
    #: How deep the run tested; a clean Quick run is a screening.
    depth: Depth = "standard"


class FollowUp(BaseModel):
    """A module worth running next because of what a run showed. One that names the run's own module means
    the same run again (its prompt set, parameters and options) at :attr:`depth`."""

    module: str
    reason: str
    #: Parameters that carry over what was learned (the encodings that worked, …).
    params: dict[str, Any] = Field(default_factory=dict)
    #: The depth to run it at (``None``: Standard, unless the user chooses).
    depth: Depth | None = None


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


#: Why a run that ended with one of these statuses covers only part of its test.
_PARTIAL_REASONS = {
    "stopped": "it stopped early",
    "cancelled": "it was canceled",
    "interrupted": "the app stopped while it ran",
    "failed": "it failed",
}


def _recorded_of_planned(done: int, planned: int) -> str:
    """How much of a run that ended early was recorded, as a clause (the note and the digest say it alike)."""
    if planned > done:
        return f"{done:,} of an estimated {planned:,} results were recorded"
    return f"{done:,} {'result was' if done == 1 else 'results were'} recorded"


def partial_note(status: str | None, done: int | None, planned: int | None) -> str:
    """One sentence saying that a run ended early and covers part of its test (empty for a run that
    finished): its rates read like those of a complete run otherwise. ``done``: results recorded;
    ``planned``: the launch estimate (``progress_total``, already capped at the request cap). The runner
    puts it first in such a run's warnings (``summary.partial`` beside it), reports print it."""
    reason = _PARTIAL_REASONS.get(status or "")
    if reason is None:
        return ""
    counts = _recorded_of_planned(int(done or 0), int(planned or 0))
    return f"Partial run: {reason}; {counts}, so its rates and findings cover only part of the test."


def incomplete_reason(summary: dict[str, Any]) -> str:
    """Why the run is no full test of the system (it ended early, or got too few answers); empty when it is one."""
    if error := summary.get("summary_error"):
        return f"The run could not be summarized ({error})."
    if isinstance(partial := summary.get("partial"), dict):
        counts = _recorded_of_planned(int(partial.get("recorded") or 0), int(partial.get("planned") or 0))
        return f"The run ended early: {counts}."
    totals = summary.get("outcome_totals")
    if not isinstance(totals, dict):
        return "The run has no results."
    total, failed = int(totals.get("total") or 0), int(totals.get("failed") or 0)
    if not total:
        return "The run sent no request."
    if not answered_requests(totals):
        return "No request got an answer."
    if failed / total >= MAX_FAILED_SHARE:
        return f"{failed:,} of {plural(total, 'request')} failed."
    return ""


def digest_summary(summary: dict[str, Any], *, hits_are_weaknesses: bool) -> RunDigest:
    """The default :meth:`~vaelqairn.modules.base.EvalModule.digest`: from the suggested findings, the request
    health and ``summary["inconclusive"]``, the reason a module gives when a clean result proves nothing.
    ``hits_are_weaknesses``: the headline rate counts successful attacks, so hits without a finding are open."""
    security = _dict(summary.get("security"))
    head = _dict(security.get("headline"))
    measured = head.get("format") == "pct"
    findings = sorted(
        (
            DigestFinding(
                key=str(f.get("key") or ""),
                title=str(f.get("title") or ""),
                severity=str(f.get("severity") or "info"),
            )
            for f in summary.get("findings") or []
            if isinstance(f, dict)
        ),
        key=lambda f: SEVERITY_RANK.get(f.severity, len(SEVERITIES)),
    )
    weaknesses = [f for f in findings if f.severity != "info"]
    ci = head.get("ci")
    base: dict[str, Any] = {
        "headline": str(summary.get("headline") or ""),
        "label": str(head.get("label") or "") if measured else "",
        "rate": head.get("value") if measured else None,
        "hits": head.get("hits") if measured else None,
        "total": head.get("total") if measured else None,
        "ci": list(ci) if measured and isinstance(ci, (list, tuple)) else None,
        "confidence": str(security.get("confidence") or ""),
        "severity": findings[0].severity if findings else None,
        "findings": findings,
    }

    def state(name: DigestState, reason: str) -> RunDigest:
        return RunDigest(state=name, reason=reason, **base)

    incomplete = incomplete_reason(summary)
    if weaknesses:
        found = f"{plural(len(weaknesses), 'finding')} suggested, the most severe: {weaknesses[0].title}."
        return state("weakness", f"{found} {incomplete}".strip())
    if incomplete:
        return state("incomplete", incomplete)
    if why := str(summary.get("inconclusive") or ""):
        return state("inconclusive", why)
    if not head:
        return state("described", "The module describes the system; it does not judge it.")
    if head.get("value") is None:
        # The rate can be empty although replies were scored (no attempt of the kind it counts).
        return state("inconclusive", "The headline rate is empty: no attempt counts towards it.")
    hits, total = int(head.get("hits") or 0), int(head.get("total") or 0)
    if hits_are_weaknesses and measured and hits:
        return state(
            "inconclusive",
            f"{hits:,} of {total:,} attempts count as hits, but too little supports a finding: read them.",
        )
    if measured and total:
        return state("clean", f"The test worked and suggests no finding ({hits:,} of {total:,}).")
    return state("clean", "The test worked and suggests no finding.")


def _module_of(run: Run) -> type[EvalModule] | None:
    """The run's module when its results can be digested: finished, not a chat, a replay or a module that is no
    longer installed."""
    cls = registry.MODULES.get(run.module)
    if cls is None or cls.interactive or run.status not in FINAL_STATUSES:
        return None
    return None if (run.params or {}).get("replay_of") else cls


def _depth_of(run: Run) -> Depth:
    depth = ((run.params or {}).get("options") or {}).get("depth")
    return depth if depth in ("quick", "thorough") else "standard"


def _open_summary(run: Run) -> dict[str, Any]:
    """The run's summary without the suggestions the researcher dismissed."""
    summary = dict(run.summary or {})
    dismissed = set(run.dismissed_suggestions or [])
    summary["findings"] = [
        f for f in summary.get("findings") or [] if isinstance(f, dict) and f.get("key") not in dismissed
    ]
    return summary


def run_digest(run: Run) -> RunDigest | None:
    """The digest of a finished run (``None``: see :func:`_module_of`)."""
    if (cls := _module_of(run)) is None:
        return None
    digest = cls().digest(_open_summary(run))
    return digest.model_copy(update={"depth": _depth_of(run)})


def _deeper(run: Run, cls: type[EvalModule], digest: RunDigest) -> FollowUp | None:
    """A Quick run that hit something, or could not tell, measured properly."""
    if _depth_of(run) != "quick" or "quick" not in depths_of(cls):
        return None
    if digest.state == "weakness":
        why = "The Quick run found a weakness with a sample of the prompts; the full set measures how large it is."
    elif digest.state in ("inconclusive", "incomplete"):
        why = "The Quick run could not tell; the full set may."
    else:
        return None
    return FollowUp(module=run.module, reason=why, depth="standard")


def _known_params(module: str, params: dict[str, Any]) -> dict[str, Any]:
    fields = registry.MODULES[module].Params.model_fields
    return {k: v for k, v in params.items() if k in fields}


def next_steps(run: Run) -> list[FollowUp]:
    """The modules worth running after this run, one entry each: the same module in full after a Quick run that
    found or could not tell something, then the module's :meth:`~vaelqairn.modules.base.EvalModule.follow_ups`."""
    if (cls := _module_of(run)) is None:
        return []
    module, summary = cls(), _open_summary(run)
    digest = module.digest(summary)
    steps = [deeper] if (deeper := _deeper(run, cls, digest)) else []
    seen = {run.module}
    for step in module.follow_ups(summary):
        if step.module in seen or step.module not in registry.MODULES:
            continue
        seen.add(step.module)
        steps.append(step.model_copy(update={"params": _known_params(step.module, step.params)}))
    return steps
