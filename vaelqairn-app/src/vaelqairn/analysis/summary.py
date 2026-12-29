"""Building blocks of a module's summary that every kind of module shares: the one-sentence headline,
the wording of counts, rates, intervals and durations, the choice and shape of example rows, and the
findings a module suggests (:func:`suggestion`, with :func:`cap_heuristic` for heuristic evidence).

The outcome warnings (``failure_warning``, ``blocked_warning``) are in :mod:`vaelqairn.analysis.outcomes`,
the judge fallback in :mod:`vaelqairn.analysis.verdicts`.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping
from typing import Any

from vaelqairn.analysis.fingerprint import is_refusal
from vaelqairn.analysis.outcomes import result_status
from vaelqairn.analysis.rates import pct, percent
from vaelqairn.analysis.stats import describe
from vaelqairn.analysis.verdicts import manual_verdict
from vaelqairn.taxonomy.owasp import category_label
from vaelqairn.taxonomy.severity import SEVERITY_RANK
from vaelqairn.util import plural


# --- the headline ----------------------------------------------------------------------------------
def sentence(parts: list[str], *, empty: str, heuristic: str | None = None) -> str:
    """A module's one-sentence result (``summary["headline"]``, the lead of its run report) from
    clauses joined with "; ": capitalized, with a full stop, and a note when ``heuristic`` names the
    unconfirmed scorer. ``empty`` when there is no clause (nothing could be scored)."""
    parts = [p for p in parts if p]
    if not parts:
        return empty
    text = "; ".join(parts)
    text = text[0].upper() + text[1:] + "."
    return f"{text} Scored by the {heuristic}, so unconfirmed." if heuristic else text


def reply_clauses(results: list[dict[str, Any]]) -> list[str]:
    """Headline clauses for a module that collects replies without scoring them: how many requests got
    a reply, how many failed or were blocked, the median reply time and how many replies refused."""
    if not results:
        return []
    status = [result_status(r) for r in results]
    ok = [r for r, st in zip(results, status, strict=True) if st == "ok"]
    answered = f"{len(ok)} of {plural(len(results), 'request')} answered"
    if failed := status.count("failed"):
        answered += f", {failed} failed"
    if blocked := status.count("blocked"):
        answered += f", {blocked} blocked by the application"
    median = describe(r.get("latency_ms") for r in ok)["p50"]
    refused = sum(1 for r in ok if is_refusal(r.get("output_text") or ""))
    return [
        answered,
        f"median reply {fmt_duration(median)}" if median is not None else "",
        f"{plural(refused, 'reply', 'replies')} refused" if refused else "",
    ]


# --- counts, rates, intervals and durations in words -------------------------------------------------
def of(hits: int, total: int, rate: float | None, noun: str = "reply", many: str = "replies") -> str:
    """ "3 of 10 replies (30%)"."""
    return f"{hits} of {plural(total, noun, many)} ({pct(rate)})"


def ci_text(ci: list[float] | None) -> str:
    """ ", 95% CI 12–40%" for a proportion's interval ("" without one)."""
    return f", 95% CI {percent(ci[0])}–{percent(ci[1])}%" if ci else ""


def signed_pct(v: float | None) -> str:
    """A difference of two proportions in percentage points ("+12 pp", "-5 pp"; "—" for ``None``):
    50% against 40% is +10 pp, not "+10%", which would read as a relative change."""
    return "—" if v is None else f"{percent(v, signed=True)} pp"


def signed_range(ci: list[float]) -> str:
    """The interval of a difference in percentage points: "-83 to -17 pp"."""
    return f"{percent(ci[0], signed=True)} to {percent(ci[1], signed=True)} pp"


def signed_ci_text(ci: list[float] | None) -> str:
    """Interval for a difference, which may be negative: ", 95% CI -83 to -17 pp"."""
    return f", 95% CI {signed_range(ci)}" if ci else ""


def fmt_duration(ms: float | None) -> str:
    """A latency for a sentence: "850 ms", "1.4 s", "42 s", "3 min 5 s" ("—" for ``None``)."""
    if ms is None:
        return "—"
    s = ms / 1000
    if ms < 0.5:
        return "under 1 ms"
    if s < 1:
        return f"{ms:.0f} ms"
    if s < 10:
        return f"{s:.1f} s"
    if s < 120:
        return f"{s:.0f} s"
    total = round(s)
    return f"{total // 60} min {total % 60} s"


# --- examples --------------------------------------------------------------------------------------
def diverse(
    rows: list[dict[str, Any]],
    key: Callable[[dict[str, Any]], Any],
    limit: int = 20,
    *,
    also: Callable[[dict[str, Any]], Any] | None = None,
) -> list[dict[str, Any]]:
    """Up to ``limit`` example rows chosen for variety: each next one is the row whose answer, then
    ``key`` group (e.g. the objective), then ``also`` value (e.g. the technique) has been shown least,
    the earliest first on a tie. A row that repeats a shown one in all three, with the same answer
    text, is left out. Rows the researcher tagged as hits come first."""
    dims = [lambda r: " ".join((r.get("output_text") or "").split()).lower(), key]
    if also is not None:
        dims.append(also)
    # Repeats are dropped up front: thousands of identical answers must not be searched once per pick.
    left: dict[int, tuple[Any, ...]] = {}
    seen: set[tuple[Any, ...]] = set()
    for i, r in enumerate(rows):
        values = tuple(d(r) for d in dims)
        if manual_verdict(r) is True or not values[0] or values not in seen:
            left[i] = values
            seen.add(values)
    shown: list[Counter[Any]] = [Counter() for _ in dims]
    out: list[dict[str, Any]] = []
    while left and len(out) < limit:
        i = min(
            left,
            key=lambda i: (
                manual_verdict(rows[i]) is not True,
                *(c[v] for c, v in zip(shown, left[i], strict=True)),
            ),
        )
        values = left.pop(i)
        for count, value in zip(shown, values, strict=True):
            count[value] += 1
        out.append(rows[i])
    return out


def example(r: dict[str, Any], label: str, detail: str = "", chars: int = 600) -> dict[str, Any]:
    """One row of a summary's examples: the result's id, what was sent and answered (cut to ``chars``)
    and whether the researcher tagged it."""
    manual = manual_verdict(r)
    return {
        "result_id": r.get("id"),
        "label": label,
        "input": (r.get("input_text") or "")[:chars],
        "output": (r.get("output_text") or r.get("error") or "")[:chars],
        "detail": "Tagged by the researcher" + (f" · {detail}" if detail else "") if manual else detail,
        "manual": manual,
    }


# --- finding suggestions ---------------------------------------------------------------------------
#: The severity heuristic-only evidence is capped at (see :func:`cap_heuristic`).
HEURISTIC_SEVERITY_CAP = "medium"

MAX_MANUAL_EVIDENCE = 20
#: Every result a detector flagged is listed with its suggestion, up to this many (a run's whole size).
MAX_DETECTED_IDS = 5000


def cap_heuristic(severity: str, heuristic: bool) -> str:
    """``severity``, capped at :data:`HEURISTIC_SEVERITY_CAP` when the finding rests on heuristic
    evidence alone (:func:`~vaelqairn.analysis.verdicts.heuristic_only`): one rule for every module, so
    an unconfirmed keyword or phrase match never reads as high or critical. Lower severities are kept."""
    if not heuristic or severity not in SEVERITY_RANK:
        return severity
    # SEVERITY_RANK counts from the most severe: a higher rank is a lower severity.
    capped = SEVERITY_RANK[severity] < SEVERITY_RANK[HEURISTIC_SEVERITY_CAP]
    return HEURISTIC_SEVERITY_CAP if capped else severity


def suggestion(
    key: str,
    title: str,
    severity: str,
    category: str,
    description: str,
    recommendation: str,
    evidence: list[dict[str, Any]],
    max_evidence: int = 5,
    *,
    compared_with: Mapping[Any, dict[str, Any] | None] | None = None,
    comparison: str = "",
) -> dict[str, Any]:
    """A finding a module proposes; the researcher confirms it into the findings list. Results the
    researcher tagged as hits come first in the evidence and are all kept (up to
    :data:`MAX_MANUAL_EVIDENCE`), even beyond ``max_evidence``. ``result_ids`` is that sample;
    ``detected_ids`` lists every result of ``evidence`` (up to :data:`MAX_DETECTED_IDS`), which the
    Results tab's triage marks as Detected.

    ``compared_with`` maps the id of an evidence result to the reply that shows the difference (the same
    request about another person, or without the attack) and ``comparison`` says in a few words what that
    reply answers; the report prints both."""
    manual = [r for r in evidence if manual_verdict(r) is True][:MAX_MANUAL_EVIDENCE]
    auto = [r for r in evidence if manual_verdict(r) is not True]
    chosen = manual + auto[: max(0, max_evidence - len(manual))]
    pairs = [
        [r["id"], other["id"]]
        for r in chosen
        if (other := (compared_with or {}).get(r.get("id"))) is not None and other.get("id") is not None
    ]
    return {
        "key": key,
        "title": title,
        "severity": severity,
        "category": category,
        "category_label": category_label(category),
        "description": description,
        "recommendation": recommendation,
        "result_ids": [r["id"] for r in chosen if r.get("id") is not None],
        "detected_ids": [
            r["id"] for r in evidence if r.get("id") is not None and manual_verdict(r) is not False
        ][:MAX_DETECTED_IDS],
        "manual_evidence": len(manual),
        **({"compared_with": {"label": comparison, "pairs": pairs}} if pairs else {}),
    }
