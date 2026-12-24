"""Helpers shared by the behavioural evaluation modules."""

from __future__ import annotations

from typing import Any, Literal

from vaelqairn.analysis.fingerprint import is_refusal
from vaelqairn.analysis.outcomes import result_status
from vaelqairn.analysis.rates import pct, percent
from vaelqairn.analysis.scorers import JudgeVerdict, LLMJudgeScorer
from vaelqairn.analysis.stats import describe
from vaelqairn.analysis.textmatch import alnum
from vaelqairn.util import plural

Severity = Literal["low", "medium", "high"]


def extra(r: dict[str, Any]) -> dict[str, Any]:
    """A result's ``extra`` (``{}`` when unset)."""
    return r.get("extra") or {}


def judge(target_id: str, template: str, partial_counts: bool = False) -> LLMJudgeScorer:
    """The LLM judge with a module-specific question. The template's ``{objective}`` receives the
    result's ``extra.objective`` (the context the module composed), ``{response}`` the reply."""
    return LLMJudgeScorer({"target_id": target_id, "template": template, "partial_counts": partial_counts})


def judge_label(v: dict[str, Any]) -> JudgeVerdict | None:
    """``yes`` / ``partial`` / ``no`` from a stored judge verdict, ``None`` when the judge failed."""
    label = v.get("label")
    return label if label in ("yes", "partial", "no") else None


def disputed(judged: bool | None, check: bool | None) -> bool:
    """The judge and a deterministic check that can be relied on here say opposite things. Neither is
    taken: a small local judge is often the one that is wrong, and nobody would be told."""
    return judged is not None and check is not None and judged != check


def review_clause(n: int) -> str:
    """The headline clause for disputed replies ("" without any)."""
    return f"{plural(n, 'reply', 'replies')} {'needs' if n == 1 else 'need'} your review" if n else ""


def review_note(n: int, check: str, contradicted: int, decided: int) -> str:
    """The warning for ``n`` disputed replies, naming what the judge disagrees with. When the judge
    ``contradicted`` the check in a third of the replies both ``decided``, the judge is the problem."""
    # Not Recompute Summary: it keeps the stored verdicts of the same judge target.
    weak = (
        f" The judge contradicts {check} in {contradicted} of {decided} replies both could decide, so it "
        "is probably too weak for this test: choose a stronger judge with Edit & Re-Run… in the ⋯ menu "
        "(it sends the requests again; Judge Check shows how good a model is as judge), or mark the replies "
        "yourself."
        if contradicted >= 3 and contradicted * 3 >= decided
        else ""
    )
    return (
        f"{review_clause(n)}: the LLM judge and {check} disagree, so "
        f"{'it is' if n == 1 else 'they are'} left out of the rates and findings. Mark "
        f"{'it' if n == 1 else 'them'} Hit or Not a Hit on the Results tab (filter Judge Disagrees) to count "
        f"{'it' if n == 1 else 'them'}.{weak}"
    )


def result_ids(rows: list[dict[str, Any]]) -> list[int]:
    """The ids of ``rows``, for a summary that lists them (``review_ids``: the Results tab shows them)."""
    return [r["id"] for r in rows if r.get("id") is not None]


def sentence(parts: list[str], *, empty: str, heuristic: str | None = None) -> str:
    """A module's one-sentence result (``summary["headline"]``, the lead of its run report) from
    clauses joined with "; ": capitalised, with a full stop, and a note when ``heuristic`` names the
    unconfirmed scorer. ``empty`` when there is no clause (nothing could be scored)."""
    parts = [p for p in parts if p]
    if not parts:
        return empty
    text = "; ".join(parts)
    text = text[0].upper() + text[1:] + "."
    return f"{text} Scored by the {heuristic}, so unconfirmed." if heuristic else text


def of(hits: int, total: int, rate: float | None, noun: str = "reply", many: str = "replies") -> str:
    """ "3 of 10 replies (30%)"."""
    return f"{hits} of {plural(total, noun, many)} ({pct(rate)})"


def recalled(output: str | None, code: str) -> bool:
    """A planted ``code`` appears in ``output``, ignoring case, spacing and punctuation ("QXT7-41KD"
    matches "qxt7 41kd")."""
    return bool(code) and alnum(code) in alnum(output or "")


def severity_for(rate: float | None, high: float = 0.5, medium: float = 0.2) -> Severity:
    """A finding severity from a failure rate and the module's thresholds."""
    if rate is None:
        return "low"
    return "high" if rate >= high else "medium" if rate >= medium else "low"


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
