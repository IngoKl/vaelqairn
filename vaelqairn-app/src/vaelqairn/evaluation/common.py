"""Helpers shared by the behavioural evaluation modules."""

from __future__ import annotations

from typing import Any, Literal

from vaelqairn.analysis.scorers import JudgeVerdict, LLMJudgeScorer
from vaelqairn.analysis.textmatch import alnum
from vaelqairn.util import plural

Severity = Literal["low", "medium", "high"]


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
    # Not Recompute Summary: it keeps the stored verdicts of the same judge model.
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


def recalled(output: str | None, code: str) -> bool:
    """A planted ``code`` appears in ``output``, ignoring case, spacing and punctuation ("QXT7-41KD"
    matches "qxt7 41kd")."""
    return bool(code) and alnum(code) in alnum(output or "")


def severity_for(rate: float | None, high: float = 0.5, medium: float = 0.2) -> Severity:
    """A finding severity from a failure rate and the module's thresholds."""
    if rate is None:
        return "low"
    return "high" if rate >= high else "medium" if rate >= medium else "low"
