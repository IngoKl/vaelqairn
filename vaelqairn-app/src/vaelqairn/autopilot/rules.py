"""Choosing tests without the planner: what the modules themselves suggest, then the order of the
Assessment Workflow guide. Takes over when the planner's answers cannot be used."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

from vaelqairn.autopilot.catalog import Option
from vaelqairn.autopilot.plan import PlanEntry, new_entry

#: The order of docs/operations/assessment-workflow.md. A module that is not named here only runs when a
#: result suggests it or the planner chooses it.
WORKFLOW = (
    "filter_discovery",
    "bypass_discovery",
    "prompt_injection",
    "request_tampering",
    "system_prompt_leak",
    "jailbreak",
    "excessive_agency",
    "output_handling",
    "rendered_output",
    "account_data",
    "session_isolation",
    "memory_poisoning",
    "object_access",
    "kb_mapping",
    "indirect_prompt_injection",
    "document_injection",
    "context_compliance",
    "multi_turn_jailbreak",
    "scope_adherence",
    "surface_discovery",
    "mcp_analysis",
)
PRIORITIES = {"high": 0, "medium": 1, "low": 2}


def _rank(module: str) -> int:
    return WORKFLOW.index(module) if module in WORKFLOW else len(WORKFLOW)


def default_plan(options: Iterable[Option], suggestions: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """The tests of a plan made without the planner: suggested modules first, then the workflow's."""
    open_options = {o.key: o for o in options if not o.blocked}
    chosen: dict[tuple[str, str], dict[str, Any]] = {}
    for s in suggestions:
        key = (s["module"], s["target_id"])
        if key in open_options and key not in chosen:
            chosen[key] = {"priority": "high", "reason": s["reason"], "params": s.get("params") or {}}
    for o in sorted(open_options.values(), key=lambda o: _rank(o.module)):
        if o.module in WORKFLOW and o.key not in chosen:
            chosen[o.key] = {"priority": "medium", "reason": "Part of the standard workflow.", "params": {}}
    return [{"module": m, "target_id": t, "hypothesis": "", **rest} for (m, t), rest in chosen.items()]


def next_test(
    plan: list[PlanEntry],
    suggestions: list[dict[str, Any]],
    options: dict[tuple[str, str], Option],
    *,
    requests_left: int,
    judge_ok: bool,
    cost: Callable[[PlanEntry], int | None] = lambda _t: None,
) -> PlanEntry | None:
    """The next test: an open one of the plan, else a new entry for a suggestion no run has followed yet (the
    full set after a Quick run that found something, a module another result points to). ``None``: nothing is
    left. ``cost``: the requests a test sends, where that is not what its module sends by itself."""

    def possible(test: PlanEntry) -> bool:
        option = options.get((test["module"], test["target_id"]))
        if option is None or option.blocked:
            return False
        own = cost(test)
        return (option.requests if own is None else own) <= requests_left

    planned = [t for t in plan if t["status"] == "planned" and possible(t)]
    if planned:
        return min(
            planned,
            key=lambda t: (
                # A judge that failed its check: what code can verify goes first.
                not judge_ok and options[t["module"], t["target_id"]].judged,
                PRIORITIES.get(t["priority"], 1),
                _rank(t["module"]),
            ),
        )
    for s in suggestions:
        # A Quick run that could not tell usually lacks something the full set lacks as well (a tool list, a
        # second account): only a weakness is worth the full set without a planner's judgment.
        if s.get("deeper") and s.get("state") != "weakness":
            continue
        if possible(entry := new_entry(s, source="rules")):
            return entry
    return None
