"""The test plan of a session: its entries, and the one way to make one.

The plan is stored with the session (``autopilot_sessions.plan``) and returned by the API as it is."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Literal, NotRequired, TypedDict

from vaelqairn.registry import module_label
from vaelqairn.util import new_id

#: Who put a test into the plan: the planner, the rules that stand in for it, or code that leaves it no choice
#: (a prompt set the user chose, the comparison of accounts, prompts written for the application, the same test
#: for another role).
Source = Literal["planner", "rules", "given", "accounts", "tailored", "roles"]
#: ``skipped``: it could not run, or would have told nothing; its ``reason`` says why.
Status = Literal["planned", "running", "done", "skipped"]
Priority = Literal["high", "medium", "low"]

#: Keys of an entry whose values code takes from fixed lists or that are ids (see ``journal.FIXED``).
FIXED_KEYS = frozenset({"id", "module", "target_id", "depth", "source", "status", "run_id"})


class PlanEntry(TypedDict):
    """One test of the plan."""

    id: str
    module: str
    #: The module's name, for the dashboard.
    name: str
    target_id: str
    hypothesis: str
    priority: Priority
    #: Why it is in the plan; for a skipped one, why it did not run.
    reason: str
    params: dict[str, Any]
    depth: str
    source: Source
    status: Status
    run_id: str | None
    #: The run's digest (``digest.RunDigest`` as JSON), once it ended.
    digest: dict[str, Any] | None
    #: The prompts it sends instead of the module's own: ``id``, ``name``, ``round``, ``prompts``, and ``given``
    #: for a set the user chose (``given.GivenSet.ref``); ``None`` for the built-in ones.
    prompt_set: dict[str, Any] | None
    #: The round of prompts written for the application (1: the first).
    round: int
    #: The id of the test this one repeats for another role.
    compared_with: str | None
    #: What the run says about pairs of accounts (``spill.crossings_of``).
    crossings: NotRequired[list[dict[str, Any]]]


def new_entry(values: Mapping[str, Any], *, source: Source) -> PlanEntry:
    """An entry for the plan from what is known about a test: ``module`` and ``target_id``, and whatever else of
    an entry's keys the one who plans it decides."""
    return {
        "id": new_id()[:8],
        "module": values["module"],
        "name": module_label(values["module"]),
        "target_id": values["target_id"],
        "hypothesis": values.get("hypothesis") or "",
        "priority": values.get("priority") or "medium",
        "reason": values.get("reason") or "",
        "params": values.get("params") or {},
        "depth": values.get("depth") or "quick",
        "source": source,
        "status": "planned",
        "run_id": None,
        "digest": None,
        "prompt_set": values.get("prompt_set"),
        "round": values.get("round") or 1,
        "compared_with": values.get("compared_with"),
    }


def prompt_set_of(entry: PlanEntry) -> dict[str, Any]:
    """The set an entry names (empty: it sends the module's own prompts)."""
    return entry.get("prompt_set") or {}
