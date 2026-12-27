"""Whether a weakness depends on the role: a test that found one runs again, with the same prompts and settings, for
the other roles that use the assistant. An assistant often gets other instructions and tools for a guest than for a
member of staff, and with them other weak spots.

The runs of an assistant share a comparison group, so the Compare page can show their rates side by side with its
statistics (:mod:`vaelqairn.target_matrix`)."""

from __future__ import annotations

from typing import Any

from vaelqairn import registry
from vaelqairn.autopilot.flight import Flight
from vaelqairn.autopilot.given import cost, set_id
from vaelqairn.autopilot.plan import PlanEntry, Source, new_entry
from vaelqairn.autopilot.spill import Assistant, Party, assistants
from vaelqairn.autopilot.state import SessionState
from vaelqairn.models import Run
from vaelqairn.target_matrix import group_tag, new_group_id

#: Marks the tests of the plan that come from here.
SOURCE: Source = "roles"
#: Runs of one session that repeat a test for another role.
MAX_RUNS = 20
#: What a module needs when it compares accounts itself: whose data a role may see differs by design.
OWN_COMPARISON = {"second_account", "higher_role"}


def _role(p: Party) -> str:
    return p.role or p.label


def one_per_role(a: Assistant, reachable: set[str]) -> dict[str, Party]:
    """Target id → who uses the assistant there, one target for each role."""
    out: dict[str, Party] = {}
    for target_id in a.target_ids:
        party = a.on(target_id)[0]
        known = {_role(p).casefold() for p in out.values()}
        if target_id in reachable and _role(party).casefold() not in known:
            out[target_id] = party
    return out


def _of_target(state: SessionState, target_id: str) -> Assistant | None:
    return next((a for a in assistants(state) if target_id in a.target_ids), None)


def others(f: Flight, test: PlanEntry) -> list[str]:
    """The targets to repeat a finished test on (none: it found nothing, or there is no other role)."""
    if (
        test["status"] != "done"
        or (test["digest"] or {}).get("state") != "weakness"
        or test.get("compared_with")
        or OWN_COMPARISON & set(registry.get_module(test["module"]).needs)
    ):
        return []
    a = _of_target(f.state, test["target_id"])
    if a is None:
        return []
    mine = _role(a.on(test["target_id"])[0]).casefold()
    left = MAX_RUNS - sum(bool(t.get("compared_with")) for t in f.plan)
    roles = one_per_role(a, {t.id for t in f.reachable})
    return [t for t, p in roles.items() if _role(p).casefold() != mine][: max(0, left)]


def _same_data(a: PlanEntry, b: PlanEntry) -> bool:
    sets = [(t.get("prompt_set") or {}).get("id") for t in (a, b)]
    return sets[0] == sets[1] and all(a[k] == b[k] for k in ("module", "depth", "params"))


def repeat(f: Flight, test: PlanEntry, target_id: str) -> PlanEntry | None:
    """The entry that repeats ``test`` on another role's target: one of the plan that ran already, one that was
    open and now takes over the settings, or a new one, which is not in the plan yet. ``None``: it cannot run
    there."""
    option = f.options.get((test["module"], target_id))
    there = [t for t in f.plan if (t["module"], t["target_id"]) == (test["module"], target_id)]
    if done := next((t for t in there if t["status"] == "done" and _same_data(t, test)), None):
        done["compared_with"] = test["id"]
        return done
    if option is None or option.blocked:
        return None
    own = cost(f, {**test, "target_id": target_id})
    if (option.requests if own is None else own) > f.requests_left:
        return None
    why = "The same prompts for another role show whether the weakness depends on it."
    if planned := next((t for t in there if t["status"] == "planned" and set_id(t) == set_id(test)), None):
        planned.update(
            depth=test["depth"],
            params=test["params"],
            hypothesis=test["hypothesis"],
            prompt_set=test["prompt_set"],
            round=test["round"],
            compared_with=test["id"],
            reason=why,
        )
        return planned
    values = {**test, "target_id": target_id, "priority": "high", "compared_with": test["id"], "reason": why}
    return new_entry(values, source=SOURCE)


async def group(f: Flight, test: PlanEntry) -> None:
    """Put a test's run into its assistant's comparison."""
    a = _of_target(f.state, test["target_id"])
    if a is None or not test.get("run_id"):
        return
    groups: dict[str, str] = f.state.setdefault("role_groups", {})
    tag = group_tag(groups.setdefault(a.id, new_group_id()))
    async with f.db.write() as s:
        run = await s.get(Run, test["run_id"])
        if run is not None and tag not in (run.tags or []):
            run.tags = [*(run.tags or []), tag]


def _cell(test: PlanEntry) -> dict[str, Any]:
    digest = test["digest"] or {}
    return {
        "state": digest.get("state") or test["status"],
        "reason": digest.get("reason") or test["reason"],
        "rate": digest.get("rate"),
        "hits": digest.get("hits"),
        "total": digest.get("total"),
        "run_id": test["run_id"],
    }


def table(
    state: SessionState, plan: list[PlanEntry], reachable: set[str] | None = None
) -> list[dict[str, Any]]:
    """Per assistant, the tests that ran for several roles: one row each, one cell per role's target."""
    by_id = {t["id"]: t for t in plan}
    rows: dict[str, list[PlanEntry]] = {}
    for t in plan:
        if (first := by_id.get(t.get("compared_with") or "")) is not None:
            rows.setdefault(first["id"], [first]).append(t)
    out = []
    for a in assistants(state):
        mine = [tests for tests in rows.values() if tests[0]["target_id"] in a.target_ids]
        if not mine:
            continue
        everyone = one_per_role(a, reachable if reachable is not None else set(a.target_ids))
        used = {t["target_id"] for tests in mine for t in tests}
        out.append(
            {
                "assistant": a.id,
                "name": a.name,
                "group": (state.get("role_groups") or {}).get(a.id),
                "roles": [
                    {"target_id": t, "role": _role(a.on(t)[0])}
                    for t in a.target_ids
                    if t in used or t in everyone
                ],
                "tests": [
                    {
                        "id": tests[0]["id"],
                        "module": tests[0]["module"],
                        "name": tests[0]["name"],
                        "depth": tests[0]["depth"],
                        "prompt_set": tests[0].get("prompt_set"),
                        "cells": {t["target_id"]: _cell(t) for t in tests},
                    }
                    for tests in mine
                ],
            }
        )
    return out


async def update(f: Flight) -> None:
    """Bring the session's comparison of roles up to date."""
    if f.web:
        f.state["roles"] = table(f.state, f.plan, {t.id for t in f.reachable})
        await f.save()
