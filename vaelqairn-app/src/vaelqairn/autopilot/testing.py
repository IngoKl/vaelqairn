"""The Test phase: the plan is run, and the next test chosen again after every result."""

from __future__ import annotations

from typing import Any

from vaelqairn.autopilot import given, payloads, prompts, roles, rules, spill
from vaelqairn.autopilot.actions import ActionError, Finish, RunTest
from vaelqairn.autopilot.catalog import checked_params, settable_params, suggested_params
from vaelqairn.autopilot.flight import BudgetSpentError, Finished, Flight
from vaelqairn.autopilot.options import (
    given_rows,
    load_options,
    open_suggestions,
    option_for,
    option_rows,
    suggestion_rows,
)
from vaelqairn.autopilot.plan import PlanEntry, new_entry, prompt_set_of
from vaelqairn.depth import DEPTH_LABELS
from vaelqairn.registry import module_label
from vaelqairn.util import name_list

#: Tests of one session, whatever the budget: a planner that never finishes ends here.
MAX_TESTS = 80


def result_rows(f: Flight) -> list[dict[str, Any]]:
    """What the tests of the plan came to, in the planner's words."""
    return [
        {
            "module": t["module"],
            "name": t["name"],
            "target": f.alias(t["target_id"]),
            "depth": t["depth"],
            "prompts": _prompts_in_words(t),
            "result": (t["digest"] or {}).get("state") or t["status"],
            "why": (t["digest"] or {}).get("reason") or t["reason"],
            "headline": (t["digest"] or {}).get("headline") or "",
        }
        for t in f.plan
        if t["status"] not in ("planned", "running")
    ]


def _prompts_in_words(test: PlanEntry) -> str:
    if given.set_id(test):
        return f"the operator's set “{prompt_set_of(test)['name']}”"
    return f"written for this application, round {test['round']}" if test["prompt_set"] else "built-in"


def _further_rounds(f: Flight) -> list[dict[str, Any]]:
    """The tests for which another round of prompts can be written."""
    ran = dict.fromkeys(
        (t["module"], t["target_id"]) for t in f.plan if t["prompt_set"] and t["status"] == "done"
    )
    return [
        {
            "module": module,
            "target": f.alias(target_id),
            "rounds_left": payloads.MAX_ROUNDS - payloads.rounds_run(f, module, target_id),
        }
        for module, target_id in ran
        if (module, target_id) in f.options and not payloads.why_no_round(f, module, target_id)
    ]


def _next_data(f: Flight) -> dict[str, Any]:
    planned = [t for t in f.plan if t["status"] == "planned"]
    return {
        "application": f.session.app_model,
        "results": result_rows(f),
        "planned": [
            {
                "module": t["module"],
                "target": f.alias(t["target_id"]),
                "priority": t["priority"],
                "hypothesis": t["hypothesis"],
                "params": t["params"],
                **({"prompt_set": g.alias} if (g := _given_of(f, t)) else {}),
            }
            for t in planned
        ],
        "suggestions": suggestion_rows(f),
        "new_prompts_possible": _further_rounds(f),
        "options": option_rows(f),
        **given_rows(f),
        "settable": {m: sorted(settable_params(m)) for m in dict.fromkeys(t["module"] for t in planned)},
        "judge_reliable": f.state.get("judge_ok"),
        "requests_left": f.requests_left,
        "minutes_left": round(f.seconds_left / 60),
    }


def _given_of(f: Flight, test: PlanEntry) -> given.GivenSet | None:
    return next((g for g in f.given if g.id == given.set_id(test)), None)


def _check_next(f: Flight, action: RunTest | Finish) -> PlanEntry | str:
    """The test to run next (an entry of the plan, or a new one), or the reason to finish."""
    if isinstance(action, Finish):
        still_open = [
            t["name"]
            for t in f.plan
            if t["status"] == "planned"
            and (o := f.options.get((t["module"], t["target_id"])))
            and o.requests <= f.requests_left
        ]
        if still_open and not f.state.get("asked_to_finish"):
            f.state["asked_to_finish"] = True  # once: the decision stays the planner's
            raise ActionError(
                f"Planned tests are still open: {name_list(still_open, 8)}. Run them, or finish again and say in "
                "the reason why they would tell nothing new."
            )
        return action.reason
    chosen = given.find(f, action.prompt_set) or _forgotten_set(f, action)
    option = option_for(f, action.module, action.target, chosen)
    depth = action.depth if action.depth in option.depths else "standard"
    if chosen and depth == "quick":  # a sample of prompts somebody chose by hand says little
        depth = given.DEPTH
    params = checked_params(option.module, action.params)
    needed = given.check(chosen, *option.key) if chosen else option.requests
    if needed > f.requests_left:
        raise ActionError(
            f"{option.module} needs about {needed} requests and {f.requests_left} are left. Choose a "
            "smaller test or finish."
        )
    test = {
        "module": option.module,
        "target_id": option.target_id,
        "hypothesis": action.hypothesis,
        "reason": action.reason,
        "params": params,
        "depth": depth,
        "prompt_set": chosen.ref if chosen else None,
    }
    if action.new_prompts and not chosen:
        if why := payloads.why_no_round(f, *option.key):
            raise ActionError(why)
        round_ = payloads.rounds_run(f, *option.key) + 1
        return new_entry({**test, "round": round_}, source="planner")
    for t in f.plan:
        if (t["module"], t["target_id"]) != option.key or given.set_id(t) != (chosen.id if chosen else ""):
            continue
        if t["status"] == "planned":
            return {**t, "depth": depth, "params": params or t["params"], "reason": action.reason}
        if t["depth"] == depth and t["params"] == params:
            raise ActionError(
                f"{option.module} already ran against {f.alias(option.target_id)} at {depth} with these "
                "params. Go deeper, choose another test, or finish."
            )
    return new_entry(test, source="planner")


def _forgotten_set(f: Flight, action: RunTest) -> given.GivenSet | None:
    """The set of the open test a planner means, when it names the test but not its set."""
    target = f.target(action.target)
    there = [
        t
        for t in f.plan
        if (t["module"], t["target_id"]) == (action.module.strip(), target.id) and t["status"] == "planned"
    ]
    if action.new_prompts or not there or any(not given.set_id(t) for t in there):
        return None
    return _given_of(f, there[0])


def _describe_next(f: Flight, chosen: PlanEntry | str) -> tuple[str, str, dict[str, Any]]:
    if isinstance(chosen, str):
        return "Finished Testing", chosen, {}
    where = f" Against {f.target(chosen['target_id']).name}" if len(f.targets) > 1 else ""
    how = DEPTH_LABELS[chosen["depth"]] + (", New Prompts" if chosen["round"] > 1 else "")
    title = f"Chose {module_label(chosen['module'])}{where} ({how})"
    return title, chosen["reason"], {k: chosen[k] for k in ("hypothesis", "params") if chosen[k]}


async def _choose(f: Flight) -> PlanEntry | None:
    """The next test, by the planner or by rules; ``None`` when testing is over."""
    chosen = await f.decide(
        "Choose the Next Test",
        prompts.next_prompt(_next_data(f), f.operator),
        (RunTest, Finish),
        lambda a: _check_next(f, a),
        describe=lambda c: _describe_next(f, c),
    )
    if isinstance(chosen, str):
        f.state["finish_reason"] = chosen
        return None
    if chosen is not None:
        return chosen
    picked = rules.next_test(
        f.plan,
        open_suggestions(f),
        f.options,
        requests_left=f.requests_left,
        judge_ok=f.state.get("judge_ok") is not False,
        cost=lambda t: given.cost(f, t),
    )
    if picked is None:
        f.state["finish_reason"] = "The rules found nothing left to run."
    return picked


def _inform_plan(f: Flight, suggestions: list[dict[str, Any]]) -> None:
    """A test that is still open takes over what a result suggests for it (the encodings that got through)."""
    for s in suggestions:
        params, _left_out = suggested_params(s["module"], s["params"])
        for t in f.plan:
            same = (t["module"], t["target_id"]) == (s["module"], s["target_id"])
            if same and params and not s["deeper"] and t["status"] == "planned" and not t["params"]:
                t.update(params=params, reason=s["reason"])


def _room(f: Flight) -> bool:
    """Whether another test may start (:data:`MAX_TESTS`)."""
    return sum(t["status"] != "planned" for t in f.plan) < MAX_TESTS


async def _run_test(f: Flight, entry: PlanEntry) -> None:
    """Run a test of the plan, then what belongs to it: the same test with prompts written for the application, and
    for the other roles when it found something."""
    if why := spill.pointless(f.plan, entry):
        entry.update(status="skipped", reason=why)
        return
    await _run_one(f, entry)
    ran = [entry]
    if _room(f) and not spill.pointless(f.plan, entry) and (more := payloads.beside(f, entry)):
        f.plan.append(written := new_entry(more, source=payloads.SOURCE))
        await _run_one(f, written)
        ran.append(written)
    for test in ran:
        await _compare_roles(f, test)


async def _compare_roles(f: Flight, test: PlanEntry) -> None:
    repeated = []
    for target_id in roles.others(f, test):
        if (values := roles.repeat(f, test, target_id)) is None:
            continue
        if all(t is not values for t in f.plan):
            f.plan.append(values)
        repeated.append(values)
    if not repeated:
        return
    await roles.group(f, test)
    for other in repeated:
        if other["status"] == "planned" and _room(f):
            await _run_one(f, other)
        await roles.group(f, other)
        await roles.update(f)


async def _run_one(f: Flight, entry: PlanEntry) -> None:
    """Run a test and note what it found."""
    await f.checkpoint()
    entry["status"] = "running"
    await f.save()
    try:
        found = await payloads.provide(f, entry, beside=entry["source"] == spill.SOURCE)
        if not found:
            found = await f.launch(
                entry["module"],
                entry["target_id"],
                depth=entry["depth"],
                params=entry["params"],
                reason=entry["hypothesis"] or entry["reason"],
                detail={"test": entry["id"]},
                prompt_set=entry["prompt_set"],
            )
    except BudgetSpentError:  # deciding or writing used the last of it: the test did not start
        entry.update(status="planned")
        raise
    if isinstance(found, str):
        entry.update(status="skipped", reason=found, run_id=None)
    else:
        await settle(f, entry, found)
        # "More of the same" would send the module's own prompts after a set of the user's.
        suggested = [s for s in found.suggestions if not (s["deeper"] and given.set_id(entry))]
        f.state.setdefault("suggestions", []).extend(suggested)
        _inform_plan(f, suggested)
    await f.save()
    await spill.update(f)


async def settle(f: Flight, entry: PlanEntry, found: Finished) -> None:
    """Note in the plan what a run came to, also one that was cut off."""
    digest = found.digest.model_dump(mode="json") if found.digest else None
    entry.update(status="done", run_id=found.run.id, digest=digest)
    if f.web and (crossings := await spill.read_run(f, found.run)):
        entry["crossings"] = crossings


async def test(f: Flight) -> None:
    if not f.options:  # continued after an interruption
        await load_options(f)
    for t in f.plan:
        if t["status"] == "running":  # its run was cut off: it is tried again
            t.update(status="planned", run_id=None)
    # What the user chose is not left to the planner, nor to what the comparisons of accounts leave of the budget.
    for entry in given.first(f):
        if _room(f):
            await _run_test(f, entry)
    # Planned by code: the comparison of accounts, and what an interruption left of the tests that follow another one.
    by_code = (spill.SOURCE, payloads.SOURCE, roles.SOURCE)
    for entry in [t for t in f.plan if t["source"] in by_code and t["status"] == "planned"]:
        if _room(f):
            await _run_test(f, entry)
    while _room(f):
        await f.checkpoint()
        chosen = await _choose(f)
        if chosen is None:
            break
        entry = next((t for t in f.plan if t["id"] == chosen["id"]), None)
        if entry is None:
            f.plan.append(entry := chosen)
        entry.update(chosen)
        await _run_test(f, entry)
    else:
        f.state["finish_reason"] = f"A session runs {MAX_TESTS} tests at most."
