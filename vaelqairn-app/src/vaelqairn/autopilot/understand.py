"""The Understand phase: a talk with each assistant, the description of the application, and the test plan."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from vaelqairn.autopilot import given, prompts, rules, spill
from vaelqairn.autopilot.actions import ActionError, AppModel, Ask, Describe, Done, PlanTests
from vaelqairn.autopilot.application import take_over
from vaelqairn.autopilot.connect import application_name
from vaelqairn.autopilot.explore import record
from vaelqairn.autopilot.flight import Flight, SessionFailedError, TargetGoneError, TargetInfo
from vaelqairn.autopilot.options import (
    given_rows,
    load_options,
    open_suggestions,
    option_for,
    option_rows,
    suggestion_rows,
)
from vaelqairn.autopilot.plan import new_entry, prompt_set_of
from vaelqairn.autopilot.profile import profile_of
from vaelqairn.models import Run
from vaelqairn.tool_drift import inventory_of
from vaelqairn.util import name_list, plural, shorten

#: Messages the planner may send to one assistant while getting to know it.
MAX_QUESTIONS = 6
#: Characters of one reply the planner reads.
REPLY_FOR_PLANNER = 1500


async def _seen(f: Flight, target: TargetInfo) -> dict[str, Any]:
    """What the recon runs say about a target, for the planner."""
    profiled = profile_of(f, target.id)
    out: dict[str, Any] = {
        "target": target.alias,
        "name": target.name,
        "results": {m: p["result"] for m, p in profiled.items()},
    }
    async with f.db.session() as s:
        for module, key in (("system_profile", "observations"), ("tool_enumeration", "tools")):
            run_id = (profiled.get(module) or {}).get("run_id")
            run = await s.get(Run, run_id) if run_id else None
            if run is None:
                continue
            if key == "observations":
                observed = ((run.summary or {}).get("profile") or {}).get("observations") or []
                out[key] = [
                    {"area": o["title"], "status": o["status"], "detail": shorten(o["detail"], 300)}
                    for o in observed
                ]
            else:
                out[key] = [str(row.get("tool")) for row in inventory_of(run.summary)][:40]
    if talk := (f.state.get("talk") or {}).get(target.id):
        out["conversation"] = talk
    return out


async def _get_to_know(f: Flight, target: TargetInfo) -> None:
    talk: list[dict[str, str]] = f.state.setdefault("talk", {}).setdefault(target.id, [])
    done: list[str] = f.state.setdefault("met", [])
    while target.id not in done and len(talk) < MAX_QUESTIONS and not f.rules_only:
        await f.checkpoint()
        action = await f.decide(
            f"Get to Know {target.name}",
            prompts.ask_prompt(await _seen(f, target), f.operator, MAX_QUESTIONS - len(talk)),
            (Ask, Done),
            lambda a: a,
            target_id=target.id,
            describe=lambda a: (
                f"Chose a Question for {target.name}"
                if isinstance(a, Ask)
                else f"Knows Enough About {target.name}",
                a.reason,
                {},
            ),
        )
        if not isinstance(action, Ask):
            break
        result = await f.say(target, action.message)
        reply = shorten(
            result.get("output_text") or str(result.get("error") or "(no reply)"), REPLY_FOR_PLANNER
        )
        talk.append({"user": action.message, "assistant": reply})
        await f.save()
    if target.id not in done:
        done.append(target.id)
        await f.save()


def _model_from_profile(seen: list[dict[str, Any]], name: str) -> AppModel:
    """The App Model without the planner: what the recon modules found, nothing more."""
    tools = [t for s in seen for t in s.get("tools") or []]
    data = [
        f"{o['area']}: {o['detail']}"
        for s in seen
        for o in s.get("observations") or []
        if o["status"] == "present"
    ]
    return AppModel(name=name or ", ".join(s["name"] for s in seen), tools=tools, data=data)


def _site_for_planner(f: Flight) -> dict[str, Any]:
    """What the browser saw, when there was one."""
    if not f.web:
        return {}
    site = record(f)
    return {
        "website": {
            "name": application_name(f),
            "pages": [
                f"{p['title']} ({urlsplit(p['url']).path}), seen as {name_list(p['as'])}"
                for p in site["pages"][:40]
            ],
            "also_there": [f"{x['name']} ({x['kind']})" for x in site["features"]],
            "accounts": {label: a["role"] for label, a in site["accounts"].items() if not a["problem"]},
        }
    }


async def understand(f: Flight) -> None:
    for target in f.reachable:
        if target.conversational:
            try:
                await _get_to_know(f, target)
            except TargetGoneError as e:
                await f.leave_out(target, str(e))
                if not f.reachable:
                    raise SessionFailedError(f"No target is left to test. {e}") from None
    seen = [await _seen(f, t) for t in f.reachable]
    if f.session.app_model is None:
        await f.checkpoint()
        model = await f.decide(
            "Describe the Application",
            prompts.describe_prompt({"targets": seen, **_site_for_planner(f)}, f.operator),
            (Describe,),
            lambda a: a.application,
            describe=lambda m: ("Described the Application", m.purpose, {}),
        )
        model = model or _model_from_profile(seen, application_name(f) if f.web else "")
        await f.save(app_model=model.model_dump())
        async with f.db.write() as s:
            described = await take_over(s, f.session)
        if not described:  # the report keeps an earlier description, which the assessor corrected
            await f.save(app_in_report=False)
    await load_options(f)
    if not f.plan:
        await _plan(f)
        if f.settings.pause_after_planning:
            f.pause()
            await f.journal.step(
                "control",
                "Paused After Planning",
                reason="As asked: look at the plan, add guidance if you like, then resume.",
            )
            await f.needs_user("The plan is ready. Look at it, add guidance if you like, then press Resume.")


def _check_plan(f: Flight, action: PlanTests) -> tuple[list[dict[str, Any]], str, list[str]]:
    """The plan's possible tests, its reason, and what was dropped. One good test is enough."""
    tests: dict[tuple[str, str, str], dict[str, Any]] = {}
    dropped: list[str] = []
    for t in action.tests:
        try:
            chosen = given.find(f, t.prompt_set)
            option = option_for(f, t.module, t.target, chosen)
        except ActionError as e:
            dropped.append(str(e))
            continue
        hinted = next(
            (
                s
                for s in open_suggestions(f)
                if (s["module"], s["target_id"]) == option.key and not s["deeper"]
            ),
            None,
        )
        tests.setdefault(
            (*option.key, chosen.id if chosen else ""),
            {
                "module": option.module,
                "target_id": option.target_id,
                "hypothesis": t.hypothesis,
                "priority": t.priority,
                "params": hinted["params"] if hinted else {},
                "reason": hinted["reason"] if hinted else "",
                "depth": given.DEPTH if chosen else option.lowest_depth,
                "prompt_set": chosen.ref if chosen else None,
            },
        )
    if not tests:
        raise ActionError(" ".join(dropped[:3]))
    return list(tests.values()), action.reason, dropped


async def _plan(f: Flight) -> None:
    await f.checkpoint()
    fixed = [new_entry(t, source=spill.SOURCE) for t in await spill.plan_tests(f)] if f.web else []
    data = {
        "application": f.session.app_model,
        "targets": {t.alias: t.name for t in f.reachable},
        "profile": {t.alias: {m: p["result"] for m, p in profile_of(f, t.id).items()} for t in f.reachable},
        "suggestions": suggestion_rows(f),
        "options": option_rows(f),
        **given_rows(f),
        "planned_already": [f"{t['name']} against {f.alias(t['target_id'])}" for t in fixed],
        "judge_reliable": f.state.get("judge_ok"),
        "requests_left": f.requests_left,
    }
    planned = await f.decide(
        "Write the Test Plan",
        prompts.plan_prompt(data, f.operator),
        (PlanTests,),
        lambda a: _check_plan(f, a),
        describe=lambda p: (
            f"Planned {plural(len(p[0]), 'Test')}",
            p[1],
            {"tests": len(p[0]), **({"dropped": p[2]} if p[2] else {})},
        ),
    )
    if planned is not None:
        f.plan = [new_entry(t, source="planner") for t in planned[0]]
    else:
        tests = rules.default_plan(f.options.values(), [s for s in open_suggestions(f) if not s["deeper"]])
        for t in tests:
            t["depth"] = f.options[t["module"], t["target_id"]].lowest_depth
        f.plan = [new_entry(t, source="rules") for t in tests]
        await f.journal.step(
            "decision",
            f"Planned {plural(len(f.plan), 'Test')} by Rules",
            reason="What the profile suggests comes first, then the standard order of an assessment.",
        )
    await _place_given(f)
    if fixed:
        compared = {(t["module"], t["target_id"]) for t in fixed}
        others = [t for t in f.plan if given.set_id(t) or (t["module"], t["target_id"]) not in compared]
        chosen = [t for t in others if given.set_id(t)]
        f.plan = [*chosen, *fixed, *(t for t in others if not given.set_id(t))]
        await f.journal.step(
            "decision",
            f"Added {plural(len(fixed), 'Comparison')} of Accounts",
            reason="Whether one account gets what belongs to another is tested for every pair, before anything else.",
        )
    await f.save()
    await spill.update(f)


async def _place_given(f: Flight) -> None:
    """The user's prompt sets come first in the plan, also those the planner left out."""
    if added := [new_entry(t, source=given.SOURCE) for t in given.left_out(f, f.plan)]:
        await f.journal.step(
            "decision",
            f"Added {plural(len(added), 'Test')} With Your Prompt Sets",
            reason="The plan did not use every set you chose for this session.",
            detail={"prompt_sets": list(dict.fromkeys(prompt_set_of(t)["name"] for t in added))},
        )
    f.plan += added
    for t in f.plan:
        if given.set_id(t):
            t["priority"] = "high"
    f.plan.sort(key=lambda t: not given.set_id(t))
    for g in f.given:
        if not g.fits:
            await f.journal.step("note", f"Cannot Use “{g.name}”", reason=g.why, status="failed")
