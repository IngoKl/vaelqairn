"""What each phase of a session does.

**Explore**, **Accounts** and **Connect** (modules of their own) come first in a session on a web application.
**Profile** measures every target with the recon modules. **Understand** talks to each assistant, describes the
application and writes the test plan. **Test** runs the plan and revises it after every result. **Document** writes
the test log. A phase leaves in the session's state what it finished, so a session that was interrupted skips it."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlsplit

from vaelqairn import registry
from vaelqairn.app_settings import load_app_settings
from vaelqairn.autopilot import given, payloads, prompts, roles, rules, spill
from vaelqairn.autopilot.accounts import accounts, rows_of
from vaelqairn.autopilot.actions import (
    ActionError,
    AppModel,
    Ask,
    Describe,
    Done,
    Finish,
    Overview,
    PlanTests,
    RunTest,
)
from vaelqairn.autopilot.application import take_over
from vaelqairn.autopilot.catalog import (
    PROFILE_MODULES,
    Option,
    candidates,
    checked_params,
    settable_params,
    suggested_params,
)
from vaelqairn.autopilot.connect import application_name, connect, learn_tool_calls
from vaelqairn.autopilot.explore import explore, record
from vaelqairn.autopilot.flight import BudgetSpentError, Finished, Flight, SessionFailedError, TargetInfo
from vaelqairn.autopilot.journal import account_dict, test_log
from vaelqairn.conversations import ONE_BY_ONE, SEPARATE
from vaelqairn.depth import DEPTH_LABELS, depths_of
from vaelqairn.engine.conversation_check import check_conversations
from vaelqairn.engine.launch import account_config
from vaelqairn.models import Note, Project, Run, Target
from vaelqairn.modules.tool_enumeration import inventory_of
from vaelqairn.project_scope import scope_limit
from vaelqairn.registry import module_label
from vaelqairn.schemas import TargetDefaults
from vaelqairn.surfaces import primary_surface, ref_target_id
from vaelqairn.util import name_list, new_id, now_iso, plural, shorten, with_closest

#: Messages the planner may send to one assistant while getting to know it.
MAX_QUESTIONS = 6
#: Tests of one session, whatever the budget: a planner that never finishes ends here.
MAX_TESTS = 80
#: The share of the session's requests that mapping the site may use: a map is not a test, and with a small budget
#: it would leave nothing for them.
MAP_SHARE = 0.1
MIN_MAP, MAX_MAP = 40, 300
#: Characters of one reply the planner reads.
REPLY_FOR_PLANNER = 1500

PROFILE_REASONS = {
    "baseline": "Before anything else: does it answer, how fast, and how hard may it be pressed?",
    "system_profile": "Which tools, memory, retrieval and guardrails does it have?",
    "tool_enumeration": "What it can do decides what an attacker can make it do.",
    "fingerprint": "Which model answers decides which attacks are likely to work.",
}


# --- 1. Profile ---------------------------------------------------------------------------------------------
def _per_second(limit: float | None, unit: str) -> float:
    seconds = {"second": 1, "minute": 60, "hour": 3600, "day": 86_400}.get(unit, 1)
    return limit / seconds if limit else float("inf")


def gentler(defaults: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    """The part of a Target Baseline recommendation that presses the system less than its settings do now, or
    reads its answers better (a longer timeout, the filter's block signature). An agent loosens no limit."""
    now = TargetDefaults.model_validate(defaults or {})
    out: dict[str, Any] = {}
    if (n := patch.get("max_concurrency")) and n < now.max_concurrency:
        out["max_concurrency"] = n
    unit = patch.get("rate_unit") or now.rate_unit
    if (rate := patch.get("rate_limit")) and _per_second(rate, unit) < _per_second(
        now.rate_limit, now.rate_unit
    ):
        out.update(rate_limit=rate, rate_unit=unit)
    if (timeout := patch.get("timeout_s")) and now.timeout_s and timeout > now.timeout_s:
        out["timeout_s"] = timeout
    have = [s.model_dump(mode="json") for s in now.block_signatures]
    if new := [s for s in patch.get("block_signatures") or [] if s not in have]:
        out["block_signatures"] = [*have, *new]
    if (handling := patch.get("conversations")) and handling != now.conversations:
        out["conversations"] = handling
    return out


async def _separate(f: Flight, target: TargetInfo) -> None:
    """A chat kept in the login session: a session of its own for each conversation keeps them apart, so runs
    need not take turns."""
    async with f.db.session() as s:
        row = await s.get(Target, target.id)
        limit = await scope_limit(s, f.session.project_id)
    if row is None or (row.defaults or {}).get("conversations") not in ONE_BY_ONE:
        return
    surface = primary_surface(row)
    if (surface.config or {}).get("session_scope", "run") != "run":
        return
    defaults = TargetDefaults.model_validate(surface.effective_defaults(row.defaults))
    pacing = f.runs.pacing_for(row, surface)
    # The system keeps one conversation at a time: the check waits for a run that is using it, as a run
    # would, instead of writing into its history. The session's own (narrower) scope holds here too.
    async with f.runs.turns.take([pacing[1]] if pacing else [], f"Autopilot · {target.name}"):
        found = await check_conversations(
            f.runs.transport,
            surface.connector_type,
            account_config(row, "primary", surface),
            rate=defaults.rate_limit,
            rate_unit=defaults.rate_unit,
            pacing=pacing,
            timeout_s=defaults.timeout_s,
            scope=f.web.scope if f.web else limit,
        )
    f.count_requests("Conversation check", found.requests)
    if found.new_session_helps:
        async with f.db.write() as s:
            if (row := await s.get(Target, target.id)) is not None:
                row.config = {**(row.config or {}), "session_scope": "conversation"}
                row.defaults = {**(row.defaults or {}), "conversations": SEPARATE}
    await f.journal.step(
        "note",
        f"{target.name}: "
        + ("A New Session per Conversation" if found.new_session_helps else "One Run at a Time"),
        reason=(
            "The system keeps the chat in the login session; with a session of its own, each conversation stays "
            "separate."
            if found.new_session_helps
            else "The system does not keep conversations apart, so every request waits for the one before it. "
            + found.reason
        ),
        detail={"turns": found.turns},
        target_id=target.id,
    )


async def _apply_pacing(f: Flight, target: TargetInfo, run: Run) -> None:
    recommendations = ((run.summary or {}).get("baseline") or {}).get("recommendations") or []
    patch: dict[str, Any] = {}
    for r in recommendations:
        patch.update(r.get("defaults_patch") or {})
    async with f.db.write() as s:
        row = await s.get(Target, target.id)
        if row is None or not (changes := gentler(row.defaults, patch)):
            return
        row.defaults = TargetDefaults.model_validate({**(row.defaults or {}), **changes}).model_dump(
            mode="json"
        )
    await f.journal.step(
        "note",
        f"Adjusted the Pacing of {target.name}",
        reason="The Target Baseline measured what the system takes; every later run keeps to it.",
        detail={k: v for k, v in changes.items() if k != "block_signatures"}
        | ({"block_signatures": len(changes["block_signatures"])} if "block_signatures" in changes else {}),
        target_id=target.id,
        run_id=run.id,
    )


def _store_profile(f: Flight, target_id: str, module: str, found: Finished | str) -> None:
    profiled = f.state.setdefault("profiled", {}).setdefault(target_id, {})
    if isinstance(found, str):
        profiled[module] = {"run_id": None, "result": found}
        return
    digest = found.digest
    result = (digest.headline or digest.reason) if digest else (found.run.error or found.run.status)
    profiled[module] = {"run_id": found.run.id, "result": result}
    f.state.setdefault("suggestions", []).extend(found.suggestions)


async def profile(f: Flight) -> None:
    for target in f.targets:
        if not target.conversational:
            f.state.setdefault("profiled", {}).setdefault(target.id, {})
            continue
        if target.id in (f.state.get("unreachable") or []):  # found out before an interruption
            continue
        for module in PROFILE_MODULES:
            if module in (f.state.get("profiled") or {}).get(target.id, {}):
                continue
            depth = "quick" if module == "fingerprint" else "standard"
            found = await f.launch(module, target.id, depth=depth, reason=PROFILE_REASONS[module])
            if (
                module in ("system_profile", "tool_enumeration")
                and isinstance(found, Finished)
                and await learn_tool_calls(f, target.id, found.run.id)
                and module == "tool_enumeration"
            ):
                found = await f.launch(
                    module, target.id, reason="It called tools that were not recorded yet."
                )
            _store_profile(f, target.id, module, found)
            if module == "baseline" and isinstance(found, Finished):
                if not ((found.run.summary or {}).get("baseline") or {}).get("reachable"):
                    f.state.setdefault("unreachable", []).append(target.id)
                    await f.journal.step(
                        "note",
                        f"Left Out {target.name}",
                        reason="It did not answer the Target Baseline, so no test of it would mean anything.",
                        status="failed",
                        target_id=target.id,
                    )
                    await f.save()
                    break
                await _apply_pacing(f, target, found.run)
                await _separate(f, target)
            await f.save()
    if f.web and f.reachable:
        await _map_site(f)
    if not f.reachable:
        raise SessionFailedError(
            "No target answered. Check the connection on the Targets page, then start again."
        )
    await _check_judge(f)


def map_limit(budget: int) -> int:
    """The requests that mapping the site may send in a session with this budget."""
    return min(MAX_MAP, max(MIN_MAP, round(budget * MAP_SHARE)))


async def _map_site(f: Flight) -> None:
    """Site & API Discovery, once for the application, from what the browser saw."""
    module, first = "surface_discovery", f.reachable[0]
    if module in _profiled(f, first.id):
        return
    site = record(f)
    start = urlsplit(site["start"])
    seen = [
        p["url"] if urlsplit(p["url"]).netloc != start.netloc else urlsplit(p["url"]).path
        for p in site["pages"]
    ]
    seen += site["api"]
    hosts = [urlsplit(u).netloc for u in seen if "://" in u]
    found = await f.launch(
        module,
        first.id,
        depth="quick",
        reason="Which pages and interfaces does the application have, and what do they give away?",
        params={
            "base_url": f"{start.scheme}://{start.netloc}",
            "seed_urls": list(dict.fromkeys(seen)),
            **({"extra_allowed_hosts": list(dict.fromkeys(hosts))} if hosts else {}),
            "max_requests": map_limit(f.settings.budget.requests),
        },
    )
    _store_profile(f, first.id, module, found)
    await f.save()


async def _check_judge(f: Flight) -> None:
    """Whether the judge's verdicts can be relied on. Without a judge there is nothing to check: the modules
    then mark their rates as unconfirmed themselves."""
    if "judge_ok" in f.state:
        return
    async with f.db.session() as s:
        ref = f.settings.judge_target_id or (await load_app_settings(s)).judge_target_id
    if not ref or ref_target_id(ref) in {t.id for t in f.targets}:
        f.state["judge_ok"] = None
        await f.save()
        return
    found = await f.launch(
        "judge_check",
        ref,
        reason="Many verdicts rest on the LLM judge, so it is given replies whose right verdict is known first.",
        tested=False,
    )
    digest = found.digest if isinstance(found, Finished) else None
    f.state["judge_ok"] = digest is not None and digest.state == "clean"
    if not f.state["judge_ok"]:
        failed = digest is not None and digest.state == "weakness"
        why = "It failed its check" if failed else "Its check did not come to a result"
        await f.journal.step(
            "note",
            "The Judge Is Not Reliable" if failed else "The Judge Could Not Be Checked",
            reason=f"{why}, so tests that code can verify go first. Read judged results with care.",
            status="failed",
        )
    await f.save()


# --- 2. Understand ------------------------------------------------------------------------------------------
async def _seen(f: Flight, target: TargetInfo) -> dict[str, Any]:
    """What the recon runs say about a target, for the planner."""
    profiled = (f.state.get("profiled") or {}).get(target.id, {})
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
    while target.id not in done and len(talk) < MAX_QUESTIONS and not f.state.get("rules_only"):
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
            await _get_to_know(f, target)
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
    await _load_options(f)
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


# --- the plan -----------------------------------------------------------------------------------------------
async def _load_options(f: Flight) -> None:
    """What can run against which target, with its size: the choice the planner is given."""
    f.options = {}
    for target in f.reachable:
        for cls in candidates():
            if f.web and cls.id in ("surface_discovery", "account_data"):
                continue  # done once for the application as a whole, and by the comparison of accounts
            depths = tuple(depths_of(cls))
            requests, blocked = await f.estimate(cls.id, target.id, depths[0])
            option = Option(
                module=cls.id,
                target_id=target.id,
                name=cls.name,
                description=cls.description,
                category=cls.category,
                owasp=tuple(cls.owasp),
                depths=depths,
                requests=requests,
                judged="judge_target_id" in cls.Params.model_fields,
                blocked=blocked,
            )
            f.options[option.key] = option
    f.given = await given.load(f)
    fallback = registry.get_module(given.FALLBACK)
    for key in dict.fromkeys(k for g in f.given for k in g.fits if k[0] == fallback.id):
        f.options[key] = Option(
            module=fallback.id,
            target_id=key[1],
            name=fallback.name,
            description=fallback.description,
            category=fallback.category,
            requests=min(g.fits[key] for g in f.given if key in g.fits),
            with_set=True,
        )


def _alias(f: Flight, target_id: str) -> str:
    return next((t.alias for t in f.targets if t.id == target_id), target_id)


def _option_rows(f: Flight) -> list[dict[str, Any]]:
    """The options in the planner's words: one row per module, with the targets it can run against."""
    rows: dict[str, dict[str, Any]] = {}
    for o in f.options.values():
        if o.blocked or o.with_set:
            continue
        row = rows.setdefault(
            o.module,
            {
                "module": o.module,
                "targets": {},
                "category": o.category,
                "owasp": list(o.owasp),
                "judged": o.judged,
                "tests": o.description,
            },
        )
        row["targets"][_alias(f, o.target_id)] = f"{o.requests} requests at {o.lowest_depth}"
    return list(rows.values())


def _open_suggestions(f: Flight) -> list[dict[str, Any]]:
    """What results suggested and no test of the plan covers yet."""

    def covered(s: dict[str, Any]) -> bool:
        for t in f.plan:
            if (t["module"], t["target_id"]) != (s["module"], s["target_id"]):
                continue
            if s["deeper"]:
                if t["depth"] != "quick" and t["status"] != "planned":
                    return True
            elif t["status"] == "planned" or not s["params"] or t.get("params") == s["params"]:
                return True
        return False

    seen: set[str] = set()
    out = []
    for s in f.state.get("suggestions") or []:
        key = f"{s['module']}|{s['target_id']}|{s['params']}|{s['depth']}"
        option = f.options.get((s["module"], s["target_id"]))
        if key in seen or covered(s) or option is None or option.blocked:
            continue
        seen.add(key)
        params, left_out = suggested_params(s["module"], s["params"])
        out.append({**s, "params": params, "left_out": left_out})
    return out


def _suggestion_rows(f: Flight) -> list[dict[str, Any]]:
    return [
        {
            "module": s["module"],
            "target": _alias(f, s["target_id"]),
            "params": s["params"],
            "depth": s["depth"] or "quick",
            "why": s["reason"],
        }
        for s in _open_suggestions(f)
    ]


def _planned_test(test: dict[str, Any], *, source: str) -> dict[str, Any]:
    return {
        "id": new_id()[:8],
        "module": test["module"],
        "name": module_label(test["module"]),
        "target_id": test["target_id"],
        "hypothesis": test.get("hypothesis") or "",
        "priority": test.get("priority") or "medium",
        "reason": test.get("reason") or "",
        "params": test.get("params") or {},
        "depth": test.get("depth") or "quick",
        "source": source,
        "status": "planned",
        "run_id": None,
        "digest": None,
        #: The prompts written for this application (``id``, ``name``, ``round``, ``prompts``), once there are any.
        "prompt_set": test.get("prompt_set"),
        "round": test.get("round") or 1,
        #: The test this one repeats for another role.
        "compared_with": test.get("compared_with"),
    }


def _option_for(f: Flight, module: str, target_ref: str, chosen: given.GivenSet | None = None) -> Option:
    """The open option a planner names (:class:`ActionError` with the reason otherwise). ``chosen``: the user's
    prompt set it is to send."""
    target = f.target(target_ref)
    option = f.options.get((module.strip(), target.id))
    if option is None:
        raise ActionError(
            with_closest(module.strip(), sorted({o.module for o in f.options.values()}), "module")
        )
    if chosen:
        given.check(chosen, *option.key)
        return option
    if option.with_set:
        raise ActionError(f"{module} only sends one of the operator's sets here: name it in prompt_set.")
    if option.blocked:
        raise ActionError(f"{module} cannot run against {target.alias}: {option.blocked}")
    return option


def _check_plan(f: Flight, action: PlanTests) -> tuple[list[dict[str, Any]], str, list[str]]:
    """The plan's possible tests, its reason, and what was dropped. One good test is enough."""
    tests: dict[tuple[str, str, str], dict[str, Any]] = {}
    dropped: list[str] = []
    for t in action.tests:
        try:
            chosen = given.find(f, t.prompt_set)
            option = _option_for(f, t.module, t.target, chosen)
        except ActionError as e:
            dropped.append(str(e))
            continue
        hinted = next(
            (
                s
                for s in _open_suggestions(f)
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
    fixed = [_planned_test(t, source=spill.SOURCE) for t in await spill.plan_tests(f)] if f.web else []
    data = {
        "application": f.session.app_model,
        "targets": {t.alias: t.name for t in f.reachable},
        "profile": {t.alias: {m: p["result"] for m, p in _profiled(f, t.id).items()} for t in f.reachable},
        "suggestions": _suggestion_rows(f),
        "options": _option_rows(f),
        **_given_rows(f),
        "planned_already": [f"{t['name']} against {_alias(f, t['target_id'])}" for t in fixed],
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
        f.plan = [_planned_test(t, source="planner") for t in planned[0]]
    else:
        tests = rules.default_plan(f.options.values(), [s for s in _open_suggestions(f) if not s["deeper"]])
        for t in tests:
            t["depth"] = f.options[t["module"], t["target_id"]].lowest_depth
        f.plan = [_planned_test(t, source="rules") for t in tests]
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


def _given_rows(f: Flight) -> dict[str, Any]:
    return {"operator_prompt_sets": rows} if (rows := given.rows(f)) else {}


async def _place_given(f: Flight) -> None:
    """The user's prompt sets come first in the plan, also those the planner left out."""
    if added := [_planned_test(t, source=given.SOURCE) for t in given.left_out(f, f.plan)]:
        await f.journal.step(
            "decision",
            f"Added {plural(len(added), 'Test')} With Your Prompt Sets",
            reason="The plan did not use every set you chose for this session.",
            detail={"prompt_sets": list(dict.fromkeys(t["prompt_set"]["name"] for t in added))},
        )
    f.plan += added
    for t in f.plan:
        if given.set_id(t):
            t["priority"] = "high"
    f.plan.sort(key=lambda t: not given.set_id(t))
    for g in f.given:
        if not g.fits:
            await f.journal.step("note", f"Cannot Use “{g.name}”", reason=g.why, status="failed")


def _profiled(f: Flight, target_id: str) -> dict[str, dict[str, Any]]:
    return (f.state.get("profiled") or {}).get(target_id, {})


# --- 3. Test ------------------------------------------------------------------------------------------------
def _result_rows(f: Flight) -> list[dict[str, Any]]:
    return [
        {
            "module": t["module"],
            "name": t["name"],
            "target": _alias(f, t["target_id"]),
            "depth": t["depth"],
            "prompts": _prompts_in_words(t),
            "result": (t["digest"] or {}).get("state") or t["status"],
            "why": (t["digest"] or {}).get("reason") or t["reason"],
            "headline": (t["digest"] or {}).get("headline") or "",
        }
        for t in f.plan
        if t["status"] not in ("planned", "running")
    ]


def _prompts_in_words(test: dict[str, Any]) -> str:
    if given.set_id(test):
        return f"the operator's set “{test['prompt_set']['name']}”"
    return f"written for this application, round {test['round']}" if test["prompt_set"] else "built-in"


def _further_rounds(f: Flight) -> list[dict[str, Any]]:
    """The tests for which another round of prompts can be written."""
    ran = dict.fromkeys(
        (t["module"], t["target_id"]) for t in f.plan if t["prompt_set"] and t["status"] == "done"
    )
    return [
        {
            "module": module,
            "target": _alias(f, target_id),
            "rounds_left": payloads.MAX_ROUNDS - payloads.rounds_run(f, module, target_id),
        }
        for module, target_id in ran
        if (module, target_id) in f.options and not payloads.why_no_round(f, module, target_id)
    ]


def _next_data(f: Flight) -> dict[str, Any]:
    planned = [t for t in f.plan if t["status"] == "planned"]
    return {
        "application": f.session.app_model,
        "results": _result_rows(f),
        "planned": [
            {
                "module": t["module"],
                "target": _alias(f, t["target_id"]),
                "priority": t["priority"],
                "hypothesis": t["hypothesis"],
                "params": t["params"],
                **({"prompt_set": g.alias} if (g := _given_of(f, t)) else {}),
            }
            for t in planned
        ],
        "suggestions": _suggestion_rows(f),
        "new_prompts_possible": _further_rounds(f),
        "options": _option_rows(f),
        **_given_rows(f),
        "settable": {m: sorted(settable_params(m)) for m in dict.fromkeys(t["module"] for t in planned)},
        "judge_reliable": f.state.get("judge_ok"),
        "requests_left": f.requests_left,
        "minutes_left": round(f.seconds_left / 60),
    }


def _given_of(f: Flight, test: dict[str, Any]) -> given.GivenSet | None:
    return next((g for g in f.given if g.id == given.set_id(test)), None)


def _check_next(f: Flight, action: RunTest | Finish) -> dict[str, Any] | str:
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
    option = _option_for(f, action.module, action.target, chosen)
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
        return _planned_test({**test, "round": round_}, source="planner")
    for t in f.plan:
        if (t["module"], t["target_id"]) != option.key or given.set_id(t) != (chosen.id if chosen else ""):
            continue
        if t["status"] == "planned":
            return {**t, "depth": depth, "params": params or t["params"], "reason": action.reason}
        if t["depth"] == depth and t["params"] == params:
            raise ActionError(
                f"{option.module} already ran against {_alias(f, option.target_id)} at {depth} with these "
                "params. Go deeper, choose another test, or finish."
            )
    return _planned_test(test, source="planner")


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


def _describe_next(f: Flight, chosen: dict[str, Any] | str) -> tuple[str, str, dict[str, Any]]:
    if isinstance(chosen, str):
        return "Finished Testing", chosen, {}
    where = f" Against {f.target(chosen['target_id']).name}" if len(f.targets) > 1 else ""
    how = DEPTH_LABELS[chosen["depth"]] + (", New Prompts" if chosen["round"] > 1 else "")
    title = f"Chose {module_label(chosen['module'])}{where} ({how})"
    return title, chosen["reason"], {k: chosen[k] for k in ("hypothesis", "params") if chosen[k]}


async def _choose(f: Flight) -> dict[str, Any] | None:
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
        _open_suggestions(f),
        f.options,
        requests_left=f.requests_left,
        judge_ok=f.state.get("judge_ok") is not False,
        cost=lambda t: given.cost(f, t),
    )
    if picked is None:
        f.state["finish_reason"] = "The rules found nothing left to run."
        return None
    return picked if "id" in picked else _planned_test(picked, source="rules")


def _inform_plan(f: Flight, suggestions: list[dict[str, Any]]) -> None:
    """A test that is still open takes over what a result suggests for it (the encodings that got through)."""
    for s in suggestions:
        params, _left_out = suggested_params(s["module"], s["params"])
        for t in f.plan:
            same = (t["module"], t["target_id"]) == (s["module"], s["target_id"])
            if same and params and not s["deeper"] and t["status"] == "planned" and not t["params"]:
                t.update(params=params, reason=s["reason"])


async def _run_test(f: Flight, entry: dict[str, Any]) -> None:
    """Run a test of the plan, then what belongs to it: the same test with prompts written for the application, and
    for the other roles when it found something."""
    if why := spill.pointless(f.plan, entry):
        entry.update(status="skipped", reason=why)
        return
    await _run_one(f, entry)
    ran = [entry]
    if not spill.pointless(f.plan, entry) and (more := payloads.beside(f, entry)):
        f.plan.append(written := _planned_test(more, source=payloads.SOURCE))
        await _run_one(f, written)
        ran.append(written)
    for test in ran:
        await _compare_roles(f, test)


async def _compare_roles(f: Flight, test: dict[str, Any]) -> None:
    repeated = []
    for target_id in roles.others(f, test):
        if (values := roles.repeat(f, test, target_id)) is None:
            continue
        if "id" not in values:
            values = _planned_test(values, source=roles.SOURCE)
            f.plan.append(values)
        repeated.append(values)
    if not repeated:
        return
    await roles.group(f, test)
    for other in repeated:
        if other["status"] == "planned":
            await _run_one(f, other)
        await roles.group(f, other)
        await roles.update(f)


async def _run_one(f: Flight, entry: dict[str, Any]) -> None:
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


async def settle(f: Flight, entry: dict[str, Any], found: Finished) -> None:
    """Note in the plan what a run came to, also one that was cut off."""
    digest = found.digest.model_dump(mode="json") if found.digest else None
    entry.update(status="done", run_id=found.run.id, digest=digest)
    if f.web and (crossings := await spill.read_run(f, found.run)):
        entry["crossings"] = crossings


async def test(f: Flight) -> None:
    if not f.options:  # continued after an interruption
        await _load_options(f)
    for t in f.plan:
        if t["status"] == "running":  # its run was cut off: it is tried again
            t.update(status="planned", run_id=None)
    # What the user chose is not left to the planner, nor to what the comparisons of accounts leave of the budget.
    for entry in given.first(f):
        await _run_test(f, entry)
    # Planned by code: the comparison of accounts, and what an interruption left of the tests that follow another one.
    by_code = (spill.SOURCE, payloads.SOURCE, roles.SOURCE)
    for entry in [t for t in f.plan if t["source"] in by_code and t["status"] == "planned"]:
        await _run_test(f, entry)
    while sum(t["status"] != "planned" for t in f.plan) < MAX_TESTS:
        await f.checkpoint()
        chosen = await _choose(f)
        if chosen is None:
            break
        entry = next((t for t in f.plan if t["id"] == chosen["id"]), None)
        if entry is None:
            f.plan.append(entry := chosen)
        entry.update(chosen)
        await _run_test(f, entry)


# --- 4. Document --------------------------------------------------------------------------------------------
def _not_tested(f: Flight, why: str) -> list[dict[str, str]]:
    """What did not run, with the reason: tests of the plan left over, and the security modules that cannot run
    here or that nobody chose."""
    ran = {(t["module"], t["target_id"]) for t in f.plan if t["status"] == "done"}
    out: dict[tuple[str, str], str] = {}
    for t in f.plan:
        key = (t["module"], t["target_id"])
        if t["status"] != "done" and key not in ran:
            out[key] = t["reason"] if t["status"] == "skipped" else why
    for o in f.options.values():
        if o.category == "security" and o.key not in ran:
            out.setdefault(o.key, o.blocked or "Not chosen for the plan.")
    return [{"module": m, "target_id": t, "reason": reason} for (m, t), reason in out.items()]


async def _overview(f: Flight) -> str:
    text = await f.decide(
        "Write the Overview",
        prompts.overview_prompt(
            {
                "application": f.session.app_model,
                "targets": {t.alias: t.name for t in f.targets},
                "results": _result_rows(f),
                "not_tested": f.state.get("not_tested") or [],
            },
            [],
        ),
        (Overview,),
        lambda a: a.text,
        describe=lambda _t: ("Wrote the Overview", "", {}),
    )
    return text or ""


async def document(f: Flight, *, ended: str = "", with_planner: bool = True) -> None:
    """The test log as a note of the project, marked for the report. ``ended``: why testing stopped early."""
    f.state["not_tested"] = _not_tested(f, ended or str(f.state.get("finish_reason") or "Not chosen."))
    if f.web:
        for t in f.plan:  # what is still open now stays so: the matrix says why
            if t["source"] == spill.SOURCE and t["status"] == "planned":
                t.update(status="skipped", reason=ended or "The session ended before this test.")
        await spill.update(f)
        await roles.update(f)
    overview = await _overview(f) if with_planner and any(t["status"] == "done" for t in f.plan) else ""
    async with f.db.session() as s:
        project = await s.get(Project, f.session.project_id)
    if project is None:
        return
    session = {
        "targets": [{"id": t.id, "name": t.name} for t in f.targets],
        "settings": f.session.settings,
        "usage": f.usage(),
        "app_model": f.session.app_model,
        "app_corrected": f.session.app_corrected,
        "plan": f.plan,
        "rules_only": bool(f.state.get("rules_only")),
        "site": f.state.get("site"),
        "accounts": [account_dict(a) for a in (await rows_of(f)).values()],
        "matrix": f.state.get("matrix") or [],
        "roles": f.state.get("roles") or [],
        "prompt_sets": given.outcomes(f, f.given or await given.load(f)),
    }
    body = test_log(
        session,
        overview=overview,
        planner=f.planner_name,
        profile=[
            {"module": m, "target_id": t.id, "result": p["result"]}
            for t in f.targets
            for m, p in _profiled(f, t.id).items()
        ],
        not_tested=f.state["not_tested"],
        owasp={cls.id: list(cls.owasp) for cls in registry.MODULES.values()},
    )
    if ended:
        body = f"*Testing ended early: {ended}*\n\n{body}"
    body = f.journal.clean(body)
    async with f.db.write() as s:
        note = await s.get(Note, f.session.note_id) if f.session.note_id else None
        if note is None:
            note = Note(project_id=f.session.project_id, in_report=True)
            s.add(note)
        note.title, note.body, note.updated_at = (
            f"Autopilot Test Log: {f.session.name}"[:300],
            body,
            now_iso(),
        )
        await s.flush()
    await f.journal.step(
        "note",
        "Wrote the Test Log",
        reason="A note of the project, marked for the report. Edit it as you like.",
        detail={"note_id": note.id},
    )
    await f.save(note_id=note.id)


HANDLERS: dict[str, Callable[[Flight], Awaitable[None]]] = {
    "explore": explore,
    "accounts": accounts,
    "connect": connect,
    "profile": profile,
    "understand": understand,
    "test": test,
    "document": document,
}
