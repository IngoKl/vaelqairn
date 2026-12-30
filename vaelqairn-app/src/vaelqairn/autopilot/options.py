"""What the planner chooses from, in its words: the tests that can run against each target, what results suggest, and
the prompt sets of the user. The plan and every choice after it are made from these."""

from __future__ import annotations

from typing import Any

from vaelqairn import registry
from vaelqairn.autopilot import given
from vaelqairn.autopilot.actions import ActionError
from vaelqairn.autopilot.catalog import Option, candidates, suggested_params
from vaelqairn.autopilot.flight import Flight
from vaelqairn.depth import depths_of
from vaelqairn.util import with_closest


async def load_options(f: Flight) -> None:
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


def option_rows(f: Flight) -> list[dict[str, Any]]:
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
        row["targets"][f.alias(o.target_id)] = f"{o.requests} requests at {o.lowest_depth}"
    return list(rows.values())


def open_suggestions(f: Flight) -> list[dict[str, Any]]:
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


def suggestion_rows(f: Flight) -> list[dict[str, Any]]:
    """:func:`open_suggestions` in the planner's words."""
    return [
        {
            "module": s["module"],
            "target": f.alias(s["target_id"]),
            "params": s["params"],
            "depth": s["depth"] or "quick",
            "why": s["reason"],
        }
        for s in open_suggestions(f)
    ]


def option_for(f: Flight, module: str, target_ref: str, chosen: given.GivenSet | None = None) -> Option:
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


def given_rows(f: Flight) -> dict[str, Any]:
    """The user's prompt sets for a planner's prompt; empty when none were chosen."""
    return {"operator_prompt_sets": rows} if (rows := given.rows(f)) else {}
