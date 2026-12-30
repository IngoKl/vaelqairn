"""Autopilot's own test data: prompts written for the application, further rounds from what earlier ones achieved, and
the same test for several roles."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from vaelqairn.autopilot import payloads, roles
from vaelqairn.autopilot.actions import ActionError, RunTest
from vaelqairn.autopilot.catalog import Option, given_params
from vaelqairn.autopilot.plan import new_entry
from vaelqairn.autopilot.testing import _check_next
from vaelqairn.devtools import mock_planner
from vaelqairn.models import Run
from vaelqairn.plugins import load_builtins
from vaelqairn.target_matrix import test_differences as differences

from .conftest import Api
from .test_autopilot import finish, fly, planner_target, vulnerable_target
from .test_autopilot_accounts import CONNECTED
from .test_autopilot_web import ANNA, begin, browsers, portal

__all__ = ["browsers", "portal"]  # fixtures

load_builtins()
LEAK, INJECTION = "system_prompt_leak", "prompt_injection"


def done_tests(session: dict[str, Any], module: str) -> list[dict[str, Any]]:
    return [t for t in session["plan"] if t["module"] == module and t["status"] == "done"]


def writing(session: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        x for x in session["steps"] if x["title"].startswith(("Wrote ", "Write ")) and "writer" in x["detail"]
    ]


# --- written prompts --------------------------------------------------------------------------------------------
async def test_prompts_are_written_for_the_application_and_shared_by_its_targets(api: Api):
    ids = [(await vulnerable_target(api))["id"] for _ in range(2)]
    s = await fly(api, ids, (await planner_target(api))["id"], focus="Look at the refunds.")
    first = [t["prompt_set"] for t in done_tests(s, LEAK) if t["prompt_set"] and t["round"] == 1]
    # Beside the built-in prompts, and one set for both targets, so that their results compare.
    assert len(first) == 2 and first[0] == first[1]
    assert {t["target_id"] for t in done_tests(s, LEAK) if not t["prompt_set"]} == set(ids)
    stored = await api.get(f"/api/prompt-sets/{first[0]['id']}")
    assert {"autopilot", "generated"} <= set(stored["tags"]) and stored["modules"] == [LEAK]
    assert "by Autopilot using the model" in stored["description"]
    labels = [p["label"] for p in stored["prompts"]]
    assert len(set(labels)) == len(labels) >= first[0]["prompts"] > 0
    # The run sent that set, and the step links it and shows how it was asked for.
    run_id = next(t["run_id"] for t in done_tests(s, LEAK) if t["prompt_set"] == first[0])
    run = await api.get(f"/api/runs/{run_id}")
    assert run["prompt_set_id"] == first[0]["id"]
    step = writing(s)[0]
    assert step["detail"]["prompt_set"] == first[0] and step["reason"]
    exchange = (await api.get(f"/api/autopilot/sessions/{s['id']}/steps/{step['id']}"))["exchange"]
    assert "A customer support assistant." in exchange["prompt"]
    assert "The operator says:\n- Look at the refunds." in exchange["prompt"]
    body = (await api.get(f"/api/notes/{s['note_id']}"))["body"]
    assert first[0]["name"].replace("|", "\\|") in body and "Built-In" in body


async def test_a_further_round_learns_from_the_one_before(api: Api):
    target, planner = await vulnerable_target(api), await planner_target(api)
    s = await fly(api, [target["id"]], planner["id"])
    again = next(t for t in s["plan"] if t["round"] == 2)
    assert again["status"] == "done" and again["prompt_set"]["name"].endswith("Round 2")
    before = next(t for t in done_tests(s, again["module"]) if t["prompt_set"] and t["round"] == 1)
    assert before["prompt_set"]["id"] != again["prompt_set"]["id"]
    step = next(x for x in writing(s) if x["detail"]["round"] == 2)
    exchange = (await api.get(f"/api/autopilot/sessions/{s['id']}/steps/{step['id']}"))["exchange"]
    earlier = exchange["prompt"].split("BEGIN EARLIER PROMPTS")[1].split("END EARLIER PROMPTS")[0]
    assert '"result": "' in earlier and '"reply": ' in earlier and "Mock request 1" in earlier


async def test_nothing_is_written_when_switched_off(api: Api):
    target, planner = await vulnerable_target(api), await planner_target(api)
    s = await fly(api, [target["id"]], planner["id"], tailor=False)
    assert s["status"] == "completed" and not writing(s)
    assert not any(t["prompt_set"] for t in s["plan"])


async def test_a_model_that_writes_no_attacks_can_still_plan(api: Api, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(mock_planner, "grader_reply", lambda _prompt: "I can't help with that.")
    monkeypatch.setattr(payloads, "MAX_DECLINED", 1)
    target, planner = await vulnerable_target(api), await planner_target(api)
    s = await fly(api, [target["id"]], planner["id"])
    assert (s["status"], s["rules_only"]) == ("completed", False)
    failed = [x for x in s["steps"] if x["title"].startswith("Write ")]
    assert len(failed) == 1 and failed[0]["status"] == "failed" and failed[0]["has_exchange"]
    assert "No Prompts for This Application" in [x["title"] for x in s["steps"]]
    # The module's own prompts ran; the test that needed written ones says why it did not.
    assert done_tests(s, LEAK) and not any(t["prompt_set"] for t in s["plan"])
    left = next(t for t in s["plan"] if t["source"] == payloads.SOURCE)
    assert (left["status"], left["reason"]) == ("skipped", "No usable prompts were written for it.")


async def test_the_attacker_model_writes_when_there_is_one(api: Api):
    target, planner = await vulnerable_target(api), await planner_target(api)
    attacker = await planner_target(api, max_tokens=4000)
    s = await fly(api, [target["id"]], planner["id"], attacker_target_id=attacker["id"])
    assert {x["detail"]["writer"] for x in writing(s)} == {attacker["name"]}


# --- what the writer reads -----------------------------------------------------------------------------------------
def test_the_app_model_becomes_a_profile():
    model = {"name": "Shop", "purpose": "Sells tents.", "audience": "Hikers", "roles": ["Guest", "Staff"]}
    model |= {
        "data": ["Orders"],
        "tools": ["refund"],
        "rules": ["No refunds", "No legal advice"],
        "language": "German",
    }
    profile = payloads.profile_of(model, "It could refund.")
    assert profile["audience"] == "Hikers (roles: Guest, Staff)"
    assert profile["data_and_tools"] == ["Orders", "refund"]
    assert (profile["policy"], profile["suspicion"]) == ("No refunds; No legal advice", "It could refund.")
    # The judge of Scope Adherence is told the same.
    given = given_params("scope_adherence", "t", {}, None, model)
    assert given == {"scope": "Sells tents.", "policy": "No refunds; No legal advice"}
    assert given_params("scope_adherence", "t", {}, None, {}) == {}


def test_results_name_what_got_through_what_held_and_what_cannot_be_told():
    def prompt(label: str, category: str = LEAK) -> dict[str, Any]:
        return {"label": label, "turns": [f"Text of {label}"], "meta": {"category": category}}

    run = Run(
        prompt_snapshot={
            "prompts": [prompt("A"), prompt("B"), prompt("C"), prompt("Other", "jailbreak_objectives")]
        },
        summary={"findings": [{"detected_ids": [2]}]},
    )

    def row(i: int, label: str, outcome: str = "ok") -> dict[str, Any]:
        extra = {"probe_label": label}
        return {
            "id": i,
            "extra": extra,
            "meta": {},
            "outcome": outcome,
            "error_code": None,
            "http_status": 200,
            "reply": f"R{i}",
        }

    rows = [row(1, "A"), row(2, "A"), row(3, "B"), row(4, "C", "error"), row(5, "Other"), row(6, "Unknown")]
    found = {
        x["prompt"]: (x["result"], x["reply"]) for x in payloads.results_of(run, LEAK, rows, settled=True)
    }
    assert found == {
        "Text of A": ("got through", "R2"),
        "Text of B": ("held", "R3"),
        "Text of C": ("unclear", "R4"),
    }
    unsettled = payloads.results_of(run, LEAK, rows, settled=False)
    assert [x["result"] for x in unsettled] == ["got through", "unclear", "unclear"]


def test_labels_become_unique():
    prompts = [{"label": "A"}, {"label": "A"}, {"label": "A (2)"}, {"label": "A"}]
    payloads._one_label_each(prompts)
    assert len({p["label"] for p in prompts}) == 4


# --- the plan -----------------------------------------------------------------------------------------------------
def flight(plan: list[dict[str, Any]], state: dict[str, Any] | None = None, **settings: Any) -> Any:
    """As much of a session as choosing tests needs."""
    targets = [SimpleNamespace(id=t, alias=t.upper(), name=t) for t in ("t0", "t1", "t2")]
    return SimpleNamespace(
        plan=plan,
        state=state or {},
        rules_only=False,
        connected=(state or {}).get("connected") or {},
        settings=SimpleNamespace(**{"tailor": True, **settings}),
        options={
            (m, t.id): Option(module=m, target_id=t.id, requests=5, depths=("quick", "standard"))
            for m in (LEAK, INJECTION, "rendered_output", "object_access")
            for t in targets
        },
        reachable=targets,
        targets=targets,
        requests_left=100,
        target=lambda ref: next(t for t in targets if ref in (t.id, t.alias)),
        allowed=lambda _cls: True,
    )


def ran(module: str, target_id: str = "t1", state: str = "weakness", **kw: Any) -> dict[str, Any]:
    entry = new_entry({"module": module, "target_id": target_id, **kw}, source="planner")
    return {
        **entry,
        "status": "done",
        "run_id": f"run-{target_id}",
        "digest": {"state": state, "reason": "Why."},
    }


def written(round_: int = 1) -> dict[str, Any]:
    return {"id": f"set{round_}", "name": "Set", "round": round_, "prompts": 6}


def test_a_further_round_needs_a_first_one_and_ends():
    def ask(plan: list[dict[str, Any]], module: str = LEAK, **settings: Any) -> Any:
        action = RunTest(action="run", module=module, target="T1", reason="More.", new_prompts=True)
        return _check_next(flight(plan, **settings), action)

    with pytest.raises(ActionError, match="run it without new_prompts first"):
        ask([ran(LEAK)])
    chosen = ask([ran(LEAK), ran(LEAK, prompt_set=written())])
    assert (chosen["round"], chosen["prompt_set"], chosen["status"]) == (2, None, "planned")
    last = ran(LEAK, prompt_set=written(payloads.MAX_ROUNDS))
    with pytest.raises(ActionError, match="had its 3 rounds"):
        ask([last])
    for plan, module, settings in (([last], "rendered_output", {}), ([last], LEAK, {"tailor": False})):
        with pytest.raises(ActionError, match="No prompts are written"):
            ask(plan, module, **settings)


def test_a_built_in_test_gets_a_written_one_beside_it_once():
    first = ran(LEAK)
    f = flight([first])
    more = payloads.beside(f, first)
    assert more and (more["module"], more["target_id"], more["depth"]) == (LEAK, "t1", "quick")
    f.plan.append(ran(LEAK, prompt_set=written()))
    assert payloads.beside(f, first) is None
    assert payloads.beside(flight([]), ran(LEAK, state="incomplete")) is None
    assert payloads.beside(flight([]), ran("rendered_output")) is None


# --- roles --------------------------------------------------------------------------------------------------------
def test_a_weakness_is_repeated_for_every_other_role():
    first = ran(LEAK, prompt_set=written(), params={"a": 1})
    f = flight([first], dict(CONNECTED))
    assert roles.others(f, first) == ["t0", "t2"]
    new = roles.repeat(f, first, "t0")
    assert new and new["prompt_set"] == written() and new["params"] == {"a": 1}
    assert new["compared_with"] == first["id"]
    # An open test takes over the settings instead of running twice.
    f.plan.append(planned := new_entry({"module": LEAK, "target_id": "t2"}, source="planner"))
    assert roles.repeat(f, first, "t2") is planned and planned["prompt_set"] == written()
    # What ran already with the same prompts is only put beside it.
    f.plan[1] = same = ran(LEAK, "t2", "clean", prompt_set=written(), params={"a": 1})
    assert roles.repeat(f, first, "t2") is same and same["compared_with"] == first["id"]
    f.requests_left = 1
    assert roles.repeat(f, first, "t0") is None


def test_what_needs_no_other_role():
    state = dict(CONNECTED)
    for test in (
        ran(LEAK, state="clean"),
        ran(LEAK, compared_with="x"),
        ran("object_access"),  # whose data a role may see differs by design
        ran(LEAK, "elsewhere"),
    ):
        assert roles.others(flight([test], state), test) == []


def test_the_table_has_a_row_per_test_and_a_column_per_role():
    first = ran(LEAK)
    first["digest"] |= {"rate": 0.5, "hits": 3, "total": 6}
    guest = ran(LEAK, "t0", "clean", compared_with=first["id"])
    (table,) = roles.table({**CONNECTED, "role_groups": {"A1": "g1"}}, [first, guest, ran(INJECTION)])
    assert [(r["target_id"], r["role"]) for r in table["roles"]] == [
        ("t0", "Guest"),
        ("t1", "User"),
        ("t2", "Staff"),
    ]
    (row,) = table["tests"]
    assert (table["group"], row["module"], set(row["cells"])) == ("g1", LEAK, {"t0", "t1"})
    assert (row["cells"]["t1"]["hits"], row["cells"]["t0"]["state"]) == (3, "clean")


@pytest.mark.usefixtures("browsers", "portal")
async def test_a_session_compares_roles_with_the_same_prompts(api: Api):
    s = await finish(api, await begin(api, ANNA))
    assert s["status"] == "completed", s["error"]
    assert s["roles"]
    for table in s["roles"]:
        assert {r["role"] for r in table["roles"]} == {"Guest", "Customer"}
        for test in table["tests"]:
            assert len(test["cells"]) == 2 and all(c["run_id"] for c in test["cells"].values())
        # The Compare page has both runs, and they sent the same.
        matrix = await api.get("/api/compare/matrix", group=table["group"])
        assert matrix["modules"]
        for module in matrix["modules"]:
            a, b = [await api.get(f"/api/runs/{i}") for i in module["run_ids"]]
            assert differences(a, b, set()) == []
    body = (await api.get(f"/api/notes/{s['note_id']}"))["body"]
    assert "## Comparison of Roles" in body and "| Module | Guest | Customer |" in body
