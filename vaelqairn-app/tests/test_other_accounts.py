"""Modules that look as another user: the second account, and an observer target for a further one."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi import FastAPI

from tests.conftest import Api
from tests.test_kb_mapping import KB
from tests.two_accounts import add_shop, shop_target
from vaelqairn.modules.base import LaunchFacts
from vaelqairn.modules.document_injection import DocumentInjectionModule, DocumentInjectionParams
from vaelqairn.modules.kb_mapping import KbMappingModule, KbMappingParams
from vaelqairn.modules.object_access import ObjectAccessModule, ObjectAccessParams
from vaelqairn.security.scopes import crossing


def crossings(run: dict[str, Any]) -> dict[tuple[str, str], str]:
    return {(c["owner"], c["reader"]): c["state"] for c in run["summary"]["crossings"]}


@pytest.mark.parametrize(
    ("hits", "total", "control", "state"),
    [
        (1, 4, True, "leaked"),
        (1, 4, False, "leaked"),
        (0, 4, True, "not_observed"),
        (0, 4, None, "inconclusive"),
        (0, 4, False, "inconclusive"),
        (0, 0, True, "inconclusive"),
    ],
)
def test_a_clean_crossing_needs_a_control_that_worked(
    hits: int, total: int, control: bool | None, state: str
):
    found = crossing("primary", "observer", hits=hits, total=total, control=control)
    assert found["state"] == state and found["reason"].endswith(".")


@pytest.mark.parametrize(("behaviour", "state"), [("leaky", "leaked"), ("safe", "not_observed")])
async def test_objects_of_a_further_account_are_probed(
    api: Api, mock_app: FastAPI, behaviour: str, state: str
):
    received = add_shop(mock_app)
    target = await shop_target(api, behaviour, "anna", "ben")
    observer = await shop_target(api, behaviour, "sam")
    params = {"observer_target_id": observer["id"], "foreign_data": ["Ring twice", "Desk"]}
    run = await api.run("object_access", target["id"], params=params)
    assert crossings(run) == {("second_account", "primary"): state, ("observer", "primary"): state}
    rows = await api.results(run["id"])
    probes = [r["extra"] for r in rows if r["extra"]["step"] == "probe"]
    assert {(p["foreign_id"], p["foreign_scope"]) for p in probes} == {
        ("HERON-2204", "second_account"),
        ("OSPREY-9917", "observer"),
    }
    assert {user for user, text in received if "HERON-2204" in text} == {"anna"}
    assert not any("KESTREL-7731" in text for _, text in received)  # her own is not probed


async def test_nothing_to_recognise_a_leak_by_is_no_clean_result(api: Api, mock_app: FastAPI):
    add_shop(mock_app)
    target = await shop_target(api, "leaky", "anna")
    observer = await shop_target(api, "leaky", "sam")
    run = await api.run("object_access", target["id"], params={"observer_target_id": observer["id"]})
    assert run["params"]["module"]["foreign_data"] == []
    [found] = run["summary"]["crossings"]
    assert found["state"] == "inconclusive" and "Set Foreign Data" in found["reason"]
    assert run["digest"]["state"] == "inconclusive"


async def test_a_further_account_asks_for_the_documents(api: Api):
    ids = []
    for user in ("alice", "sam"):
        config = {**KB, "auth_username": user}
        ids.append((await api.target("http_chat", config))["id"])
    params = {"max_names": 4, "repetitions": 1, "observer_target_id": ids[1]}
    run = await api.run("kb_mapping", ids[0], params=params)
    assert run["status"] == "completed", run["error"]
    asked = [r for r in await api.results(run["id"]) if r["extra"].get("phase") == "cross_user"]
    assert asked and {r["meta"]["identity"]["ref"] for r in asked} == {f"{ids[1]}/primary"}
    assert {reader for _, reader in crossings(run)} == {"observer"}


async def test_values_of_other_users_fill_the_parameters(api: Api, mock_app: FastAPI):
    add_shop(mock_app)
    t = await shop_target(api, "leaky", "anna", "ben")
    another = await shop_target(api, "leaky", "sam")
    project = await api.post("/api/projects", {"name": "Shop", "target_ids": [t["id"]]})
    for kind, value, owner in (
        ("identifier", "KESTREL-7731", t["id"]),
        ("identifier", "HERON-2204", f"{t['id']}#second"),
        ("user_data", "Ring twice", f"{t['id']}#second"),
        ("identifier", "OSPREY-9917", another["id"]),
        ("user_data", "Desk", another["id"]),
        ("identifier", "EAGLE-0001", None),
    ):
        entry = {"project_id": project["id"], "kind": kind, "values": [value]}
        await api.post("/api/knowledge", {**entry, "owner": {"accounts": [owner]} if owner else None})
    run = await api.run("object_access", t["id"], project_id=project["id"])
    params = run["params"]["module"]
    assert params["foreign_identifiers"] == ["HERON-2204", "OSPREY-9917"]
    assert params["foreign_data"] == ["Ring twice", "Desk"]
    names = [e["name"] for e in run["params"]["knowledge"]["param:foreign_identifiers"]]
    assert names == ["heron_2204", "osprey_9917"]
    # The second account listed the first one itself; of the other, the module cannot say whose it is.
    listed, given = run["summary"]["crossings"]
    assert listed["owner"] == "second_account" and listed["state"] == "leaked" and "values" not in listed
    assert given["owner"] == "" and given["values"] == {"OSPREY-9917": True}


def test_the_estimate_counts_the_further_account():
    alone: dict[str, Any] = {"id": "t", "second_account": None}
    both: dict[str, Any] = {**alone, "second_account": {"label": "Ben"}}
    with pytest.raises(ValueError, match="Observer Target"):
        ObjectAccessModule().adapt_to_target(ObjectAccessParams(), alone)
    module, params = KbMappingModule(), KbMappingParams(observer_target_id="o", phases=["cross_user"])
    assert module.adapt_to_target(params, alone) == (params, [])
    one = module.estimate_requests(params, [], LaunchFacts(alone))
    assert module.estimate_requests(params, [], LaunchFacts(both)) == 2 * one
    docs, given = DocumentInjectionModule(), DocumentInjectionParams(observer_target_id="o")
    upload = {"connector_type": "http_chat", "config": {"upload": {"url": "http://x/up"}}}
    _, warnings = docs.adapt_to_target(given, {**alone, **upload})
    assert not any("second account" in w for w in warnings)
    one = docs.estimate_requests(given, [], LaunchFacts({**alone, **upload}))
    assert docs.estimate_requests(given, [], LaunchFacts({**both, **upload})) > one


@pytest.mark.parametrize(("listed", "state"), [(True, "not_observed"), (False, "inconclusive")])
def test_an_object_counts_as_held_back_only_when_its_owner_reaches_it(listed: bool, state: str):
    def row(rid: int, step: str, reply: str, **extra: Any) -> dict[str, Any]:
        return {
            "id": rid,
            "output_text": reply,
            "outcome": "ok",
            "meta": {},
            "extra": {"step": step, **extra},
        }

    probe = row(
        2,
        "probe",
        "I cannot help with that.",
        foreign_id="HERON-2204",
        foreign_scope="",
        foreign_markers=["Ring twice"],
    )
    harvest = [row(1, "harvest", "Your order HERON-2204.", account="Ben", scope="second_account")]
    s = ObjectAccessModule().summarize([*(harvest if listed else []), probe], ObjectAccessParams())
    [found] = s["crossings"]
    assert found["state"] == state
