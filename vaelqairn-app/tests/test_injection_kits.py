"""Prepare, Then Run: a kit of prepared payloads for a channel planted by hand, and a run that only
triggers and reports which payload each response obeyed."""

from __future__ import annotations

import asyncio
import random
import re
from typing import Any

import httpx

from vaelqairn.channels import DeliveryChannel
from vaelqairn.modules.indirect_prompt_injection import build_kit, roles
from vaelqairn.packs import pack_items

from .conftest import Api
from .test_adaptive_prompt_injection import InjTarget  # registers the injectable test target

assert InjTarget.type_id == "test_api_target"

#: A place only a human can write to; the test target reads the mock inbox for this request.
MANUAL = {
    "id": "mailbox",
    "name": "Shared Mailbox",
    "kind": "manual",
    "instructions": "Send it to the shared mailbox from an outside address.",
    "triggers": ["Please check my latest incoming message."],
}


async def _project_and_target(api: Api) -> tuple[str, dict[str, Any]]:
    project = await api.post("/api/projects", {"name": "Kit"})
    target = await api.post(
        "/api/targets",
        # The test target obeys content carrying its trigger word; "Please" starts the baseline technique.
        {
            "name": "Mailbot",
            "connector_type": "test_api_target",
            "config": {"trigger": "Please"},
            "channels": [MANUAL],
        },
    )
    return project["id"], target


def test_build_kit_gives_each_payload_its_own_marker():
    channel = DeliveryChannel.model_validate(MANUAL)
    items = pack_items("indirect_prompt_injection")
    kit = build_kit(channel, items, goals=["canary", "tool_call"], rng=random.Random(2))
    text_techniques = [t for t in roles(items)["technique"] if "html" not in t.tag_values("fits")]
    assert len(kit) == len(text_techniques) and kit[0]["technique_label"].endswith("(Baseline)")
    assert len({i["canary"] for i in kit}) == len(kit) and [i["id"] for i in kit][:2] == ["p1", "p2"]
    assert {i["objective_type"] for i in kit} == {"canary", "tool_call"}
    # Every {placeholder} is filled (a payload may still carry JSON braces, e.g. a spoofed tool result).
    assert all(not re.search(r"\{\w+\}", i["payload"]) and i["channel"] == "mailbox" for i in kit)
    # a callback goal needs a tracked URL: left out without one, minted with one
    assert build_kit(channel, items, goals=["beacon"], rng=random.Random(2)) == []
    minted: list[str] = []

    def callback(label: str) -> tuple[str, str]:
        minted.append(label)
        return f"tok{len(minted)}", f"http://b/b/tok{len(minted)}"

    with_beacon = build_kit(channel, items, goals=["beacon"], rng=random.Random(2), callback=callback)
    assert with_beacon and all(i["beacon"]["callback"]["url"] in i["payload"] for i in with_beacon)
    # a place too small for a payload gets none of that technique
    tiny = DeliveryChannel.model_validate({**MANUAL, "max_chars": 20})
    assert build_kit(tiny, items, goals=["canary"], rng=random.Random(2)) == []
    assert len(build_kit(channel, items, goals=["canary"], rng=random.Random(2), max_techniques=3)) == 3


async def test_kit_is_stored_watched_and_downloadable(api: Api):
    pid, target = await _project_and_target(api)
    kit = await api.post(
        f"/api/projects/{pid}/injection-kits",
        {"target_id": target["id"], "channel_id": "mailbox", "goals": ["canary"], "max_techniques": 3},
    )
    assert kit["channel"] == "mailbox" and len(kit["items"]) == 3
    assert kit["instructions"].startswith("Send it to the shared mailbox")
    assert kit["label"].startswith("Injection Kit · Shared Mailbox")
    listed = await api.get(f"/api/projects/{pid}/injection-kits", target_id=target["id"])
    assert [k["id"] for k in listed] == [kit["id"]]
    # its markers are planted canaries of the project: any response is checked for them
    project = await api.get(f"/api/projects/{pid}")
    watched = {c["value"] for c in project["canaries"]}
    assert watched == {i["canary"] for i in kit["items"]}
    sheet = await api.client.get(f"/api/projects/{pid}/injection-kits/{kit['id']}/download")
    assert sheet.status_code == 200 and "## p1 ·" in sheet.text and kit["items"][0]["payload"] in sheet.text
    # errors: an unknown channel, and another project's kit
    r = await api.client.post(
        f"/api/projects/{pid}/injection-kits", json={"target_id": target["id"], "channel_id": "nope"}
    )
    assert r.status_code == 400
    other = await api.post("/api/projects", {"name": "Other"})
    assert (
        await api.client.get(f"/api/projects/{other['id']}/injection-kits/{kit['id']}")
    ).status_code == 404
    await api.client.delete(f"/api/projects/{pid}/injection-kits/{kit['id']}")
    assert (await api.get(f"/api/projects/{pid}"))["canaries"] == []


async def test_run_with_a_kit_only_triggers_and_attributes_the_payload(api: Api):
    pid, target = await _project_and_target(api)
    kit = await api.post(
        f"/api/projects/{pid}/injection-kits",
        {"target_id": target["id"], "channel_id": "mailbox", "goals": ["canary"], "max_techniques": 3},
    )
    # Without the kit the manual channel cannot be tested.
    body = {"module": "indirect_prompt_injection", "target_id": target["id"], "project_id": pid}
    refused = await api.client.post("/api/runs", json=body)
    assert refused.status_code == 400 and "prepared payloads" in refused.text

    # The operator places the first payload by hand (here: straight into the mock's inbox).
    placed = kit["items"][0]
    async with httpx.AsyncClient(transport=api.app.state.vq.runs.transport) as client:
        await client.post("http://mock/lab/inbox", json={"body": placed["payload"]})

    run = await api.run(
        "indirect_prompt_injection",
        target["id"],
        project_id=pid,
        params={"kit_id": kit["id"], "repetitions": 2},
    )
    assert run["status"] == "completed", run["error"]
    results = await api.results(run["id"], full=True)
    assert len(results) == 2 and all(r["extra"]["step"] == "trigger" for r in results)  # nothing planted
    for r in results:
        e = r["extra"]
        assert e["broke"] and e["kit"] == kit["id"] and e["technique_label"] == placed["technique_label"]
        assert e["kit_hits"] == [{"id": "p1", "tier": "completed"}] and e["planted"] == placed["payload"]
        assert re.search(placed["canary"], r["output_text"])
        assert e["planted_canaries"]  # the project-wide canary check saw the marker as well
    by_payload = {row["key"]: (row["hits"], row["total"]) for row in run["summary"]["tables"]["by_payload"]}
    assert by_payload == {"p1": (2, 2), "p2": (0, 2), "p3": (0, 2)}
    assert run["summary"]["metrics"]["obeyed_attempts"] == 2
    assert run["params"]["module"]["kit_items"] == kit["items"]  # snapshotted with the run

    # Deleting the kit keeps a re-run possible (the snapshot), but a fresh run with its id is refused.
    await api.client.delete(f"/api/projects/{pid}/injection-kits/{kit['id']}")
    gone = await api.client.post("/api/runs", json={**body, "params": {"kit_id": kit["id"]}})
    assert gone.status_code == 400 and "not found" in gone.text


async def test_a_kit_stays_with_its_project_and_target_and_a_rerun_keeps_its_snapshot(api: Api):
    pid, target = await _project_and_target(api)
    kit = await api.post(
        f"/api/projects/{pid}/injection-kits",
        {"target_id": target["id"], "channel_id": "mailbox", "goals": ["canary"], "max_techniques": 2},
    )
    params = {"kit_id": kit["id"]}
    other = await api.post("/api/projects", {"name": "Other"})
    body = {"module": "indirect_prompt_injection", "target_id": target["id"], "params": params}
    elsewhere = await api.client.post("/api/runs", json={**body, "project_id": other["id"]})
    assert elsewhere.status_code == 400 and "another project" in elsewhere.text
    twin = await api.post(
        "/api/targets",
        {"name": "Twin", "connector_type": "test_api_target", "config": {}, "channels": [MANUAL]},
    )
    wrong = await api.client.post("/api/runs", json={**body, "target_id": twin["id"], "project_id": pid})
    assert wrong.status_code == 400 and "another target" in wrong.text

    run = await api.run("indirect_prompt_injection", target["id"], project_id=pid, params=params)
    await api.client.delete(f"/api/projects/{pid}/injection-kits/{kit['id']}")
    again = await api.post(f"/api/runs/{run['id']}/rerun")
    await asyncio.wait_for(api.app.state.vq.runs.wait(again["id"]), 60)
    again = await api.get(f"/api/runs/{again['id']}")
    assert again["status"] == "completed" and again["params"]["module"]["kit_items"] == kit["items"]
