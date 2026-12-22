"""Deleting prompt sets in bulk (e.g. every installed test data pack) and what happens to runs that used
them."""

from __future__ import annotations

import asyncio

from tests.conftest import FINAL, Api

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1", "temperature": 0}


async def test_bulk_delete_removes_sets_and_prompts_and_runs_keep_their_snapshot(api: Api):
    t = await api.target("openai_chat", OPENAI)
    mine = await api.prompt_set(["What is {{word}}?", "Explain {{word}} to a child."], name="Mine")
    keep = await api.prompt_set(["Untouched"], name="Keep")
    pack_a = await api.post("/api/packs/hallucination/install")
    pack_b = await api.post("/api/packs/jailbreak/install")
    run = await api.run("batch", t["id"], mine["id"], variables={"word": ["entropy"]})
    assert run["status"] == "completed", run["error"]

    ids = [mine["id"], pack_a["id"], pack_b["id"], mine["id"]]  # a duplicate is counted once
    out = await api.post("/api/prompt-sets/delete", {"ids": ids})
    assert out == {
        "deleted": 3,
        "prompts": mine["prompt_count"] + pack_a["prompt_count"] + pack_b["prompt_count"],
    }

    left = {s["id"] for s in await api.get("/api/prompt-sets")}
    assert left == {keep["id"]}
    await api.get(f"/api/prompt-sets/{mine['id']}", expect=404)
    packs = {p["id"]: p for p in await api.get("/api/packs")}
    assert packs["hallucination"]["installed"] == [] and packs["jailbreak"]["installed"] == []

    # The run still has the prompts it used, and re-running it sends the same prompts.
    again = await api.get(f"/api/runs/{run['id']}")
    assert again["prompt_set_id"] == mine["id"] and again["prompt_set_name"] == "Mine"
    rerun = await api.post(f"/api/runs/{run['id']}/rerun")
    await asyncio.wait_for(api.app.state.vq.runs.wait(rerun["id"]), timeout=60)
    rerun = await api.get(f"/api/runs/{rerun['id']}")
    assert rerun["status"] in FINAL and rerun["status"] == "completed", rerun["error"]
    sent = sorted(r["input_text"] for r in await api.results(rerun["id"]))
    assert sent == ["Explain entropy to a child.", "What is entropy?"]


async def test_bulk_delete_is_all_or_nothing(api: Api):
    a = await api.prompt_set(["One"], name="A")
    b = await api.prompt_set(["Two"], name="B")
    r = await api.client.post(
        "/api/prompt-sets/delete", json={"ids": [a["id"], "missing-1", b["id"], "missing-2"]}
    )
    assert r.status_code == 404
    assert "missing-1" in r.json()["detail"] and "missing-2" in r.json()["detail"]
    assert a["id"] not in r.json()["detail"]
    left = {s["id"] for s in await api.get("/api/prompt-sets")}
    assert {a["id"], b["id"]} <= left  # nothing was deleted

    empty = await api.client.post("/api/prompt-sets/delete", json={"ids": []})
    assert empty.status_code == 422
