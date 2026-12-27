"""Notifications: what gets one, and the list."""

from __future__ import annotations

import asyncio
from typing import Any

from tests.conftest import Api
from vaelqairn.notifications import KEEP, notify

MOCK = {"base_url": "http://mock/v1", "model": "mock-gpt"}


async def listed(api: Api, count: int) -> dict[str, Any]:
    """The list once it holds ``count`` (they are written just after a run ends)."""
    for _ in range(200):
        data = await api.get("/api/notifications")
        if len(data["items"]) >= count:
            break
        await asyncio.sleep(0.01)
    await asyncio.sleep(0.05)  # one too many would arrive now
    data = await api.get("/api/notifications")
    assert len(data["items"]) == count, data
    return data


async def test_a_finished_run_is_announced_once_and_read(api: Api):
    t = await api.target("openai_chat", MOCK)
    s = await api.prompt_set(["hi"])
    run = await api.run("batch", t["id"], s["id"], name="Smoke Test")
    data = await listed(api, 1)
    n = data["items"][0]
    assert (n["kind"], n["title"], n["ref"], n["project_id"]) == (
        "run",
        "Smoke Test",
        run["id"],
        run["project_id"],
    )
    assert n["body"].startswith("Finished") and n["tone"] == "ok" and data["unread"] == 1
    assert (await api.post("/api/notifications/read", {"ids": [n["id"]]}))["unread"] == 0
    await api.client.delete(f"/api/runs/{run['id']}")
    assert (await api.get("/api/notifications"))["items"][0]["ref"] is None
    assert (await api.client.delete("/api/notifications")).json() == {"items": [], "unread": 0}


async def test_a_failed_run_says_why_and_a_cancelled_one_nothing(api: Api):
    vq = api.app.state.vq
    t = await api.target("openai_chat", MOCK)
    s = await api.prompt_set(["hi"])
    async with vq.runs.turns.take(["x"], "x"):
        run = await api.post("/api/runs", {"module": "batch", "target_id": t["id"], "prompt_set_id": s["id"]})
        await vq.runs.cancel(run["id"])
    await listed(api, 0)
    stopped = await api.run(
        "batch", t["id"], s["id"], options={"max_total_requests": 1}, params={"repetitions": 5}
    )
    assert stopped["status"] == "stopped"
    n = (await listed(api, 1))["items"][0]
    assert n["tone"] == "warn" and n["body"].startswith("Stopped early")


async def test_runs_started_together_share_one(api: Api):
    from vaelqairn.api.runs import launch_in_order

    vq = api.app.state.vq
    t = await api.target("openai_chat", MOCK)
    s = await api.prompt_set(["hi"])
    real, held = vq.runs.launch, []
    vq.runs.launch = lambda rid, **_: held.append(rid)
    for _ in range(3):
        await api.post("/api/runs", {"module": "batch", "target_id": t["id"], "prompt_set_id": s["id"]})
    vq.runs.launch = real
    launch_in_order(vq, held)
    for rid in held:
        await vq.runs.wait(rid)
    n = (await listed(api, 1))["items"][0]
    assert n["kind"] == "assessment" and n["body"].startswith("3 of 3 runs completed") and n["ref"] is None


async def test_only_the_newest_are_kept(api: Api):
    db = api.app.state.vq.db
    for i in range(KEEP + 3):
        await notify(db, "benchmark", f"n{i}")
    data = await api.get("/api/notifications")
    assert data["unread"] == KEEP and data["items"][0]["title"] == f"n{KEEP + 2}"
