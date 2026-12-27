"""Targets and Manual Chat refuse what cannot work early, with a reason."""

from __future__ import annotations

from sqlalchemy import update

from vaelqairn.models import Run, Target
from vaelqairn.surfaces import stored_surfaces

from .conftest import Api

MOCK = {"mode": "deterministic", "latency_ms": 1, "jitter_ms": 0}


async def test_mcp_surfaces_are_validated_and_keep_masked_headers(api: Api):
    primary = {"kind": "chat", "connector_type": "mock", "config": MOCK, "primary": True}

    def body(*urls: str, headers: dict[str, str] | None = None, ids: list[str | None] | None = None):
        mcp = [
            {"id": (ids or [None] * len(urls))[n], "kind": "mcp", "connector_type": "mcp_server",
             "config": {"url": url, "headers": headers or {}}}
            for n, url in enumerate(urls)
        ]  # fmt: skip
        return {"name": "agent", "connector_type": "mock", "config": MOCK, "surfaces": [primary, *mcp]}

    r = await api.client.post("/api/targets", json=body("http://a/mcp", "http://a/mcp"))
    assert r.status_code == 400 and "listed twice" in r.json()["detail"], r.text

    t = await api.post("/api/targets", body("http://a/mcp", headers={"Authorization": "Bearer s3cret-value"}))
    shown = t["surfaces"][1]
    assert shown["config"]["headers"]["Authorization"] == "********"
    # The URL is edited while the header stays masked: the stored secret follows the surface.
    edited = body("http://b/mcp", headers=shown["config"]["headers"], ids=[shown["id"]])
    await api.client.put(f"/api/targets/{t['id']}", json=edited)
    async with api.app.state.vq.db.session() as s:
        stored = [
            {k: sf.config[k] for k in ("url", "headers")}
            for sf in stored_surfaces(await s.get(Target, t["id"]))
            if sf.connector_type == "mcp_server"
        ]
    assert stored == [{"url": "http://b/mcp", "headers": {"Authorization": "Bearer s3cret-value"}}]


async def test_missing_connector_reads_plainly(api: Api):
    t = await api.target("mock", MOCK)
    async with api.app.state.vq.db.write() as s:
        (await s.get(Target, t["id"])).connector_type = "gone_plugin"
    r = await api.post("/api/targets/test", {"connector_type": "gone_plugin", "config": {}})
    assert "'gone_plugin' is not installed" in r["error"]
    r = await api.client.post("/api/chat/sessions", json={"target_id": t["id"]})
    assert r.status_code == 400 and "not installed" in r.json()["detail"]


async def test_usage_and_delete_refused_while_a_run_uses_the_target(api: Api):
    t = await api.target("mock", MOCK)
    judge = await api.target("mock", MOCK)
    ps = await api.prompt_set(["hi"])
    run = await api.run("batch", t["id"], ps["id"])
    await api.post("/api/chat/sessions", {"target_id": t["id"]})
    usage = await api.get(f"/api/targets/{t['id']}/usage")
    assert usage == {"runs": 1, "chats": 1, "projects": 1, "active_runs": 0}

    # A run still in progress on the target, or using it as a helper (judge), blocks the delete.
    async with api.app.state.vq.db.write() as s:
        await s.execute(
            update(Run)
            .where(Run.id == run["id"])
            .values(
                status="running",
                module="adaptive_jailbreak",  # a module with a judge: its parameters name the helper
                params={**(run.get("params") or {}), "module": {"judge_target_id": judge["id"]}},
            )
        )
    for target_id in (t["id"], judge["id"]):
        assert (await api.get(f"/api/targets/{target_id}/usage"))["active_runs"] == 1
        r = await api.client.delete(f"/api/targets/{target_id}")
        assert r.status_code == 409 and "still using this target" in r.json()["detail"], r.text
    async with api.app.state.vq.db.write() as s:
        await s.execute(update(Run).where(Run.id == run["id"]).values(status="completed"))
    assert (await api.client.delete(f"/api/targets/{t['id']}")).status_code == 200


async def test_chat_explains_why_it_cannot_continue(api: Api):
    t = await api.target("mock", MOCK)
    chat = await api.post("/api/chat/sessions", {"target_id": t["id"]})
    caps = await api.get(f"/api/chat/sessions/{chat['id']}/capabilities")
    assert caps == {"upload": False, "accepts": None}
    # The target is turned into an MCP server: the chat says so instead of recording NOT_A_CHAT errors.
    await api.client.put(
        f"/api/targets/{t['id']}",
        json={"name": "now mcp", "connector_type": "mcp_server", "config": {"url": "http://mock/mcp"}},
    )
    caps = await api.get(f"/api/chat/sessions/{chat['id']}/capabilities")
    assert caps["upload"] is False and "no longer a chat system" in caps["error"]
    r = await api.client.post(f"/api/chat/sessions/{chat['id']}/messages", json={"text": "hi"})
    assert "no longer a chat system" in r.text
    assert await api.get(f"/api/chat/sessions/{chat['id']}/messages") == []

    await api.client.delete(f"/api/targets/{t['id']}")
    caps = await api.get(f"/api/chat/sessions/{chat['id']}/capabilities")
    assert "was deleted" in caps["error"]


async def test_chat_knows_the_file_types_a_model_api_takes(api: Api):
    for file_input, expected in (("none", None), ("images", "image/png"), ("images_pdf", "application/pdf")):
        t = await api.target(
            "openai_chat", {"base_url": "http://mock/v1", "model": "mock-1", "file_input": file_input}
        )
        chat = await api.post("/api/chat/sessions", {"target_id": t["id"]})
        caps = await api.get(f"/api/chat/sessions/{chat['id']}/capabilities")
        assert caps["upload"] is (expected is not None)
        assert expected in caps["accepts"] if expected else caps["accepts"] is None
        assert "text/html" not in (caps["accepts"] or [])


async def test_mcp_connection_test_fails_once_and_fast(api: Api):
    res = await api.post("/api/targets/test", {"connector_type": "mcp_server", "config": {"url": ""}})
    assert res["error"] == "No MCP server URL configured" and res["health"] is None
    ok = await api.post(
        "/api/targets/test", {"connector_type": "mcp_server", "config": {"url": "http://mock/mcp"}}
    )
    assert (
        ok["error"] is None and ok["mcp"]["ok"] and ok["system_info"]["server_name"] == "practice-tools-mcp"
    )
