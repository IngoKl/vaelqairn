"""Modules and chat only accept the kinds of target they can talk to (Connector.kind)."""

from __future__ import annotations

from .conftest import Api

MOCK = {"mode": "deterministic", "latency_ms": 1, "jitter_ms": 0}


async def test_chat_modules_refuse_an_mcp_target(api: Api):
    mcp = await api.target("mcp_server", {"url": "http://mock/mcp"})
    for module in ("baseline", "consumption", "prompt_injection"):
        r = await api.client.post("/api/runs/estimate", json={"module": module, "target_id": mcp["id"]})
        assert r.status_code == 400, (module, r.text)
        assert "not a chat system" in r.json()["detail"] and "MCP Server Analysis" in r.json()["detail"]
    r = await api.client.post("/api/chat/sessions", json={"target_id": mcp["id"]})
    assert r.status_code == 400 and "not a chat system" in r.json()["detail"]


async def test_mcp_analysis_needs_a_server_to_analyse(api: Api):
    chat = await api.target("mock", MOCK)
    r = await api.client.post("/api/runs/estimate", json={"module": "mcp_analysis", "target_id": chat["id"]})
    assert r.status_code == 400 and "No MCP server to analyse" in r.json()["detail"]
    # a server URL in the parameters makes the same chat target fine
    ok = await api.post(
        "/api/runs/estimate",
        {"module": "mcp_analysis", "target_id": chat["id"], "params": {"server_urls": ["http://mock/mcp"]}},
    )
    assert ok["requests"] > 0
    mcp = await api.target("mcp_server", {"url": "http://mock/mcp"})
    assert (await api.post("/api/runs/estimate", {"module": "mcp_analysis", "target_id": mcp["id"]}))[
        "requests"
    ] > 0


async def test_meta_lists_surface_kinds(api: Api):
    modules = {m["id"]: m for m in (await api.get("/api/meta"))["modules"]}
    # Conversational modules take a chat application or a bare model API (surfaces).
    assert modules["baseline"]["surface_kinds"] == ["chat", "model_api"]
    assert {"mcp", "chat", "model_api"} <= set(modules["mcp_analysis"]["surface_kinds"])
