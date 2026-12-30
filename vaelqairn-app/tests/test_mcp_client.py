"""The MCP client's two protocol eras: the stateless 2026-07-28 revision and the ``initialize`` one."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from vaelqairn.connectors.mcp import STATELESS_VERSION, MCPClient, inspect_server


@pytest.mark.parametrize(
    "path,method,version",
    [("/mcp", "initialize", "2025-06-18"), ("/mcp/2026", "server/discover", STATELESS_VERSION)],
)
async def test_the_server_s_era_is_detected(transport, path, method, version):
    async with httpx.AsyncClient(transport=transport) as http:
        info = await inspect_server(http, f"http://mock{path}")
    assert info["ok"] and (info["handshake"], info["protocol_version"]) == (method, version)
    assert info["server"]["name"] == "practice-tools-mcp" and info["counts"]["tools"] >= 1
    assert info["session_id"] is (method == "initialize")


async def test_stateless_requests_carry_their_metadata(transport):
    async with httpx.AsyncClient(transport=transport) as http:
        client = MCPClient(http, "http://mock/mcp/2026")
        assert (await client.initialize()).ok
        listed = await client.rpc("tools/list")
        name = listed.result["tools"][0]["name"]
        called = await client.rpc("tools/call", {"name": name, "arguments": {}})
        assert called.ok and called.params == {"name": name, "arguments": {}}
        headers, body = called.request["headers"], called.request["body"]
        assert headers["Mcp-Method"] == "tools/call" and headers["Mcp-Name"] == name
        assert "Mcp-Session-Id" not in headers
        assert body["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] == STATELESS_VERSION
        await client.rpc("tools/list")  # the mock changes a tool after the first listings
        notes = await client.drain_notifications()
    assert notes.method == "subscriptions/listen"
    assert "notifications/tools/list_changed" in [n["method"] for n in notes.notifications]


async def test_annotated_arguments_are_mirrored_into_headers():
    seen: list[httpx.Request] = []
    schema = {"type": "object", "properties": {"region": {"type": "string", "x-mcp-header": "Region"}}}

    def serve(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        result: dict[str, Any] = {"supportedVersions": [STATELESS_VERSION], "capabilities": {"tools": {}}}
        if request.headers["mcp-method"] == "tools/list":
            result = {"tools": [{"name": "run", "inputSchema": schema}]}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": len(seen), "result": result})

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as http:
        client = MCPClient(http, "http://mock/mcp")
        await client.initialize()
        await client.rpc("tools/list")
        await client.rpc("tools/call", {"name": "run", "arguments": {"region": "Zürich"}})
    assert seen[-1].headers["mcp-param-region"] == "=?base64?WsO8cmljaA==?="


async def test_a_rejected_credential_is_reported_without_a_second_handshake():
    calls: list[str] = []

    def refuse(request: httpx.Request) -> httpx.Response:
        calls.append(request.headers["mcp-method"])
        return httpx.Response(401, text="no")

    async with httpx.AsyncClient(transport=httpx.MockTransport(refuse)) as http:
        res = await MCPClient(http, "http://mock/mcp").initialize()
    assert not res.ok and res.http_status == 401 and calls == ["server/discover"]


async def test_an_address_that_accepts_everything_is_not_an_mcp_server():
    """202 Accepted answers a notification. A webhook or queue that answers every request with it has not
    answered the handshake, so the connection test must not report an (empty) MCP server."""
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(202))) as http:
        info = await inspect_server(http, "http://mock/hook")
        assert info["ok"] is False and info["http_status"] == 202
        assert "202 Accepted without a JSON-RPC response" in info["error"]
        client = MCPClient(http, "http://mock/hook")
        listed = await client.rpc("tools/list")
        assert not listed.ok and listed.outcome == "app_error"
        assert (await client.rpc("notifications/initialized", notification=True)).ok


@pytest.mark.parametrize("body", [{"hello": 1}, {"error": "unknown path"}, [{"id": 1}], "ok", None])
async def test_a_json_api_that_is_no_mcp_server_is_not_reported_as_one(body: Any):
    """An API that answers any POST with JSON has not answered the handshake either."""
    content = json.dumps(body)
    serve = httpx.MockTransport(lambda request: httpx.Response(200, text=content))
    async with httpx.AsyncClient(transport=serve) as http:
        info = await inspect_server(http, "http://mock/api")
    assert info["ok"] is False and info["error"] == "Response was not JSON-RPC"


async def test_a_session_id_from_the_rejected_probe_is_not_sent_with_initialize():
    """The official 1.x SDK opens a session for any first request and names it in the error it answers
    the probe with; that session is then closed, so sending it gets "Session not found"."""

    def serve(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        sid = request.headers.get("mcp-session-id")
        if body["method"] == "server/discover":
            return httpx.Response(400, json={"error": {"code": -32600}}, headers={"mcp-session-id": "gone"})
        if body["method"] == "initialize" and sid:
            return httpx.Response(404, json={"error": {"code": -32600, "message": "Session not found"}})
        if "id" not in body:
            return httpx.Response(202)
        result = {"protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": {}}
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": body["id"], "result": result}, headers={"mcp-session-id": "s1"}
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as http:
        client = MCPClient(http, "http://mock/mcp")
        res = await client.initialize()
    assert res.ok and client.session_id == "s1"
