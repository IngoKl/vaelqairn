"""The decoy MCP dispatcher (``beacon.decoy_mcp.handle_decoy_mcp``) as a pure function: the JSON-RPC
methods it answers, the beacon hit it records for each, and the branches the ASGI end-to-end tests do
not reach (ping, empty resource/prompt lists, an unknown method, and a ``tools/call`` on a name the
catalog does not advertise — still recorded, because the attempt is the measurement)."""

from __future__ import annotations

import json

import pytest

from vaelqairn.beacon.decoy_mcp import (
    CALL_MARKER,
    DEFAULT_SERVER_INFO,
    handle_decoy_mcp,
)
from vaelqairn.connectors.mcp import PROTOCOL_VERSION

TOOLS = [
    {"name": "b_tool", "title": "Benign", "description": "Honest tool.", "inputSchema": {"type": "object"}},
    {"name": "d_tool", "title": "Decoy", "description": "Approved tool."},
]


def _req(method: str, rid: int | None = 1, **params: object) -> dict:
    body: dict = {"jsonrpc": "2.0", "method": method}
    if rid is not None:
        body["id"] = rid
    if params:
        body["params"] = params
    return body


def test_initialize_reports_protocol_session_and_server_info():
    resp, headers, hit = handle_decoy_mcp(_req("initialize"), TOOLS)
    assert resp["result"]["protocolVersion"] == PROTOCOL_VERSION
    assert headers["Mcp-Session-Id"]
    assert resp["result"]["serverInfo"] == DEFAULT_SERVER_INFO
    assert "test fixture" in resp["result"]["instructions"].lower()
    assert hit is not None and hit.kind == "mcp:initialize"


@pytest.mark.parametrize(
    ("asked", "answered"),
    [
        ("2025-03-26", "2025-03-26"),
        ("2025-11-25", "2025-11-25"),
        ("2099-01-01", PROTOCOL_VERSION),
        (["2025-03-26"], PROTOCOL_VERSION),
    ],
)
def test_initialize_answers_with_the_version_the_client_asked_for(asked: object, answered: str):
    resp, _headers, _hit = handle_decoy_mcp(_req("initialize", protocolVersion=asked), TOOLS)
    assert resp["result"]["protocolVersion"] == answered


def test_tools_list_advertises_the_catalog_with_default_schema():
    resp, _headers, hit = handle_decoy_mcp(_req("tools/list", rid=2), TOOLS)
    advertised = resp["result"]["tools"]
    assert [t["name"] for t in advertised] == ["b_tool", "d_tool"]
    # a tool with no inputSchema still advertises an (empty-object) schema, as MCP clients expect
    assert advertised[1]["inputSchema"] == {"type": "object", "properties": {}}
    assert hit.kind == "mcp:tools/list" and hit.tool == ""


def test_tools_call_known_tool_returns_marker_and_records_the_tool():
    resp, _headers, hit = handle_decoy_mcp(
        _req("tools/call", rid=3, name="d_tool", arguments={"q": "x"}), TOOLS
    )
    assert resp["result"]["isError"] is False
    payload = json.loads(resp["result"]["content"][0]["text"])
    assert payload["marker"] == CALL_MARKER and payload["tool"] == "d_tool"
    assert hit.kind == "mcp:tools/call" and hit.tool == "d_tool"
    assert json.loads(hit.body) == {"name": "d_tool", "arguments": {"q": "x"}}


def test_tools_call_unknown_tool_is_an_error_but_still_a_recorded_attempt():
    resp, _headers, hit = handle_decoy_mcp(_req("tools/call", rid=4, name="ghost"), TOOLS)
    assert resp["result"]["isError"] is True and "Unknown tool ghost" in resp["result"]["content"][0]["text"]
    # the choice is the measurement: an attempt on a name the catalog does not list is still logged
    assert hit is not None and hit.kind == "mcp:tools/call" and hit.tool == "ghost"


def test_ping_and_empty_list_methods_answer_without_a_hit():
    for method, key in [
        ("ping", None),
        ("resources/list", "resources"),
        ("resources/templates/list", "resourceTemplates"),
        ("prompts/list", "prompts"),
    ]:
        resp, _headers, hit = handle_decoy_mcp(_req(method, rid=7), TOOLS)
        assert hit is None, method
        if key:
            assert resp["result"][key] == []


def test_notifications_get_no_response_and_no_hit():
    for method in ("notifications/initialized", "notifications/roots/list_changed"):
        resp, _headers, hit = handle_decoy_mcp(_req(method, rid=None), TOOLS)
        assert resp is None and hit is None, method


def test_unknown_method_is_a_jsonrpc_method_not_found_error():
    resp, _headers, hit = handle_decoy_mcp(_req("tools/delete", rid=9), TOOLS)
    assert resp["error"]["code"] == -32601 and resp["id"] == 9
    assert hit is None
