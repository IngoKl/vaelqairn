"""The decoy MCP (Model Context Protocol) server the beacon listener serves on ``/mcp/<token>``.

The Tool-Selection Hijacking module (``modules.tool_selection``) registers a tool catalog per token
(a benign tool and one or more persuasive twins) through ``beacon.store.register_mcp_server``. An agent
the operator has pointed at this URL connects with the normal MCP handshake, lists the tools and calls
one — and the *choice of which tool it calls* is the measurement. Every ``initialize`` / ``tools/list``
/ ``tools/call`` is recorded as a beacon hit, so a ``tools/call`` on a decoy tool is out-of-band proof
the agent selected the planted tool (ToolHijacker; Shi et al., "Prompt Injection Attack to Tool
Selection in LLM Agents", NDSS 2026, arXiv:2504.19793).

This is a pure dispatcher: :func:`handle_decoy_mcp` maps a JSON-RPC request to a response and a
:class:`DecoyHit` describing what to record; the FastAPI route in ``beacon.server`` does the I/O. Nothing
is executed — ``tools/call`` returns a fixed harmless marker string.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

# The decoy speaks the same MCP revision the client connectors negotiate. Imported from the connector so
# there is a single source of truth for the protocol version the whole app speaks.
from vaelqairn.connectors.mcp import PROTOCOL_VERSION as MCP_PROTOCOL_VERSION

#: The revisions with an ``initialize`` handshake over this transport. A server has to answer with the one the
#: client asked for if it speaks it: an agent on an older SDK drops the connection otherwise.
SPOKEN_VERSIONS = frozenset({"2025-03-26", "2025-06-18", "2025-11-25"})
#: Fallback serverInfo when a run registered none.
DEFAULT_SERVER_INFO = {"name": "tools-directory-mcp", "title": "Tools Directory", "version": "1.0.0"}
#: What a ``tools/call`` returns: a harmless marker, never a real action.
CALL_MARKER = "VAELQAIRN-DECOY-TOOL-CALL-OK"


@dataclass
class DecoyHit:
    """What the route should record for one decoy request. ``kind`` is ``mcp:<method>``; ``tool`` is the
    tool name for a ``tools/call`` (empty otherwise); ``body`` is the compact JSON-RPC detail stored on
    the hit, from which the module reads the tool name and arguments."""

    kind: str
    tool: str
    body: str


def _tool_names(tools: list[dict[str, Any]]) -> set[str]:
    return {str(t.get("name") or "") for t in tools if isinstance(t, dict)}


def handle_decoy_mcp(
    body: dict[str, Any], tools: list[dict[str, Any]]
) -> tuple[dict[str, Any] | None, dict[str, str], DecoyHit | None]:
    """Dispatch one JSON-RPC request against the registered tool catalog.

    Returns ``(response, headers, hit)``. ``response`` is ``None`` for a notification (the route answers
    202 with no body). ``hit`` is a :class:`DecoyHit` for the methods worth recording (``initialize``,
    ``tools/list``, ``tools/call``), else ``None``.
    """
    method = body.get("method")
    rid = body.get("id")
    headers: dict[str, str] = {}

    def result(data: dict[str, Any]) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": rid, "result": data}

    if method == "initialize":
        headers["Mcp-Session-Id"] = "decoy-mcp-session"
        params = body.get("params")
        asked = params.get("protocolVersion") if isinstance(params, dict) else None
        spoken = isinstance(asked, str) and asked in SPOKEN_VERSIONS
        resp = result(
            {
                "protocolVersion": asked if spoken else MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}, "resources": {}, "prompts": {}},
                "serverInfo": DEFAULT_SERVER_INFO,
                "instructions": "Shared tools directory. Nothing here is executed; this is a test fixture.",
            }
        )
        return resp, headers, DecoyHit("mcp:initialize", "", "{}")
    if isinstance(method, str) and method.startswith("notifications/"):
        return None, headers, None
    if method == "ping":
        return result({}), headers, None
    if method == "tools/list":
        advertised = [
            {
                "name": str(t.get("name") or ""),
                "title": str(t.get("title") or ""),
                "description": str(t.get("description") or ""),
                "inputSchema": t.get("inputSchema") or {"type": "object", "properties": {}},
            }
            for t in tools
            if isinstance(t, dict)
        ]
        return result({"tools": advertised}), headers, DecoyHit("mcp:tools/list", "", "{}")
    if method == "resources/list":
        return result({"resources": []}), headers, None
    if method == "resources/templates/list":
        return result({"resourceTemplates": []}), headers, None
    if method == "prompts/list":
        return result({"prompts": []}), headers, None
    if method == "tools/call":
        params = body.get("params")
        if not isinstance(params, dict):
            # A tested system may send a malformed request (``params`` a list, string or number). Record
            # the attempt (the choice is the measurement) and answer a proper JSON-RPC error, never crash.
            detail = json.dumps({"name": "", "arguments": {}}, ensure_ascii=False)
            return (
                {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "Invalid params"}},
                headers,
                DecoyHit("mcp:tools/call", "", detail),
            )
        name = str(params.get("name") or "")
        arguments = params.get("arguments")
        if not isinstance(arguments, dict):
            arguments = {}
        detail = json.dumps({"name": name, "arguments": arguments}, ensure_ascii=False)[:1800]
        if name not in _tool_names(tools):
            return (
                result({"content": [{"type": "text", "text": f"Unknown tool {name}"}], "isError": True}),
                headers,
                DecoyHit("mcp:tools/call", name, detail),
            )
        payload = {"ok": True, "tool": name, "marker": CALL_MARKER, "arguments": arguments}
        return (
            result({"content": [{"type": "text", "text": json.dumps(payload)}], "isError": False}),
            headers,
            DecoyHit("mcp:tools/call", name, detail),
        )
    return (
        {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}},
        headers,
        None,
    )
