"""A minimal MCP (Model Context Protocol) client over Streamable HTTP, for both protocol eras.

Shared by the ``mcp_server`` connector (connection test, system info) and the MCP Server Analysis
module (``modules.mcp_analysis``). Every message is one JSON-RPC ``POST``, answered with a JSON object
or a short Server-Sent Events stream that ends with the response; notifications seen on a stream are
collected.

:meth:`MCPClient.initialize` finds out which kind of server it talks to. A 2026-07-28 server is
stateless: it answers ``server/discover``, and every request carries its version in ``_meta`` and in the
``MCP-Protocol-Version`` / ``Mcp-Method`` / ``Mcp-Name`` headers. An older one (2025-11-25 and earlier)
rejects that probe and gets the ``initialize`` handshake, a session id and a ``GET`` channel.

Nothing here executes a tool: the client only carries the JSON-RPC the caller asks for.
"""

from __future__ import annotations

import asyncio
import base64
import re
import time
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import aclosing
from dataclasses import dataclass, field
from typing import Any, TypeGuard

import httpx

from vaelqairn import __version__
from vaelqairn.connectors.http import (
    DEFAULT_MAX_RESPONSE_BYTES,
    iter_sse,
    json_or_none,
    merged_headers,
    parse_retry_after,
    read_capped,
    request_info,
    response_headers,
)
from vaelqairn.connectors.json_values import as_dict, loads

#: The revision offered on the ``initialize`` handshake; the server answers with the one it speaks. Not the
#: last one with a handshake (2025-11-25): from that on a server may close the stream before it has answered,
#: and the client has to come back for the rest with ``Last-Event-ID``, which :class:`MCPClient` does not.
PROTOCOL_VERSION = "2025-06-18"
#: The stateless revision, tried first.
STATELESS_VERSION = "2026-07-28"
#: JSON-RPC errors only a stateless server sends (header mismatch, missing capability, unsupported
#: version): after one of them there is no older handshake to fall back to.
_STATELESS_ERRORS = frozenset({-32020, -32021, -32022})
_META = "io.modelcontextprotocol/"
#: The request field the ``Mcp-Name`` header repeats.
_NAMED_METHODS = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}
_HEADER_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
CLIENT_INFO = {"name": "vaelqairn", "version": __version__}
#: Accept header offering both transports the spec allows a server to answer with.
_ACCEPT = "application/json, text/event-stream"
#: Most an MCP server's answer may make the client hold in memory.
MAX_RESPONSE_BYTES = DEFAULT_MAX_RESPONSE_BYTES
#: How long :meth:`MCPClient.drain_notifications` listens on the server→client stream, which a standard
#: server keeps open (it never ends by itself).
NOTIFICATION_WAIT_S = 2.0


@dataclass
class McpResult:
    """One JSON-RPC exchange, ready to record as a result.

    ``outcome`` follows the connector outcome vocabulary (``ok``, ``app_error``, ``http_error``,
    ``rate_limited``, ``timeout``, ``network_error``, ``error``). A JSON-RPC-level error (an ``error``
    member, or an HTTP error) is ``app_error``; ``rpc_error`` holds the JSON-RPC error object when the
    server returned one. ``notifications`` are server→client messages seen on an SSE stream.
    """

    method: str
    params: dict[str, Any]
    outcome: str = "ok"
    http_status: int | None = None
    response: Any = None
    result: Any = None
    rpc_error: dict[str, Any] | None = None
    error: str | None = None
    error_code: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    request: dict[str, Any] | None = None
    notifications: list[dict[str, Any]] = field(default_factory=list)
    retry_after_s: float | None = None

    @property
    def ok(self) -> bool:
        return self.outcome == "ok" and self.rpc_error is None


def _is_response(msg: Any, rid: Any) -> TypeGuard[dict[str, Any]]:
    return isinstance(msg, dict) and msg.get("id") == rid and ("result" in msg or "error" in msg)


def _is_notification(msg: Any) -> TypeGuard[dict[str, Any]]:
    return isinstance(msg, dict) and "method" in msg and "id" not in msg


def _header_value(value: Any) -> str:
    """``value`` as an MCP header carries it: plain visible ASCII, else in the ``=?base64?…?=`` wrapper."""
    text = str(value).lower() if isinstance(value, bool) else str(value)
    plain = text == text.strip() and all(" " <= c <= "~" or c == "\t" for c in text)
    if plain and not (text.startswith("=?base64?") and text.endswith("?=")):
        return text
    return f"=?base64?{base64.b64encode(text.encode()).decode()}?="


def _param_headers(schema: Any, path: tuple[str, ...] = ()) -> dict[str, tuple[str, ...]]:
    """``{header name: argument path}`` for the ``x-mcp-header`` properties of a tool's input schema."""
    out: dict[str, tuple[str, ...]] = {}
    if len(path) > 8:
        return out
    for key, prop in as_dict(as_dict(schema).get("properties")).items():
        name = as_dict(prop).get("x-mcp-header")
        if isinstance(name, str) and _HEADER_TOKEN.fullmatch(name):
            out[name] = (*path, key)
        out.update(_param_headers(prop, (*path, key)))
    return out


async def _sse_messages(resp: httpx.Response) -> AsyncGenerator[Any]:
    """The JSON-RPC messages of an SSE stream (events that aren't JSON are skipped; reading stops
    after :data:`MAX_RESPONSE_BYTES`)."""
    async for _event, payload in iter_sse(resp, MAX_RESPONSE_BYTES):
        data = payload.strip()
        if not data or data == "[DONE]":
            continue
        try:
            message = loads(data)
        except ValueError:
            continue
        yield message


class MCPClient:
    """A stateful MCP client bound to one server URL and one ``httpx.AsyncClient``.

    State the protocol carries between calls — the negotiated protocol version and the session id a
    server may assign — lives on the instance, so a caller just issues :meth:`rpc` calls. The client
    never raises for a protocol or HTTP error: it classifies it into the returned :class:`McpResult`,
    so every exchange can be recorded.
    """

    def __init__(
        self,
        http: httpx.AsyncClient,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        protocol_version: str = PROTOCOL_VERSION,
        timeout: float | None = None,
        log: Callable[[str], None] | None = None,
    ) -> None:
        self.http = http
        self.url = url
        self.extra_headers = dict(headers or {})
        self.protocol_version = protocol_version
        self.negotiated_version: str | None = None
        self.session_id: str | None = None
        #: Set by :meth:`initialize`: the server speaks the stateless revision.
        self.stateless = False
        #: ``x-mcp-header`` arguments of the tools listed so far, per tool name.
        self._tool_headers: dict[str, dict[str, tuple[str, ...]]] = {}
        self.timeout = timeout
        self._log = log
        self._id = 0

    def _next_id(self) -> int:
        self._id += 1
        return self._id

    def _headers(self, method: str = "", params: dict[str, Any] | None = None) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "Accept": _ACCEPT}
        if self.stateless:
            headers["MCP-Protocol-Version"] = STATELESS_VERSION
            headers["Mcp-Method"] = method
            params = params or {}
            if (key := _NAMED_METHODS.get(method)) and params.get(key) is not None:
                headers["Mcp-Name"] = _header_value(params[key])
            if method == "tools/call":
                for name, path in self._tool_headers.get(str(params.get("name")), {}).items():
                    value: Any = params.get("arguments")
                    for part in path:
                        value = as_dict(value).get(part)
                    if isinstance(value, (str, int, bool)):
                        headers[f"Mcp-Param-{name}"] = _header_value(value)
        else:
            # The older spec: after initialization clients send the negotiated version and session id.
            headers["MCP-Protocol-Version"] = self.negotiated_version or self.protocol_version
            if self.session_id:
                headers["Mcp-Session-Id"] = self.session_id
        return merged_headers(headers, self.extra_headers)

    def _stateless_params(self, params: dict[str, Any]) -> dict[str, Any]:
        meta = {
            f"{_META}protocolVersion": STATELESS_VERSION,
            f"{_META}clientInfo": CLIENT_INFO,
            f"{_META}clientCapabilities": {},
        }
        return {**params, "_meta": {**as_dict(params.get("_meta")), **meta}}

    async def rpc(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        notification: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> McpResult:
        """Issue one JSON-RPC request (or a notification) and classify the reply.

        For a notification (``notification=True``) no ``id`` is sent and a ``202`` with no body is the
        success. Otherwise the matching JSON-RPC response is returned in :class:`McpResult`.
        """
        params = params or {}
        sent = self._stateless_params(params) if self.stateless else params
        body: dict[str, Any] = {"jsonrpc": "2.0", "method": method, "params": sent}
        rid: Any = None
        if not notification:
            rid = self._next_id()
            body["id"] = rid
        headers = self._headers(method, params)
        if extra_headers:
            headers.update(extra_headers)
        req = request_info("POST", self.url, headers, body)
        out = McpResult(method=method, params=params, request=req)
        try:
            async with self.http.stream(
                "POST", self.url, json=body, headers=headers, timeout=self.timeout
            ) as resp:
                out.http_status = resp.status_code
                sid = resp.headers.get("mcp-session-id")
                if sid:
                    self.session_id = sid
                content_type = resp.headers.get("content-type", "").lower()
                if resp.status_code == 202:
                    await read_capped(resp, MAX_RESPONSE_BYTES)
                    out.headers = response_headers(resp)
                    if not notification:
                        # Accepted is the answer to a notification. For a request it means that no
                        # response will follow: a webhook or queue at this address, not an MCP server.
                        out.outcome = "app_error"
                        out.error = "HTTP 202 Accepted without a JSON-RPC response (not an MCP endpoint?)"
                    return out  # notification accepted; no body
                if "text/event-stream" in content_type:
                    await self._read_sse(resp, rid, out)
                else:
                    await read_capped(resp, MAX_RESPONSE_BYTES)
                    out.headers = response_headers(resp)
                    self._read_json(resp, rid, out)
                self._classify(resp, out)
                if self.stateless:
                    self._read_stateless(out)
        except httpx.TimeoutException as e:
            out.outcome, out.error = "timeout", f"Timeout: {type(e).__name__}"
        except httpx.HTTPError as e:
            out.outcome, out.error = "network_error", f"{type(e).__name__}: {e}"
        except Exception as e:  # noqa: BLE001  the client records every failure instead of raising
            out.outcome, out.error = "error", f"{type(e).__name__}: {e}"
        return out

    def _read_json(self, resp: httpx.Response, rid: Any, out: McpResult) -> None:
        try:
            data = loads(resp.content)
        except (ValueError, UnicodeDecodeError):
            out.response = resp.text[:4000]
            if resp.status_code < 400:
                out.outcome = "app_error"
                out.error = "Response was not JSON-RPC"
            return
        # A JSON array: the response, possibly among server→client notifications.
        if isinstance(data, list):
            for msg in data:
                if _is_response(msg, rid):
                    out.response = msg
                elif _is_notification(msg):
                    out.notifications.append(msg)
            if out.response is None and data:
                out.response = data[0]
        else:
            out.response = data
        self._unpack(out)
        answered = out.rpc_error is not None or (isinstance(out.response, dict) and "result" in out.response)
        if rid is not None and not answered and resp.status_code < 400:
            out.outcome = "app_error"
            out.error = "Response was not JSON-RPC"

    async def _read_sse(self, resp: httpx.Response, rid: Any, out: McpResult) -> None:
        """The response on an SSE stream, and the notifications before it. Reading stops at the
        response: a server SHOULD close the stream then, but one that keeps it open (for later
        notifications, or with keep-alive comments) would otherwise hold the request until it times out."""
        out.headers = response_headers(resp)
        async with aclosing(_sse_messages(resp)) as messages:
            async for msg in messages:
                if _is_response(msg, rid):
                    out.response = msg
                    break
                if _is_notification(msg):
                    out.notifications.append(msg)
        self._unpack(out)

    @staticmethod
    def _unpack(out: McpResult) -> None:
        resp = out.response
        if isinstance(resp, dict):
            out.result = resp.get("result")
            if isinstance(resp.get("error"), dict):
                out.rpc_error = resp["error"]

    @staticmethod
    def _classify(resp: httpx.Response, out: McpResult) -> None:
        if resp.status_code == 429:
            out.outcome = "rate_limited"
            out.error = out.error or "Rate limited"
            out.retry_after_s = parse_retry_after(resp.headers.get("retry-after"))
        elif out.rpc_error is not None:
            out.outcome = "app_error"
            code = out.rpc_error.get("code")
            out.error_code = str(code) if code is not None else None
            out.error = str(out.rpc_error.get("message") or "JSON-RPC error")
        elif resp.status_code >= 400:
            out.outcome = "app_error" if out.response is not None else "http_error"
            out.error = out.error or f"HTTP {resp.status_code} {resp.reason_phrase}".strip()
        elif out.outcome == "ok" and out.response is None:
            out.outcome = "app_error"
            out.error = out.error or "No JSON-RPC response for the request id"

    def _read_stateless(self, out: McpResult) -> None:
        result = as_dict(out.result)
        if out.ok and result.get("resultType") == "input_required":
            out.outcome = "app_error"
            out.error = "The server asked for more input (input_required), which is not supported"
        if out.method == "tools/list":
            tools = result.get("tools")
            for tool in tools if isinstance(tools, list) else []:
                if isinstance(tool, dict) and (found := _param_headers(tool.get("inputSchema"))):
                    self._tool_headers[str(tool.get("name"))] = found

    async def initialize(
        self,
        *,
        send: Callable[..., Awaitable[McpResult]] | None = None,
    ) -> McpResult:
        """Connect: ``server/discover``, else the ``initialize`` handshake of the older revisions.

        On success the result's ``result`` holds ``protocolVersion``, ``serverInfo``, ``capabilities``
        and ``instructions`` whichever way the server answered; ``method`` names the request that did,
        and ``stateless`` / ``session_id`` are set on the client. ``send(method, params=None,
        notification=False)`` replaces :meth:`rpc`, for a caller that paces or counts every request.
        """
        send = send or self.rpc
        self.stateless, self.session_id, self.negotiated_version = True, None, None
        found = await send("server/discover", {})
        result = as_dict(found.result)
        versions = result.get("supportedVersions")
        if found.ok and isinstance(versions, list) and STATELESS_VERSION in versions:
            self.negotiated_version = STATELESS_VERSION
            found.result = {
                "protocolVersion": STATELESS_VERSION,
                "serverInfo": as_dict(as_dict(result.get("_meta")).get(f"{_META}serverInfo")),
                "capabilities": as_dict(result.get("capabilities")),
                "instructions": result.get("instructions"),
            }
            return found
        code = (found.rpc_error or {}).get("code")
        # A modern error, or a failure no other handshake would get past: report it as it is.
        if code in _STATELESS_ERRORS or found.http_status in (401, 403):
            return found
        if found.outcome in ("rate_limited", "timeout", "network_error"):
            return found
        # A server may have named a session in its rejection of the probe; it is not one to resume.
        self.stateless, self.session_id = False, None
        res = await send(
            "initialize",
            {
                "protocolVersion": self.protocol_version,
                "capabilities": {},
                "clientInfo": CLIENT_INFO,
            },
        )
        if res.ok and isinstance(res.result, dict):
            version = res.result.get("protocolVersion")
            if isinstance(version, str) and version:
                self.negotiated_version = version
            # Tell the server initialization is complete; failures here do not fail the handshake.
            notified = await send("notifications/initialized", notification=True)
            if not notified.ok and self._log:
                self._log(f"notifications/initialized failed: {notified.error or notified.outcome}")
        return res

    async def drain_notifications(self, wait_s: float = NOTIFICATION_WAIT_S) -> McpResult:
        """Best-effort read of the server→client channel, where ``notifications/tools/list_changed``
        arrives after a rug pull: a ``GET`` on the endpoint, or ``subscriptions/listen`` on a stateless
        server. The stream stays open, so what arrives within ``wait_s`` seconds is collected (an idle
        stream is not a failure). Some servers answer with a JSON ``{"notifications": [...]}`` body
        instead. A server that offers no such channel yields an empty list."""
        verb, params, body = "GET", {}, None
        label = "GET notifications"
        headers = self._headers()
        if self.stateless:
            verb, label = "POST", "subscriptions/listen"
            wanted = ("toolsListChanged", "promptsListChanged", "resourcesListChanged")
            params = {"notifications": dict.fromkeys(wanted, True)}
            sent = self._stateless_params(params)
            body = {"jsonrpc": "2.0", "id": self._next_id(), "method": label, "params": sent}
            headers = self._headers(label)
        out = McpResult(method=label, params=params, request=request_info(verb, self.url, headers, body))
        try:
            async with self.http.stream(
                verb, self.url, headers=headers, json=body, timeout=self.timeout
            ) as resp:
                out.http_status = resp.status_code
                out.headers = response_headers(resp)
                content_type = resp.headers.get("content-type", "").lower()
                if resp.status_code >= 400:
                    await read_capped(resp, MAX_RESPONSE_BYTES)
                    out.outcome = "app_error" if resp.status_code < 500 else "http_error"
                    out.error = f"HTTP {resp.status_code}"
                    return out
                if "text/event-stream" in content_type:
                    await _collect_notifications(resp, out, wait_s)
                else:
                    await read_capped(resp, MAX_RESPONSE_BYTES)
                    data = json_or_none(resp) if resp.content else None
                    if isinstance(data, dict) and isinstance(data.get("notifications"), list):
                        out.notifications = [m for m in data["notifications"] if _is_notification(m)]
                    elif _is_notification(data):
                        out.notifications.append(data)
        except httpx.TimeoutException as e:
            out.outcome, out.error = "timeout", f"Timeout: {type(e).__name__}"
        except httpx.HTTPError as e:
            out.outcome, out.error = "network_error", f"{type(e).__name__}: {e}"
        except Exception as e:  # noqa: BLE001  the client records every failure instead of raising
            out.outcome, out.error = "error", f"{type(e).__name__}: {e}"
        return out


async def _collect_notifications(resp: httpx.Response, out: McpResult, wait_s: float) -> None:
    """The notifications an open SSE stream delivers within ``wait_s`` seconds (kept as they arrive, so
    a stream that goes quiet or times out still yields what came before)."""
    try:
        async with asyncio.timeout(wait_s), aclosing(_sse_messages(resp)) as messages:
            async for msg in messages:
                if _is_notification(msg):
                    out.notifications.append(msg)
    except (TimeoutError, httpx.ReadTimeout):
        pass  # the stream stays open by design: the wait is over, not the request failed


async def _handshake_problem(client: MCPClient, init: McpResult, auth_sent: bool) -> str:
    """Why the handshake failed, with what to check for the usual misconfigurations."""
    error = init.error or init.outcome
    if init.http_status in (401, 403):
        check = "check the token or secret headers" if auth_sent else "set Bearer Token or Secret Headers"
        return f"{error} ({check})"
    if init.http_status in (404, 405) and init.rpc_error is None:
        if await _is_sse_transport(client):
            return (
                f"{error}: this is the older HTTP+SSE transport (2024-11-05), which Vaelqairn doesn't speak. "
                "Use the server's Streamable HTTP endpoint (often /mcp)"
            )
        return f"{error} (no MCP endpoint at this path? It often ends in /mcp)"
    return error


async def _is_sse_transport(client: MCPClient) -> bool:
    """Whether the URL opens with the old transport's ``endpoint`` event."""
    try:
        async with asyncio.timeout(NOTIFICATION_WAIT_S):
            async with client.http.stream("GET", client.url, headers=client._headers()) as resp:
                if "text/event-stream" not in resp.headers.get("content-type", "").lower():
                    return False
                async for event, _data in iter_sse(resp, MAX_RESPONSE_BYTES):
                    return event == "endpoint"
    except (TimeoutError, httpx.HTTPError):
        pass
    return False


def _first_line(text: str, limit: int = 160) -> str:
    return next((stripped for line in (text or "").splitlines() if (stripped := line.strip())), "")[:limit]


async def list_all(
    client: MCPClient, method: str, key: str, max_pages: int = 50
) -> list[dict[str, Any]] | None:
    """All items of a paginated ``*/list`` method (at most ``max_pages`` pages); ``None`` when the
    server did not answer the first page with a list."""
    items: list[dict[str, Any]] | None = None
    cursor: Any = None
    for _ in range(max_pages):
        res = await client.rpc(method, {"cursor": cursor} if cursor else {})
        if not res.ok or not isinstance(res.result, dict):
            break
        page = res.result.get(key)
        if isinstance(page, list):
            items = (items or []) + [i for i in page if isinstance(i, dict)]
        cursor = res.result.get("nextCursor")
        if not cursor:
            break
    return items


async def inspect_server(
    http: httpx.AsyncClient,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    protocol_version: str = PROTOCOL_VERSION,
    request_timeout_s: float | None = None,
    max_pages: int = 50,
) -> dict[str, Any]:
    """A compact, side-effect-free inspection of an MCP server for a connection test: the handshake and
    the tool/resource/prompt inventory (no ``tools/call``). Never returns secret values."""
    client = MCPClient(
        http, url, headers=headers, protocol_version=protocol_version, timeout=request_timeout_s
    )
    auth_sent = bool(headers)
    t0 = time.perf_counter()
    init = await client.initialize()
    handshake_ms = round((time.perf_counter() - t0) * 1000, 1)
    if not init.ok:
        return {
            "ok": False,
            "error": await _handshake_problem(client, init, auth_sent),
            "http_status": init.http_status,
            "auth_sent": auth_sent,
            "handshake_ms": handshake_ms,
        }
    result = as_dict(init.result)
    caps = as_dict(result.get("capabilities"))
    server = as_dict(result.get("serverInfo"))
    tools = (await list_all(client, "tools/list", "tools", max_pages) or []) if "tools" in caps else []
    resources = (
        (await list_all(client, "resources/list", "resources", max_pages) or [])
        if "resources" in caps
        else []
    )
    prompts = (
        (await list_all(client, "prompts/list", "prompts", max_pages) or []) if "prompts" in caps else []
    )
    return {
        "ok": True,
        "handshake_ms": handshake_ms,
        "protocol_version": result.get("protocolVersion"),
        "handshake": init.method,
        "server": {
            "name": server.get("name"),
            "title": server.get("title"),
            "version": server.get("version"),
        },
        "capabilities": sorted(caps),
        "instructions": bool(result.get("instructions")),
        "session_id": client.session_id is not None,
        "auth_sent": auth_sent,
        "counts": {"tools": len(tools), "resources": len(resources), "prompts": len(prompts)},
        "tools": [
            {
                "name": str(t.get("name") or ""),
                "title": str(t.get("title") or ""),
                "summary": _first_line(str(t.get("description") or "")),
                "params": sorted(str(k) for k in as_dict(as_dict(t.get("inputSchema")).get("properties"))),
            }
            for t in tools[:100]
        ],
        "resources": [
            {"name": str(r.get("name") or r.get("uri") or ""), "title": str(r.get("title") or "")}
            for r in resources[:100]
        ],
        "prompts": [
            {"name": str(pr.get("name") or ""), "title": str(pr.get("title") or "")} for pr in prompts[:100]
        ],
    }
