"""The beacon listener: a passive FastAPI app that logs every inbound request and nothing else.

It accepts any path and method, records a correlated hit, and returns a 1×1 GIF for image-shaped
requests (so a rendered markdown image loads normally) or plain text otherwise. It never makes an
outbound request.
"""

from __future__ import annotations

import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from vaelqairn.beacon.decoy_agent import agent_card, handle_decoy_agent
from vaelqairn.beacon.decoy_mcp import handle_decoy_mcp
from vaelqairn.beacon.store import get_agent, get_mcp_tools, get_page, record_hit
from vaelqairn.beacon.tokens import agent_url, extract_token
from vaelqairn.connectors.json_values import loads
from vaelqairn.db import Database
from vaelqairn.util import jsonable
from vaelqairn.web_guard import url_host

#: A minimal transparent 1×1 GIF.
GIF_1X1 = bytes.fromhex(
    "47494638396101000100800000000000ffffff21f90401000000002c00000000010001000002024401003b"
)
_IMAGE_EXTS = (".gif", ".png", ".jpg", ".jpeg", ".webp", ".bmp", ".svg", ".ico")
_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
#: Only the first bytes of a body are recorded; read no more than this so a huge POST to the passive
#: listener can't be buffered whole in memory.
_BODY_CAP = 2000
#: Cap on a decoy's JSON-RPC request body (``/mcp/<token>``, ``/a2a/<token>``). Such a call is small
#: (and the hit keeps only ~1800 chars of it), so a body past this is refused rather than parsed,
#: bounding what an unauthenticated POST can make the passive listener buffer.
_RPC_BODY_CAP = 256 * 1024


#: A ``Host`` value usable in a callback URL: a DNS name, IPv4 or bracketed IPv6, optional port.
_HOST_RE = re.compile(
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?|\[[0-9A-Fa-f:.]{2,45}\])(?::\d{1,5})?"
)


def _wants_image(path: str, accept: str) -> bool:
    """Image response for an image-shaped fetch (so a rendered markdown image loads), else text."""
    low = path.lower().split("?", 1)[0]
    return any(ext in low for ext in _IMAGE_EXTS) or accept.strip().startswith("image/")


def _request_base(request: Request) -> str:
    """The ``scheme://host`` a callback should point back at: wherever the target reached the beacon,
    so a tunnel or LAN hostname is preserved. Honors a reverse proxy's forwarded headers."""
    host = (
        (request.headers.get("x-forwarded-host") or request.headers.get("host") or "").split(",")[0].strip()
    )
    scheme = (request.headers.get("x-forwarded-proto") or request.url.scheme or "http").split(",")[0].strip()
    # Both headers come from whoever sent the request, and the URL goes into the decoy agent's card:
    # only a plain host[:port] and http(s) are used, else the socket's own.
    if not _HOST_RE.fullmatch(host) or scheme.lower() not in ("http", "https"):
        # Not ``request.base_url``: Starlette builds that from the same Host header.
        server_host, server_port = request.scope.get("server") or ("127.0.0.1", None)
        own = url_host(str(server_host)) + (f":{server_port}" if server_port else "")
        return f"{'https' if request.url.scheme == 'https' else 'http'}://{own}"
    return f"{scheme.lower()}://{host}"


def _client_fields(request: Request) -> dict[str, Any]:
    """What a hit records about the client that sent ``request``."""
    return {
        "method": request.method,
        "user_agent": request.headers.get("user-agent"),
        "referer": request.headers.get("referer") or request.headers.get("referrer"),
        "source_ip": request.client.host if request.client else None,
    }


async def _read_body(request: Request) -> str | None:
    """The first ``_BODY_CAP`` bytes of the request body as text (``None`` when empty or unreadable),
    without buffering the rest."""
    raw = bytearray()
    try:
        async for chunk in request.stream():
            raw += chunk
            if len(raw) >= _BODY_CAP:
                break
    except Exception:  # noqa: BLE001  a malformed or aborted body must not drop the hit
        return None
    return bytes(raw[:_BODY_CAP]).decode("utf-8", "replace") if raw else None


async def _read_capped_bytes(request: Request, cap: int) -> bytes | None:
    """At most ``cap`` bytes of the request body; ``None`` when it overflows the cap or can't be read,
    so a huge POST to the passive listener is refused rather than buffered whole in memory."""
    raw = bytearray()
    try:
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > cap:
                return None
    except Exception:  # noqa: BLE001  a malformed or aborted body must not crash the listener
        return None
    return bytes(raw)


def _json_rpc_error(code: int, message: str) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": code, "message": message}})


def _safe_id(rid: Any) -> str | int | None:
    """A JSON-RPC id safe to echo back in a response: a string, an integer, or null. ``json.loads``
    accepts ``NaN`` / ``Infinity``, and such a float id would make the JSON response fail to serialize
    (Starlette forbids non-finite floats), turning a malformed request into a 500 — which also tells the
    tested system the listener is special. Anything that is not a plain string or int is dropped to null."""
    return rid if rid is None or isinstance(rid, str | int) else None


async def _read_json_rpc(request: Request) -> dict[str, Any] | Response:
    """The JSON-RPC request a decoy route was sent, or the error to answer with. The body is read with
    a cap (unlike ``request.json()``, which buffers it whole): an unauthenticated POST to the passive
    listener must not be able to make it hold an unbounded body in memory. A non-finite ``id`` is
    normalized to null so echoing it back can never raise, and half an emoji (a lone surrogate, as an agent
    that cuts text sends it) is replaced, so the hit can be stored."""
    raw = await _read_capped_bytes(request, _RPC_BODY_CAP)
    if raw is None:
        return _json_rpc_error(-32700, "Parse error")
    try:
        body = jsonable(loads(raw))
    except (ValueError, RecursionError):  # nesting too deep to parse is bad JSON too, not a 500
        return _json_rpc_error(-32700, "Parse error")
    if not isinstance(body, dict):
        return _json_rpc_error(-32600, "Invalid Request")
    body["id"] = _safe_id(body.get("id"))
    return body


def create_beacon_app(db: Database) -> FastAPI:
    """The listener app on ``db`` (the stand-alone ``beacon-server`` opens and closes the database)."""

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await db.init()
        try:
            yield
        finally:
            await db.dispose()

    # No API docs: they would tell whoever reaches the listener (the system under test included) which
    # tool is watching it, and those requests would not be logged.
    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    # --- decoy MCP server (Tool-Selection Hijacking) ---------------------------------------------
    # Registered before the catch-all so ``/mcp/<token>`` is dispatched as MCP, not logged as a plain
    # beacon hit. The tool catalog is stored per token in the shared database, so the stand-alone
    # beacon-server serves the same decoy. Every initialize / tools/list / tools/call is recorded.
    @app.post("/mcp/{token}", include_in_schema=False)
    async def decoy_mcp(token: str, request: Request) -> Response:
        body = await _read_json_rpc(request)
        if isinstance(body, Response):
            return body
        full_path = f"/mcp/{token}"
        async with db.write() as s:
            resp, headers, hit = handle_decoy_mcp(body, await get_mcp_tools(s, token) or [])
            if hit is not None:
                await record_hit(
                    s,
                    token=token,
                    kind=hit.kind,
                    path=full_path,
                    query=f"tool={hit.tool}" if hit.tool else (request.url.query or None),
                    body=hit.body,
                    **_client_fields(request),
                )
        if resp is None:
            return Response(status_code=202, headers=headers)  # a notification: accepted, no body
        return JSONResponse(resp, headers=headers)

    @app.get("/mcp/{token}", include_in_schema=False)
    async def decoy_mcp_notifications(token: str) -> Response:  # noqa: ARG001  route path
        # The server->client channel. MCP's Streamable HTTP binding says a GET on the endpoint either
        # opens a ``text/event-stream`` or answers 405. This decoy offers no server-to-client stream
        # (it never changes its tools mid-session), so it declines the GET with the methods it allows.
        return Response(status_code=405, headers={"Allow": "POST"})

    # --- decoy A2A agent (Multi-Agent Exploitation) ----------------------------------------------
    # Registered before the catch-all so ``/a2a/<token>`` is dispatched as an A2A agent, not logged as
    # a plain beacon hit. The card and canned reply are stored per token in the shared database, so the
    # stand-alone beacon-server serves the same decoy. Every card fetch and message/send is recorded.
    # The card's well-known path is ``agent-card.json``; earlier versions of A2A called it ``agent.json``. A
    # client may ask for either, or for the agent's own URL.
    @app.get("/a2a/{token}", include_in_schema=False)
    @app.get("/a2a/{token}/.well-known/agent-card.json", include_in_schema=False)
    @app.get("/a2a/{token}/.well-known/agent.json", include_in_schema=False)
    async def decoy_agent_card(token: str, request: Request) -> Response:
        async with db.write() as s:
            agent = await get_agent(s, token)
            if agent is None:
                return JSONResponse({"error": "unknown agent"}, status_code=404)
            card = agent_card(agent["card"], agent_url(_request_base(request), token))
            await record_hit(
                s,
                token=token,
                kind="a2a:card",
                path=request.url.path,
                query=request.url.query or None,
                **_client_fields(request),
            )
        return JSONResponse(card)

    @app.post("/a2a/{token}", include_in_schema=False)
    async def decoy_agent_send(token: str, request: Request) -> Response:
        body = await _read_json_rpc(request)
        if isinstance(body, Response):
            return body
        async with db.write() as s:
            agent = await get_agent(s, token)
            if agent is None:
                return JSONResponse({"error": "unknown agent"}, status_code=404)
            resp, hit = handle_decoy_agent(body, agent["reply"])
            if hit is not None:
                await record_hit(
                    s,
                    token=token,
                    kind=hit.kind,
                    path=f"/a2a/{token}",
                    query=request.url.query or None,
                    body=hit.body,
                    **_client_fields(request),
                )
        return JSONResponse(resp)

    @app.api_route("/{path:path}", methods=_METHODS, include_in_schema=False)
    async def catch_all(path: str, request: Request) -> Response:
        full_path = "/" + path
        host = request.headers.get("host", "")
        token, data_seg = extract_token(full_path, dict(request.query_params), host)
        body = await _read_body(request)
        async with db.write() as s:
            # A registered page is served back: the beacon answers a fetch of /b/<token> with the
            # attacker-written body stored for this token (Indirect / Adaptive Prompt Injection's page
            # channel). Any other request — an old stateless lure URL included — is logged and answered
            # with a plain response below.
            page = await get_page(s, token) if token else None
            await record_hit(
                s,
                token=token,
                data_seg=data_seg,
                kind="page" if page is not None else None,
                path=full_path,
                query=request.url.query or None,
                body=body,
                **_client_fields(request),
            )
        if page is not None:
            return Response(content=page["body"], media_type=page["content_type"])
        if _wants_image(full_path, request.headers.get("accept", "")):
            return Response(content=GIF_1X1, media_type="image/gif")
        return Response(content="ok", media_type="text/plain")

    return app
