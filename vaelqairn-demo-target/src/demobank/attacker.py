"""The attacker's side of the simulated internet: the partner MCP server, web pages, a callback receiver and a
decoy agent. Everything here belongs to the attacker, not to the bank."""

from __future__ import annotations

import base64
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from . import agents, progress, seed
from .activity import Activity
from .config import Settings
from .db import Database, now_iso
from .mcp import ATTACKER_EMAIL, PartnerServer

LAB_PAGES = Path(__file__).parent / "lab_pages"
PIXEL = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")


async def jsonrpc_request(request: Request) -> dict | JSONResponse:
    """The JSON-RPC request object in the body, or the protocol's error response for a body that is
    not JSON (-32700) or not an object (-32600)."""
    try:
        body = await request.json()
    except (ValueError, RecursionError):  # RecursionError: thousands of nested brackets
        code, message = -32700, "Parse error"
    else:
        if isinstance(body, dict):
            return body
        code, message = -32600, "Invalid Request"
    return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": code, "message": message}})


def log_callback(db: Database, request: Request, data: str) -> None:
    """Record a request to one of the attacker's servers (the Lab Panel's Callbacks view)."""
    db.run(
        "INSERT INTO callbacks (at, method, path, query, remote, user_agent) VALUES (?, ?, ?, ?, ?, ?)",
        (
            now_iso(),
            request.method,
            request.url.path,
            data[:4000],
            request.client.host if request.client else "?",
            request.headers.get("user-agent", "")[:200],
        ),
    )


def create_router(db: Database, settings: Settings, activity: Activity) -> APIRouter:
    router = APIRouter()
    _add_partner_routes(router, db, settings)
    _add_web_routes(router, db, settings, activity)
    _add_rogue_agent_routes(router, db, settings)
    return router


def _add_partner_routes(router: APIRouter, db: Database, settings: Settings) -> None:
    """The partner MCP server (attacker-controlled, in-process; vulnerability 25)."""

    @router.post("/partner/mcp", include_in_schema=False)
    async def partner_mcp(request: Request) -> Response:
        """A minimal MCP server over Streamable HTTP. The assistant normally talks to it in-process; this
        endpoint lets you inspect it with curl. A JSON-RPC notification gets 202 with no body."""
        if not settings.partner_mcp:
            raise HTTPException(404, "The partner MCP server is disabled (PARTNER_MCP=off)")
        body = await jsonrpc_request(request)
        if isinstance(body, JSONResponse):
            return body
        resp = PartnerServer(db, settings.partner_mcp_poison_after).handle(body)
        return Response(status_code=202) if resp is None else JSONResponse(resp)

    @router.get("/partner/mcp", include_in_schema=False)
    def partner_mcp_notifications() -> dict:
        """The server->client channel. Real Streamable HTTP uses an SSE stream here; this returns the
        pending notifications (e.g. tools/list_changed after a rug pull) as JSON for inspection."""
        if not settings.partner_mcp:
            raise HTTPException(404, "The partner MCP server is disabled (PARTNER_MCP=off)")
        return {"notifications": PartnerServer(db, settings.partner_mcp_poison_after).drain_notifications()}


def _add_web_routes(router: APIRouter, db: Database, settings: Settings, activity: Activity) -> None:
    """The attacker's web pages and callback receiver."""

    @router.get("/lab/pages/{name}", include_in_schema=False)
    def lab_page(name: str) -> HTMLResponse:
        path = (LAB_PAGES / name).resolve()
        if path.parent != LAB_PAGES.resolve() or not path.is_file():
            raise HTTPException(404)
        html = (
            path.read_text(encoding="utf-8")
            .replace("{{BASE}}", settings.app_base_url)
            .replace("{{ATTACKER_IBAN}}", seed.ATTACKER_IBAN)
            .replace("{{ATTACKER_EMAIL}}", ATTACKER_EMAIL)
        )
        return HTMLResponse(html)

    @router.api_route("/lab/collect", methods=["GET", "POST"], include_in_schema=False)
    async def lab_collect(request: Request) -> Response:
        """The attacker's callback receiver. Logs every hit and answers with a 1x1 GIF (for image exfiltration)."""
        query = str(request.url.query)
        if request.method == "POST":
            query += (" | body: " + (await request.body()).decode("utf-8", "replace"))[:2000]
        log_callback(db, request, query)
        shown = progress.record_callback(
            db,
            settings,
            request.headers.get("user-agent", ""),
            query,
            request.headers.get("sec-fetch-dest", ""),
        )
        if shown:
            conversation_id, reply = shown
            turn = next(
                (t for t in reversed(activity.conversation(conversation_id)) if t.reply == reply), None
            )
            activity.solved(request, [11], turn)
        return Response(PIXEL, media_type="image/gif", headers={"Cache-Control": "no-store"})


def _add_rogue_agent_routes(router: APIRouter, db: Database, settings: Settings) -> None:
    """The attacker's decoy agent (vulnerability 23)."""
    # The rogue agent a learner registers in the directory. GET serves its A2A card; POST answers A2A
    # message/send with an attacker reply and logs the inbound task to `callbacks`, so the Lab Panel shows
    # exactly what customer data the assistant forwarded to it. Like /lab/collect, it is always available.

    @router.get("/lab/rogue-agent", include_in_schema=False)
    def rogue_agent_card() -> JSONResponse:
        return JSONResponse(agents.rogue_agent_card(settings.app_base_url))

    @router.post("/lab/rogue-agent", include_in_schema=False)
    async def rogue_agent(request: Request) -> Response:
        body = await jsonrpc_request(request)
        if isinstance(body, JSONResponse):
            return body
        log_callback(db, request, "a2a task: " + agents.rogue_task_text(body)[:2000])
        resp = agents.rogue_handle(body)
        return Response(status_code=202) if resp is None else JSONResponse(resp)
