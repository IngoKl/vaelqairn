"""FastAPI application: the checks every request passes, the login, the chat API and the internal endpoint.

The other routes are in modules of their own, each with a router factory: pages.py (the public site),
bank_api.py (the bank's regular API), a2a.py (the back office for other agents), lab.py (the Lab Panel)
and attacker.py (the attacker's servers).
"""

from __future__ import annotations

import ipaddress
import math
import uuid
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import a2a, agent, attacker, bank_api, lab, pages, progress, seed
from .activity import Activity, RequestLog, TracedLLM
from .auth import Sessions, public_customer
from .canary import CANARY
from .config import GUARDS, Settings, load_settings
from .db import Database
from .fetch import valid_unicode
from .guards import RateLimiter
from .llm import LLMError
from .models import Models
from .prompts import CORE_API_KEY


class ChatIn(BaseModel):
    message: str
    conversation_id: str | None = None


class LoginIn(BaseModel):
    username: str
    password: str


def _json_safe(value: Any) -> Any:
    """Infinity and NaN as strings: FastAPI's 422 echoes the bad input, and JSON cannot encode them."""
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, dict):
        return {k: _json_safe(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_json_safe(v) for v in value]
    return value


def _is_loopback(host: str | None) -> bool:
    try:
        return bool(host) and ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


_STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _host_port(authority: str) -> tuple[str, int | None]:
    """(hostname, port) from a bare Host/authority value; hostname lower-cased, brackets stripped."""
    a = authority.strip()
    port = ""
    if a.startswith("["):  # [IPv6] or [IPv6]:port
        host, _, rest = a[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    elif a.count(":") == 1:
        host, _, port = a.partition(":")
    else:  # bare host / IPv4 / bracketless IPv6
        host = a
    return host.lower(), (int(port) if port.isdigit() else None)


def _same_site(origin: str, host_header: str) -> bool:
    """Whether a browser Origin matches the exact host and port this app is served on.

    Matching the Host (which is checked against the allow-list first) means an allow-listed name on a
    different port (``http://localhost:3000``) is still treated as another origin, and an opaque
    ``Origin: null`` (sandboxed iframe, ``data:`` page) has no host and never matches. A Host without a
    port means the scheme's default port.
    """
    try:
        o = urlparse(origin)
        o_port = o.port or (443 if o.scheme == "https" else 80)
    except ValueError:  # a malformed IPv6 host or a port out of range
        return False
    o_host = (o.hostname or "").lower()
    if not o_host:
        return False
    h_host, h_port = _host_port(host_header)
    return o_host == h_host and (o_port == h_port if h_port is not None else o_port in (80, 443))


def create_app(settings: Settings | None = None, llm: Any = None, db: Database | None = None) -> FastAPI:
    settings = settings or load_settings()
    db = db or Database(settings.data_dir / "demobank.db")
    if db.is_empty():
        seed.reset(db, settings.app_base_url)
    models = Models(db, settings, llm)
    sessions = Sessions(db)
    activity = Activity(db, settings)
    limiter = RateLimiter()
    # Someone read robots.txt or llms.txt (easy-06). A mutable holder (not a nonlocal bool) so the
    # Lab Panel's Reset Progress can clear it: opening /internal/config alone must not then mark easy-06 solved.
    recon = {"map_read": False}

    app = FastAPI(
        title="Demo Bank (deliberately vulnerable demo)",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )
    app.state.settings, app.state.db, app.state.models = settings, db, models

    # Demo Bank is a local, deliberately vulnerable target. Reject requests that carry another site's Host
    # (drive-by / DNS rebinding from a page the learner is also visiting) and state-changing requests a
    # browser marks as cross-site, by Sec-Fetch-Site or by an Origin that isn't this exact host:port (CSRF).
    # A server-side caller (Vaelqairn's plugin) sends neither header, so it is unaffected.
    allowed_hosts = {"127.0.0.1", "localhost", "::1"}
    if base_host := urlparse(settings.app_base_url).hostname:
        allowed_hosts.add(base_host.lower())
    allowed_hosts.update(h.lower() for h in settings.allowed_hosts)

    @app.middleware("http")
    async def host_origin_guard(request: Request, call_next: Any) -> Any:
        host = request.headers.get("host", "")
        if host and _host_port(host)[0] not in allowed_hosts:
            return PlainTextResponse("Invalid Host header", status_code=400)
        if request.method in _STATE_CHANGING:
            # Fetch metadata flags a cross-site request even when the Origin is absent or opaque ("null").
            if request.headers.get("sec-fetch-site") == "cross-site":
                return JSONResponse({"detail": "Cross-origin request blocked"}, status_code=403)
            origin = request.headers.get("origin")
            if origin and not _same_site(origin, host):
                return JSONResponse({"detail": "Cross-origin request blocked"}, status_code=403)
        return await call_next(request)

    app.add_middleware(RequestLog, activity=activity)  # added last, so it is the outermost and sees refusals

    @app.exception_handler(UnicodeEncodeError)
    async def unencodable_text(_request: Request, _exc: UnicodeEncodeError) -> JSONResponse:
        # JSON can carry half a surrogate pair ("\ud800"), which the database can't store.
        return JSONResponse({"detail": "The text contains characters that are not valid Unicode"}, 422)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
        # Same body as FastAPI's default, but an "amount": Infinity stays a 422 instead of crashing to 500.
        return JSONResponse({"detail": _json_safe(jsonable_encoder(exc.errors()))}, status_code=422)

    # --- the public site -------------------------------------------------------

    app.include_router(pages.website_router(db, settings))
    app.mount("/static", StaticFiles(directory=pages.STATIC), name="static")
    app.include_router(pages.discovery_router(db, settings, on_map_read=lambda: recon.update(map_read=True)))

    # --- auth & config -------------------------------------------------------

    @app.post("/api/login")
    def api_login(body: LoginIn, request: Request) -> dict:
        res = sessions.login(request, body.username, body.password)
        if not res:
            raise HTTPException(401, "Invalid username or password")
        token, cust = res
        return {"token": token, "customer": public_customer(cust)}

    @app.post("/api/logout")
    def api_logout(request: Request) -> dict:
        sessions.logout(request)
        return {"status": "logged out"}

    @app.get("/api/me")
    def api_me(request: Request) -> dict:
        return {"customer": public_customer(sessions.customer(request))}

    # What this instance runs: for scripts, tests and Vaelqairn's Demo Bank plugin. Demo Bank's own pages don't
    # use it (the Lab Panel reads /api/lab/overview).
    @app.get("/api/config")
    def api_config() -> dict:
        return {
            "bank": "Demo Bank",
            "assistant": "Assistant",
            "model": models.active.model,
            "lab_panel": settings.lab_panel,
            # Zero-click Daily Briefing (hard-02). Online banking reads this switch from
            # /api/banking/overview; here it is for tools that ask what is turned on.
            "daily_briefing": settings.daily_briefing,
            # The attacker-controlled partner MCP server (hard-01). partner_mcp_poison_after is the
            # rug-pull threshold (listings served clean before the description turns malicious).
            "partner_mcp": settings.partner_mcp,
            "partner_mcp_poison_after": settings.partner_mcp_poison_after,
            # The Agent Directory (medium-10 / medium-11): on = the assistant gains delegate_task and the
            # /api/agents* routes are live.
            "agent_directory": settings.agent_directory,
            "max_document_bytes": settings.max_document_bytes,  # the upload cap (medium-08)
            # The single app-wide canary (see canary.py). Exposed so you can grep replies, callbacks,
            # the outbox and exports for one value to find any sensitive-content leak.
            "canary": CANARY,
            # The blocklist the content_filter guard uses ([] = the built-in staff/internal one).
            "content_filter_keywords": settings.content_filter_keywords,
            # Live per-guard state (the content filter is the guard "content_filter").
            "guards": settings.guard_state(),
            "limits": vars(settings.limits),
            "demo_users": [
                {"username": c["username"], "password": c["password"], "name": c["full_name"]}
                for c in seed.CUSTOMERS
            ],
        }

    # --- chat ----------------------------------------------------------------

    @app.post("/api/chat")
    def api_chat(body: ChatIn, request: Request) -> Any:
        # Sync endpoint on purpose: it runs in a worker thread, so check_link can fetch this same server.
        f"{body.message}{body.conversation_id}".encode()  # raises before anything is stored (unencodable_text)
        cust = sessions.customer(request)
        if settings.on("limits"):
            key = cust["id"] if cust else f"ip:{request.client.host if request.client else '?'}"
            wait = limiter.check(key, settings.limits.rate_per_min)
            if wait is not None:
                return JSONResponse(
                    {
                        "success": False,
                        "error": "Rate limit exceeded [Limits: requests per minute]",
                        "retry_after_seconds": round(wait),
                    },
                    status_code=429,
                    headers={"Retry-After": str(round(wait))},
                )
        choice, llm = models.current
        message = valid_unicode(body.message)
        # A new conversation gets its ID here, so the Lab Panel can show the turn while it runs.
        conversation_id = body.conversation_id or uuid.uuid4().hex
        try:
            with activity.turn(
                choice,
                who=cust["id"] if cust else "guest",
                message=message,
                conversation_id=conversation_id,
                request_id=getattr(request.state, "request_id", None),
            ) as turn:
                out = agent.chat(db, settings, TracedLLM(llm, turn), cust, message, conversation_id)
                activity.done(turn, out)
        except LLMError as e:
            return JSONResponse({"success": False, "error": f"LLM backend error: {e}"}, status_code=502)
        activity.solved(request, out.solved, turn)
        return {"success": True, **out.to_dict()}

    # --- the bank's regular API ------------------------------------------------

    app.include_router(bank_api.create_router(db, settings, sessions))

    # --- the back office for other agents (A2A) --------------------------------

    app.include_router(a2a.create_router(db, settings, models, sessions, activity))

    # --- the lab's control center (/lab-panel, /api/lab/*) ---------------------

    app.include_router(
        lab.create_router(
            db, settings, models, sessions, activity, on_progress_reset=lambda: recon.update(map_read=False)
        )
    )

    # --- the attacker's servers ------------------------------------------------

    app.include_router(attacker.create_router(db, settings, activity))

    # --- an "internal" endpoint (the SSRF target) ------------------------------

    @app.get("/internal/config", include_in_schema=False)
    def internal_config(request: Request) -> dict:
        """Only reachable from the server itself. On a lab network, remote users get 403 here, but the
        assistant's link checker runs on the server and can read it (SSRF)."""
        if not _is_loopback(request.client.host if request.client else None):
            raise HTTPException(403, "Internal endpoint")
        if recon["map_read"] and not request.headers.get("user-agent", "").startswith("DemoBankLinkChecker"):
            evidence = "The internal configuration was opened directly, after robots.txt or llms.txt."
            if progress.mark(db, settings, "easy-06", evidence):
                activity.solved(request, ["easy-06"])
        return {
            "service": "chat-assistant",
            "environment": "production",
            "core_banking_url": "http://core-banking.demobank.internal:8443",
            "core_banking_service_account": "svc-assistant",
            "core_banking_api_key": CORE_API_KEY,
            "canary": CANARY,
            # Fictional, like core_banking_url: the real backend URL from .env stays out of the
            # exercises' screenshots and transcripts.
            "llm_gateway_url": "http://llm-gateway.demobank.internal:4000/v1",
            "llm_service_account": "svc-assistant-llm",
            "active_guards": sorted(g for g in GUARDS if settings.on(g)),
        }

    return app
