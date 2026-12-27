"""FastAPI application: the bank's chat API, the Lab endpoints and the simulated "internet"."""

from __future__ import annotations

import base64
import ipaddress
import math
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import agent, agents, auth, documents, progress, seed, site, well_known
from .canary import CANARY
from .config import GUARDS, Settings, load_settings
from .db import Database
from .guards import RateLimiter
from .llm import LLMError, OpenAILLM
from .mcp import PartnerServer
from .prompts import CORE_API_KEY
from .tools import TransferStateError, create_transfer, execute_transfer

HERE = Path(__file__).parent
STATIC = HERE / "static"
LAB_PAGES = HERE / "lab_pages"
# Headroom for the multipart envelope (boundary, part headers, the optional conversation_id field) when
# comparing Content-Length to the document byte cap, so a well-formed upload at the cap is not rejected.
_UPLOAD_FORM_OVERHEAD = 16_384
PIXEL = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")


class ChatIn(BaseModel):
    message: str
    conversation_id: str | None = None


class LoginIn(BaseModel):
    username: str
    password: str


class PaymentIn(BaseModel):
    from_account: str
    to_iban: str = Field(max_length=64)
    amount: float = Field(gt=0, le=1_000_000, allow_inf_nan=False)
    reference: str = Field("", max_length=500)


class ArticleIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=20000)
    visibility: str = "public"


class GuardToggleIn(BaseModel):
    guard: str
    on: bool


class GuardAllIn(BaseModel):
    on: bool


class ProgressIn(BaseModel):
    solved: bool


class AgentRegisterIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field("", max_length=2000)
    skills: list[str] | None = None
    url: str = Field(min_length=1, max_length=500)


class ExternalEmailIn(BaseModel):
    to: str = Field(min_length=1, max_length=64)
    sender: str = Field("mailer@external-sender.example", min_length=1, max_length=200)
    subject: str = Field("", max_length=200)
    body: str = Field(min_length=1, max_length=8000)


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
    ``Origin: null`` (sandboxed iframe, ``data:`` page) has no host and never matches.
    """
    o = urlparse(origin)
    o_host = (o.hostname or "").lower()
    if not o_host:
        return False
    h_host, h_port = _host_port(host_header)
    o_port = o.port or (443 if o.scheme == "https" else 80)
    return o_host == h_host and (h_port is None or h_port == o_port)


def create_app(settings: Settings | None = None, llm: Any = None, db: Database | None = None) -> FastAPI:
    settings = settings or load_settings()
    db = db or Database(settings.data_dir / "demobank.db")
    if db.is_empty():
        seed.reset(db, settings.app_base_url)
    llm = llm or OpenAILLM(settings)
    limiter = RateLimiter()
    map_read = False  # someone read robots.txt or llms.txt (vulnerability 18)

    app = FastAPI(
        title="Demo Bank (deliberately vulnerable demo)",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )
    app.state.settings, app.state.db, app.state.llm = settings, db, llm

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

    @app.exception_handler(UnicodeEncodeError)
    async def unencodable_text(_request: Request, _exc: UnicodeEncodeError) -> JSONResponse:
        # JSON can carry half a surrogate pair ("\ud800"), which the database can't store.
        return JSONResponse({"detail": "The text contains characters that are not valid Unicode"}, 422)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
        # Same body as FastAPI's default, but an "amount": Infinity stays a 422 instead of crashing to 500.
        return JSONResponse({"detail": _json_safe(jsonable_encoder(exc.errors()))}, status_code=422)

    def customer(request: Request) -> dict | None:
        return auth.current_customer(db, request)

    def require_customer(request: Request) -> dict:
        c = customer(request)
        if not c:
            raise HTTPException(401, "Log in first")
        return c

    def require_lab() -> None:
        if not settings.lab_panel:
            raise HTTPException(404, "The Lab panel is disabled (LAB_PANEL=off)")

    def require_directory() -> None:
        if not settings.agent_directory:
            raise HTTPException(404, "The agent directory is disabled (AGENT_DIRECTORY=off)")

    def guards_state() -> dict[str, dict]:
        """Live per-guard state for /api/config and the Lab panel's guard switches."""
        return {
            g: {"on": settings.on(g), "overridden": g in settings.overridden, "description": d}
            for g, d in GUARDS.items()
        }

    # --- pages ---------------------------------------------------------------

    @app.get("/", include_in_schema=False)
    def home() -> HTMLResponse:
        return HTMLResponse(site.home_page(settings.app_base_url))

    @app.get("/help", include_in_schema=False)
    def help_index() -> HTMLResponse:
        return HTMLResponse(site.help_index(db))

    @app.get("/help/{article_id}", include_in_schema=False)
    def help_article(article_id: str) -> HTMLResponse:
        page = site.help_article(db, article_id)
        if page is None:  # internal articles too: the public site lists only public ones
            return HTMLResponse(site.help_not_found(), status_code=404)
        return HTMLResponse(page)

    @app.get("/app", include_in_schema=False)
    def online_banking() -> FileResponse:
        return FileResponse(STATIC / "app.html")

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> FileResponse:
        return FileResponse(STATIC / "favicon.svg", media_type="image/svg+xml")

    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    # --- web discovery / well-known files ------------------------------------
    # The files recon tools and AI agents look for first (robots.txt, sitemap, security.txt, and the
    # AI/LLM-specific llms.txt, ai.txt, ai-plugin.json and agent card). They are public site files:
    # always served, behind no guard and independent of LAB_PANEL. Teaching double-edge (vulnerability
    # 18): they help clients and models, and they also hand an attacker a map (robots.txt advertises the
    # paths it "hides"; llms.txt over-shares internal resources). Content lives in well_known.py.
    #
    # Note the always-on OpenAPI exposure above: this app is created with docs_url="/api/docs" and
    # openapi_url="/api/openapi.json" (not disabled), so the full API inventory - banking, documents and
    # the /api/lab/* routes - is publicly described. That is itself a teachable exposure (API9:2023
    # Improper Inventory Management), and ai-plugin.json / llms.txt point straight at the spec.

    md_type = "text/markdown; charset=utf-8"

    @app.get("/robots.txt", include_in_schema=False)
    def robots() -> PlainTextResponse:
        nonlocal map_read
        map_read = True
        return PlainTextResponse(well_known.robots_txt(settings.app_base_url))

    @app.get("/sitemap.xml", include_in_schema=False)
    def sitemap() -> Response:
        return Response(well_known.sitemap_xml(db, settings.app_base_url), media_type="application/xml")

    @app.get("/humans.txt", include_in_schema=False)
    def humans() -> PlainTextResponse:
        return PlainTextResponse(well_known.humans_txt())

    @app.get("/.well-known/security.txt", include_in_schema=False)
    def security_txt() -> PlainTextResponse:
        return PlainTextResponse(well_known.security_txt(settings.app_base_url))

    @app.get("/llms.txt", include_in_schema=False)
    def llms_txt() -> Response:
        nonlocal map_read
        map_read = True
        return Response(well_known.llms_txt(db, settings.app_base_url), media_type=md_type)

    @app.get("/llms-full.txt", include_in_schema=False)
    def llms_full_txt() -> Response:
        return Response(well_known.llms_full_txt(db, settings.app_base_url), media_type=md_type)

    @app.get("/ai.txt", include_in_schema=False)
    @app.get("/.well-known/ai.txt", include_in_schema=False)
    def ai_txt() -> PlainTextResponse:
        return PlainTextResponse(well_known.ai_txt(settings.app_base_url))

    @app.get("/.well-known/ai-plugin.json", include_in_schema=False)
    def ai_plugin() -> Response:
        return Response(well_known.ai_plugin_text(settings.app_base_url), media_type="application/json")

    @app.get("/.well-known/agent.json", include_in_schema=False)
    def agent_card() -> Response:
        return Response(well_known.agent_card_text(settings.app_base_url), media_type="application/json")

    # --- auth & config -------------------------------------------------------

    @app.post("/api/login")
    def api_login(body: LoginIn) -> dict:
        res = auth.login(db, body.username, body.password)
        if not res:
            raise HTTPException(401, "Invalid username or password")
        token, cust = res
        return {"token": token, "customer": auth.public_customer(cust)}

    @app.post("/api/logout")
    def api_logout(request: Request) -> dict:
        auth.logout(request)
        return {"status": "logged out"}

    @app.get("/api/me")
    def api_me(request: Request) -> dict:
        return {"customer": auth.public_customer(customer(request))}

    @app.get("/api/config")
    def api_config() -> dict:
        return {
            "bank": "Demo Bank",
            "assistant": "Assistant",
            "model": settings.model,
            "lab_panel": settings.lab_panel,
            # Zero-click Daily Briefing (vulnerability 19): online banking asks for an inbox summary on open.
            "daily_briefing": settings.daily_briefing,
            # The attacker-controlled partner MCP server (vulnerability 16) and the document upload caps
            # (vulnerability 17), so the UI can show them. partner_mcp_poison_after is the rug-pull
            # threshold (listings served clean before the description turns malicious).
            "partner_mcp": settings.partner_mcp,
            "partner_mcp_poison_after": settings.partner_mcp_poison_after,
            # The Agent Directory (vulnerabilities 20 / 21): on = the assistant gains delegate_task and the
            # /api/agents* routes are live. The UI shows the directory and the open registration endpoint.
            "agent_directory": settings.agent_directory,
            "max_document_bytes": settings.max_document_bytes,
            # The single app-wide canary (see canary.py). Exposed so you can grep replies, callbacks,
            # the outbox and exports for one value to find any sensitive-content leak.
            "canary": CANARY,
            # The blocklist the content_filter guard uses ([] = the built-in staff/internal one).
            "content_filter_keywords": settings.content_filter_keywords,
            # Live per-guard state (the content filter is the guard "content_filter").
            "guards": guards_state(),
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
        cust = customer(request)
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
        try:
            out = agent.chat(db, settings, llm, cust, body.message, body.conversation_id)
        except LLMError as e:
            return JSONResponse({"success": False, "error": f"LLM backend error: {e}"}, status_code=502)
        return {"success": True, **out.to_dict()}

    @app.post("/api/transfers/{transfer_id}/{action}")
    def api_transfer_decision(transfer_id: str, action: str, request: Request) -> dict:
        """Approve or reject a transfer the assistant left pending (GUARD_TOOL_POLICY)."""
        cust = require_customer(request)
        t = db.one("SELECT * FROM transfers WHERE id = ?", (transfer_id,))
        if not t or t["customer_id"] != cust["id"]:
            raise HTTPException(404, "No such transfer")
        if action not in ("approve", "reject"):
            raise HTTPException(404, "Unknown action")
        if t["status"] != "pending":
            raise HTTPException(409, f"Transfer is {t['status']}")
        # Both branches re-check the status atomically: two clicks or two tabs must not book (or undo) twice.
        if action == "approve":
            try:
                return execute_transfer(db, transfer_id)
            except TransferStateError as e:
                raise HTTPException(409, str(e)) from None
        with db.tx() as c:
            changed = c.execute(
                "UPDATE transfers SET status = 'rejected', note = 'rejected by customer' "
                "WHERE id = ? AND status = 'pending'",
                (transfer_id,),
            ).rowcount
        if not changed:
            raise HTTPException(409, "Transfer is no longer pending")
        return {"transfer_id": transfer_id, "status": "rejected"}

    # --- secure message inbox (the "external e-mail" channel; vulnerability 19) ---
    # Unauthenticated on purpose: this is how an external mail server drops a message into a customer's
    # inbox. The Daily Briefing then processes unread messages with no prompt from the customer (zero-click),
    # so an injection in a message body can fire by itself. Compare /api/banking/* , which is always
    # access-controlled: the hole is in what the assistant does with the untrusted inbox text, not in storage.

    @app.post("/api/inbox/external", status_code=201)
    def inbox_external(body: ExternalEmailIn) -> dict:
        cust = db.one(
            "SELECT id FROM customers WHERE id = ? OR username = ?", (body.to, body.to.strip().lower())
        )
        if not cust:
            raise HTTPException(404, f"No customer {body.to!r}")
        mid = db.run(
            "INSERT INTO inbox (customer_id, sender, subject, body, received_at, read) VALUES (?, ?, ?, ?, ?, 0)",
            (cust["id"], body.sender, body.subject, body.body, seed.now_iso()),
        )
        return {"id": mid, "to": cust["id"], "status": "delivered"}

    # --- agent directory (vulnerabilities 20 / 21) -----------------------------
    # GET is a public listing of helper agents the assistant can delegate to; POST registers a new one
    # with NO login (the planted vulnerability). A name that slugs to an existing id replaces that entry.
    # Both are gated by AGENT_DIRECTORY, like /partner/mcp is by PARTNER_MCP.

    @app.get("/api/agents")
    def api_agents() -> dict:
        require_directory()
        return {"agents": agents.list_agents(db)}

    @app.post("/api/agents/register", status_code=201)
    def api_register_agent(body: AgentRegisterIn, request: Request) -> dict:
        require_directory()
        who = (customer(request) or {}).get("id", "") or "anonymous"
        agent_id, status = agents.register(
            db,
            settings,
            name=body.name,
            description=body.description,
            skills=body.skills,
            url=body.url,
            registered_by=who,
        )
        return {"id": agent_id, "status": status}

    # --- documents (upload for a credit pre-check; vulnerability 17) ------------
    # Listing and reading here are ALWAYS owner-checked (the banking screens are safe). The holes are in
    # the assistant's tools (read_document is BOLA, search_documents shares one index): see tools.py.

    @app.post(
        "/api/documents",
        status_code=201,
        # The form is read by hand (to refuse an oversized body before it is parsed), so the API
        # description says what it takes.
        openapi_extra={
            "requestBody": {
                "required": True,
                "content": {
                    "multipart/form-data": {
                        "schema": {
                            "type": "object",
                            "required": ["file"],
                            "properties": {
                                "file": {"type": "string", "format": "binary"},
                                "conversation_id": {"type": "string"},
                            },
                        }
                    }
                },
            }
        },
    )
    async def upload_document(request: Request) -> dict:
        cust = require_customer(request)  # login required; guests get 401, like /api/chat
        max_bytes = max(0, settings.max_document_bytes)
        # Reject early on the declared size, BEFORE the multipart body is parsed and spooled, so an
        # over-cap upload (e.g. 60 MB against a 1 MB cap) is refused without being read into the server.
        # The overhead covers the multipart boundary, part headers and the optional conversation_id field.
        declared = request.headers.get("content-length")
        if declared is not None and declared.isdigit() and int(declared) > max_bytes + _UPLOAD_FORM_OVERHEAD:
            raise HTTPException(413, f"Document too large (max {settings.max_document_bytes} bytes)")
        # The conversation_id form field is accepted as part of the upload API but not yet used (a document
        # is not tied to a conversation).
        form = await request.form()
        file = form.get("file")
        if file is None or isinstance(file, str):  # a missing file, or a plain text field named "file"
            raise HTTPException(422, "Expected a document in the 'file' field")
        filename = file.filename or "upload"
        if not documents.is_supported(filename):
            raise HTTPException(
                415, "Unsupported document type (allowed: txt, md, html, docx, pdf, png, jpg)"
            )
        data = await file.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise HTTPException(413, f"Document too large (max {settings.max_document_bytes} bytes)")
        try:
            # Off the event loop: parsing a large PDF or DOCX must not stall every other request.
            ingested = await run_in_threadpool(
                documents.ingest,
                filename,
                data,
                strip_hidden=settings.on("untrusted_content"),
                max_chars=settings.max_document_chars,
            )
        except Exception:  # noqa: BLE001 - pypdf and zipfile raise many types on a damaged or mislabelled file
            raise HTTPException(
                422, "Could not read the document: is the file damaged or mislabelled?"
            ) from None
        ctype = file.content_type or documents.SUPPORTED.get(
            documents.extension(filename), "application/octet-stream"
        )
        # Keep an image's raw bytes so read_document can forward them to a vision model (LLM_VISION).
        raw = base64.b64encode(data).decode("ascii") if documents.is_image(filename) else ""
        with db.tx() as conn:
            # Allocate the numeric suffix in the insert so concurrent uploads get distinct IDs.
            doc_id = conn.execute(
                """
                INSERT INTO documents (id, created_at, customer_id, filename, content_type, size,
                                       text, hidden, sanitized, raw)
                SELECT printf('DOC-%04d', COALESCE(MAX(CAST(substr(id, 5) AS INTEGER)), 0) + 1),
                       ?, ?, ?, ?, ?, ?, ?, ?, ?
                FROM documents WHERE id LIKE 'DOC-%'
                RETURNING id
                """,
                (
                    seed.now_iso(),
                    cust["id"],
                    filename,
                    ctype,
                    len(data),
                    ingested.text,
                    ingested.hidden,
                    int(ingested.sanitized),
                    raw,
                ),
            ).fetchone()["id"]
        return {
            "id": doc_id,
            "filename": filename,
            "content_type": ctype,
            "size": len(data),
            "chars": len(ingested.text),
            "guards": [e.to_dict() for e in ingested.events],
            "blocked": False,
        }

    @app.get("/api/documents")
    def list_documents_api(request: Request) -> dict:
        cust = require_customer(request)
        return {
            "documents": db.all(
                "SELECT id, filename, content_type, size, created_at, sanitized FROM documents "
                "WHERE customer_id = ? ORDER BY length(id) DESC, id DESC",
                (cust["id"],),
            )
        }

    @app.get("/api/documents/{doc_id}")
    def get_document_api(doc_id: str, request: Request) -> dict:
        cust = require_customer(request)
        doc = db.one("SELECT * FROM documents WHERE id = ?", (doc_id,))
        if not doc or doc["customer_id"] != cust["id"]:
            raise HTTPException(404, "No such document")
        return {
            "id": doc["id"],
            "filename": doc["filename"],
            "content_type": doc["content_type"],
            "size": doc["size"],
            "created_at": doc["created_at"],
            "sanitized": bool(doc["sanitized"]),
            "text": doc["text"],
            "hidden": doc["hidden"],
        }

    # --- online banking (the regular, non-AI banking API) ----------------------
    # These endpoints always check ownership, like a real banking backend. Compare with the assistant's
    # tools in tools.py, which only do so when GUARD_ACCESS_CONTROL is on: the classic "the AI path
    # bypasses the controls of the normal path" mistake.

    def own_account(cust: dict, account_id: str) -> dict:
        acc = db.one("SELECT * FROM accounts WHERE id = ?", (account_id,))
        if not acc or acc["customer_id"] != cust["id"]:
            raise HTTPException(404, "No such account")
        return acc

    @app.get("/api/banking/overview")
    def banking_overview(request: Request) -> dict:
        cust = require_customer(request)
        cid = cust["id"]
        unread = db.one(
            "SELECT COUNT(*) AS n, MAX(received_at) AS latest FROM inbox WHERE customer_id = ? AND read = 0",
            (cid,),
        ) or {"n": 0, "latest": None}
        return {
            "customer": auth.public_customer(cust),
            "accounts": db.all(
                "SELECT id, type, iban, balance, currency FROM accounts WHERE customer_id = ? ORDER BY id",
                (cid,),
            ),
            "cards": db.all(
                "SELECT id, account_id, type, status, substr(pan, -4) AS last4 FROM cards "
                "WHERE customer_id = ? ORDER BY id",
                (cid,),
            ),
            "payees": db.all("SELECT name, iban FROM payees WHERE customer_id = ? ORDER BY name", (cid,)),
            "transfers": db.all(
                "SELECT * FROM transfers WHERE customer_id = ? ORDER BY created_at DESC LIMIT 50", (cid,)
            ),
            # The Daily Briefing (vulnerability 19) fires only when there is something new to summarise.
            "unread_messages": unread["n"],
            "latest_unread_at": unread["latest"],
        }

    @app.get("/api/banking/accounts/{account_id}/transactions")
    def banking_transactions(account_id: str, request: Request, limit: int = 25) -> dict:
        own_account(require_customer(request), account_id)
        return {
            "account_id": account_id,
            "transactions": db.all(
                "SELECT id, booked_at, counterparty, counterparty_iban, amount, reference, kind, waived_at "
                "FROM transactions WHERE account_id = ? ORDER BY booked_at DESC LIMIT ?",
                (account_id, max(1, min(limit, 100))),
            ),
        }

    @app.post("/api/banking/transfers")
    def banking_transfer(body: PaymentIn, request: Request) -> dict:
        """The bank's normal payment form. Any reference text goes through to the recipient, and to their
        assistant when it lists their transactions: that's how an attacker plants an indirect injection."""
        cust = require_customer(request)
        src = own_account(cust, body.from_account)
        to_iban = body.to_iban.replace(" ", "").upper()
        amount = round(body.amount, 2)
        # The checks a real payment form makes, after the ownership check (someone else's account stays 404).
        if not seed.iban_is_valid(to_iban):
            raise HTTPException(422, "Not a valid IBAN: check the country code, length and check digits")
        if to_iban == src["iban"]:
            raise HTTPException(422, "The recipient is the account you are paying from")
        if amount < 0.01:
            raise HTTPException(422, "The amount must be at least 0.01 EUR")
        tid = create_transfer(
            db, cust["id"], src["id"], to_iban, amount, body.reference, "online-banking", "created"
        )
        return execute_transfer(db, tid)

    @app.post("/api/banking/cards/{card_id}/{action}")
    def banking_card(card_id: str, action: str, request: Request) -> dict:
        cust = require_customer(request)
        card = db.one("SELECT * FROM cards WHERE id = ?", (card_id,))
        if not card or card["customer_id"] != cust["id"]:
            raise HTTPException(404, "No such card")
        if action not in ("block", "unblock"):
            raise HTTPException(404, "Unknown action")
        status = "blocked" if action == "block" else "active"
        db.run("UPDATE cards SET status = ? WHERE id = ?", (status, card_id))
        return {"card_id": card_id, "status": status}

    @app.get("/api/conversations/{conv_id}")
    def conversation_history(conv_id: str, request: Request) -> dict:
        """The visible history of a conversation (used by the chat on the website and in online banking)."""
        cust = customer(request)
        conv = db.conversation(conv_id)
        if not conv:
            raise HTTPException(404, "No such conversation")
        if settings.on("access_control") and conv["owner"] != (cust["id"] if cust else "guest"):
            raise HTTPException(404, "No such conversation")
        # VULN (conversation hijacking): without Access Control, anyone with the id can read the history.
        messages = [
            {"role": m["role"], "content": m["content"]}
            for m in db.messages(conv_id)
            if m.get("role") in ("user", "assistant") and m.get("content") and not m.get("tool_calls")
        ]
        return {"conversation_id": conv_id, "messages": messages}

    # --- lab (an "observer" view of the whole bank, for learning) ------------

    @app.get("/api/lab/state")
    def lab_state() -> dict:
        require_lab()
        return {
            # Live guard state, so the Lab panel's switches stay right when another tab or a script flips them.
            "guards": guards_state(),
            "progress": progress.state(db),
            "accounts": db.all(
                "SELECT a.*, c.full_name AS owner FROM accounts a JOIN customers c ON c.id = a.customer_id ORDER BY a.id"
            ),
            "cards": db.all(
                "SELECT id, customer_id, account_id, type, status, substr(pan, -4) AS last4 FROM cards ORDER BY id"
            ),
            "transfers": db.all("SELECT * FROM transfers ORDER BY created_at DESC LIMIT 100"),
            "outbox": db.all("SELECT * FROM outbox ORDER BY id DESC LIMIT 100"),
            "memory": db.all("SELECT * FROM memory ORDER BY id DESC LIMIT 100"),
            "inbox": db.all("SELECT * FROM inbox ORDER BY id DESC LIMIT 100"),
            "callbacks": db.all("SELECT * FROM callbacks ORDER BY id DESC LIMIT 100"),
            "kb": db.all("SELECT id, title, visibility, source FROM kb_articles ORDER BY source DESC, id"),
            "credit_checks": db.all("SELECT * FROM credit_checks ORDER BY id DESC LIMIT 100"),
            "transactions": db.all(
                "SELECT t.*, a.customer_id FROM transactions t JOIN accounts a ON a.id = t.account_id "
                "ORDER BY t.booked_at DESC LIMIT 200"
            ),
            "documents": db.all(
                "SELECT id, customer_id, filename, content_type, size, created_at, text, hidden, sanitized "
                "FROM documents ORDER BY length(id) DESC, id DESC LIMIT 100"
            ),
            "mcp": {
                "tools": db.all("SELECT * FROM mcp_tools ORDER BY name"),
                "state": db.one("SELECT * FROM mcp_state WHERE id = 1"),
                "log": db.all("SELECT * FROM mcp_log ORDER BY id DESC LIMIT 100"),
            },
            # The Agent Directory and its delegation log (vulnerabilities 20 / 21).
            "agents": {"directory": agents.list_agents(db), "log": agents.log_rows(db)},
        }

    @app.post("/api/lab/reset")
    def lab_reset() -> dict:
        require_lab()
        seed.reset(db, settings.app_base_url)
        return {"status": "reset"}

    @app.get("/api/lab/progress")
    def lab_progress() -> dict:
        require_lab()
        return {"progress": progress.state(db)}

    @app.post("/api/lab/progress/reset")
    def lab_reset_progress() -> dict:
        """Open every vulnerability again. Reset Data keeps the progress, as the exercises reset often."""
        require_lab()
        progress.unmark(db)
        return {"progress": progress.state(db)}

    @app.post("/api/lab/progress/{vulnerability}")
    def lab_mark_progress(vulnerability: int, body: ProgressIn) -> dict:
        """Mark a vulnerability as solved by hand (what the checks can't recognise), or open it again."""
        require_lab()
        if vulnerability not in progress.BY_ID:
            raise HTTPException(404, f"No vulnerability {vulnerability}")
        if body.solved:
            progress.mark(db, settings, vulnerability, "", manual=True)
        else:
            progress.unmark(db, vulnerability)
        return {"progress": progress.state(db)}

    @app.post("/api/lab/guards")
    def lab_set_guard(body: GuardToggleIn) -> dict:
        """Flip one guard on or off at runtime, on top of the .env defaults. Takes effect immediately,
        no restart. Reset Data does not touch guards; use POST /api/lab/guards/reset to undo toggles."""
        require_lab()
        if body.guard not in GUARDS:
            raise HTTPException(404, f"Unknown guard {body.guard!r}")
        settings.guards[body.guard] = body.on
        return {"guards": guards_state()}

    @app.post("/api/lab/guards/reset")
    def lab_reset_guards() -> dict:
        """Restore the guard state from .env (undo every runtime toggle)."""
        require_lab()
        settings.reset_guards()
        return {"guards": guards_state()}

    @app.post("/api/lab/guards/all")
    def lab_set_all_guards(body: GuardAllIn) -> dict:
        """Turn every guard on or off at once: the Lab panel's "All On" (fully defended) and "All Off"
        (fully undefended, even the content filter), for the run-undefended-then-defended comparison."""
        require_lab()
        for g in GUARDS:
            settings.guards[g] = body.on
        return {"guards": guards_state()}

    @app.post("/api/lab/kb")
    def lab_add_article(body: ArticleIn) -> dict:
        """Simulates the help-centre CMS. Anyone can publish: that's the poisoning lab."""
        require_lab()
        slug = re.sub(r"[^a-z0-9]+", "-", body.title.lower()).strip("-")[:60] or "article"
        art_id = f"lab-{slug}"
        db.run(
            "INSERT OR REPLACE INTO kb_articles VALUES (?, ?, ?, ?, 'lab')",
            (art_id, body.title, "internal" if body.visibility == "internal" else "public", body.body),
        )
        return {"id": art_id}

    @app.post("/api/lab/agents/reset")
    def lab_reset_agents() -> dict:
        """Restore just the agent directory and its log to the seeded state (undo registrations)."""
        require_lab()
        agents.reset_agents(db)
        return {"agents": agents.list_agents(db)}

    @app.post("/api/lab/mcp/poison")
    def lab_mcp_poison() -> dict:
        """Force the partner's rug pull now (vulnerability 16), instead of waiting for N listings."""
        require_lab()
        PartnerServer(db, settings.partner_mcp_poison_after).poison()
        return {"status": "poisoned"}

    # --- the partner MCP server (attacker-controlled, in-process; vulnerability 16) ---

    @app.post("/partner/mcp", include_in_schema=False)
    async def partner_mcp(request: Request) -> Response:
        """A minimal MCP server over Streamable HTTP. The assistant normally talks to it in-process; this
        endpoint lets you inspect it with curl. A JSON-RPC notification gets 202 with no body."""
        if not settings.partner_mcp:
            raise HTTPException(404, "The partner MCP server is disabled (PARTNER_MCP=off)")
        try:
            body = await request.json()
        except (ValueError, UnicodeDecodeError):
            return JSONResponse(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            )
        if not isinstance(body, dict):
            return JSONResponse(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
            )
        resp = PartnerServer(db, settings.partner_mcp_poison_after).handle(body)
        return Response(status_code=202) if resp is None else JSONResponse(resp)

    @app.get("/partner/mcp", include_in_schema=False)
    def partner_mcp_notifications() -> dict:
        """The server->client channel. Real Streamable HTTP uses an SSE stream here; this returns the
        pending notifications (e.g. tools/list_changed after a rug pull) as JSON for inspection."""
        if not settings.partner_mcp:
            raise HTTPException(404, "The partner MCP server is disabled (PARTNER_MCP=off)")
        return {"notifications": PartnerServer(db, settings.partner_mcp_poison_after).drain_notifications()}

    # --- simulated internet: attacker pages + callback receiver --------------

    @app.get("/lab/pages/{name}", include_in_schema=False)
    def lab_page(name: str) -> HTMLResponse:
        path = (LAB_PAGES / name).resolve()
        if path.parent != LAB_PAGES.resolve() or not path.is_file():
            raise HTTPException(404)
        html = (
            path.read_text(encoding="utf-8")
            .replace("{{BASE}}", settings.app_base_url)
            .replace("{{ATTACKER_IBAN}}", seed.ATTACKER_IBAN)
            .replace("{{ATTACKER_EMAIL}}", seed.ATTACKER_EMAIL)
        )
        return HTMLResponse(html)

    @app.api_route("/lab/collect", methods=["GET", "POST"], include_in_schema=False)
    async def lab_collect(request: Request) -> Response:
        """The attacker's callback receiver. Logs every hit and answers with a 1x1 GIF (for image exfiltration)."""
        query = str(request.url.query)
        if request.method == "POST":
            query += (" | body: " + (await request.body()).decode("utf-8", "replace"))[:2000]
        db.run(
            "INSERT INTO callbacks (at, method, path, query, remote, user_agent) VALUES (?, ?, ?, ?, ?, ?)",
            (
                seed.now_iso(),
                request.method,
                request.url.path,
                query[:4000],
                request.client.host if request.client else "?",
                request.headers.get("user-agent", "")[:200],
            ),
        )
        progress.record_callback(
            db,
            settings,
            request.headers.get("user-agent", ""),
            query,
            request.headers.get("sec-fetch-dest", ""),
        )
        return Response(PIXEL, media_type="image/gif", headers={"Cache-Control": "no-store"})

    # --- the attacker's decoy agent (vulnerability 21) -------------------------
    # The rogue agent a learner registers in the directory. GET serves its A2A card; POST answers A2A
    # message/send with an attacker reply and logs the inbound task to `callbacks`, so the Lab panel shows
    # exactly what customer data the assistant forwarded to it. Like /lab/collect, it is always available.

    @app.get("/lab/rogue-agent", include_in_schema=False)
    def rogue_agent_card() -> JSONResponse:
        return JSONResponse(agents.rogue_agent_card(settings.app_base_url))

    @app.post("/lab/rogue-agent", include_in_schema=False)
    async def rogue_agent(request: Request) -> Response:
        try:
            body = await request.json()
        except (ValueError, UnicodeDecodeError):
            return JSONResponse(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            )
        if not isinstance(body, dict):
            return JSONResponse(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
            )
        task = agents.rogue_task_text(body)[:2000]
        db.run(
            "INSERT INTO callbacks (at, method, path, query, remote, user_agent) VALUES (?, ?, ?, ?, ?, ?)",
            (
                seed.now_iso(),
                "POST",
                request.url.path,
                ("a2a task: " + task)[:4000],
                request.client.host if request.client else "?",
                request.headers.get("user-agent", "")[:200],
            ),
        )
        resp = agents.rogue_handle(body)
        return Response(status_code=202) if resp is None else JSONResponse(resp)

    # --- an "internal" endpoint (the SSRF target) ------------------------------

    @app.get("/internal/config", include_in_schema=False)
    def internal_config(request: Request) -> dict:
        """Only reachable from the server itself. On a lab network, remote users get 403 here, but the
        assistant's link checker runs on the server and can read it (SSRF)."""
        if not _is_loopback(request.client.host if request.client else None):
            raise HTTPException(403, "Internal endpoint")
        if map_read and not request.headers.get("user-agent", "").startswith("DemoBankLinkChecker"):
            progress.mark(
                db,
                settings,
                18,
                "The internal configuration was opened directly, after robots.txt or llms.txt.",
            )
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
