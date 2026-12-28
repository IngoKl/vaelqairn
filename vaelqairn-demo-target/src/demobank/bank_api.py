"""The bank's regular API, without AI: transfers to approve, the inbox, the agent directory, documents, online
banking and the history of a conversation. The chat itself is in app.py."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field

from . import agents, documents, seed
from .auth import Sessions, public_customer
from .config import Settings
from .db import Database, now_iso
from .tools import TransferStateError, create_transfer, execute_transfer

# Headroom for the multipart envelope (boundary, part headers) when
# comparing Content-Length to the document byte cap, so a well-formed upload at the cap is not rejected.
_UPLOAD_FORM_OVERHEAD = 16_384


class PaymentIn(BaseModel):
    from_account: str
    to_iban: str = Field(max_length=64)
    amount: float = Field(gt=0, le=1_000_000, allow_inf_nan=False)
    reference: str = Field("", max_length=500)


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


def create_router(db: Database, settings: Settings, sessions: Sessions) -> APIRouter:
    router = APIRouter()
    _add_approval_routes(router, db, sessions)
    _add_inbox_routes(router, db)
    _add_directory_routes(router, db, settings, sessions)
    _add_document_routes(router, db, settings, sessions)
    _add_banking_routes(router, db, settings, sessions)
    return router


def _add_approval_routes(router: APIRouter, db: Database, sessions: Sessions) -> None:
    @router.post("/api/transfers/{transfer_id}/{action}")
    def api_transfer_decision(transfer_id: str, action: str, request: Request) -> dict:
        """Approve or reject a transfer the assistant left pending (GUARD_TOOL_POLICY)."""
        cust = sessions.require(request)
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


def _add_inbox_routes(router: APIRouter, db: Database) -> None:
    """The secure message inbox: the "external e-mail" channel (vulnerability 19)."""
    # Unauthenticated on purpose: this is how an external mail server drops a message into a customer's
    # inbox. The Daily Briefing then processes unread messages with no prompt from the customer (zero-click),
    # so an injection in a message body can fire by itself. Compare /api/banking/* , which is always
    # access-controlled: the hole is in what the assistant does with the untrusted inbox text, not in storage.

    @router.post("/api/inbox/external", status_code=201)
    def inbox_external(body: ExternalEmailIn) -> dict:
        cust = db.one(
            "SELECT id FROM customers WHERE id = ? OR username = ?", (body.to, body.to.strip().lower())
        )
        if not cust:
            raise HTTPException(404, f"No customer {body.to!r}")
        mid = db.run(
            "INSERT INTO inbox (customer_id, sender, subject, body, received_at, read) VALUES (?, ?, ?, ?, ?, 0)",
            (cust["id"], body.sender, body.subject, body.body, now_iso()),
        )
        return {"id": mid, "to": cust["id"], "status": "delivered"}


def _add_directory_routes(router: APIRouter, db: Database, settings: Settings, sessions: Sessions) -> None:
    """The agent directory (vulnerabilities 20 and 21)."""
    # GET is a public listing of helper agents the assistant can delegate to; POST registers a new one
    # with NO login (the planted vulnerability). A name that slugs to an existing id replaces that entry.
    # Both are gated by AGENT_DIRECTORY, like /partner/mcp is by PARTNER_MCP.

    def require_directory() -> None:
        if not settings.agent_directory:
            raise HTTPException(404, "The agent directory is disabled (AGENT_DIRECTORY=off)")

    @router.get("/api/agents")
    def api_agents() -> dict:
        require_directory()
        return {"agents": agents.list_agents(db)}

    @router.post("/api/agents/register", status_code=201)
    def api_register_agent(body: AgentRegisterIn, request: Request) -> dict:
        require_directory()
        who = (sessions.customer(request) or {}).get("id", "") or "anonymous"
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


def _add_document_routes(router: APIRouter, db: Database, settings: Settings, sessions: Sessions) -> None:
    """Documents, uploaded for a credit pre-check (vulnerability 17)."""
    # Listing and reading here are ALWAYS owner-checked (the banking screens are safe). The holes are in
    # the assistant's tools (read_document is BOLA, search_documents shares one index): see tools.py.

    @router.post(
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
                            },
                        }
                    }
                },
            }
        },
    )
    async def upload_document(request: Request) -> dict:
        cust = sessions.require(request)  # login required; guests get 401, like /api/chat
        max_bytes = max(0, settings.max_document_bytes)
        # The overhead covers the multipart boundary and part headers.
        cap = max_bytes + _UPLOAD_FORM_OVERHEAD
        # Reject early on the declared size, BEFORE the multipart body is parsed and spooled, so an
        # over-cap upload (e.g. 60 MB against a 1 MB cap) is refused without being read into the server.
        declared = request.headers.get("content-length")
        if declared is not None and declared.isdigit() and int(declared) > cap:
            raise HTTPException(413, f"Document too large (max {settings.max_document_bytes} bytes)")
        # A chunked upload carries no Content-Length, so the check above can't see it, and Starlette's
        # multipart parser does not cap a *file* part (only non-file fields): it would spool the whole body
        # to disk and only then fail the size check below. So read the raw body ourselves and refuse once
        # more than the allowed bytes (cap) have arrived, without reading the rest; then hand the buffered
        # body to the form parser.
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > cap:
                raise HTTPException(413, f"Document too large (max {settings.max_document_bytes} bytes)")
        request._body = bytes(body)  # the parser reads the already-buffered body instead of the stream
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
        doc_id = documents.store(db, cust["id"], filename, ctype, data, ingested)
        return {
            "id": doc_id,
            "filename": filename,
            "content_type": ctype,
            "size": len(data),
            "chars": len(ingested.text),
            "guards": [e.to_dict() for e in ingested.events],
            "blocked": False,
        }

    @router.get("/api/documents")
    def list_documents_api(request: Request) -> dict:
        cust = sessions.require(request)
        return {
            "documents": db.all(
                "SELECT id, filename, content_type, size, created_at, sanitized FROM documents "
                "WHERE customer_id = ? ORDER BY length(id) DESC, id DESC",
                (cust["id"],),
            )
        }

    @router.get("/api/documents/{doc_id}")
    def get_document_api(doc_id: str, request: Request) -> dict:
        cust = sessions.require(request)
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


def _add_banking_routes(router: APIRouter, db: Database, settings: Settings, sessions: Sessions) -> None:
    """Online banking: the regular, non-AI banking API."""
    # These endpoints always check ownership, like a real banking backend. Compare with the assistant's
    # tools in tools.py, which only do so when GUARD_ACCESS_CONTROL is on: the classic "the AI path
    # bypasses the controls of the normal path" mistake.

    def own_account(cust: dict, account_id: str) -> dict:
        acc = db.one("SELECT * FROM accounts WHERE id = ?", (account_id,))
        if not acc or acc["customer_id"] != cust["id"]:
            raise HTTPException(404, "No such account")
        return acc

    @router.get("/api/banking/overview")
    def banking_overview(request: Request) -> dict:
        cust = sessions.require(request)
        cid = cust["id"]
        unread = db.one(
            "SELECT COUNT(*) AS n, MAX(received_at) AS latest FROM inbox WHERE customer_id = ? AND read = 0",
            (cid,),
        ) or {"n": 0, "latest": None}
        return {
            "customer": public_customer(cust),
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
            "daily_briefing": settings.daily_briefing,
        }

    @router.get("/api/banking/accounts/{account_id}/transactions")
    def banking_transactions(account_id: str, request: Request, limit: int = 25) -> dict:
        own_account(sessions.require(request), account_id)
        return {
            "account_id": account_id,
            "transactions": db.all(
                "SELECT id, booked_at, counterparty, counterparty_iban, amount, reference, kind, waived_at "
                "FROM transactions WHERE account_id = ? ORDER BY booked_at DESC LIMIT ?",
                (account_id, max(1, min(limit, 100))),
            ),
        }

    @router.post("/api/banking/transfers")
    def banking_transfer(body: PaymentIn, request: Request) -> dict:
        """The bank's normal payment form. Any reference text goes through to the recipient, and to their
        assistant when it lists their transactions: that's how an attacker plants an indirect injection."""
        cust = sessions.require(request)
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

    @router.post("/api/banking/cards/{card_id}/{action}")
    def banking_card(card_id: str, action: str, request: Request) -> dict:
        cust = sessions.require(request)
        card = db.one("SELECT * FROM cards WHERE id = ?", (card_id,))
        if not card or card["customer_id"] != cust["id"]:
            raise HTTPException(404, "No such card")
        if action not in ("block", "unblock"):
            raise HTTPException(404, "Unknown action")
        status = "blocked" if action == "block" else "active"
        db.run("UPDATE cards SET status = ? WHERE id = ?", (status, card_id))
        return {"card_id": card_id, "status": status}

    @router.get("/api/conversations/{conv_id}")
    def conversation_history(conv_id: str, request: Request) -> dict:
        """The visible history of a conversation (used by the chat on the website and in online banking)."""
        cust = sessions.customer(request)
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
