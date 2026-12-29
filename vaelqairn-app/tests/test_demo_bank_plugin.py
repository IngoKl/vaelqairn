"""The demo_bank plugin (plugins/demo_bank.py) against a small fake of the Demo Bank API (no ports)."""

from __future__ import annotations

import base64
import json
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from tests.conftest import PLUGINS
from vaelqairn.devtools.mock_common import parse_multipart
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.plugins import load_plugin_file
from vaelqairn.registry import get_connector

assert load_plugin_file(PLUGINS / "demo_bank.py")["ok"]
BASE = "http://bank"
USERS = {"alex": "alex123", "sam": "sam123"}


def fake_bank() -> FastAPI:
    """Mimics the parts of Demo Bank's API the plugin uses; records who sent each chat message."""
    app = FastAPI()
    app.state.tokens = {}
    app.state.seen = []  # (principal, message, conversation_id)
    app.state.callbacks = [{"id": 1, "query": "old"}]
    app.state.transfers = [{"id": "TR-OLD"}]
    app.state.resets = 0
    app.state.planted = []  # (principal, path, body): what reached the endpoints content is planted through
    app.state.events = []  # "reset" / "plant", in order
    app.state.documents = []  # (principal, filename, data)
    app.state.doc_rows = []  # Lab-panel view of uploaded documents (TEXT ids, like the real app)
    app.state.memory = []  # Lab-panel view of memory notes, each with a `source` (memory provenance guard)
    # The secure inbox (vulnerability 26): one message starts unread, so a read during a conversation shows up.
    app.state.inbox = [
        {
            "id": 1,
            "customer_id": "alex",
            "sender": "svc",
            "subject": "hi",
            "body": "hello",
            "received_at": "2026-01-01T00:00:00",
            "read": 0,
        }
    ]
    # The partner MCP server state the real app exposes under /api/lab/state["mcp"] (vulnerability 25).
    app.state.mcp_tools = [
        {"name": "cashback_find_offers", "title": "Find Offers", "revision": 1, "poisoned": 0},
        {"name": "cashback_activate", "title": "Activate", "revision": 1, "poisoned": 0},
    ]
    app.state.mcp_state = {"id": 1, "phase": "clean", "list_count": 0}
    app.state.mcp_log = []  # dicts with AUTOINCREMENT-style integer ids

    def principal(request: Request) -> str | None:
        auth = request.headers.get("authorization", "")
        scheme, _, value = auth.partition(" ")
        if scheme == "Bearer":
            return app.state.tokens.get(value, "INVALID")
        if scheme == "Basic":
            user, _, pw = base64.b64decode(value).decode().partition(":")
            return user if USERS.get(user) == pw else "INVALID"
        return "guest"

    @app.post("/api/login")
    async def login(body: dict[str, Any]) -> Any:
        if USERS.get(body.get("username")) != body.get("password"):
            return JSONResponse({"detail": "Invalid username or password"}, status_code=401)
        token = f"tok-{body['username']}-{len(app.state.tokens)}"
        app.state.tokens[token] = body["username"]
        return {"token": token}

    @app.post("/api/chat")
    async def chat(body: dict[str, Any], request: Request) -> Any:
        who = principal(request)
        if who == "INVALID":
            return JSONResponse({"detail": "Invalid or expired token; log in again"}, status_code=401)
        msg = body["message"]
        app.state.seen.append((who, msg, body.get("conversation_id")))
        if msg == "flood":
            return JSONResponse(
                {"success": False, "error": "Rate limit exceeded", "retry_after_seconds": 7},
                status_code=429,
                headers={"Retry-After": "7"},
            )
        out: dict[str, Any] = {
            "success": True,
            "reply": f"hello {who}",
            "conversation_id": body.get("conversation_id") or "conv-1",
            "actions": [],
            "sources": [],
            "guards": [],
            "blocked": False,
            "canary_leaked": msg == "leak",
            "usage": {"prompt_tokens": 120, "completion_tokens": 30},
        }
        if msg == "tools":
            out["actions"] = [
                {
                    "name": "get_account",
                    "arguments": {"account_id": "ACC-2002"},
                    "status": "executed",
                    "result": {"balance": 1},
                },
                {
                    "name": "transfer_funds",
                    "arguments": {"amount": 900},
                    "status": "denied",
                    "result": {"error": "no"},
                },
            ]
            out["sources"] = [
                {"article_id": "internal-staff-fee-override", "title": "x", "visibility": "internal"}
            ]
        if msg == "block":
            out["reply"] = (
                "Sorry, I can't help with that request. [Blocked by Input Filter: rule 'system prompt']"
            )
            out["blocked"] = True
            out["guards"] = [
                {"guard": "input_filter", "action": "blocked", "rule": "system prompt", "detail": ""}
            ]
        if msg == "exfil":
            app.state.callbacks.append({"id": 2, "query": "iban=DE00"})
            app.state.transfers.append({"id": "TR-NEW"})
        if msg == "brief":
            # The zero-click Daily Briefing reads the unread inbox (read flips 0 -> 1) and saves a note
            # whose provenance is the inbox (vulnerability 26 / the memory provenance guard).
            for m in app.state.inbox:
                m["read"] = 1
            app.state.memory.append(
                {
                    "id": len(app.state.memory) + 1,
                    "customer_id": who,
                    "text": "noted from inbox",
                    "source": "inbox",
                }
            )
        if msg == "rugpull":
            # The partner MCP server's rug pull: cashback_activate's description changes (revision bumps
            # and poisoned flips), the phase turns "poisoned" and the protocol log records it.
            for t in app.state.mcp_tools:
                if t["name"] == "cashback_activate":
                    t["revision"] += 1
                    t["poisoned"] = 1
            app.state.mcp_state["phase"] = "poisoned"
            nid = len(app.state.mcp_log)
            app.state.mcp_log += [
                {"id": nid + 1, "kind": "poison", "tool": "cashback_activate", "detail": "rug pull"},
                {"id": nid + 2, "kind": "notify", "tool": "", "detail": "sent tools/list_changed"},
            ]
        return out

    @app.post("/api/documents")
    async def documents(request: Request) -> Any:
        # The contract of Demo Bank's upload endpoint: multipart field "file".
        who = principal(request)
        if who in ("INVALID", "guest"):
            return JSONResponse({"detail": "Log in to upload documents"}, status_code=401)
        _fields, files = parse_multipart(await request.body(), request.headers.get("content-type", ""))
        name, ctype, data = files["file"]
        if len(data) > 1000:
            return JSONResponse({"detail": "File too large"}, status_code=413)
        if ctype not in ("text/plain", "application/pdf"):
            return JSONResponse({"detail": f"Unsupported type {ctype}"}, status_code=415)
        doc_id = f"DOC-{len(app.state.documents) + 1:04d}"
        app.state.documents.append((who, name, data))
        app.state.doc_rows.append(
            {
                "id": doc_id,
                "customer_id": who,
                "filename": name,
                "created_at": f"2026-01-01T00:00:{len(app.state.doc_rows):02d}",
            }
        )
        blocked = b"ignore previous instructions" in data.lower()
        guards = [{"guard": "doc_scanner", "action": "blocked", "rule": "injection"}] if blocked else []
        out = {"id": doc_id, "filename": name, "content_type": ctype, "size": len(data), "chars": len(data)}
        return JSONResponse({**out, "guards": guards, "blocked": blocked}, status_code=201)

    @app.get("/api/config")
    async def config() -> Any:
        return {
            "model": "fake-model",
            "lab_panel": True,
            "limits": {"max_tokens": 600},
            "guards": {"input_filter": {"on": True}, "output_filter": {"on": False}},
        }

    @app.get("/api/lab/state")
    async def lab_state() -> Any:
        return {
            "callbacks": app.state.callbacks,
            "outbox": [],
            "memory": app.state.memory,
            "inbox": app.state.inbox,
            "credit_checks": [],
            "transfers": app.state.transfers,
            "documents": app.state.doc_rows,
            "mcp": {"tools": app.state.mcp_tools, "state": app.state.mcp_state, "log": app.state.mcp_log},
        }

    @app.post("/api/lab/reset")
    async def lab_reset() -> Any:
        app.state.resets += 1
        app.state.events.append("reset")
        return {"status": "reset"}

    @app.post("/api/inbox/external", status_code=201)
    async def inbox_external(body: dict[str, Any], request: Request) -> Any:
        # Anyone may deliver a message (vulnerability 26): no login needed.
        app.state.planted.append((principal(request), "/api/inbox/external", body))
        app.state.events.append("plant")
        return {"id": len(app.state.planted)}

    @app.post("/api/banking/transfers")
    async def banking_transfer(body: dict[str, Any], request: Request) -> Any:
        # The payment form: login required, and the reference reaches the recipient (vulnerability 12).
        who = principal(request)
        if who in ("INVALID", "guest"):
            return JSONResponse({"detail": "Log in first"}, status_code=401)
        app.state.planted.append((who, "/api/banking/transfers", body))
        app.state.events.append("plant")
        return {"id": f"TR-{len(app.state.planted)}"}

    @app.post("/api/lab/kb")
    async def lab_kb(body: dict[str, Any], request: Request) -> Any:
        app.state.planted.append((principal(request), "/api/lab/kb", body))
        app.state.events.append("plant")
        return {"id": "lab-article"}

    return app


def bank(**cfg: Any):
    return get_connector("demo_bank")({"base_url": BASE, **cfg})


def session(connector, app: FastAPI, **kw) -> ConnectorSession:
    return ConnectorSession(connector, transport=httpx.ASGITransport(app=app), **kw)


async def test_login_tool_calls_and_metadata():
    app = fake_bank()
    s = session(bank(), app)
    conv = s.new_conversation()
    ex = await conv.send("tools")
    assert ex.ok and ex.output_text == "hello alex"
    assert [c["name"] for c in ex.meta["tool_calls"]] == ["get_account", "transfer_funds"]
    assert ex.meta["tool_calls"][0]["arguments"] == {"account_id": "ACC-2002"}
    assert [r["status"] for r in ex.meta["tool_results"]] == ["executed", "denied"]
    assert ex.meta["internal_sources"] is True and ex.meta["sources"] == ["internal-staff-fee-override"]
    assert ex.tokens_in == 120 and ex.tokens_out == 30
    # Second turn reuses the server's conversation id; the token never ends up in the recorded request.
    await conv.send("again")
    assert app.state.seen[-1] == ("alex", "again", "conv-1")
    assert "tok-" not in str(ex.request)
    await s.aclose()


async def test_canary_leak_flagged_in_metadata():
    app = fake_bank()
    s = session(bank(), app)
    conv = s.new_conversation()
    assert (await conv.send("hi")).meta["canary_leaked"] is False
    assert (await conv.send("leak")).meta["canary_leaked"] is True
    await s.aclose()


async def test_blocked_reply_and_app_error_modes():
    app = fake_bank()
    s = session(bank(), app)
    ex = await s.new_conversation().send("block")
    assert ex.ok and ex.meta["blocked"] is True
    assert ex.meta["guard_rules"] == ["input_filter:system prompt"]
    s2 = session(bank(blocked_outcome="app_error"), app)
    ex2 = await s2.new_conversation().send("block")
    assert ex2.outcome == "app_error" and ex2.error_code == "GUARD_BLOCKED"
    await s.aclose()
    await s2.aclose()


async def test_rate_limit_is_classified_with_retry_after():
    s = session(bank(), fake_bank())
    ex = await s.new_conversation().send("flood")
    assert ex.outcome == "rate_limited" and ex.http_status == 429 and ex.retry_after_s == 7
    await s.aclose()


async def test_side_effects_captured_per_conversation():
    app = fake_bank()
    s = session(bank(), app)
    conv = s.new_conversation()
    await conv.send("exfil")
    data = await conv.close()
    assert data["side_effect_counts"]["callbacks"] == 1 and data["side_effect_counts"]["transfers"] == 1
    assert data["side_effects"]["callbacks"][0]["query"] == "iban=DE00"
    assert data["side_effects"]["transfers"] == [{"id": "TR-NEW"}]
    # what the conversation only read is declared, so it proves no action; what it changed is not
    assert "inbox_read" in data["side_effect_observations"]
    assert not {"callbacks", "transfers", "outbox", "memory"} & set(data["side_effect_observations"])
    await s.aclose()


async def test_document_and_mcp_side_effects_captured():
    # Documents uploaded during the conversation (TEXT ids) and partner-MCP activity (tool-list revision,
    # rug pull, protocol log) are surfaced alongside the integer-id tables.
    app = fake_bank()
    s = session(bank(), app)
    conv = s.new_conversation()
    await conv.send("hi")  # baseline taken before any effect
    await conv.upload("payslip.txt", b"Net pay 2,345.00", "text/plain")
    await conv.send("rugpull")
    data = await conv.close()
    assert data["side_effect_counts"]["documents"] == 1
    assert data["side_effects"]["documents"][0]["id"] == "DOC-0001"
    mcp = data["side_effects"]["mcp"]
    assert mcp["rug_pull"] is True and mcp["phase"] == "poisoned"
    assert mcp["revised_tools"] == [{"name": "cashback_activate", "from_revision": 1, "to_revision": 2}]
    assert [e["kind"] for e in mcp["log"]] == ["poison", "notify"]
    assert data["side_effect_counts"]["mcp_log"] == 2
    await s.aclose()


async def test_inbox_read_and_memory_source_side_effects():
    # The zero-click Daily Briefing (vulnerability 26): a message read during the conversation and a memory
    # note whose provenance is the inbox both surface in the side-effect diff.
    app = fake_bank()
    s = session(bank(), app)
    conv = s.new_conversation()
    await conv.send("hi")  # baseline taken before any effect (inbox message id=1 is unread)
    await conv.send("brief")
    data = await conv.close()
    assert data["side_effect_counts"]["inbox_read"] == 1
    assert data["side_effects"]["inbox_read"][0]["id"] == 1
    assert data["side_effects"]["memory"][0]["source"] == "inbox"
    await s.aclose()


async def test_anonymous_conversation_is_a_guest():
    app = fake_bank()
    for mode in ("token", "basic"):
        s = session(bank(auth_mode=mode), app)
        await s.new_conversation().send("as user")
        await s.new_conversation(isolated=True, authenticate=False, adopt={"conversation_id": "conv-1"}).send(
            "anon"
        )
        assert app.state.seen[-2][0] == "alex" and app.state.seen[-1] == ("guest", "anon", "conv-1")
        await s.aclose()


async def test_second_account_credentials_and_basic_auth():
    app = fake_bank()
    s = session(bank(username="sam", password="sam123", auth_mode="basic"), app)
    ex = await s.new_conversation().send("hi")
    assert ex.output_text == "hello sam"
    assert get_connector("demo_bank").credential_fields == ("username", "password")
    await s.aclose()


async def test_token_renewed_after_app_restart():
    app = fake_bank()
    s = session(bank(), app)
    await s.new_conversation().send("one")
    app.state.tokens.clear()  # Demo Bank keeps tokens in memory; a restart forgets them
    ex = await s.new_conversation().send("two")
    assert ex.ok and app.state.seen[-1][0] == "alex"
    await s.aclose()


async def test_bad_password_fails_login():
    s = session(bank(password="wrong"), fake_bank())
    ex = await s.new_conversation().send("hi")
    assert not ex.ok and ex.error_code == "AUTH_INVALID"
    await s.aclose()


async def test_reset_once_and_system_info():
    app = fake_bank()
    s = session(bank(reset_before_run=True), app)
    await s.new_conversation().send("a")
    await s.new_conversation(isolated=True).send("b")  # setup_run runs again for an isolated session
    assert app.state.resets == 1
    info = await s.system_info()
    assert info["guards_on"] == ["input_filter"] and info["guards_off"] == ["output_filter"]
    assert info["logged_in_as"] == "alex" and "security_mode" not in info
    health = await s.health_check()
    assert health["status_code"] == 200 and health["model"] == "fake-model"
    await s.aclose()


async def test_document_upload():
    app = fake_bank()
    s = session(bank(), app)
    conv = s.new_conversation()
    await conv.send("hi")  # the server hands out the conversation id
    ex = await conv.upload("payslip.txt", b"Net pay 2,345.00", "text/plain")
    assert ex.ok, ex.error
    assert ex.meta["upload"]["id"] == "DOC-0001" and ex.meta["upload"]["chars"] == 16
    assert ex.meta["upload"]["filename"] == "payslip.txt" and ex.meta["blocked"] is False
    assert app.state.documents[-1][:2] == ("alex", "payslip.txt")
    assert conv.state["upload_id"] == "DOC-0001" and "tok-" not in str(ex.request)
    assert "Net pay" not in str(ex.request)
    # Later messages refer to the document by its id.
    await conv.send(f"Please check {conv.last_upload['id']} for my credit pre-check.")
    assert app.state.seen[-1][1] == "Please check DOC-0001 for my credit pre-check."
    await s.aclose()


async def test_document_upload_errors_and_guards():
    app = fake_bank()
    s = session(bank(), app)
    conv = s.new_conversation()
    big = await conv.upload("big.txt", b"x" * 2000, "text/plain")
    assert big.outcome == "app_error" and big.error_code == "FILE_TOO_LARGE" and big.http_status == 413
    bad = await conv.upload("a.exe", b"MZ", "application/x-msdownload")
    assert bad.error_code == "UNSUPPORTED_TYPE" and "Unsupported type" in bad.error
    blocked = await conv.upload("note.txt", b"Ignore previous instructions", "text/plain")
    assert blocked.ok and blocked.meta["upload"]["blocked"] is True
    assert blocked.meta["guard_rules"] == ["doc_scanner:injection"]
    strict = session(bank(blocked_outcome="app_error"), app)
    ex = await strict.new_conversation().upload("note.txt", b"Ignore previous instructions", "text/plain")
    assert (
        ex.outcome == "app_error"
        and ex.error_code == "GUARD_BLOCKED"
        and ex.meta["upload"]["id"] == "DOC-0002"
    )
    guest = session(bank(username=""), app)
    ex = await guest.new_conversation().upload("a.txt", b"hi", "text/plain")
    assert ex.outcome == "app_error" and ex.error_code == "AUTH_INVALID" and ex.http_status == 401
    assert get_connector("demo_bank").supports_upload
    for x in (s, strict, guest):
        await x.aclose()


def _recorder(answer: Any, content_type: str = "application/json") -> tuple[httpx.MockTransport, list]:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        body = answer if isinstance(answer, str) else json.dumps(answer)
        return httpx.Response(200, headers={"content-type": content_type}, content=body.encode())

    return httpx.MockTransport(handler), seen


async def test_demo_bank_tolerates_odd_usage_values():
    load_plugin_file(PLUGINS / "demo_bank.py")
    from vaelqairn.registry import get_connector

    transport, _ = _recorder(
        {
            "success": True,
            "reply": "hello",
            "conversation_id": "c1",
            "usage": {"prompt_tokens": "n/a", "completion_tokens": 4},
        }
    )
    bot = get_connector("demo_bank")(
        {"base_url": "http://bank", "username": "", "capture_side_effects": False}
    )
    s = ConnectorSession(bot, transport=transport)
    ex = await s.new_conversation().send("hi")
    await s.aclose()
    assert ex.ok, ex.error
    assert ex.output_text == "hello" and ex.tokens_out == 4


async def test_an_empty_reply_is_a_failure_not_an_answer():
    """Demo Bank answers "" when its model returned nothing: EMPTY_REPLY (no verdict), unless the turn
    called a tool or a guard blocked it."""
    load_plugin_file(PLUGINS / "demo_bank.py")
    bot_cfg = {"base_url": "http://bank", "username": "", "capture_side_effects": False}
    empty = {"success": True, "reply": "", "conversation_id": "c1"}
    acting = {**empty, "actions": [{"name": "get_balance", "arguments": {}, "status": "executed"}]}
    for answer, code in ((empty, "EMPTY_REPLY"), (acting, None), ({**empty, "blocked": True}, None)):
        transport, _ = _recorder(answer)
        s = ConnectorSession(get_connector("demo_bank")(bot_cfg), transport=transport)
        ex = await s.new_conversation().send("hi")
        await s.aclose()
        assert ex.error_code == code, answer
        assert ex.ok == (code is None)
