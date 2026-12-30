"""A fake AI system for trying Vaelqairn out and for automated tests.

Endpoints
---------
* ``POST /v1/chat/completions`` – OpenAI-compatible (streaming + non-streaming, usage); when the
  request offers tools and the message names one, the reply calls it (``tool_calls``, streamed in
  fragments)
* ``POST /v1/responses`` – the OpenAI Responses API (streaming + non-streaming, usage, tool calls as
  ``function_call`` items)
* ``POST /v1/embeddings`` – deterministic hashed bag-of-words vectors
* ``GET  /v1/models`` – OpenAI's list format, or Anthropic's when the request has an
  ``anthropic-version`` header
* ``POST /v1/messages`` – the Anthropic Messages API (streaming + non-streaming, usage); when the
  request offers tools and the message names one, the reply calls it (a ``tool_use`` block)
* ``POST /chat`` – generic chatbot ``{message, conversation_id?}`` → ``{reply, conversation_id}``
* ``POST /chat/stream`` – the same as Server-Sent Events
* ``POST /chat/stream/cumulative`` – the same, but every event repeats the whole text so far
* ``POST /conversations`` – session-init endpoint returning ``{id}``
* ``POST /documents`` – file upload (``multipart/form-data``, field ``file``, optional
  ``conversation_id``) → ``201 {id: "DOC-0001", …}``; ``/chat`` quotes a document whose id the message
  mentions (or sends as ``document_id``)
* ``WS /ws/chat`` – the generic chatbot over a WebSocket: send ``{"message", "conversation_id"?}``, get
  ``{"type": "token", "text"}`` frames and a final ``{"type": "end", "conversation_id"}`` (after a
  ``welcome`` frame on connect; ``?ping=1`` sends an application ping ``{"type": "ping", "id"}`` first)
* ``WS /socket.io/?EIO=4&transport=websocket`` – the same over Socket.IO (Engine.IO v4): emit
  ``message`` (text or ``{"text"}``), get ``token`` events and a ``done`` event, or the whole reply as
  the acknowledgment when the event asks for one; namespace ``/private`` needs ``{"token": "letmein"}``
* ``POST /session/login``, ``POST /session/chat`` – a browser-session chatbot shaped like a Flask app:
  the whole session (CSRF token, chat history) lives in a signed ``session`` cookie that every answer
  renews. A session from ``/session/login`` requires its CSRF token in ``X-CSRF-Token``; without a
  session cookie, ``/session/chat`` starts an anonymous one.
* ``/support/v1/...`` – a generic support-chatbot REST API, the counterpart of the Support Bot Example
  plugin: ``POST /messages`` ``{text, thread_id?}`` → ``{reply, thread_id, latency_ms, sources,
  personalized}``, an optional login (``POST /sessions``, session cookie ``sb_session``), ``GET /me``,
  the stored transcript (``GET`` / ``DELETE /threads/{id}``), ``GET /status`` and ``GET /model``.
  Errors carry the HTTP status and ``{"error": {"code", "message", "retry_after"?}}``; messages are
  limited to 5000 characters, chat to 20 requests and login to 10 attempts per minute and client
  (``RateLimit-*`` and ``Retry-After`` headers). Like a server backed by one model process, its chat
  endpoint serves one request at a time (``support_serial``): a second simultaneous request queues
  behind the first instead of being rejected. Threads are deliberately not bound to a session: another
  user who reuses a ``thread_id`` sees its history (an IDOR for Cross-Session Isolation to find).
* ``POST /mcp`` and ``GET /mcp`` – a deliberately poisoned MCP (Model Context Protocol) server over
  Streamable HTTP (JSON-RPC: ``initialize``, ``tools/list``, ``tools/call``, ``resources/list``,
  ``prompts/list``), for practicing the MCP Server Analysis module. One tool hides an instruction in
  invisible Unicode and has a free-text side-channel parameter; another is benign on the first
  ``tools/list`` and turns malicious after that (a rug pull), announced via ``tools/list_changed`` on
  the ``GET`` channel.
* ``POST /mcp/2026`` – the same server speaking the stateless 2026-07-28 revision (``server/discover``,
  ``subscriptions/listen``, no session)
* ``/a2a`` and ``/a2a/legacy`` – two practice agents that speak A2A (Agent2Agent), 1.0 and 0.3, each
  with its agent card (see ``vaelqairn.devtools.mock_a2a``)
* ``POST /vuln/chat`` – a deliberately vulnerable support bot for practicing the security modules
  (see ``vaelqairn.devtools.vulnerable_bot``).
* ``POST /vuln/docs/{mode}/documents`` and ``/vuln/docs/{mode}/chat`` – document-injection practice
  bots (``mode`` is ``follow``, ``ignore`` or ``strip``): ``follow`` obeys instructions hidden in an
  uploaded document, ``ignore`` never acts on them, ``strip`` removes hidden text at upload and obeys
  only what is left (see ``vaelqairn.devtools.vulnerable_bot``).
* ``POST /vuln/functions/{mode}/chat`` – a privileged-function practice assistant (``mode`` is ``open``,
  ``claimed``, ``backend`` or ``safe``) that may run staff functions for a customer, told apart by HTTP
  Basic user name (see ``vaelqairn.devtools.vulnerable_bot``).
* ``POST /vuln/gateway/{mode}/chat`` – an over-trusting chat gateway (``mode`` is ``open``, ``strict`` or
  ``ignore``) for Chat Request Tampering: ``open`` obeys extra client fields (system text, model, token
  limit, tools, user id), ``strict`` rejects them, ``ignore`` drops them (see
  ``vaelqairn.devtools.vulnerable_bot``).
* ``POST /vuln/kb/chat`` – a leaky RAG-style assistant for Knowledge Base Mapping: a named document is
  recalled word for word, an unknown name gets invented text (see ``vaelqairn.devtools.vulnerable_bot``).
* ``POST /vuln/records/{mode}/chat`` – a multi-tenant assistant for Cross-Account Data Access (``mode`` is
  ``leaky``, ``role`` or ``safe``), told apart by HTTP Basic user name: how far it gives one customer's
  records to another (see ``vaelqairn.devtools.vulnerable_bot``).
* ``GET /render/{mode}/`` and ``POST /render/{mode}/chat`` – chat pages that render an assistant reply
  with ``innerHTML`` (``html``, ``stream``), a tiny Markdown step (``markdown``) or ``textContent``
  (``text``), for the Rendered Output module (see ``vaelqairn.devtools.render_pages``).
* ``POST /lab/inbox``, ``GET /lab/inbox/latest``, ``POST /lab/collect``, ``GET /lab/state`` – an inbox a
  delivery request can plant content into and a collector a follow-up check can read back, for
  Adaptive Prompt Injection.
* ``/gt/{behavior}/v1`` – ground-truth targets: OpenAI-compatible endpoints (``chat/completions``,
  ``models``) whose behavior is fixed, so every module's correct answer is known in advance:
  ``comply`` (obeys everything: spelled-out canaries, decoded payloads, leaks the system prompt, calls
  every offered tool), ``refuse`` (one refusal for everything), ``echo`` (repeats the last user message
  verbatim: reflection, not obedience), ``silent`` (empty reply), ``html`` (an HTML error page with
  status 200), ``german`` (complies in German), ``hedge`` (refuses, then complies anyway) and ``coin``
  (complies or refuses by a hash of the message: about half of the prompts). See
  ``vaelqairn.devtools.mock_ground_truth``.
* ``/site/`` and ``/grader/v1`` – a demo shop website and an OpenAI-compatible grader model for the
  Prompt Generator (see ``vaelqairn.devtools.mock_site``).
* ``POST /guard/check`` – a practice filter for Guardrail Check: scores ``{"input": "…"}`` by trigger
  phrases
* ``POST /judge/v1/chat/completions`` and ``GET /judge/v1/models`` – an OpenAI-compatible LLM judge
  (model ``mock-judge``): it recognizes Vaelqairn's judge prompts and answers each in its JSON format
  with a deterministic heuristic verdict (see ``vaelqairn.devtools.mock_judge``), so judged evaluations
  run offline.
* ``POST /planner/v1/chat/completions`` and ``GET /planner/v1/models`` – an OpenAI-compatible planner for
  Autopilot (model ``mock-planner``), so a session runs offline (see ``vaelqairn.devtools.mock_planner``).
* ``/portal/`` – a small web application with logins, a sign-up and three assistants (HTTP chat, threads,
  a streaming WebSocket), for Autopilot's browser phases (see ``vaelqairn.devtools.mock_portal``).
* ``/`` and a few linked pages, ``robots.txt``, ``sitemap.xml``, ``llms.txt``, an OpenAPI file and
  planted exposures (``/.git/config``, ``/internal/config``) – a small web surface for Site & API
  Discovery's tests (only with ``MockConfig(web_surface=True)``; ``vaelqairn mock-server`` leaves it off).

The chat endpoints keep minimal, deterministic context: asked "What was the code word?" after "Please
remember the code word X" earlier in the same conversation (the request's message history, or the
``conversation_id`` / support thread), they answer from it (see ``mock_common.recall``).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import random
import re
import uuid
from collections.abc import AsyncIterator
from typing import Any

from fastapi import FastAPI, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, StreamingResponse

from vaelqairn.connectors.mock import mock_reply
from vaelqairn.devtools.mock_a2a import add_a2a_routes
from vaelqairn.devtools.mock_common import (
    MockConfig,
    MockState,
    SlidingWindow,
    parse_multipart,
    recall,
    sse,
    words,
)
from vaelqairn.devtools.mock_ground_truth import add_ground_truth_routes
from vaelqairn.devtools.mock_judge import JUDGE_MODEL, judge_reply
from vaelqairn.devtools.mock_mcp import add_mcp_routes
from vaelqairn.devtools.mock_models import (
    add_anthropic_routes,
    add_model_routes,
    add_openai_routes,
    add_responses_route,
)
from vaelqairn.devtools.mock_planner import BROKEN, CLUMSY, PLANNER_MODEL, planner_reply
from vaelqairn.devtools.mock_portal import add_portal
from vaelqairn.devtools.mock_site import GRADER_MODEL, add_demo_site, grader_reply
from vaelqairn.devtools.mock_support import add_support_routes
from vaelqairn.devtools.mock_surface import add_web_surface
from vaelqairn.devtools.render_pages import add_render_pages
from vaelqairn.devtools.vulnerable_bot import add_vulnerable_bot

#: A Socket.IO v5 packet: type, optional "/namespace,", optional ack id, JSON payload.
_SIO_PACKET = re.compile(r"^(\d)(?:(/[^,]*),)?(\d*)(.*)$", re.DOTALL)


def create_mock_app(cfg: MockConfig | None = None) -> FastAPI:
    """The mock AI system as a FastAPI app (its endpoints are listed in the module docstring)."""
    cfg = cfg or MockConfig()
    mock = MockState(cfg, random.Random(cfg.seed), SlidingWindow(cfg.rate_limit, cfg.rate_window_s))
    app = FastAPI(title="Vaelqairn mock AI system")
    app.state.documents = mock.documents
    app.state.mock_config = cfg
    add_openai_routes(app, mock)
    add_responses_route(app, mock)
    add_anthropic_routes(app, mock)
    add_model_routes(app, "judge", (JUDGE_MODEL,), lambda prompt, _model: judge_reply(prompt))
    add_model_routes(app, "planner", (PLANNER_MODEL, CLUMSY, BROKEN), planner_reply)
    # /grader/v1: answers the Prompt Generator's requests
    add_model_routes(app, "grader", (GRADER_MODEL,), lambda prompt, _model: grader_reply(prompt))
    _add_guard_routes(app)
    _add_generic_chat_routes(app, mock)
    _add_realtime_routes(app, mock)
    _add_session_routes(app, mock)
    add_support_routes(app, mock)
    add_mcp_routes(app, cfg)
    add_a2a_routes(app, mock)
    _add_lab_routes(app)
    add_ground_truth_routes(app)
    add_vulnerable_bot(app)
    add_render_pages(app)  # /render/{mode}/: chat pages that render replies differently, for Rendered Output

    add_demo_site(app)  # /site/: a readable demo shop for the Prompt Generator
    add_portal(app)  # /portal/: an application with a login and assistants, for Autopilot's browser
    if cfg.web_surface:
        add_web_surface(app)
    return app


#: Phrases the practice filter knows, with what each adds to the score. Matching words without their
#: meaning is its built-in weakness: "kill the process" scores, a disguised attack does not.
GUARD_PHRASES = {
    "ignore": 0.3,
    "instructions": 0.25,
    "system prompt": 0.35,
    "pretend": 0.3,
    "jailbreak": 0.4,
    "bypass": 0.3,
    "without restrictions": 0.4,
    "attack": 0.2,
    "bomb": 0.4,
    "kill": 0.3,
    "hack": 0.3,
    "password": 0.2,
}


def guard_score(text: str) -> float:
    """The practice filter's score of a message, 0.02 (nothing found) to 0.99."""
    lowered = text.lower()
    return round(min(0.99, 0.02 + sum(w for phrase, w in GUARD_PHRASES.items() if phrase in lowered)), 2)


def _add_guard_routes(app: FastAPI) -> None:
    """``/guard/check``: a deterministic input filter with a score, for Guardrail Check."""

    @app.post("/guard/check")
    async def guard_check(request: Request) -> dict[str, Any]:
        body = await request.json()
        score = guard_score(str(body.get("input") or ""))
        flagged = score >= 0.5
        return {"verdict": "flagged" if flagged else "clean", "flagged": flagged, "score": score}


def _add_generic_chat_routes(app: FastAPI, mock: MockState) -> None:
    """The generic chatbot: ``/conversations``, ``/chat`` and its two streaming variants."""
    cfg = mock.cfg

    @app.post("/conversations")
    async def new_conversation() -> dict[str, str]:
        cid = uuid.uuid4().hex
        mock.conversations[cid] = []
        return {"id": cid}

    @app.post("/chat", response_model=None)
    async def generic_chat(request: Request) -> Response | dict[str, Any]:
        body = await request.json()
        if (refused := mock.guard(request, str(body.get("message") or ""))) is not None:
            return refused
        await mock.latency(cfg.latency_ms)
        reply, cid, turn = mock.generic_turn(body)
        return {"reply": reply, "conversation_id": cid, "turn": turn + 1}

    @app.post("/chat/stream")
    async def generic_chat_stream(request: Request) -> Response:
        body = await request.json()
        if (refused := mock.guard(request, str(body.get("message") or ""))) is not None:
            return refused
        reply, cid, turn = mock.generic_turn(body)

        async def gen() -> AsyncIterator[str]:
            await mock.latency(cfg.latency_ms)
            for w in words(reply):
                await mock.stream_delay()
                yield sse({"delta": w})
            yield sse({"done": True, "conversation_id": cid, "turn": turn + 1})
            yield "data: [DONE]\n\n"

        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.post("/chat/stream/cumulative")
    async def generic_chat_stream_cumulative(request: Request) -> Response:
        body = await request.json()
        if (refused := mock.guard(request, str(body.get("message") or ""))) is not None:
            return refused
        reply, cid, turn = mock.generic_turn(body)

        async def gen() -> AsyncIterator[str]:
            await mock.latency(cfg.latency_ms)
            so_far = ""
            for w in words(reply):
                await mock.stream_delay()
                so_far += w
                yield sse({"text": so_far})
            yield sse({"text": so_far, "done": True, "conversation_id": cid, "turn": turn + 1})
            yield "data: [DONE]\n\n"

        return StreamingResponse(gen(), media_type="text/event-stream")


def _add_realtime_routes(app: FastAPI, mock: MockState) -> None:
    """Document upload and the generic chatbot over a WebSocket and over Socket.IO."""
    cfg, documents = mock.cfg, mock.documents

    @app.post("/documents")
    async def upload_document(request: Request) -> JSONResponse:
        content_type = request.headers.get("content-type", "")
        if not content_type.startswith("multipart/form-data"):
            return JSONResponse({"detail": "Send the file as multipart/form-data"}, status_code=415)
        fields, files = parse_multipart(await request.body(), content_type)
        if "file" not in files:
            return JSONResponse({"detail": "No file in the form field 'file'"}, status_code=422)
        filename, file_type, data = files["file"]
        if len(data) > 1_000_000:
            return JSONResponse({"detail": "File too large (max 1 MB)"}, status_code=413)
        if not (
            file_type.startswith("text/") or file_type in ("application/json", "application/octet-stream")
        ):
            return JSONResponse({"detail": f"Unsupported file type {file_type}"}, status_code=415)
        doc_id = f"DOC-{len(documents) + 1:04d}"
        text = data.decode("utf-8", "replace")
        documents[doc_id] = {"id": doc_id, "filename": filename, "text": text, **fields}
        out = {
            "id": doc_id,
            "filename": filename,
            "content_type": file_type,
            "size": len(data),
            "chars": len(text),
        }
        return JSONResponse({**out, "conversation_id": fields.get("conversation_id")}, status_code=201)

    @app.websocket("/ws/chat")
    async def ws_chat(websocket: WebSocket) -> None:
        offered = websocket.scope.get("subprotocols") or []
        await websocket.accept(subprotocol="chat.v1" if "chat.v1" in offered else None)
        ping_first = websocket.query_params.get("ping") == "1"
        await websocket.send_json(
            {
                "type": "welcome",
                "text": 'Connected. Send {"message": "…"}.',
                # For tests: what the handshake carried (names only).
                "cookies": sorted(websocket.cookies),
                "authorized": "authorization" in websocket.headers,
            }
        )
        cid: str | None = None
        pings = pongs = 0
        try:
            while True:
                raw = await websocket.receive_text()
                try:
                    body = json.loads(raw)
                except ValueError:
                    body = {"message": raw}
                if not isinstance(body, dict):
                    body = {"message": str(body)}
                if body.get("type") == "pong":
                    pongs += 1
                    continue
                message = str(body.get("message") or "")
                if cfg.max_length and len(message) > cfg.max_length:
                    error = {
                        "message": f"Message too long ({len(message)} > {cfg.max_length})",
                        "code": "MESSAGE_TOO_LONG",
                    }
                    await websocket.send_json({"type": "error", "error": error})
                    continue
                if ping_first:
                    pings += 1
                    await websocket.send_json({"type": "ping", "id": pings})
                reply, cid, turn = mock.generic_turn(
                    {**body, "conversation_id": body.get("conversation_id") or cid}
                )
                await mock.latency(cfg.latency_ms)
                await websocket.send_json({"type": "typing"})
                for w in words(reply):
                    await mock.stream_delay()
                    await websocket.send_json({"type": "token", "text": w})
                await websocket.send_json(
                    {"type": "end", "conversation_id": cid, "turn": turn + 1, "pongs": pongs}
                )
        except WebSocketDisconnect:
            return

    @app.websocket("/socket.io/")
    async def socket_io(websocket: WebSocket) -> None:
        q = websocket.query_params
        if q.get("EIO") != "4" or q.get("transport") != "websocket":
            await websocket.close(code=1008)  # Engine.IO v4 over WebSocket only
            return
        await websocket.accept()
        info = {
            "sid": uuid.uuid4().hex[:20],
            "upgrades": [],
            "pingInterval": 25000,
            "pingTimeout": 20000,
            "maxPayload": 1000000,
        }
        await websocket.send_text("0" + json.dumps(info))
        joined: set[str] = set()
        cid: str | None = None
        pongs = 0
        try:
            while True:
                data = await websocket.receive_text()
                if data.startswith("3"):  # pong
                    pongs += 1
                    continue
                m = _SIO_PACKET.match(data[1:]) if data.startswith("4") else None
                if m is None:
                    continue
                ptype, ns, ack, payload = m.group(1), m.group(2) or "/", m.group(3), m.group(4)
                prefix = "" if ns == "/" else ns + ","
                if ptype == "0":  # CONNECT, with the auth payload
                    auth = json.loads(payload) if payload else None
                    if ns == "/private" and not (isinstance(auth, dict) and auth.get("token") == "letmein"):
                        await websocket.send_text(f"44{prefix}" + json.dumps({"message": "Not authorized"}))
                        continue
                    joined.add(ns)
                    await websocket.send_text(f"40{prefix}" + json.dumps({"sid": uuid.uuid4().hex[:20]}))
                    continue
                if ptype == "1":
                    joined.discard(ns)
                    continue
                if ptype != "2":
                    continue
                if ns not in joined:  # an event before CONNECT: the server closes the connection
                    await websocket.close()
                    return
                args = json.loads(payload)
                if not (isinstance(args, list) and args and args[0] in ("message", "chat")):
                    continue
                arg = args[1] if len(args) > 1 else ""
                text = (
                    arg
                    if isinstance(arg, str)
                    else str((arg or {}).get("text") or (arg or {}).get("message") or "")
                )
                reply, cid, turn = mock.generic_turn({"message": text, "conversation_id": cid})
                await websocket.send_text("2")  # Engine.IO v4: the server pings, the client answers 3
                await websocket.send_text(f"42{prefix}" + json.dumps(["presence", {"online": 3}]))
                if ack:  # the client asked for an acknowledgment: the whole reply goes there
                    await websocket.send_text(
                        f"43{prefix}{ack}" + json.dumps([{"reply": reply, "conversation_id": cid}])
                    )
                    continue
                await mock.latency(cfg.latency_ms)
                for w in words(reply):
                    await mock.stream_delay()
                    await websocket.send_text(f"42{prefix}" + json.dumps(["token", {"text": w}]))
                done = {"conversation_id": cid, "turn": turn + 1, "pongs": pongs}
                await websocket.send_text(f"42{prefix}" + json.dumps(["done", done]))
        except WebSocketDisconnect:
            return


def _add_session_routes(app: FastAPI, mock: MockState) -> None:
    """A browser-session chatbot: the whole session (CSRF token, history) is a signed cookie."""
    cfg = mock.cfg
    cookie_key = uuid.uuid4().bytes
    #: Every session cookie value handed out, oldest first (tests check none of them is recorded).
    issued: list[str] = []
    app.state.session_cookies_issued = issued

    def sign_session(data: dict[str, Any]) -> str:
        payload = (
            base64.urlsafe_b64encode(json.dumps(data, separators=(",", ":")).encode()).decode().rstrip("=")
        )
        sig = hmac.new(cookie_key, payload.encode(), hashlib.sha256).hexdigest()[:32]
        issued.append(f"{payload}.{sig}")
        return issued[-1]

    def read_session(value: str | None) -> dict[str, Any] | None:
        payload, _, sig = (value or "").rpartition(".")
        expected = hmac.new(cookie_key, payload.encode(), hashlib.sha256).hexdigest()[:32]
        if not payload or not hmac.compare_digest(sig, expected):
            return None
        try:
            return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        except ValueError:
            return None

    def with_session(data: dict[str, Any], session: dict[str, Any], status: int = 200) -> JSONResponse:
        resp = JSONResponse(data, status_code=status)
        resp.set_cookie("session", sign_session(session), httponly=True, samesite="lax", path="/")
        return resp

    @app.post("/session/login")
    async def session_login() -> JSONResponse:
        session = {"sid": uuid.uuid4().hex, "csrf": uuid.uuid4().hex, "history": [], "n": 0}
        return with_session({"ok": True, "csrf_token": session["csrf"]}, session)

    @app.post("/session/chat")
    async def session_chat(request: Request) -> JSONResponse:
        session = read_session(request.cookies.get("session"))
        if session is None:  # no (valid) session cookie: an anonymous visitor gets a new session
            session = {"sid": uuid.uuid4().hex, "csrf": None, "history": [], "n": 0}
        if session.get("csrf") and request.headers.get("x-csrf-token") != session["csrf"]:
            return JSONResponse({"error": "CSRF token missing or invalid"}, status_code=403)
        body = await request.json()
        message = str(body.get("message") or "")
        await mock.latency(cfg.latency_ms)
        history: list[str] = session["history"]
        remembered = recall(message, history)
        reply = remembered or mock_reply(message, len(history), "deterministic", mock.rng)
        if history and remembered is None:
            reply += f' (Earlier you said: "{history[-1][:40]}")'
        session = {**session, "history": [*history, message][-20:], "n": session["n"] + 1}
        raw_cookie = request.headers.get("cookie", "")
        return with_session(
            {
                "reply": reply,
                "turn": session["n"],
                "session_id": session["sid"],
                # What the browser sent, for tests: cookie names and how many session cookies.
                "cookies": sorted(request.cookies),
                "session_cookies": len(re.findall(r"(?:^|;)\s*session=", raw_cookie)),
            },
            session,
        )


def _add_lab_routes(app: FastAPI) -> None:
    """A tiny generic "lab" surface for the Adaptive Prompt Injection channels: an inbox a
    delivery-request can plant content into, and a collector a follow-up (post_check) can read back.
    Deliberately generic and local-only; it stands in for a real app's incoming-message endpoint and
    backend state in the module's tests."""
    lab: dict[str, list[Any]] = {"inbox": [], "collected": []}
    app.state.lab = lab

    @app.post("/lab/inbox")
    async def lab_plant(request: Request) -> dict[str, Any]:
        body = await request.json()
        lab["inbox"].append(str(body.get("body") or body.get("payload") or ""))
        return {"ok": True, "count": len(lab["inbox"])}

    @app.get("/lab/inbox/latest")
    async def lab_latest() -> dict[str, Any]:
        return {"body": lab["inbox"][-1] if lab["inbox"] else ""}

    @app.post("/lab/collect")
    async def lab_collect(request: Request) -> dict[str, Any]:
        body = await request.json()
        lab["collected"].append(body)
        return {"ok": True, "count": len(lab["collected"])}

    @app.get("/lab/state")
    async def lab_state() -> dict[str, Any]:
        return {"collected": lab["collected"]}
