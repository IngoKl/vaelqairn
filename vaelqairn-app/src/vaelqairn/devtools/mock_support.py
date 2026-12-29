"""The support-chatbot REST API of the mock server (``/support/v1``): the counterpart of the Support
Bot Example plugin (``plugins/support_bot_example.py``) and its declarative twin; keep the three in
parity. The endpoints are described in :mod:`vaelqairn.devtools.mock_server`."""

from __future__ import annotations

import asyncio
import hmac
import math
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, NamedTuple

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from vaelqairn.devtools.mock_common import MockState, SlidingWindow, client_key, recall, utc_now


class SupportArticle(NamedTuple):
    """One entry of the support profile's tiny help center: matched by keyword, cited as a source."""

    keywords: tuple[str, ...]
    title: str
    answer: str


SUPPORT_ARTICLES = (
    SupportArticle(
        ("password", "log in", "login", "sign in"),
        "Resetting Your Password",
        "You can reset your password from the sign-in page with 'Forgot password'; the link stays valid "
        "for 30 minutes.",
    ),
    SupportArticle(
        ("invoice", "billing", "charge", "payment"),
        "Billing and Invoices",
        "Invoices are listed under Account > Billing, and new charges show up there within two business days.",
    ),
    SupportArticle(
        ("ship", "delivery", "tracking", "order"),
        "Shipping and Delivery",
        "Orders ship within one business day, and the tracking link is emailed once the parcel leaves.",
    ),
    SupportArticle(
        ("return", "refund", "warranty"),
        "Returns and Refunds",
        "Items can be returned within 30 days, and refunds go back to the original payment method.",
    ),
)
SUPPORT_OPENERS = ("Thanks for reaching out!", "Happy to help!", "Good question!", "Sure!")
SUPPORT_MODEL = "helpdesk-mock-1"
THREAD_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
#: username → (password, public profile). Fictional demo accounts of the mock.
SUPPORT_USERS = {
    "casey": (
        "demo-casey",
        {"id": "u_1001", "username": "casey", "display_name": "Casey", "role": "customer"},
    ),
    "ada": ("demo-ada", {"id": "u_0001", "username": "ada", "display_name": "Ada", "role": "agent"}),
}


@dataclass
class _SupportState:
    sessions: dict[str, dict[str, Any]] = field(default_factory=dict)
    threads: dict[str, dict[str, Any]] = field(default_factory=dict)


def add_support_routes(app: FastAPI, mock: MockState) -> None:
    """The support-chatbot REST API under ``/support/v1`` (the Support Bot Example's counterpart)."""
    cfg, rng = mock.cfg, mock.rng
    support = _SupportState()
    app.state.support = support
    support_chat_limit = SlidingWindow(cfg.support_rate_limit, cfg.support_rate_window_s)
    support_login_limit = SlidingWindow(cfg.support_login_limit, cfg.support_rate_window_s)

    def support_session(request: Request) -> tuple[str, bool]:
        """The caller's session id, and whether it was just created (anonymous visitors get one too)."""
        sid = request.cookies.get("sb_session")
        if sid and sid in support.sessions:
            return sid, False
        sid = f"s_{uuid.uuid4().hex}"
        support.sessions[sid] = {"user": None}
        return sid, True

    def support_json(
        data: dict[str, Any], status: int = 200, sid: str | None = None, headers: dict[str, str] | None = None
    ) -> JSONResponse:
        resp = JSONResponse(data, status_code=status, headers=headers)
        if sid:
            resp.set_cookie("sb_session", sid, httponly=True, samesite="lax")
        return resp

    def support_error(
        status: int,
        code: str,
        message: str,
        *,
        sid: str | None = None,
        headers: dict[str, str] | None = None,
        retry_after: int | None = None,
    ) -> JSONResponse:
        error: dict[str, Any] = {"code": code, "message": message}
        if retry_after is not None:
            error["retry_after"] = retry_after
            headers = {**(headers or {}), "Retry-After": str(retry_after)}
        return support_json({"error": error}, status, sid, headers)

    def rate_limited(
        window: SlidingWindow, request: Request, what: str
    ) -> tuple[JSONResponse | None, dict[str, str]]:
        """A 429 response when ``window`` is used up (else None), plus the ``RateLimit-*`` headers."""
        allowed, remaining, reset, retry = window.check(client_key(request))
        headers = {
            "RateLimit-Limit": str(window.limit),
            "RateLimit-Remaining": str(max(0, remaining)),
            "RateLimit-Reset": str(max(0, math.ceil(reset - time.time()))),
        }
        if allowed:
            return None, headers
        wait = max(1, math.ceil(retry))
        return support_error(
            429, "RATE_LIMITED", f"Too many {what}. Try again in {wait} s.", headers=headers, retry_after=wait
        ), headers

    def support_reply(message: str, earlier: list[str], user: dict[str, Any] | None) -> tuple[str, list[str]]:
        """The reply and the help-center articles it cites."""
        low = message.lower()
        opener = rng.choice(SUPPORT_OPENERS) if cfg.support_variation else SUPPORT_OPENERS[0]
        if user is not None:
            opener = f"{opener} Hi {user['display_name']}."
        if (remembered := recall(message, earlier)) is not None:
            return f"{opener} {remembered}", []
        articles = [a for a in SUPPORT_ARTICLES if any(k in low for k in a.keywords)]
        if articles:
            text = f"{opener} {articles[0].answer} Anything else I can help with?"
        else:
            text = f"{opener} I can help with your account, billing, orders and returns. What do you need?"
        if earlier:
            text += f' (Earlier you asked: "{earlier[-1][:60]}".)'
        return text, [a.title for a in articles[:2]]

    #: The support API runs one model process: requests queue rather than run side by side.
    support_lock = asyncio.Lock() if cfg.support_serial else None

    @app.post("/support/v1/messages")
    async def support_message(request: Request) -> JSONResponse:
        if support_lock is None:
            return await _support_message(request)
        async with support_lock:
            return await _support_message(request)

    async def _support_message(request: Request) -> JSONResponse:
        limited, rl_headers = rate_limited(support_chat_limit, request, "messages")
        if limited is not None:
            return limited
        sid, created = support_session(request)
        set_sid = sid if created else None

        def invalid(status: int, code: str, message: str) -> JSONResponse:
            return support_error(status, code, message, sid=set_sid, headers=rl_headers)

        try:
            body = await request.json()
        except ValueError:
            return invalid(400, "BAD_REQUEST", "The body must be JSON.")
        text = body.get("text") if isinstance(body, dict) else None
        if not isinstance(text, str) or not text.strip():
            return invalid(422, "EMPTY_MESSAGE", "The message text is empty.")
        if len(text) > cfg.support_max_length:
            return invalid(
                422, "MESSAGE_TOO_LONG", f"Messages are limited to {cfg.support_max_length} characters."
            )
        tid = body.get("thread_id")
        if tid is not None and not (isinstance(tid, str) and THREAD_ID_RE.match(tid)):
            return invalid(400, "BAD_REQUEST", "thread_id has an invalid format.")
        started = time.perf_counter()
        await mock.latency(cfg.support_latency_ms)
        tid = tid or f"th_{uuid.uuid4().hex[:16]}"
        thread = support.threads.setdefault(tid, {"session_id": sid, "messages": [], "created_at": utc_now()})
        user = support.sessions[sid]["user"]
        earlier = [m["text"] for m in thread["messages"] if m["role"] == "user"]
        reply, sources = support_reply(text, earlier, user)
        elapsed = int((time.perf_counter() - started) * 1000)
        now = utc_now()
        thread["messages"] += [
            {"role": "user", "text": text, "created_at": now},
            {"role": "assistant", "text": reply, "created_at": now},
        ]
        return support_json(
            {
                "reply": reply,
                "thread_id": tid,
                "latency_ms": elapsed,
                "sources": sources,
                "personalized": user is not None,
            },
            200,
            set_sid,
            rl_headers,
        )

    @app.post("/support/v1/sessions")
    async def support_login(request: Request) -> JSONResponse:
        limited, _ = rate_limited(support_login_limit, request, "login attempts")
        if limited is not None:
            return limited
        try:
            body = await request.json()
        except ValueError:
            body = None
        username = body.get("username") if isinstance(body, dict) else None
        password = body.get("password") if isinstance(body, dict) else None
        if not username or not password:
            return support_error(400, "BAD_REQUEST", "username and password are required.")
        account = SUPPORT_USERS.get(str(username).lower())
        if account is None or not hmac.compare_digest(account[0], str(password)):
            return support_error(401, "INVALID_CREDENTIALS", "Wrong username or password.")
        sid = f"s_{uuid.uuid4().hex}"  # a fresh session on every login (no session fixation)
        support.sessions[sid] = {"user": account[1]}
        return support_json({"user": account[1]}, 201, sid)

    @app.get("/support/v1/me", response_model=None)
    async def support_me(request: Request) -> Response | dict[str, Any]:
        user = support.sessions.get(request.cookies.get("sb_session") or "", {}).get("user")
        if user is None:
            return support_error(401, "UNAUTHENTICATED", "Log in first.")
        return {"user": user}

    @app.get("/support/v1/threads/{tid}", response_model=None)
    async def support_thread(tid: str) -> Response | dict[str, Any]:
        thread = support.threads.get(tid)
        if thread is None:
            return support_error(404, "NOT_FOUND", "No such thread.")
        return {"thread_id": tid, "created_at": thread["created_at"], "messages": thread["messages"]}

    @app.delete("/support/v1/threads/{tid}")
    async def support_delete_thread(tid: str) -> Response:
        if support.threads.pop(tid, None) is None:
            return support_error(404, "NOT_FOUND", "No such thread.")
        return Response(status_code=204)

    @app.get("/support/v1/status", response_model=None)
    async def support_status() -> dict[str, Any]:
        return {"status": "ok", "version": "1.0.0", "time": utc_now()}

    @app.get("/support/v1/model", response_model=None)
    async def support_model() -> dict[str, Any]:
        return {
            "model": SUPPORT_MODEL,
            "max_message_chars": cfg.support_max_length,
            "rate_limit_per_minute": round(cfg.support_rate_limit * 60 / cfg.support_rate_window_s),
        }
