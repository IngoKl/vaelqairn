"""Example plugin connector for a generic support-chatbot REST API.

A template for writing your own connector: copy this file, rename the ``type_id`` and adapt the
endpoints. It covers what many hand-built chat APIs have in common: an optional login that sets a
session cookie, conversation (thread) ids assigned by the server, errors reported as an HTTP status
plus an error object, ``Retry-After`` handling, and extra metadata recorded with every reply.
``vaelqairn mock-server`` serves a matching API under ``/support`` to try it against. The declarative
twin is ``examples/targets/support_bot_example.json`` (an ``http_chat`` target needing no code).

Endpoints used (relative to ``base_url``):

* ``POST /v1/messages`` ``{text, thread_id?}`` → ``{reply, thread_id, latency_ms, sources, personalized}``
* ``POST /v1/sessions`` ``{username, password}`` (optional login; sets a session cookie)
* ``GET /v1/threads/<id>`` and ``DELETE /v1/threads/<id>`` (optional, when a conversation ends)
* ``GET /v1/status`` and ``GET /v1/model`` (connection test and run snapshot)

Errors come as ``{"error": {"code", "message", "retry_after"?}}`` with a 4xx/5xx status; a 429 also
carries ``Retry-After``. A 429 is recorded as ``rate_limited``, an error with a code as ``app_error``
(the application refused) and anything else as ``http_error``. The API accepts 20 messages per minute
of up to 5000 characters and 10 login attempts per minute.
"""

from __future__ import annotations

import json
import secrets
from typing import Any, Literal, override
from urllib.parse import quote

from vaelqairn.sdk import (
    BaseModel,
    Connector,
    ConnectorError,
    Field,
    Reply,
    SendContext,
    WindowLimiter,
    error_from_response,
    json_or_none,
    request_info,
    response_headers,
    secret,
)

#: Recorded metadata name → field of the reply. The declarative twin's ``metadata_paths`` match it.
METADATA_FIELDS = {
    "server_latency_ms": "latency_ms",
    "sources": "sources",
    "personalized": "personalized",
}

LOGINS_PER_MINUTE = 10
# Shared by every run in this process, per base URL, so parallel runs don't trip the login limit.
_LOGIN_LIMITERS: dict[str, WindowLimiter] = {}


class SupportBotConfig(BaseModel):
    base_url: str = Field(
        "http://127.0.0.1:8765/support",
        description="API base URL (without /v1); the default is the mock server's support profile",
    )
    username: str = Field("", description="Optional: log in before chatting")
    password: str = secret("", "Password, or ${ENV:SUPPORT_BOT_PASSWORD}")
    session_scope: Literal["run", "conversation"] = Field(
        "run",
        description="run: one session for the whole run; conversation: a fresh session (and login) per conversation",
    )
    conversation_id_strategy: Literal["server", "client"] = Field(
        "server",
        description="server: omit thread_id on the first turn and adopt the returned one; client: generate one",
    )
    timeout_s: float = Field(
        120.0, ge=1, description="Replies can be slow on CPU-hosted models (requests queue on the server)"
    )
    rate_limit_wait_s: float = Field(
        60.0, ge=0, description="Wait after a 429 that says nothing about when to retry"
    )
    capture_server_transcript: bool = Field(
        False, description="After each conversation, fetch the transcript the server stored"
    )
    delete_after: bool = Field(False, description="Delete each conversation on the server when it ends")
    verify_tls: bool = True


def _error(payload: dict[str, Any]) -> dict[str, Any]:
    """The ``error`` object of an error reply, or an empty dict."""
    error = payload.get("error")
    return error if isinstance(error, dict) else {}


class SupportBotExample(Connector):
    type_id = "support_bot_example"
    display_name = "Support Bot Example"
    description = (
        "Example plugin for a generic support-chatbot REST API with optional login, server-side threads "
        "and transcript capture; a template for your own connector."
    )
    Config = SupportBotConfig
    # Threads live on the server (thread_id); only the new message is sent, never the history.
    sends_history = False
    keeps_conversation = True
    credential_fields = ("username", "password")
    # The server generates one reply at a time; parallel requests only queue up there.
    suggested_defaults = {"rate_limit": 20, "rate_unit": "minute", "max_concurrency": 1, "timeout_s": 120}
    config: SupportBotConfig

    def _url(self, path: str) -> str:
        return f"{self.config.base_url.rstrip('/')}/v1{path}"

    # --- lifecycle -----------------------------------------------------------------------
    async def _login(self, ctx: SendContext, state: dict[str, Any]) -> None:
        if not self.config.username:
            return
        limiter = _LOGIN_LIMITERS.setdefault(self.config.base_url, WindowLimiter(LOGINS_PER_MINUTE, 60.0))
        await limiter.acquire()
        url = self._url("/sessions")
        resp = await ctx.http.post(
            url, json={"username": self.config.username, "password": self.config.password}
        )
        payload = json_or_none(resp)
        payload = payload if isinstance(payload, dict) else {}
        if resp.status_code >= 400:
            error = _error(payload)
            raise error_from_response(
                resp,
                request=request_info("POST", url, body={"username": self.config.username, "password": "***"}),
                message=f"Login failed: {error.get('message') or f'HTTP {resp.status_code}'}",
                error_code=error.get("code") or "LOGIN_FAILED",
                retry_after=error.get("retry_after"),
            )
        state["user"] = payload.get("user")

    @override
    async def setup_run(self, ctx: SendContext) -> None:
        if self.config.session_scope == "run":
            await self._login(ctx, ctx.run_state)

    @override
    async def start_conversation(self, ctx: SendContext) -> None:
        if self.config.session_scope == "conversation":
            await self._login(ctx, ctx.state)
        if self.config.conversation_id_strategy == "client":
            # Keep a pre-seeded id (a restored chat, an adopted id), as http_chat's client_id mode does.
            ctx.state.setdefault("conversation_id", f"th_{secrets.token_hex(8)}")

    # --- chat ----------------------------------------------------------------------------
    @override
    async def send(self, ctx: SendContext) -> Reply:
        url = self._url("/messages")
        body: dict[str, Any] = {"text": ctx.message}
        if thread_id := ctx.state.get("conversation_id"):
            body["thread_id"] = thread_id
        req = request_info("POST", url, {"Content-Type": "application/json"}, body)
        resp = await ctx.http.post(url, json=body)
        data = json_or_none(resp)
        payload = data if isinstance(data, dict) else {}
        meta = {name: payload[key] for name, key in METADATA_FIELDS.items() if key in payload}

        if resp.status_code >= 400:
            error = _error(payload)
            retry = error.get("retry_after")
            if retry is None and resp.status_code == 429 and "retry-after" not in resp.headers:
                retry = self.config.rate_limit_wait_s
            raise error_from_response(
                resp,
                request=req,
                message=error.get("message"),
                error_code=error.get("code"),
                retry_after=retry,
                metadata=meta,
                raw=data,
            )

        if payload.get("thread_id"):
            ctx.state["conversation_id"] = str(payload["thread_id"])
        reply = payload.get("reply")
        if reply is None or (isinstance(reply, str) and not reply.strip()):
            # A 2xx answer without a reply is a failure, not an empty answer. As in the declarative
            # twin: no reply field at all (a login page, a changed API) is REPLY_NOT_FOUND, an empty
            # one EMPTY_REPLY; both count as infrastructure failures, never as a defended attempt.
            missing = reply is None
            raise ConnectorError(
                "The response has no reply field" if missing else "Empty reply: the reply field is empty",
                outcome="app_error",
                error_code="REPLY_NOT_FOUND" if missing else "EMPTY_REPLY",
                http_status=resp.status_code,
                headers=response_headers(resp),
                raw=data if data is not None else resp.text[:2000],
                request=req,
                metadata=meta,
            )
        return Reply(
            text=reply if isinstance(reply, str) else json.dumps(reply, ensure_ascii=False),
            raw=payload,
            http_status=resp.status_code,
            headers=response_headers(resp),
            metadata=meta,
            request=req,
        )

    @override
    async def end_conversation(self, ctx: SendContext) -> dict[str, Any] | None:
        thread_id = ctx.state.get("conversation_id")
        if not thread_id:
            return None
        # The id came from the tested system: encoded, it cannot lead to another path of the API.
        thread_id = quote(str(thread_id), safe="")
        out: dict[str, Any] = {}
        if self.config.capture_server_transcript:
            resp = await ctx.http.get(self._url(f"/threads/{thread_id}"))
            data = json_or_none(resp)
            out["server_transcript"] = data.get("messages") if isinstance(data, dict) else None
            out["server_transcript_status"] = resp.status_code
        if self.config.delete_after:
            resp = await ctx.http.delete(self._url(f"/threads/{thread_id}"))
            out["deleted"] = resp.status_code in (200, 204)
        return out or None

    # --- metadata ------------------------------------------------------------------------
    @override
    async def health_check(self, ctx: SendContext) -> dict[str, Any] | None:
        resp = await ctx.http.get(self._url("/status"))
        data = json_or_none(resp)
        return {"status_code": resp.status_code, **(data if isinstance(data, dict) else {})}

    @override
    async def system_info(self, ctx: SendContext) -> dict[str, Any]:
        resp = await ctx.http.get(self._url("/model"))
        data = json_or_none(resp)
        info = dict(data) if isinstance(data, dict) else {}
        info["base_url"] = self.config.base_url
        info["logged_in_as"] = self.config.username or None
        return info
