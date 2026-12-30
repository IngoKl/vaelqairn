"""Declarative HTTP(S) chat connector — integrate a custom chatbot API without writing code.

Templates (URL, headers, query, body) support placeholders:

* ``{{message}}`` – the new user message
* ``{{conversation_id}}`` – per-conversation id (see ``conversation_mode``)
* ``{{history}}`` – full message list ``[{role, content}]`` including the new message (use as a whole
  JSON value); ``{{history_before}}`` – the same without the new message; ``{{history_pairs}}`` –
  earlier turns as ``[[user, assistant], …]``. ``history_item`` and ``history_roles`` reshape items.
* ``{{turn}}`` – 0-based turn index, ``{{uuid}}`` – a fresh UUID per request
* ``{{state.NAME}}`` – a value extracted by a setup request (e.g. a login token)
* ``{{cookie.NAME}}`` – a cookie's current (URL-decoded) value, e.g. a CSRF cookie the server rotates
* ``{{job.NAME}}`` – in a ``followup`` request: a value extracted from the first response
* ``{{remembered.NAME}}`` – a value that ``remember`` read from the answers to the previous message
* ``{{auth_username}}``, ``{{auth_password}}``, ``{{auth_token}}`` – the auth fields, for login
  setup requests; a target's second account replaces them (values are scrubbed from records)
* ``{{upload_id}}`` – the id of the conversation's latest upload (``null`` before one),
  ``{{upload_ids}}`` – all of them, as a list

File uploads (``upload``) are ``multipart/form-data`` requests, or JSON bodies with the file
base64-encoded; the id the system returns (``upload.id_path``) is recorded as ``meta.upload.id`` and
offered to later messages.

A string that consists of exactly one placeholder is replaced by the native value (so
``"{{history}}"`` becomes a JSON list). With ``omit_null_fields`` keys whose value resolves to
null are dropped — e.g. ``conversation_id`` is omitted on the first turn in ``server_id`` mode.

Some systems take the first message of a conversation with one request and the others with another:
``next_message`` describes the second, ``remember`` what each message must send back of the answers before.

Browser-session targets: ``secret_headers`` are headers whose values are secrets (masked like any
secret field), and ``cookies`` seed a cookie jar that the connector keeps itself, per conversation
or shared by the run (``cookie_scope``): cookies the server sets or renews (``Set-Cookie``, also on
setup and session-init requests) are sent back on the conversation's later requests. Without
``cookies`` the HTTP client's own jar applies, scoped by ``session_scope``.

The machinery shared with ``ws_chat`` lives in :mod:`vaelqairn.connectors.declarative`; this module
holds the HTTP specifics (the message request, re-login, the follow-up request).
"""

from __future__ import annotations

import asyncio
from typing import Any, override

import httpx
from pydantic import BaseModel

from vaelqairn.connectors.base import ConnectorError, Reply, RequestChange, SendContext
from vaelqairn.connectors.declarative import (
    DeclarativeConnector,
    FollowupRequest,
    NextMessageRequest,
    TemplateContext,
    encode_body,
    render_headers,
    render_path,
    render_template,
    render_url,
)
from vaelqairn.connectors.declarative.connector import JAR_KEY
from vaelqairn.connectors.declarative.http_config import STREAMED, HttpChatConfig
from vaelqairn.connectors.declarative.http_response import (
    raise_for_errors,
    reply_from_response,
    reply_from_stream,
)
from vaelqairn.connectors.declarative.mapping import (
    REMEMBERED,
    adopt_conversation_id,
    remember_values,
    response_shape,
)
from vaelqairn.connectors.declarative.outline import http_outline
from vaelqairn.connectors.http import body_preview, json_or_none, merged_headers, response_headers
from vaelqairn.connectors.json_paths import jget
from vaelqairn.connectors.outline import Outline

__all__ = ["HttpChat", "HttpChatConfig"]

#: Re-login bookkeeping (``relogin_on``), next to the login state it renews.
_LOGIN_GEN = "__login_generation__"
_RELOGIN_SPENT = "__relogin_spent__"
_RELOGIN_LOCK = "__relogin_lock__"
#: The parts of the follow-up request recorded with the message request.
_FOLLOWUP_RECORD = ("method", "url", "headers", "body")
#: What a message changes in the conversation's state.
_TURN_STATE = ("conversation_id", REMEMBERED)


class HttpChat(DeclarativeConnector[HttpChatConfig]):
    type_id = "http_chat"
    display_name = "HTTP Chat (Declarative)"
    description = (
        "Generic HTTP/HTTPS chatbot API configured with templates and JMESPath mappings — no code needed."
    )
    Config = HttpChatConfig

    def __init__(self, config: BaseModel | dict[str, Any]) -> None:
        super().__init__(config)
        # A system that takes later messages with a request of their own adds them to the conversation it keeps, and
        # so does one that wants to know which message the new one answers.
        self.keeps_conversation = self.keeps_conversation or self._links_messages

    @property
    def _links_messages(self) -> bool:
        return self._next is not None or bool(self.config.remember)

    @property
    def _next(self) -> NextMessageRequest | None:
        n = self.config.next_message
        return n if n is not None and n.url else None

    @override
    def outline(self) -> Outline:
        return http_outline(self.config)

    @override
    def config_warnings(self) -> list[str]:
        c = self.config
        if c.conversation_mode != "stateless" or self.sends_history or self._links_messages:
            return []
        out = [
            (
                "Single-turn: Conversation Mode is Stateless and no template uses {{history}} or {{history_before}}, "
                "so each message is sent without the earlier turns. Multi-turn modules then only work if the app "
                "keeps the conversation itself (e.g. in its session); Target Baseline's memory check shows whether "
                "it does."
            )
        ]
        if c.session_scope == "run" or any(v for v in c.cookies.values()):
            shared_by = (
                "Session Scope Run"
                if c.session_scope == "run"
                else "every conversation starts from the same Cookies"
            )
            out.append(
                f"All conversations share one server session ({shared_by}). If the app keeps the chat in its "
                "session, conversations are not independent: use Session Scope Conversation with a login setup "
                "request, or a Client ID / Session Init conversation mode. Target Baseline's isolation check "
                "tests this."
            )
        return out

    @override
    def can_change_requests(self) -> bool:
        c = self.config
        n = self._next
        return (
            c.method != "GET"
            and isinstance(c.body_template, dict)
            and (n is None or (n.method != "GET" and isinstance(n.body, dict)))
        )

    # --- send ----------------------------------------------------------------------------------
    @override
    async def send(self, ctx: SendContext) -> Reply:
        if not self.config.url:
            raise ConnectorError("No URL configured", outcome="error", error_code="CONFIG")
        login = self._login_state(ctx)
        generation = login.get(_LOGIN_GEN, 0)
        before = {k: ctx.state.get(k) for k in _TURN_STATE}
        try:
            try:
                reply = await self._send_once(ctx)
            except ConnectorError as e:
                if not await self._relogin(ctx, e, generation):
                    raise
                self._restore(ctx, before)
                reply = await self._send_once(ctx)
        except BaseException:
            # The message has no reply, so the next one follows the last that had one.
            self._restore(ctx, before)
            raise
        if self._next is not None:
            ctx.state.setdefault(REMEMBERED, {})  # from now on the conversation continues
        login.pop(_RELOGIN_SPENT, None)  # the session works: a later expiry may log in again
        return reply

    def _restore(self, ctx: SendContext, before: dict[str, Any]) -> None:
        """Take back what a failed message left in the conversation's state: without a reply to its first message, a
        conversation that ``next_message`` would continue starts again."""
        if self._next is None:
            return
        for key, value in before.items():
            if value is None:
                ctx.state.pop(key, None)
            else:
                ctx.state[key] = value

    def _continues(self, ctx: SendContext) -> bool:
        """Whether this message goes to a conversation that exists already."""
        if self._next is None:
            return False
        # An adopted id (Cross-Session Isolation) names a conversation this session never started.
        return ctx.state.get(REMEMBERED) is not None or (
            self.config.conversation_mode == "server_id" and ctx.state.get("conversation_id") is not None
        )

    def _check_remembered(self, ctx: SendContext) -> None:
        known = ctx.state.get(REMEMBERED)
        if known is None:
            return  # an adopted conversation: only its id is known
        if missing := [name for name in self.config.remember if name not in known]:
            paths = ", ".join(f"'{name}' ({self.config.remember[name]})" for name in missing)
            raise ConnectorError(
                f"Remember: {paths} found nothing in the answers so far, and the next message needs it",
                outcome="app_error",
                error_code="REMEMBER_EMPTY",
            )

    def _login_state(self, ctx: SendContext) -> dict[str, Any]:
        """Where the setup requests keep their state: the run's, or the conversation's."""
        return ctx.run_state if self.config.session_scope == "run" else ctx.state

    async def _relogin(self, ctx: SendContext, error: ConnectorError, generation: int) -> bool:
        """``relogin_on``: run the setup requests again after a status that means the session expired.
        Once per expiry: until a message succeeds again, the next such status is returned as it is (so a
        target that always answers 403 is not logged in again for every message). Concurrent
        conversations sharing the login wait for one re-login."""
        c = self.config
        if not c.setup_requests or error.http_status not in c.relogin_on:
            return False
        login = self._login_state(ctx)
        lock = login.setdefault(_RELOGIN_LOCK, asyncio.Lock())
        async with lock:
            if login.get(_LOGIN_GEN, 0) == generation:  # else another conversation logged in again meanwhile
                if login.get(_RELOGIN_SPENT):
                    return False
                ctx.log(f"HTTP {error.http_status}: running the setup requests again (Relogin On)")
                for req in c.setup_requests:
                    await self._run_setup(ctx, req, login)
                login[_LOGIN_GEN] = generation + 1
                login[_RELOGIN_SPENT] = True
        if login is ctx.run_state:
            ctx.state.pop(JAR_KEY, None)  # the conversation's cookie jar starts again from the run's
        return True

    def _request(
        self,
        ctx: SendContext,
        tctx: TemplateContext,
        *,
        method: str,
        url: str,
        query: dict[str, str],
        headers: dict[str, str],
        body_template: Any,
        body_format: str,
        what: str = "body_template",
        change: RequestChange | None = None,
    ) -> tuple[str, dict[str, Any], dict[str, Any]]:
        """(URL, httpx keyword arguments, recorded request) for one templated request."""
        params = render_template(query, tctx) or None
        # The URL's own query string is kept (httpx would replace it with ``params``).
        url = render_url(url, tctx, params)
        body = (
            render_template(body_template, tctx, omit_null=self.config.omit_null_fields)
            if body_template is not None
            else None
        )
        if change is not None:
            body = self._changed(body, change)
        kwargs: dict[str, Any] = {"headers": headers}
        if method != "GET":
            kwargs.update(encode_body(body_format, body, what))
        # A GET sends no body: the record shows only what went out.
        sent_body = self._scrub(body) if method != "GET" else None
        return url, kwargs, self._record(ctx, method, url, headers, sent_body, query=params)

    async def _send_once(self, ctx: SendContext) -> Reply:
        c = self.config
        tctx = self._template_ctx(ctx)
        headers = merged_headers(self._headers(tctx), self._auth_headers())
        later = self._next if self._continues(ctx) else None
        if later is not None:
            self._check_remembered(ctx)
            headers = merged_headers(headers, render_headers(later.headers, tctx))
        method, followup = (later.method, later.followup) if later else (c.method, c.followup)
        url, kwargs, req = self._request(
            ctx,
            tctx,
            method=method,
            url=later.url if later else c.url,
            query=later.query if later else c.query,
            headers=headers,
            body_template=later.body if later else c.body_template,
            body_format=later.body_format if later else c.body_format,
            what="the next message's body" if later else "body_template",
            change=ctx.change,
        )
        if followup is not None and followup.url:
            return await self._send_followup(ctx, followup, tctx, method, url, kwargs, req)
        if c.response_type in STREAMED:
            return await self._stream(ctx, method, url, kwargs, req)
        async with self._open(ctx, method, url, **kwargs) as resp:
            pass
        return reply_from_response(c, ctx, resp, req, c.reply_path)

    async def _stream(
        self, ctx: SendContext, method: str, url: str, kwargs: dict[str, Any], req: dict[str, Any]
    ) -> Reply:
        async with self._open(ctx, method, url, stream=True, **kwargs) as resp:
            return await reply_from_stream(self.config, ctx, resp, req)

    # --- follow-up request -----------------------------------------------------------------------
    async def _send_followup(
        self,
        ctx: SendContext,
        f: FollowupRequest,
        tctx: TemplateContext,
        method: str,
        url: str,
        kwargs: dict[str, Any],
        req: dict[str, Any],
    ) -> Reply:
        """The message request, then the ``followup`` request that fetches the reply (polled until
        ``poll_until`` holds). The first request is what the result records; the follow-up is noted."""
        c = self.config
        async with self._open(ctx, method, url, **kwargs) as first:
            pass
        data = json_or_none(first)
        raise_for_errors(c, first, data, req)
        adopt_conversation_id(c, ctx.state, data, first)
        remember_values(c.remember, ctx.state, lambda path: jget(data, path), first)
        fctx: TemplateContext = {**tctx, "job": self._job_values(ctx, f, first, data, req)}
        headers = merged_headers(
            merged_headers(self._headers(fctx), render_headers(f.headers, fctx)), self._auth_headers()
        )
        furl, fkwargs, freq = self._request(
            ctx,
            fctx,
            method=f.method,
            url=f.url,
            query=f.query,
            headers=headers,
            body_template=f.body,
            body_format=f.body_format,
            what="the follow-up body",
        )
        record = {**req, "followup": {k: v for k, v in freq.items() if k in _FOLLOWUP_RECORD}}
        if c.response_type in STREAMED:
            return await self._stream(ctx, f.method, furl, fkwargs, record)
        until = render_path(f.poll_until, fctx)
        attempt = 0
        while True:
            attempt += 1
            async with self._open(ctx, f.method, furl, **fkwargs) as resp:
                pass
            record["followup"]["requests"] = attempt
            if not until or resp.status_code >= 400 or jget(json_or_none(resp), until):
                return reply_from_response(c, ctx, resp, record, render_path(c.reply_path, fctx))
            if attempt >= f.max_polls:
                raise ConnectorError(
                    f"Follow-up: poll_until '{until}' did not hold after {f.max_polls} requests",
                    outcome="timeout",
                    error_code="FOLLOWUP_TIMEOUT",
                    http_status=resp.status_code,
                    headers=response_headers(resp),
                    raw=body_preview(resp),
                    request=record,
                )
            await asyncio.sleep(f.poll_interval_s)

    def _job_values(
        self, ctx: SendContext, f: FollowupRequest, first: httpx.Response, data: Any, req: dict[str, Any]
    ) -> dict[str, Any]:
        """``{{job.NAME}}``: the follow-up's ``extract`` values from the first response."""
        job: dict[str, Any] = {}
        for name, spec in f.extract.items():
            value = self._extract(ctx, first, data, spec)
            if value in (None, ""):
                raise ConnectorError(
                    f"Follow-up: extract '{name}' ({spec}) found nothing in the first response "
                    f"(HTTP {first.status_code}, {response_shape(data, first)}){self._extract_note(spec)}",
                    outcome="app_error",
                    error_code="FOLLOWUP_EXTRACT_EMPTY",
                    http_status=first.status_code,
                    headers=response_headers(first),
                    raw=data if data is not None else body_preview(first),
                    request=req,
                )
            job[name] = value
        return job
