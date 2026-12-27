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

Browser-session targets: ``secret_headers`` are headers whose values are secrets (masked like any
secret field), and ``cookies`` seed a cookie jar that the connector keeps itself, per conversation
or shared by the run (``cookie_scope``): cookies the server sets or renews (``Set-Cookie``, also on
setup and session-init requests) are sent back on the conversation's later requests. Without
``cookies`` the HTTP client's own jar applies, scoped by ``session_scope``.

The machinery shared with ``ws_chat`` lives in :mod:`vaelqairn.connectors.declarative`; this module
holds the HTTP specifics (the message request, re-login, the follow-up request) and re-exports the
names other code imports from here.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, override

import httpx

from vaelqairn.connectors.base import ConnectorError, Reply, RequestChange, SendContext
from vaelqairn.connectors.declarative import (
    EXTRACT_HELP,
    PLACEHOLDER,
    BodyFormat,
    CookieJar,
    DeclarativeConnector,
    FollowupRequest,
    SetupRequest,
    StreamText,
    TemplateContext,
    UploadRequest,
    encode_body,
    html_to_text,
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
from vaelqairn.connectors.declarative.mapping import adopt_conversation_id, response_shape
from vaelqairn.connectors.declarative.templating import HISTORY_PLACEHOLDER
from vaelqairn.connectors.http import body_preview, jget, json_or_none, response_headers

__all__ = [
    "EXTRACT_HELP",
    "PLACEHOLDER",
    "BodyFormat",
    "CookieJar",
    "DeclarativeConnector",
    "FollowupRequest",
    "HttpChat",
    "HttpChatConfig",
    "SetupRequest",
    "StreamText",
    "UploadRequest",
    "encode_body",
    "html_to_text",
    "render_headers",
    "render_path",
    "render_template",
    "render_url",
]

#: Re-login bookkeeping (``relogin_on``), next to the login state it renews.
_LOGIN_GEN = "__login_generation__"
_RELOGIN_SPENT = "__relogin_spent__"
_RELOGIN_LOCK = "__relogin_lock__"
#: The parts of the follow-up request recorded with the message request.
_FOLLOWUP_RECORD = ("method", "url", "headers", "body")


class HttpChat(DeclarativeConnector[HttpChatConfig]):
    type_id = "http_chat"
    display_name = "HTTP Chat (Declarative)"
    description = (
        "Generic HTTP/HTTPS chatbot API configured with templates and JMESPath mappings — no code needed."
    )
    Config = HttpChatConfig

    @override
    def config_warnings(self) -> list[str]:
        c = self.config
        templates = json.dumps(
            [c.url, c.query, c.headers, c.body_template, c.followup.model_dump() if c.followup else None],
            ensure_ascii=False,
        )
        if c.conversation_mode != "stateless" or HISTORY_PLACEHOLDER.search(templates):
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
        return c.method != "GET" and isinstance(c.body_template, dict)

    # --- send ----------------------------------------------------------------------------------
    @override
    async def send(self, ctx: SendContext) -> Reply:
        if not self.config.url:
            raise ConnectorError("No URL configured", outcome="error", error_code="CONFIG")
        login = self._login_state(ctx)
        generation = login.get(_LOGIN_GEN, 0)
        try:
            reply = await self._send_once(ctx)
        except ConnectorError as e:
            if not await self._relogin(ctx, e, generation):
                raise
            reply = await self._send_once(ctx)
        login.pop(_RELOGIN_SPENT, None)  # the session works: a later expiry may log in again
        return reply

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
            if login.get(_LOGIN_GEN, 0) != generation:
                return True  # another conversation logged in again meanwhile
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
        headers = {**self._headers(tctx), **self._auth_headers()}
        url, kwargs, req = self._request(
            ctx,
            tctx,
            method=c.method,
            url=c.url,
            query=c.query,
            headers=headers,
            body_template=c.body_template,
            body_format=c.body_format,
            change=ctx.change,
        )
        if c.followup is not None and c.followup.url:
            return await self._send_followup(ctx, c.followup, tctx, url, kwargs, req)
        if c.response_type in STREAMED:
            return await self._stream(ctx, c.method, url, kwargs, req)
        async with self._open(ctx, c.method, url, **kwargs) as resp:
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
        url: str,
        kwargs: dict[str, Any],
        req: dict[str, Any],
    ) -> Reply:
        """The message request, then the ``followup`` request that fetches the reply (polled until
        ``poll_until`` holds). The first request is what the result records; the follow-up is noted."""
        c = self.config
        async with self._open(ctx, c.method, url, **kwargs) as first:
            pass
        data = json_or_none(first)
        raise_for_errors(c, first, data, req)
        adopt_conversation_id(c, ctx.state, data, first)
        fctx: TemplateContext = {**tctx, "job": self._job_values(ctx, f, first, data, req)}
        headers = {**self._headers(fctx), **render_headers(f.headers, fctx), **self._auth_headers()}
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
