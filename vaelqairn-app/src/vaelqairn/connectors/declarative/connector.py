""":class:`DeclarativeConnector`, the base of ``http_chat`` and ``ws_chat``: the session side of a
declarative target (template values, auth header, cookie jar, setup and session-init requests,
conversation ids, request records) and the HTTP ``upload`` request."""

from __future__ import annotations

import base64
import json
import re
import secrets as pysecrets
import uuid
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from typing import Any, override
from urllib.parse import unquote

import httpx
from pydantic import BaseModel

from vaelqairn.connectors.base import (
    Connector,
    ConnectorError,
    Reply,
    RequestChange,
    SendContext,
    UploadFile,
)
from vaelqairn.connectors.declarative.changes import changed_body
from vaelqairn.connectors.declarative.config import DeclarativeConfig, SetupRequest, UploadRequest
from vaelqairn.connectors.declarative.cookies import CookieJar, send_with_jar
from vaelqairn.connectors.declarative.mapping import REMEMBERED, regex_value, response_shape
from vaelqairn.connectors.declarative.templating import (
    HISTORY_PLACEHOLDER,
    TemplateContext,
    encode_body,
    history_items,
    history_pairs,
    render_headers,
    render_template,
    render_url,
    wire_headers,
)
from vaelqairn.connectors.http import (
    BROWSER_USER_AGENT,
    body_preview,
    error_from_response,
    json_or_none,
    mask_headers,
    merged_headers,
    read_capped,
    request_info,
    response_headers,
)
from vaelqairn.connectors.json_paths import jget, path_note
from vaelqairn.secrets import SENSITIVE_HEADER_HINTS, scrub, scrub_list


def setup_failed(err: ConnectorError) -> ConnectorError:
    """A failed setup or session-init request as ``error``: a rejected login is no refusal of a message,
    and as a block a misconfigured target would report a perfect defense. A 429 or 5xx keeps its
    outcome, so the request is tried again."""
    if err.outcome in ("app_error", "http_error") and (err.http_status or 0) < 500:
        err.outcome = "error"
    return err


#: Where a conversation's (or, in ``run_state``, the run's) cookie jar lives; never a template value.
JAR_KEY = "__cookie_jar__"
#: Set in a conversation's state when its session-init response held no conversation id.
_INIT_WITHOUT_ID = "__init_without_id__"
#: A template that sends the conversation's id.
_ID_PLACEHOLDER = re.compile(r"\{\{\s*(?:state\.)?conversation_id\s*[|}]")
#: Upload headers that describe the chat request's body, not the upload's.
_BODY_HEADERS = ("content-type", "content-length")
#: Names of extracted values that hold a credential (on top of the header hints, e.g. "jwt", "bearer").
_CREDENTIAL_NAMES = (*SENSITIVE_HEADER_HINTS, "jwt", "bearer", "csrf", "xsrf", "sid", "key")
#: A credential-named extracted value is scrubbed from this length on (shorter: an ordinary word).
_NAMED_MIN_CHARS = 6
#: Any extracted value this long without spaces is treated as an opaque token.
_OPAQUE_MIN_CHARS = 20


class DeclarativeConnector[C: DeclarativeConfig](Connector):
    """What the declarative connectors (``http_chat``, ``ws_chat``) share: templates, auth headers,
    the cookie jar, setup and session-init requests, conversation ids and the upload request. Not a
    connector itself (no ``type_id``); ``C`` is its config model, which has the fields of
    :class:`DeclarativeConfig`."""

    supports_upload = True
    supports_streaming = True
    #: What a target's second account replaces: the auth fields, secret headers and cookies.
    credential_fields = ("auth_username", "auth_password", "auth_token", "secret_headers", "cookies")
    config: C

    def __init__(self, config: BaseModel | dict[str, Any]) -> None:
        super().__init__(config)
        # The history reaches the system only through a template that carries it.
        templates = json.dumps(self.config.model_dump(mode="json"), ensure_ascii=False)
        self.sends_history = bool(HISTORY_PLACEHOLDER.search(templates))
        self._sends_id = bool(_ID_PLACEHOLDER.search(templates))
        # Any mode but ``stateless`` has the system keep the conversation under an id.
        self.keeps_conversation = self.config.conversation_mode != "stateless"
        #: Credential values setup requests extracted (``{{state.NAME}}``), in the order learned.
        self._learned: dict[str, None] = {}
        # Basic auth travels as base64(user:password): a server that echoes its request headers
        # returns that form, which scrubbing the password alone would not catch.
        if self.config.auth_type == "basic" and self.config.auth_password:
            basic = self._auth_headers()["Authorization"].removeprefix("Basic ")
            self.redact_values = (*self.redact_values, basic)

    @override
    def conversation_warnings(self, state: Mapping[str, Any]) -> list[str]:
        if not state.get(_INIT_WITHOUT_ID) or state.get("conversation_id") or not self._sends_id:
            return []
        return [
            (
                "The Session Init request succeeded, but its response has no conversation id at "
                f"'{self.config.conversation_id_path}', so the message was sent without one: look at that "
                "response and correct Conversation ID Path."
            )
        ]

    @override
    def learned_secrets(self) -> tuple[str, ...]:
        return tuple(self._learned)

    def _learn(self, name: str, value: Any) -> None:
        """Remember an extracted value as a secret when it looks like a credential: its name says so
        (token, session, csrf …) or it is a long opaque string. A short value such as a user name or an
        id is left alone, since scrubbing it would blank ordinary words in every record."""
        if not isinstance(value, (str, int)) or isinstance(value, bool):
            return
        text = str(value)
        named = any(h in name.lower() for h in _CREDENTIAL_NAMES)
        opaque = len(text) >= _OPAQUE_MIN_CHARS and not any(c.isspace() for c in text)
        if (named and len(text) >= _NAMED_MIN_CHARS) or opaque:
            self._learned[text] = None

    # --- template values -------------------------------------------------------------------
    def _template_ctx(self, ctx: SendContext, *, run_level: bool = False) -> TemplateContext:
        """The placeholder values for a request of this exchange (see :class:`TemplateContext`)."""
        c = self.config
        # ``__name__`` keys hold the connector's own objects (cookie jar, WebSocket connection).
        state = {k: v for k, v in {**ctx.run_state, **ctx.state}.items() if not str(k).startswith("__")}
        shape = {"system": c.history_system, "roles": c.history_roles, "item": c.history_item}
        return {
            "message": ctx.message,
            "conversation_id": ctx.state.get("conversation_id"),
            "history": history_items(ctx.messages, **shape),
            "history_before": history_items(ctx.history, **shape),
            "history_pairs": history_pairs(ctx.history),
            "cookie": self._cookie_values(ctx, run_level=run_level),
            "turn": max(ctx.turn, 0),
            "uuid": str(uuid.uuid4()),
            "state": state,
            "remembered": dict(ctx.state.get(REMEMBERED) or {}),
            # The id of the conversation's latest upload (null before one), and all of them.
            "upload_id": ctx.state.get("upload_id"),
            "upload_ids": list(ctx.state.get("upload_ids") or []),
            # Credentials for login setup requests, e.g. {"email": "{{auth_username}}", ...}; a
            # target's second account overrides them.
            "auth_username": c.auth_username,
            "auth_password": c.auth_password,
            "auth_token": c.auth_token,
        }

    def _cookie_values(self, ctx: SendContext, *, run_level: bool = False) -> dict[str, str]:
        """``{{cookie.NAME}}``: the session's current cookies, URL-decoded like browser JavaScript reads
        them (``XSRF-TOKEN`` → ``X-XSRF-TOKEN``)."""
        jar = self._jar(ctx, run_level=run_level)
        if jar is not None:
            values = {c.name: c.value for c in jar.live()}
        else:
            try:
                values = {c.name: c.value or "" for c in ctx.http.cookies.jar}
            except AttributeError:  # a stand-in client without a cookie jar
                values = {}
        return {k: unquote(v) for k, v in values.items()}

    def _client_id(self) -> str:
        """A new conversation id in ``client_id_format``."""
        match self.config.client_id_format:
            case "uuid":
                return str(uuid.uuid4())
            case "hex":
                return uuid.uuid4().hex
            case _:
                return pysecrets.token_urlsafe(16)

    # --- auth, headers and cookies --------------------------------------------------------------
    def _jar(self, ctx: SendContext, *, run_level: bool = False) -> CookieJar | None:
        """The cookie jar for this request: none without configured cookies (the HTTP client's own jar
        applies then); the run's jar for ``cookie_scope=shared`` and run-level setup requests; else
        the conversation's, which starts as a copy of the run's (configured cookies plus any a
        run-level login received)."""
        if not any(v not in (None, "") for v in self.config.cookies.values()):
            return None
        run_jar = ctx.run_state.get(JAR_KEY)
        if run_jar is None:
            run_jar = ctx.run_state[JAR_KEY] = CookieJar(self.config.cookies)
        if run_level or self.config.cookie_scope == "shared":
            return run_jar
        jar = ctx.state.get(JAR_KEY)
        if jar is None:
            jar = ctx.state[JAR_KEY] = run_jar.copy()
        return jar

    def _with_user_agent(self, headers: dict[str, str]) -> dict[str, str]:
        """``headers`` with the configured User-Agent underneath (a User-Agent among them wins): a
        specific ``user_agent``, else the realistic browser string when ``browser_user_agent`` is ticked,
        else none (Vaelqairn's own default is sent)."""
        ua = self.config.user_agent.strip() or (BROWSER_USER_AGENT if self.config.browser_user_agent else "")
        if ua and not any(k.lower() == "user-agent" for k in headers):
            return {"User-Agent": ua, **headers}
        return headers

    def _headers(self, tctx: TemplateContext) -> dict[str, str]:
        """``headers``, with ``secret_headers`` replacing same-named ones (empty values are not sent) and
        the configured User-Agent underneath (an explicit User-Agent header still wins)."""
        headers = render_headers(self.config.headers, tctx)
        if self.config.secret_headers:
            secret_ = {k: v for k, v in render_headers(self.config.secret_headers, tctx).items() if v}
            headers = merged_headers(headers, secret_)
        return self._with_user_agent(headers)

    def _auth_headers(self) -> dict[str, str]:
        c = self.config
        if c.auth_type == "bearer" and c.auth_token:
            return {"Authorization": f"Bearer {c.auth_token}"}
        if c.auth_type == "header" and c.auth_token:
            return {c.auth_header_name: c.auth_token}
        if c.auth_type == "basic":
            token = base64.b64encode(f"{c.auth_username}:{c.auth_password}".encode()).decode()
            return {"Authorization": f"Basic {token}"}
        return {}

    @override
    def web_auth(self, run_state: dict[str, Any] | None = None) -> tuple[dict[str, str], dict[str, str]]:
        """The configured auth header (bearer/basic/header) and the seed cookies, so Site & API
        Discovery reaches the same endpoints this chat API does. Templated headers that need
        per-conversation state are left out (recon makes no conversation)."""
        cookies = {str(k): str(v) for k, v in self.config.cookies.items() if v not in (None, "")}
        return dict(self._auth_headers()), cookies

    # --- requests -----------------------------------------------------------------------------
    def _changed(self, body: Any, change: RequestChange) -> Any:
        """The rendered body with a module's change applied."""
        try:
            return changed_body(body, change)
        except ValueError as e:
            raise ConnectorError(str(e), outcome="error", error_code="CHANGE_NOT_POSSIBLE") from e

    def _record(
        self,
        ctx: SendContext,
        method: str,
        url: str,
        headers: dict[str, Any],
        body: Any,
        *,
        run_level: bool = False,
        **extra: Any,
    ) -> dict[str, Any]:
        """The request as recorded: secret headers as ``***`` and only the names of jar cookies."""
        info = request_info(method, url, headers, body, **extra)
        if self.config.secret_headers:
            info["headers"] = mask_headers(info["headers"], self.config.secret_headers)
        jar = self._jar(ctx, run_level=run_level)
        if jar is not None:
            try:
                info["cookies"] = [c.name for c in jar.matching(httpx.URL(url))]
            except (httpx.InvalidURL, TypeError, ValueError):
                info["cookies"] = jar.names()
        return info

    def _scrub(self, value: Any) -> Any:
        """Remove credential values from request records (login bodies may contain them). Same rules
        as the framework's scrubbing: values shorter than ``MIN_SCRUB_LEN`` are left alone, since
        replacing them would mangle every record they happen to occur in."""
        c = self.config
        secrets_ = [c.auth_password, c.auth_token, *c.secret_headers.values(), *c.cookies.values()]
        return scrub(value, scrub_list(secrets_))

    @asynccontextmanager
    async def _open(
        self,
        ctx: SendContext,
        method: str,
        url: str,
        *,
        stream: bool = False,
        run_level: bool = False,
        **kwargs: Any,
    ) -> AsyncIterator[httpx.Response]:
        """One HTTP exchange through ``ctx.http``; a whole body is read up to ``max_response_bytes``
        unless ``stream``. With configured cookies, the jar (see :meth:`_jar`) supplies the Cookie
        header and takes the ``Set-Cookie`` of every response, redirects included."""
        jar = self._jar(ctx, run_level=run_level)
        limit = self.config.max_response_bytes
        if jar is None:
            if "headers" in kwargs:
                kwargs["headers"] = wire_headers(kwargs["headers"])
            async with ctx.http.stream(method, url, **kwargs) as resp:
                if not stream:
                    await read_capped(resp, limit)
                yield resp
            return
        resp = await send_with_jar(ctx.http, jar, method, url, stream=True, **kwargs)
        try:
            if not stream:
                await read_capped(resp, limit)
            yield resp
        finally:
            await resp.aclose()

    def _extract(
        self, ctx: SendContext, resp: httpx.Response, data: Any, spec: str, *, run_level: bool = False
    ) -> Any:
        """A value of a response: ``header:NAME``, ``cookie:NAME`` (the session's cookie after this
        response), ``regex:PATTERN`` (first group, else the whole match, in the body text) or a
        JMESPath into the JSON body."""
        spec = spec.strip()
        kind, _, arg = spec.partition(":")
        name = arg.strip()
        match kind.lower():
            case "header" if name:
                return resp.headers.get(name)
            case "cookie" if name:
                for raw in reversed(resp.headers.get_list("set-cookie")):
                    cookie, sep, value = raw.split(";", 1)[0].partition("=")
                    if sep and cookie.strip() == name:
                        return unquote(value.strip())
                return self._cookie_values(ctx, run_level=run_level).get(name)
            case "regex" if arg:
                try:
                    text = resp.text
                except (httpx.ResponseNotRead, UnicodeDecodeError):
                    return None
                return regex_value(arg, text)
            case _:
                return jget(data, spec)

    @staticmethod
    def _extract_note(spec: str) -> str:
        """For an extract that found nothing: why its JMESPath is invalid (``""`` when it is valid, or a
        ``header:`` / ``cookie:`` / ``regex:`` spec)."""
        kind = spec.strip().partition(":")[0].lower()
        return "" if kind in ("header", "cookie", "regex") else path_note("it", spec.strip())

    # --- setup and session-init requests ------------------------------------------------------
    async def _run_setup(
        self, ctx: SendContext, req: SetupRequest, target_state: dict[str, Any]
    ) -> httpx.Response:
        """Send a setup (or session-init) request and store its ``extract`` values in ``target_state``.
        A run-level login keeps its cookies in the run's jar, a per-conversation one in the
        conversation's."""
        c = self.config
        run_level = target_state is ctx.run_state
        tctx = self._template_ctx(ctx, run_level=run_level)
        params = render_template(req.query, tctx) or None
        url = render_url(req.url, tctx, params)
        headers = self._with_user_agent(
            merged_headers(self._auth_headers(), render_headers(req.headers, tctx))
        )
        body = render_template(req.body, tctx, omit_null=c.omit_null_fields) if req.body is not None else None
        kwargs = encode_body(req.body_format, body, f"the body of setup request '{req.name}'")
        record = self._record(
            ctx,
            req.method,
            url,
            headers,
            self._scrub(body),
            run_level=run_level,
            **({"body_format": req.body_format} if req.body_format != "json" else {}),
        )
        async with self._open(ctx, req.method, url, run_level=run_level, headers=headers, **kwargs) as resp:
            data = json_or_none(resp)
        if resp.status_code >= 400:
            message = jget(data, c.error_path) if c.error_path else None
            code = jget(data, c.error_code_path) if c.error_code_path else None
            raise setup_failed(
                error_from_response(
                    resp,
                    request=record,
                    message=f"Setup request '{req.name}' failed: {message or resp.status_code}",
                    error_code=str(code) if code else None,
                )
            )
        for name, path in req.extract.items():
            value = self._extract(ctx, resp, data, path, run_level=run_level)
            if value is None:
                # Sending on with an empty token ("Bearer ") only shows up as a puzzling 401 later.
                raise ConnectorError(
                    f"Setup request '{req.name}': extract '{name}' ({path}) found nothing in the response "
                    f"(HTTP {resp.status_code}, {response_shape(data, resp)}){self._extract_note(path)}",
                    outcome="error",  # a login that gave no token: nothing the message was refused for
                    error_code="SETUP_EXTRACT_EMPTY",
                    http_status=resp.status_code,
                    # no body: a login response holds tokens that are not configured secrets
                    request=record,
                )
            target_state[name] = value
            self._learn(name, value)
        return resp

    @override
    async def setup_run(self, ctx: SendContext) -> None:
        if self.config.session_scope == "run":
            for req in self.config.setup_requests:
                await self._run_setup(ctx, req, ctx.run_state)

    @override
    async def start_conversation(self, ctx: SendContext) -> None:
        c = self.config
        if c.session_scope == "conversation":
            for req in c.setup_requests:
                await self._run_setup(ctx, req, ctx.state)
        if c.clear_request and c.clear_request.url:
            await self._run_setup(ctx, c.clear_request, ctx.state)
        if c.conversation_mode == "client_id":
            # Keep a pre-seeded id (e.g. a reused/adopted one) instead of minting a new one.
            ctx.state.setdefault("conversation_id", self._client_id())
        elif c.conversation_mode == "session_init":
            if not c.session_init:
                raise ConnectorError(
                    "conversation_mode=session_init requires a session_init request",
                    outcome="error",
                    error_code="CONFIG",
                )
            seeded = ctx.state.get("conversation_id")
            resp = await self._run_setup(ctx, c.session_init, ctx.state)
            if seeded:  # as in client_id mode: an ``extract`` named conversation_id must not replace it
                ctx.state["conversation_id"] = seeded
            elif not ctx.state.get("conversation_id"):
                cid = self._extract(ctx, resp, json_or_none(resp), c.conversation_id_path)
                if cid is not None:
                    ctx.state["conversation_id"] = str(cid)
                if cid in (None, ""):  # no failure: a later reply may carry the id
                    ctx.state[_INIT_WITHOUT_ID] = True

    # --- upload -------------------------------------------------------------------------------
    @override
    def can_upload(self) -> bool:
        up = self.config.upload
        return bool(up is not None and up.url)

    @override
    async def upload(self, ctx: SendContext, file: UploadFile) -> Reply:
        """The ``upload`` request: ``multipart/form-data`` (the file in ``file_field`` plus the rendered
        ``form_fields``) or a JSON body with the file base64-encoded, sent with the chat headers (without
        Content-Type), the auth header and the cookies. The record describes the file (name, type, size,
        hash), never its content."""
        up = self.config.upload
        if up is None or not up.url:
            raise ConnectorError(
                "This target has no upload request configured (File Upload in its settings)",
                outcome="error",
                error_code="UPLOAD_UNSUPPORTED",
            )
        tctx = self._template_ctx(ctx)
        url = render_url(up.url, tctx)
        headers = {k: v for k, v in self._headers(tctx).items() if k.lower() not in _BODY_HEADERS}
        headers = merged_headers(
            merged_headers(headers, render_headers(up.headers, tctx)), self._auth_headers()
        )
        if up.body_format == "json_base64":
            # The file travels base64-encoded inside a JSON body; the record shows a description instead.
            file_ctx = {
                **file.describe(),
                "name": file.filename,
                "base64": base64.b64encode(file.data).decode(),
            }
            body = render_template(up.body_template, {**tctx, "file": file_ctx}, omit_null=False)
            shown_file = {**file_ctx, "base64": f"<{file.size} bytes, base64>"}
            shown = render_template(up.body_template, {**tctx, "file": shown_file}, omit_null=False)
            req = self._record(ctx, up.method, url, headers, self._scrub(shown), file=file.describe())
            async with self._open(ctx, up.method, url, headers=headers, json=body) as resp:
                pass
            return self._upload_reply(resp, req, up)
        fields = {k: v for k, v in render_headers(up.form_fields, tctx).items() if v != ""}
        shown_body = {"fields": self._scrub(fields), "file": {"field": up.file_field, **file.describe()}}
        req = self._record(ctx, up.method, url, headers, shown_body, multipart=True)
        files = {up.file_field: (file.filename, file.data, file.content_type)}
        async with self._open(ctx, up.method, url, headers=headers, data=fields, files=files) as resp:
            pass
        return self._upload_reply(resp, req, up)

    def _upload_reply(self, resp: httpx.Response, req: dict[str, Any], up: UploadRequest) -> Reply:
        """The upload's reply, with the system's file id as ``metadata["upload"]["id"]``."""
        c = self.config
        data = json_or_none(resp)
        meta = {name: jget(data, path) for name, path in up.metadata_paths.items()}
        if resp.status_code >= 400:
            message = jget(data, c.error_path) if c.error_path else None
            if not message and isinstance(data, dict):  # e.g. FastAPI's {"detail": "..."} on 413 / 415
                message = next(
                    (data[k] for k in ("detail", "error", "message") if isinstance(data.get(k), str)), None
                )
            code = jget(data, c.error_code_path) if c.error_code_path else None
            raise error_from_response(
                resp,
                request=req,
                message=f"Upload failed: {message}" if message else None,
                error_code=str(code) if code else None,
                metadata={"upload": meta} if meta else None,
            )
        raw = data if data is not None else body_preview(resp)
        file_id = jget(data, up.id_path) if up.id_path else None
        if up.id_path and file_id in (None, ""):
            raise ConnectorError(
                f"id_path '{up.id_path}' matched nothing in the upload response"
                + ("" if data is not None else " (the response is not JSON)"),
                outcome="app_error",
                error_code="UPLOAD_ID_NOT_FOUND",
                http_status=resp.status_code,
                headers=response_headers(resp),
                raw=raw,
                request=req,
                metadata={"upload": meta},
            )
        return Reply(
            text=resp.text[:20000],
            raw=raw,
            http_status=resp.status_code,
            headers=response_headers(resp),
            metadata={"upload": {**meta, "id": file_id if file_id is None else str(file_id)}},
            request=req,
        )
