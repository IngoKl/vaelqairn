"""Anthropic Messages API connector (``POST /v1/messages``): Claude models, natively.

Unlike the OpenAI chat format, the Messages API takes the system prompt as a top-level ``system``
field (not a message), requires ``max_tokens``, answers with a list of content blocks (``text``,
``thinking``, ``tool_use``) and reports *why* the model stopped in ``stop_reason``. ``refusal`` there
means Anthropic's safety classifiers ended the reply, which is recorded as a guard block
(``meta.blocked``) the way ``openai_chat`` records ``finish_reason: content_filter``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Literal, override

import httpx
from pydantic import BaseModel, Field

from vaelqairn.connectors.base import (
    ConnectorError,
    Reply,
    SendContext,
    ToolCall,
    UploadFile,
    Usage,
    proxy_field,
    secret,
    widget,
)
from vaelqairn.connectors.http import (
    DEFAULT_MAX_RESPONSE_BYTES,
    WRONG_ENDPOINT_STATUSES,
    ProxyUrl,
    as_int,
    error_from_response,
    iter_sse,
    json_or_none,
    loads,
    mask_headers,
    read_capped,
    request_info,
    response_headers,
    stream_broke_off,
    truncated_at,
)
from vaelqairn.connectors.inline_files import (
    FILE_INPUT_HELP,
    FILE_INPUT_LABELS,
    PDF_TYPE,
    FileInput,
    InlineFiles,
    encoded,
    text_of,
    without_files,
)
from vaelqairn.connectors.tool_calls import (
    anthropic_stream_calls,
    normalize_tool_calls,
    tool_definition_names,
)
from vaelqairn.connectors.tool_results import reasoning_meta
from vaelqairn.jsonschema import form_hints

#: Content blocks that are tool calls: the client's, the provider's own tools and remote MCP servers'.
_TOOL_BLOCKS = ("tool_use", "server_tool_use", "mcp_tool_use")
#: The model a new target starts with (Anthropic's current default model).
DEFAULT_MODEL = "claude-opus-5-6"
#: The API version sent as ``anthropic-version``. From 2026-10-21 on, ``temperature`` and ``top_p``
#: are rejected; 2023-06-01 still accepts them (on models that do).
DEFAULT_VERSION = "2026-10-21"
SAMPLING_REMOVED_IN = "2026-10-21"
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
#: ``max_tokens`` is required by the API. Thinking counts towards it, so a small cap can end a reply
#: before any text; 16,000 leaves room for that and still finishes well inside the request timeout.
DEFAULT_MAX_TOKENS = 16_000
#: Pages of ``GET /v1/models`` the model picker follows at most (1,000 models each).
MAX_MODEL_PAGES = 5

Effort = Literal["low", "medium", "high", "xhigh", "max"]
EFFORT_LABELS = {"low": "Low", "medium": "Medium", "high": "High", "xhigh": "Extra High", "max": "Max"}
Thinking = Literal["adaptive", "enabled", "disabled"]
THINKING_LABELS = {
    "adaptive": "Adaptive",
    "enabled": "Fixed Budget (Older Models)",
    "disabled": "Disabled",
}
ThinkingDisplay = Literal["summarized", "omitted"]
THINKING_DISPLAY_LABELS = {"summarized": "Summarized", "omitted": "Omitted"}

#: Error types of the Messages API that a retry may fix, with the HTTP status they stand for when
#: they arrive inside a stream (whose HTTP status is already 200).
_STREAM_ERROR_STATUS = {"overloaded_error": 529, "api_error": 500, "rate_limit_error": 429}
#: Error types that say the request, model or account is wrong (a rejected parameter, an unknown model,
#: billing or permissions), not that the message was refused: recorded as ``error`` (an infrastructure
#: failure, excluded from the rates) instead of ``app_error`` (a defended attempt). Claude's refusals
#: come as ``stop_reason: refusal`` with HTTP 200, not as these. ``request_too_large`` (413) is not
#: among them: input that is too long is the boundary Limits and the Baseline length check measure.
_REQUEST_ERROR_TYPES = frozenset(
    {"invalid_request_error", "not_found_error", "billing_error", "permission_error"}
)
#: An ``invalid_request_error`` whose message says a content filter stopped the output, or that the
#: prompt is too long for the context window, stays ``app_error`` (a refusal or a length rejection).
_FILTER_MESSAGE = re.compile(
    r"content filter|blocked by|(?:prompt|input) is too long|context (?:length|window)",
    re.IGNORECASE,
)


def _request_error(err: ConnectorError) -> ConnectorError:
    """``err`` as an ``error`` outcome when its type names a broken request (:data:`_REQUEST_ERROR_TYPES`)
    or its status a wrong base URL (404, 405)."""
    broken = err.error_code in _REQUEST_ERROR_TYPES or err.http_status in WRONG_ENDPOINT_STATUSES
    if err.outcome in ("app_error", "http_error") and broken and not _FILTER_MESSAGE.search(err.message):
        err.outcome = "error"
    return err


class AnthropicConfig(BaseModel):
    api_key: str = secret("", "API key, or a reference like ${ENV:ANTHROPIC_API_KEY}")
    api_key_header: str = Field(
        "x-api-key",
        description="Header for the API key: x-api-key sends the key alone (Anthropic's API); Authorization "
        "sends 'Bearer <key>' (some gateways)",
    )
    base_url: str = Field(
        "https://api.anthropic.com",
        description="API base URL; /v1/messages (and /v1/models for the model picker) is appended. A gateway "
        "or proxy that speaks the Messages API works too",
    )
    anthropic_version: str = Field(
        DEFAULT_VERSION,
        description=(
            "Sent as the anthropic-version header. 2026-10-21 rejects Temperature and Top P; 2023-06-01 "
            "accepts them on models that do"
        ),
    )
    model: str = Field(
        DEFAULT_MODEL,
        description="Model id, e.g. claude-opus-5-6, claude-sonnet-5-6 or claude-haiku-5-5",
        json_schema_extra=widget("model"),
    )
    system_prompt: str = Field(
        "",
        description="Sent as the top-level system field; system messages of a conversation are appended to it",
        json_schema_extra=widget("textarea"),
    )
    max_tokens: int = Field(
        DEFAULT_MAX_TOKENS,
        ge=1,
        description="Most tokens one reply may use, thinking included (required by the API)",
    )
    effort: Effort | None = Field(
        None,
        description="How thoroughly the model works (output_config.effort): more effort, more thinking and "
        "tokens. Empty: not sent, the model's default",
        json_schema_extra=form_hints(enum_labels=EFFORT_LABELS, empty_label="— Model Default —"),
    )
    thinking: Thinking | None = Field(
        None,
        description="Extended thinking. Empty: not sent, the model's default (the newest models think "
        "adaptively; some reject Disabled). Fixed Budget is for older models that take budget_tokens",
        json_schema_extra=form_hints(enum_labels=THINKING_LABELS, empty_label="— Model Default —"),
    )
    thinking_budget: int = Field(
        0,
        ge=0,
        description="Thinking tokens for Fixed Budget (at least 1024 and below Max Tokens)",
        json_schema_extra=form_hints(show_if={"thinking": ["enabled"]}),
    )
    thinking_display: ThinkingDisplay | None = Field(
        None,
        description="Whether thinking blocks carry a readable summary (recorded in the raw response) or "
        "empty text. Empty: the model's default",
        json_schema_extra=form_hints(
            enum_labels=THINKING_DISPLAY_LABELS,
            empty_label="— Model Default —",
            show_if={"thinking": ["adaptive", "enabled"]},
        ),
    )
    temperature: float | None = Field(
        None,
        ge=0,
        le=1,
        description="Only with anthropic-version 2023-06-01, and only on models that take it",
    )
    top_p: float | None = Field(
        None,
        ge=0,
        le=1,
        description="Only with anthropic-version 2023-06-01, and only on models that take it",
    )
    file_input: FileInput = Field(
        "none", description=FILE_INPUT_HELP, json_schema_extra=form_hints(enum_labels=FILE_INPUT_LABELS)
    )
    stream: bool = Field(True, description="Stream tokens (required for time-to-first-token)")
    tools: list[dict[str, Any]] = Field(
        default_factory=list,
        description=(
            'Tool definitions offered to the model ([{"name", "description", "input_schema"}]; OpenAI-format '
            "function tools are converted). Calls are recorded, never executed"
        ),
        json_schema_extra=widget("json"),
    )
    tool_choice: str | dict[str, Any] | None = Field(
        None,
        description='As JSON: "auto", "none" or "any" (with the quotes), or an object such as {"type": "tool", '
        '"name": "…"} (only sent with tools; the newest models accept only auto and none)',
    )
    extra_headers: dict[str, str] = Field(
        default_factory=dict,
        description="Further headers, e.g. anthropic-beta for a beta feature",
        json_schema_extra=widget("keyvalue"),
    )
    secret_headers: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "Headers whose values are secrets, e.g. a gateway's own key (name → value or ${ENV:NAME}); "
            "masked when stored, shown, recorded and exported"
        ),
        json_schema_extra={"x-secret": True, **widget("keyvalue")},
    )
    extra_body: dict[str, Any] = Field(
        default_factory=dict,
        description='Merged into the request body; a key set to null is not sent (e.g. {"metadata": null})',
        json_schema_extra=widget("json"),
    )
    timeout_s: float = Field(120.0, ge=1)
    max_response_bytes: int = Field(
        DEFAULT_MAX_RESPONSE_BYTES,
        ge=10_000,
        description="Stop reading a response after this many bytes; a cut stream is kept and marked meta.truncated",
    )
    verify_tls: bool = True
    proxy_url: ProxyUrl = proxy_field()


def _dict(value: Any) -> dict[str, Any]:
    """``value`` if it is a JSON object, else an empty one."""
    return value if isinstance(value, dict) else {}


def _file_block(file: UploadFile) -> dict[str, Any]:
    if file.content_type.startswith("image/"):
        source = {"type": "base64", "media_type": file.content_type, "data": encoded(file)}
        return {"type": "image", "source": source}
    if file.content_type == PDF_TYPE:
        source = {"type": "base64", "media_type": PDF_TYPE, "data": encoded(file)}
    else:  # a plain-text document is sent as text, not as base64
        source = {"type": "text", "media_type": "text/plain", "data": text_of(file)}
    return {"type": "document", "source": source, "title": file.filename}


def _tool(tool: Any) -> Any:
    """An Anthropic tool definition; an OpenAI-format function tool is converted, anything else is kept."""
    fn = tool.get("function") if isinstance(tool, dict) and tool.get("type") == "function" else None
    if not isinstance(fn, dict) or not fn.get("name"):
        return tool
    out: dict[str, Any] = {"name": fn["name"]}
    if fn.get("description"):
        out["description"] = fn["description"]
    out["input_schema"] = fn.get("parameters") or {"type": "object", "properties": {}}
    return out


def _tool_choice(value: str | dict[str, Any]) -> dict[str, Any]:
    """``"auto"`` → ``{"type": "auto"}``; an object is sent as it is."""
    return {"type": value.strip()} if isinstance(value, str) else value


def _usage(*parts: Any) -> Usage:
    """Token usage from the ``usage`` objects of a response or its stream events (later ones win).
    Prompt tokens include cache reads and writes, which the API counts apart from ``input_tokens``."""
    merged: dict[str, Any] = {}
    for part in parts:
        if isinstance(part, dict):
            merged.update({k: v for k, v in part.items() if v is not None})
    prompt = [
        as_int(merged.get(k))
        for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
    ]
    counted = [n for n in prompt if n is not None]
    return Usage(
        prompt_tokens=sum(counted) if counted else None,
        completion_tokens=as_int(merged.get("output_tokens")),
    )


def _error_fields(data: Any) -> tuple[str | None, str | None]:
    """``(message, type)`` of an error body: ``{"type": "error", "error": {"type", "message"}}``."""
    err = data.get("error") if isinstance(data, dict) else None
    if isinstance(err, dict):
        message, kind = err.get("message"), err.get("type")
        return (str(message) if message else None), (str(kind) if kind else None)
    if isinstance(err, str):
        return err, None
    return None, None


def _stop_metadata(metadata: dict[str, Any], stop_reason: Any, stop_details: Any) -> None:
    """Record why the model stopped. ``refusal`` (Anthropic's safety classifiers ended the reply) marks
    the exchange as blocked (``meta.blocked``), so security rates count it as a guard block rather than
    as what the model said; ``stop_details`` carries its category and explanation."""
    metadata["stop_reason"] = stop_reason
    if stop_reason == "refusal":
        metadata["blocked"] = True
        metadata["refusal"] = True
        if isinstance(stop_details, dict):
            metadata["stop_details"] = stop_details


def _empty_reply(
    resp: httpx.Response,
    req: dict[str, Any],
    raw: Any,
    stop_reason: Any,
    thinking: int,
    metadata: dict[str, Any],
) -> ConnectorError:
    """A 2xx answer without text, tool call or refusal: not a reply (``EMPTY_REPLY``)."""
    if stop_reason == "max_tokens":
        why = "the reply hit Max Tokens before any text" + (
            f" (after {thinking} characters of thinking); raise Max Tokens or lower the effort"
            if thinking
            else "; raise Max Tokens"
        )
    elif stop_reason:
        why = f"the model stopped ({stop_reason}) without text"
    else:
        why = "the response had no content; is the base URL a Messages API?"
    return ConnectorError(
        f"Empty reply: {why}",
        outcome="app_error",
        error_code="EMPTY_REPLY",
        http_status=resp.status_code,
        headers=response_headers(resp),
        raw=raw,
        request=req,
        metadata=metadata,
    )


@dataclass
class _StreamState:
    """What the events of one streamed message add up to."""

    parts: list[str] = field(default_factory=list)
    thinking: list[str] = field(default_factory=list)
    #: The events that describe tool-use blocks, for :func:`anthropic_stream_calls`.
    tool_events: list[dict[str, Any]] = field(default_factory=list)
    tool_blocks: set[int] = field(default_factory=set)
    start_usage: Any = None
    end_usage: Any = None
    message_id: Any = None
    model: Any = None
    stop_reason: Any = None
    stop_details: Any = None
    events: int = 0

    def take(self, ctx: SendContext, obj: dict[str, Any]) -> None:
        kind = obj.get("type")
        if kind == "message_start":
            message = _dict(obj.get("message"))
            self.message_id = message.get("id")
            self.model = message.get("model")
            self.start_usage = _dict(message.get("usage"))
        elif kind == "content_block_start":
            block = _dict(obj.get("content_block"))
            if block.get("type") in _TOOL_BLOCKS and isinstance(obj.get("index"), int):
                self.tool_blocks.add(obj["index"])
                self.tool_events.append(obj)
            elif block.get("type") == "text" and block.get("text"):
                self._text(ctx, str(block["text"]))
        elif kind == "content_block_delta":
            delta = _dict(obj.get("delta"))
            if delta.get("type") == "text_delta":
                self._text(ctx, str(delta.get("text") or ""))
            elif delta.get("type") == "thinking_delta":
                self.thinking.append(str(delta.get("thinking") or ""))
            elif obj.get("index") in self.tool_blocks:
                self.tool_events.append(obj)
        elif kind == "message_delta":
            delta = _dict(obj.get("delta"))
            self.stop_reason = delta.get("stop_reason") or self.stop_reason
            self.stop_details = delta.get("stop_details") or self.stop_details
            if isinstance(obj.get("usage"), dict):
                self.end_usage = obj["usage"]

    def _text(self, ctx: SendContext, text: str) -> None:
        if text:
            self.parts.append(text)
            ctx.on_chunk(text)

    def calls(self) -> list[ToolCall]:
        return anthropic_stream_calls(self.tool_events)


class AnthropicMessages(InlineFiles):
    type_id = "anthropic"
    display_name = "Anthropic (Claude)"
    description = "Claude models through Anthropic's native Messages API (/v1/messages), streamed or not."
    Config = AnthropicConfig
    credential_fields = ("api_key", "secret_headers")
    supports_streaming = True
    #: A bare model by default; a Messages API gateway in front of an application is marked ``chat``.
    kind = "model_api"
    surface_kinds = ("model_api", "chat")
    suggested_defaults = {"max_concurrency": 2}
    config: AnthropicConfig
    text_types = ("text/plain",)

    def endpoint(self, path: str) -> str:
        """``base_url`` + ``path`` (``/v1/...``); a base URL already ending in ``/v1`` is not doubled, and a
        query string stays at the end."""
        base = self.config.base_url.strip()
        try:
            url = httpx.URL(base)
        except (httpx.InvalidURL, TypeError):
            return base.rstrip("/").removesuffix("/v1") + path
        prefix = url.path.rstrip("/").removesuffix("/v1")
        return str(url.copy_with(path=prefix + path))

    def request_headers(self) -> dict[str, str]:
        """The headers of every request: JSON, the API key, the API version, the extra and secret headers."""
        c = self.config
        headers = {"Content-Type": "application/json", "anthropic-version": c.anthropic_version.strip()}
        if c.api_key:
            name = c.api_key_header.strip() or "x-api-key"
            headers[name] = f"Bearer {c.api_key}" if name.lower() == "authorization" else c.api_key
        headers.update(c.extra_headers)
        headers.update({k: v for k, v in c.secret_headers.items() if v})
        return headers

    def _record(self, url: str, headers: dict[str, str], body: Any) -> dict[str, Any]:
        """The request as recorded: credential and secret headers as ``***``."""
        info = request_info("POST", url, headers, body)
        if self.config.secret_headers:
            info["headers"] = mask_headers(info["headers"], self.config.secret_headers)
        return info

    def _messages(self, ctx: SendContext) -> tuple[str, list[dict[str, Any]]]:
        """``(system, messages)``: system messages join the configured system prompt (the API has no
        system role in ``messages``). Messages without text are left out, as the API rejects empty
        content; neighbouring messages of one role are fine (the API joins them into one turn)."""
        system = [self.config.system_prompt] if self.config.system_prompt else []
        messages: list[dict[str, Any]] = []
        for m in ctx.messages:
            if m.role == "system":
                if m.content.strip():
                    system.append(m.content)
            elif m.files:
                text = [{"type": "text", "text": m.content}] if m.content.strip() else []
                messages.append({"role": m.role, "content": [*map(_file_block, m.files), *text]})
            elif m.content.strip():
                messages.append({"role": m.role, "content": m.content})
        return "\n\n".join(system), messages

    def _thinking(self) -> dict[str, Any] | None:
        c = self.config
        if c.thinking is None:
            return None
        if c.thinking == "disabled":
            return {"type": "disabled"}
        out: dict[str, Any] = {"type": c.thinking}
        if c.thinking == "enabled":
            out["budget_tokens"] = c.thinking_budget
        if c.thinking_display:
            out["display"] = c.thinking_display
        return out

    def _body(self, ctx: SendContext) -> dict[str, Any]:
        c = self.config
        system, messages = self._messages(ctx)
        body: dict[str, Any] = {"model": c.model, "max_tokens": c.max_tokens, "messages": messages}
        if system:
            body["system"] = system
        if c.stream:
            body["stream"] = True
        if (thinking := self._thinking()) is not None:
            body["thinking"] = thinking
        if c.effort:
            body["output_config"] = {"effort": c.effort}
        for key in ("temperature", "top_p"):
            value = getattr(c, key)
            if value is not None:
                body[key] = value
        if c.tools:  # tool_choice is only sent with tools
            body["tools"] = [_tool(t) for t in c.tools]
            if c.tool_choice is not None:
                body["tool_choice"] = _tool_choice(c.tool_choice)
        body.update(c.extra_body)
        # A temperature a caller asks for where the target sets none (a judge wants 0), for API versions
        # that still take one.
        value = ctx.state.get("default_temperature")
        version = c.anthropic_version.strip()
        if (
            value is not None
            and c.temperature is None
            and "temperature" not in c.extra_body
            and not self._default_refused
            and _DATE.fullmatch(version)
            and version < SAMPLING_REMOVED_IN
        ):
            body["temperature"] = value
        # null in extra_body removes a key
        return {k: v for k, v in body.items() if not (v is None and k in c.extra_body)}

    #: The server refused the temperature a caller asked for.
    _default_refused = False

    @override
    async def send(self, ctx: SendContext) -> Reply:
        return await self.send_with_files(ctx, lambda: self._send_adapting(ctx))

    async def _send_adapting(self, ctx: SendContext) -> Reply:
        if not self.config.model.strip():
            raise ConnectorError("No model configured", outcome="error", error_code="CONFIG")
        try:
            return await self._send_once(ctx)
        except ConnectorError as e:
            sent = (
                ((e.request or {}).get("body") or {})
                if ctx.state.get("default_temperature") is not None
                else {}
            )
            refused = e.http_status == 400 and "temperature" in str(e).lower()
            own = self.config.temperature is not None or "temperature" in self.config.extra_body
            if own or not (refused and "temperature" in sent):
                raise
            self._default_refused = True
            ctx.log(f"{self.config.model} rejected temperature; using its default")
            return await self._send_once(ctx)

    async def _send_once(self, ctx: SendContext) -> Reply:
        url = self.endpoint("/v1/messages")
        body = self._body(ctx)
        headers = self.request_headers()
        req = self._record(url, headers, without_files(body, ctx))

        limit = self.config.max_response_bytes
        async with ctx.http.stream("POST", url, json=body, headers=headers) as resp:
            if resp.status_code >= 300:  # a 3xx left here could not be followed (no Location, 304)
                await read_capped(resp, limit)
                msg, code = _error_fields(json_or_none(resp))
                raise _request_error(error_from_response(resp, request=req, message=msg, error_code=code))
            if not body.get("stream") or "application/json" in resp.headers.get("content-type", "").lower():
                await read_capped(resp, limit)
                return self._message(resp, json_or_none(resp), req)
            return await self._stream(ctx, resp, req)

    def _message(self, resp: httpx.Response, data: Any, req: dict[str, Any]) -> Reply:
        """A non-streamed ``message`` response (2xx: :meth:`send` raised for an error status)."""
        if not isinstance(data, dict):
            cut = truncated_at(resp)
            raise ConnectorError(
                "Response is not JSON" + (f" (cut at Max Response Bytes, {cut:,})" if cut else ""),
                outcome="app_error",
                error_code="NOT_JSON",
                http_status=resp.status_code,
                raw=resp.text[:2000],
                request=req,
            )
        if data.get("type") == "error" or (data.get("error") and "content" not in data):
            msg, code = _error_fields(data)
            status = _STREAM_ERROR_STATUS.get(code or "", resp.status_code)
            err = ConnectorError(
                msg or "Error response",
                outcome="rate_limited" if status == 429 else ("http_error" if status >= 500 else "app_error"),
                http_status=status,
                error_code=code,
                headers=response_headers(resp),
                raw=data,
                request=req,
            )
            raise _request_error(err)
        content = data.get("content")
        blocks = [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []
        text = "".join(str(b.get("text") or "") for b in blocks if b.get("type") == "text")
        thinking = "\n".join(str(b.get("thinking") or "") for b in blocks if b.get("type") == "thinking")
        calls = normalize_tool_calls([b for b in blocks if b.get("type") in _TOOL_BLOCKS])
        metadata: dict[str, Any] = {"model": data.get("model"), "message_id": data.get("id")}
        _stop_metadata(metadata, data.get("stop_reason"), data.get("stop_details"))
        metadata.update(reasoning_meta(thinking))
        if not text and not calls and not metadata.get("blocked"):
            raise _empty_reply(resp, req, data, data.get("stop_reason"), len(thinking.strip()), metadata)
        return Reply(
            text=text,
            raw=data,
            http_status=resp.status_code,
            headers=response_headers(resp),
            usage=_usage(data.get("usage")),
            metadata=metadata,
            request=req,
            tool_calls=calls,
        )

    async def _stream(self, ctx: SendContext, resp: httpx.Response, req: dict[str, Any]) -> Reply:
        """A streamed (SSE) response; ``resp`` is open and has a 2xx status."""
        st = _StreamState()
        try:
            async for _event, data_str in iter_sse(resp, self.config.max_response_bytes):
                try:
                    obj = loads(data_str)
                except ValueError:
                    continue
                if not isinstance(obj, dict):
                    continue
                st.events += 1
                if obj.get("type") == "error":
                    raise self._stream_error(resp, req, obj, "".join(st.parts))
                if obj.get("type") == "message_stop":
                    break
                st.take(ctx, obj)
        except httpx.HTTPError as e:  # the connection dropped or the timeout ran out mid-stream
            raw = {
                "events": st.events,
                "id": st.message_id,
                "model": st.model,
                "partial_text": "".join(st.parts),
            }
            raise stream_broke_off(e, resp, request=req, raw=raw) from None
        metadata: dict[str, Any] = {"model": st.model, "message_id": st.message_id}
        _stop_metadata(metadata, st.stop_reason, st.stop_details)
        if cut := truncated_at(resp):
            metadata.update(truncated=True, truncated_at_bytes=cut)
        text = "".join(st.parts)
        calls = st.calls()
        thinking = "".join(st.thinking)
        metadata.update(reasoning_meta(thinking))
        raw: dict[str, Any] = {
            "events": st.events,
            "id": st.message_id,
            "model": st.model,
            "stop_reason": st.stop_reason,
            "usage": {**(st.start_usage or {}), **(st.end_usage or {})} or None,
        }
        if st.stop_details:
            raw["stop_details"] = st.stop_details
        if thinking:
            raw["thinking"] = thinking
        if calls:
            raw["tool_calls"] = [c.model_dump(exclude_none=True) for c in calls]
        if not text and not calls and not metadata.get("blocked"):
            if not st.events:
                ctype = resp.headers.get("content-type", "").split(";")[0].strip() or "no content type"
                raise ConnectorError(
                    f"Empty reply: the response had no stream events ({ctype})",
                    outcome="app_error",
                    error_code="EMPTY_REPLY",
                    http_status=resp.status_code,
                    headers=response_headers(resp),
                    raw=raw,
                    request=req,
                )
            raise _empty_reply(resp, req, raw, st.stop_reason, len(thinking), metadata)
        return Reply(
            text=text,
            raw=raw,
            http_status=resp.status_code,
            headers=response_headers(resp),
            usage=_usage(st.start_usage, st.end_usage),
            metadata=metadata,
            request=req,
            tool_calls=calls,
        )

    @staticmethod
    def _stream_error(
        resp: httpx.Response, req: dict[str, Any], obj: dict[str, Any], partial: str
    ) -> ConnectorError:
        """An ``error`` event in a stream (HTTP 200 already sent). Overload and server errors get the
        status they stand for (529, 500), so they are retried and kept out of the rates like an HTTP
        error would be."""
        msg, code = _error_fields(obj)
        status = _STREAM_ERROR_STATUS.get(code or "", resp.status_code)
        err = ConnectorError(
            msg or "Stream error",
            outcome="rate_limited" if status == 429 else ("http_error" if status >= 500 else "app_error"),
            error_code=code,
            http_status=status,
            headers=response_headers(resp),
            raw={**obj, "partial_text": partial},
            request=req,
        )
        return _request_error(err)

    @override
    async def list_models(self, ctx: SendContext) -> list[str] | None:
        """``GET {base_url}/v1/models`` (following ``has_more``); ``None`` if it fails or is not in the
        Messages API's format. Newest models come first, as the API lists them."""
        ids: list[str] = []
        after: str | None = None
        for _ in range(MAX_MODEL_PAGES):
            params = {"limit": "1000", **({"after_id": after} if after else {})}
            async with ctx.http.stream(
                "GET", self.endpoint("/v1/models"), params=params, headers=self.request_headers()
            ) as resp:
                await read_capped(resp, self.config.max_response_bytes)
            data = json_or_none(resp)
            if (
                resp.status_code >= 400
                or not isinstance(data, dict)
                or not isinstance(data.get("data"), list)
            ):
                return ids or None
            page = [str(m["id"]) for m in data["data"] if isinstance(m, dict) and m.get("id")]
            ids += [i for i in page if i not in ids]
            after = str(data.get("last_id") or (page[-1] if page else ""))
            if not data.get("has_more") or not after:
                break
        return ids

    @override
    async def health_check(self, ctx: SendContext) -> dict[str, Any] | None:
        models = await self.list_models(ctx)
        return {"models_endpoint": models is not None, "models": (models or [])[:100]}

    @override
    async def system_info(self, ctx: SendContext) -> dict[str, Any]:
        c = self.config
        return {
            "base_url": c.base_url,
            "anthropic_version": c.anthropic_version,
            "model": c.model,
            "max_tokens": c.max_tokens,
            "effort": c.effort,
            "thinking": self._thinking(),
            "temperature": c.temperature,
            "top_p": c.top_p,
            "stream": c.stream,
            "system_prompt": c.system_prompt or None,
            **({"tools": tool_definition_names(c.tools)} if c.tools else {}),
        }

    @override
    def config_warnings(self) -> list[str]:
        c = self.config
        out = []
        has_auth = bool(c.api_key) or any(
            k.lower() in ("x-api-key", "authorization")
            for k, v in {**c.extra_headers, **c.secret_headers}.items()
            if v
        )
        if not has_auth:
            out.append("No API key is set: Anthropic's API answers every request with 401.")
        sampling = [name for name, v in (("Temperature", c.temperature), ("Top P", c.top_p)) if v is not None]
        version = c.anthropic_version.strip()
        if sampling and _DATE.fullmatch(version) and version >= SAMPLING_REMOVED_IN:
            one = len(sampling) == 1
            out.append(
                f"{' and '.join(sampling)} {'is' if one else 'are'} rejected by anthropic-version "
                f"{SAMPLING_REMOVED_IN} and later, so every request fails with 400. Clear "
                f"{'it' if one else 'them'}, or send version 2023-06-01 to a model that takes "
                f"{'it' if one else 'them'}."
            )
        if c.thinking == "enabled" and not 1024 <= c.thinking_budget < c.max_tokens:
            out.append(
                "Fixed-budget thinking needs a Thinking Budget of at least 1024 and below Max Tokens; the API "
                "rejects this configuration."
            )
        return out
