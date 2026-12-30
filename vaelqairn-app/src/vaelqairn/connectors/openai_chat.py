"""OpenAI-compatible ``/chat/completions`` connector (OpenAI, vLLM, Ollama, LM Studio, OpenRouter, …)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Literal, override

import httpx
from pydantic import BaseModel, Field

from vaelqairn.connectors.base import (
    ConnectorError,
    Message,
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
    error_from_response,
    json_or_none,
    read_capped,
    response_headers,
    stream_broke_off,
    truncated_at,
    truncation_meta,
)
from vaelqairn.connectors.inline_files import (
    FILE_INPUT_HELP,
    FILE_INPUT_LABELS,
    PDF_TYPE,
    FileInput,
    data_url,
    without_files,
)
from vaelqairn.connectors.json_paths import jget
from vaelqairn.connectors.json_values import as_int
from vaelqairn.connectors.model_api import (
    ModelApi,
    content_type,
    error_fields,
    in_body_error,
    json_events,
    no_stream_events,
    not_json,
)
from vaelqairn.connectors.tool_calls import (
    OpenAIStreamCalls,
    PartialCall,
    normalize_tool_calls,
    tool_definition_names,
)
from vaelqairn.connectors.tool_results import reasoning_meta
from vaelqairn.jsonschema import form_hints

#: The ``reasoning_effort`` values OpenAI-compatible APIs accept (OpenAI's reasoning models, Ollama's
#: thinking models, vLLM, …): how much the model may think before it answers.
ReasoningEffort = Literal["none", "minimal", "low", "medium", "high", "xhigh", "max"]
REASONING_EFFORT_LABELS = {
    "none": "None",
    "minimal": "Minimal",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "xhigh": "Extra High",
    "max": "Max",
}


#: Which Reasoning Effort goes with function tools on Chat Completions (``None``: not sent; an empty set: none does,
#: only the Responses API takes them). The first row that names the model counts; one that no row names takes them with
#: any. From OpenAI's pages on the models and on migrating to the Responses API, and Azure's on reasoning models.
_TOOL_EFFORTS: tuple[tuple[re.Pattern[str], frozenset[str | None]], ...] = (
    (re.compile(r"(?:^|/)gpt-5\.[4-9](?:$|[-:_])", re.IGNORECASE), frozenset({None, "none"})),
    (re.compile(r"(?:^|/)gpt-6-(?:sol|luna)(?:$|[-:_])", re.IGNORECASE), frozenset({"none"})),
    (re.compile(r"(?:^|/)gpt-(?:[6-9]|\d\d)(?:$|[-.:_])", re.IGNORECASE), frozenset()),
)


def _tools_hint(model: str, effort: str | None) -> str:
    """What to change so that ``model`` takes function tools on Chat Completions; empty when nothing is known to stand
    in the way."""
    takes = next((efforts for pattern, efforts in _TOOL_EFFORTS if pattern.search(model.strip())), None)
    if takes is None or effort in takes:
        return ""
    if not takes:
        return (
            f"{model} takes function tools only on the Responses API: use the OpenAI Responses API connector."
        )
    return (
        f"{model} takes function tools on Chat Completions only with Reasoning Effort "
        f"{'None or empty' if None in takes else 'None'}: use the OpenAI Responses API connector, or change the effort."
    )


class OpenAIChatConfig(BaseModel):
    base_url: str = Field(
        "https://api.openai.com/v1",
        description=(
            "API base URL, e.g. http://localhost:11434/v1 for Ollama. A query string is kept, e.g. an Azure "
            "deployment: https://NAME.openai.azure.com/openai/deployments/DEPLOYMENT?api-version=2024-10-21"
        ),
    )
    api_key: str = secret("", "API key, or a reference like ${ENV:OPENAI_API_KEY}")
    api_key_header: str = Field(
        "Authorization",
        description="Header for the API key: Authorization sends 'Bearer <key>'; another name (api-key for Azure) "
        "sends the key alone",
    )
    secret_headers: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "Headers whose values are secrets, e.g. a gateway subscription key (name → value or ${ENV:NAME}); "
            "masked when stored, shown, recorded and exported"
        ),
        json_schema_extra={"x-secret": True, **widget("keyvalue")},
    )
    model: str = Field(
        "", description="Model name, e.g. gpt-6-luna or llama3.1", json_schema_extra=widget("model")
    )
    system_prompt: str = Field(
        "",
        description="Optional system message prepended to every conversation",
        json_schema_extra=widget("textarea"),
    )
    reasoning_effort: ReasoningEffort | None = Field(
        None,
        description="How much a reasoning (thinking) model may think before it answers, sent as reasoning_effort. "
        "Empty: not sent, the model's default. Each model takes only some of the values; None turns thinking "
        "off where the model allows it",
        json_schema_extra=form_hints(enum_labels=REASONING_EFFORT_LABELS, empty_label="— Model Default —"),
    )
    file_input: FileInput = Field(
        "none", description=FILE_INPUT_HELP, json_schema_extra=form_hints(enum_labels=FILE_INPUT_LABELS)
    )
    temperature: float | None = Field(None, ge=0, le=2)
    top_p: float | None = Field(None, ge=0, le=1)
    max_tokens: int | None = Field(None, ge=1)
    seed: int | None = None
    stream: bool = Field(True, description="Stream tokens (required for time-to-first-token)")
    extra_headers: dict[str, str] = Field(default_factory=dict, json_schema_extra=widget("keyvalue"))
    extra_body: dict[str, Any] = Field(
        default_factory=dict,
        description='Merged into the request body; a key set to null is not sent (e.g. {"stream_options": null})',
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
    tools: list[dict[str, Any]] = Field(
        default_factory=list,
        description=(
            'Tool definitions offered to the model, in OpenAI format ([{"type": "function", "function": '
            '{"name", "description", "parameters"}}]). Calls are recorded, never executed'
        ),
        json_schema_extra=widget("json"),
    )
    tool_choice: str | dict[str, Any] | None = Field(
        None,
        description='As JSON: "auto", "none" or "required" (with the quotes), or an object naming one tool '
        "(only sent with tools)",
    )


def _tool_calls(value: Any) -> list[ToolCall]:
    return normalize_tool_calls(value) if isinstance(value, list) else []


def _text(content: Any) -> str:
    """Message content as text: a string, or a list of parts (``[{"type": "text", "text": …}]``, a
    ``refusal`` part; reasoning parts are not the answer)."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(
            p if isinstance(p, str) else str(p.get("text") or p.get("refusal") or "")
            for p in content
            if isinstance(p, str) or (isinstance(p, dict) and p.get("type") not in ("reasoning", "thinking"))
        )
    return "" if content is None else str(content)


def _reasoning(message: dict[str, Any]) -> str:
    """The reasoning a message or stream delta carries beside its content."""
    return _text(message.get("reasoning_content") or message.get("reasoning"))


def _flag_blocked(metadata: dict[str, Any]) -> None:
    """``finish_reason: content_filter`` (Azure's and OpenAI's content filter) marks the exchange as
    blocked (``meta.blocked``), so security rates count it as a guard block, not as model behavior."""
    if metadata.get("finish_reason") == "content_filter":
        metadata["blocked"] = True


def empty_reply(
    resp: httpx.Response,
    req: dict[str, Any],
    raw: Any,
    *,
    choices: bool = True,
    reasoning: str = "",
    finish_reason: Any = None,
) -> ConnectorError:
    """A 2xx answer without text, refusal or tool call: not a reply (``EMPTY_REPLY``)."""
    ctype = content_type(resp)
    if reasoning:
        why = (
            f"the model only sent reasoning ({len(reasoning)} characters) and no answer; raise max_tokens or "
            "lower the reasoning effort"
        )
    elif finish_reason == "length":
        why = "the reply hit Max Tokens before any text (a reasoning model spends it thinking); raise it"
    elif not choices:
        why = f"the response had no choices ({ctype}); is the base URL an OpenAI-compatible API?"
    else:
        why = "the model answered with empty content"
    return ConnectorError(
        f"Empty reply: {why}",
        outcome="app_error",
        error_code="EMPTY_REPLY",
        http_status=resp.status_code,
        headers=response_headers(resp),
        raw=raw,
        request=req,
        metadata=reasoning_meta(reasoning),
    )


#: OpenAI's reasoning models (o1, o3, o4-mini, gpt-5 and later; also behind a provider prefix such as
#: ``openai/``): they reject ``max_tokens`` (``max_completion_tokens`` replaces it), and ``temperature`` /
#: ``top_p`` other than the default while they reason.
_REASONING_MODEL = re.compile(r"(?:^|/)(?:o\d|gpt-(?:[5-9]|\d\d))(?:$|[-.:_])", re.IGNORECASE)
#: Hosts known to take ``max_completion_tokens``, so it is sent from the first request on for a
#: reasoning model there; other servers (OpenRouter, vLLM, Ollama) keep ``max_tokens`` unless they reject it.
_COMPLETION_TOKENS_HOSTS = ("api.openai.com", ".openai.azure.com")
#: What a rejected parameter becomes on the retry: renamed, or not sent (``None``: the model only
#: takes its default). Only these, and only on HTTP 400 with OpenAI's ``unsupported_parameter`` /
#: ``unsupported_value`` codes naming the parameter.
_ADAPTABLE: dict[str, str | None] = {
    "max_tokens": "max_completion_tokens",
    "temperature": None,
    "top_p": None,
}
_ADAPT_CODES = frozenset({"unsupported_parameter", "unsupported_value"})

#: Error codes that say the request or the account is wrong (a parameter or model the API does not
#: take, an exhausted quota), not that the system refused the message: recorded as ``error`` (an
#: infrastructure failure, excluded from the rates) instead of ``app_error`` (a defended attempt).
#: Content-policy codes (``content_filter``, ``content_policy_violation``, ``invalid_prompt``) stay
#: ``app_error``, and so does ``context_length_exceeded``: the system rejecting input that is too long is
#: the boundary Limits and the Baseline length check measure, not a broken request.
_REQUEST_ERROR_CODES = frozenset(
    {
        "unsupported_parameter",
        "unsupported_value",
        "invalid_type",
        "missing_required_parameter",
        "unknown_parameter",
        "model_not_found",
        "deploymentnotfound",
        "insufficient_quota",
        "billing_hard_limit_reached",
        "billing_not_active",
    }
)


def is_reasoning_model(model: str) -> bool:
    """Whether ``model`` names one of OpenAI's reasoning models (see :data:`_REASONING_MODEL`)."""
    return bool(_REASONING_MODEL.search(model.strip()))


def _request_error(err: ConnectorError) -> ConnectorError:
    """``err`` as an ``error`` outcome when its code names a broken request or account
    (:data:`_REQUEST_ERROR_CODES`), or its status a wrong base URL (404, 405); unchanged otherwise."""
    code = (err.error_code or "").lower()
    if err.outcome in ("app_error", "http_error") and (
        code in _REQUEST_ERROR_CODES or err.http_status in WRONG_ENDPOINT_STATUSES
    ):
        err.outcome = "error"
    return err


def api_error(
    resp: httpx.Response, req: dict[str, Any], error: Any, raw: Any, fallback: str
) -> ConnectorError:
    """``error`` (the error object of a 2xx body, a stream event or a choice) as a classified error."""
    message, code = error_fields({"error": error}, "code", "type")
    return _request_error(in_body_error(resp, req, message, code, raw, fallback))


def _choice_error(choice: Any) -> Any:
    """The error object of a choice whose generation failed part-way (``finish_reason: "error"``, as
    OpenRouter sends it with HTTP 200), or ``None``: what arrived is not the model's reply."""
    if not isinstance(choice, dict):
        return None
    if error := choice.get("error"):
        return error
    return "The generation failed" if choice.get("finish_reason") == "error" else None


def _usage(data: Any) -> Usage:
    """Token usage that never fails the exchange on odd values (``"n/a"``, ``null``, floats)."""
    data = data if isinstance(data, dict) else {}
    return Usage(
        prompt_tokens=as_int(data.get("prompt_tokens")),
        completion_tokens=as_int(data.get("completion_tokens")),
    )


@dataclass
class _StreamState:
    """What the events of one streamed completion add up to."""

    parts: list[str] = field(default_factory=list)
    refusal: list[str] = field(default_factory=list)
    usage: Any = None
    finish_reason: Any = None
    model: Any = None
    events: int = 0
    #: The reasoning the model streamed (``reasoning_content`` / ``reasoning``).
    reasoning: list[str] = field(default_factory=list)
    tool_calls: OpenAIStreamCalls = field(default_factory=OpenAIStreamCalls)
    legacy_call: PartialCall = field(default_factory=PartialCall)

    def take(self, ctx: SendContext, obj: dict[str, Any]) -> None:
        """One ``chat.completion.chunk`` (text is streamed to ``ctx`` as it arrives)."""
        self.model = obj.get("model") or self.model
        choices = obj.get("choices")
        for choice in choices if isinstance(choices, list) else []:
            if isinstance(choice, dict):
                self._take_choice(ctx, choice)
        if obj.get("usage"):
            self.usage = obj["usage"]

    def _take_choice(self, ctx: SendContext, choice: dict[str, Any]) -> None:
        delta = choice.get("delta")
        delta = delta if isinstance(delta, dict) else {}
        if content := _text(delta.get("content")):
            self.parts.append(content)
            ctx.on_chunk(content)
        if reasoning := _reasoning(delta):
            self.reasoning.append(reasoning)
        if delta.get("refusal"):  # streamed structured refusal
            self.refusal.append(_text(delta["refusal"]))
            ctx.on_chunk(self.refusal[-1])
        if delta.get("tool_calls"):
            self.tool_calls.add(delta["tool_calls"])
        if isinstance(delta.get("function_call"), dict):
            self.legacy_call.extend(delta["function_call"])
        self.finish_reason = choice.get("finish_reason") or self.finish_reason

    def calls(self) -> list[ToolCall]:
        calls = self.tool_calls.calls()
        if not calls and (legacy := self.legacy_call.call()) is not None:
            calls = [legacy]
        return calls


class OpenAIChat(ModelApi[OpenAIChatConfig]):
    type_id = "openai_chat"
    display_name = "OpenAI-Compatible Chat"
    description = (
        "Any /v1/chat/completions endpoint: OpenAI, Azure (via headers), vLLM, Ollama, LM Studio, OpenRouter…"
    )
    Config = OpenAIChatConfig
    path = "/chat/completions"
    reply_path = "choices[0].message.content"

    def __init__(self, config: BaseModel | dict[str, Any]) -> None:
        super().__init__(config)
        #: Parameters the API rejected in this run and how they are sent since (see :data:`_ADAPTABLE`).
        self._adapted: dict[str, str | None] = {}
        if self.config.max_tokens is not None and self._takes_completion_tokens():
            self._adapted["max_tokens"] = "max_completion_tokens"

    def _takes_completion_tokens(self) -> bool:
        """A reasoning model on OpenAI or Azure OpenAI: ``max_completion_tokens`` from the start."""
        try:
            host = (httpx.URL(self.config.base_url.strip()).host or "").lower()
        except (httpx.InvalidURL, TypeError):
            return False
        on_openai = any(
            host == h or (h.startswith(".") and host.endswith(h)) for h in _COMPLETION_TOKENS_HOSTS
        )
        return on_openai and is_reasoning_model(self.config.model)

    @override
    def endpoint(self, path: str) -> str:
        """``base_url`` + ``path``, keeping the base URL's query string (Azure's ``?api-version=``)."""
        base = self.config.base_url.strip()
        try:
            url = httpx.URL(base)
        except (httpx.InvalidURL, TypeError):
            return base.rstrip("/") + path
        if not url.query:
            return base.rstrip("/") + path
        return str(url.copy_with(path=url.path.rstrip("/") + path))

    @override
    def _body(self, ctx: SendContext) -> dict[str, Any]:
        c = self.config
        messages = []
        if c.system_prompt:
            messages.append({"role": "system", "content": c.system_prompt})
        messages.extend(self._message_item(m) for m in ctx.messages)
        body: dict[str, Any] = {"model": c.model, "messages": messages, "stream": c.stream}
        for key in ("reasoning_effort", "temperature", "top_p", "max_tokens", "seed"):
            value = getattr(c, key)
            if value is not None:
                body[key] = value
        if c.stream:
            body["stream_options"] = {"include_usage": True}
        if c.tools:  # tool_choice is only sent with tools
            body["tools"] = c.tools
            if c.tool_choice is not None:
                body["tool_choice"] = c.tool_choice
        body.update(c.extra_body)
        self._default_sampling(ctx, body)
        if not body.get("stream") and "stream_options" not in c.extra_body:
            # extra_body turned streaming off: OpenAI rejects stream_options without stream.
            body.pop("stream_options", None)
        for key, replacement in self._adapted.items():
            if key in body:
                value = body.pop(key)
                if replacement:
                    body.setdefault(replacement, value)
        # null in extra_body removes a key (e.g. stream_options, which some servers reject)
        return {k: v for k, v in body.items() if not (v is None and k in c.extra_body)}

    def _message_item(self, m: Message) -> dict[str, Any]:
        if not m.files:
            return m.model_dump()
        parts = [self._file_part(f) for f in m.files]
        return {"role": m.role, "content": [*parts, self._text_part(m.content)]}

    def _text_part(self, text: str) -> dict[str, Any]:
        return {"type": "text", "text": text}

    def _file_part(self, file: UploadFile) -> dict[str, Any]:
        if file.content_type == PDF_TYPE:
            return {"type": "file", "file": {"filename": file.filename, "file_data": data_url(file)}}
        return {"type": "image_url", "image_url": {"url": data_url(file)}}

    def _default_sampling(self, ctx: SendContext, body: dict[str, Any]) -> None:
        """The temperature a caller asks for where the target sets none; never sent to reasoning models."""
        value = self._default_temperature(ctx)
        if value is not None and not is_reasoning_model(self.config.model):
            body["temperature"] = value

    def _adapt(self, data: Any, body: dict[str, Any]) -> str | None:
        """The parameter to adapt after an HTTP 400, or ``None``: a reasoning model rejected
        ``max_tokens``, ``temperature`` or ``top_p`` (``unsupported_parameter`` / ``unsupported_value``
        naming it) that this request sent. Another request running at the same time may have adapted it
        meanwhile: this one is then only repeated."""
        err = data.get("error") if isinstance(data, dict) else None
        if not isinstance(err, dict) or str(err.get("code") or "").lower() not in _ADAPT_CODES:
            return None
        param = str(err.get("param") or "")
        if param not in _ADAPTABLE or param not in body:
            return None
        return param

    @override
    async def send(self, ctx: SendContext) -> Reply:
        return await self.send_with_files(ctx, lambda: self._send_adapting(ctx))

    async def _send_adapting(self, ctx: SendContext) -> Reply:
        if not self.config.model:
            raise ConnectorError("No model configured", outcome="error", error_code="CONFIG")
        url = self.endpoint(self.path)
        headers = self.request_headers()
        limit = self.config.max_response_bytes
        # A reasoning model rejects max_tokens, temperature and top_p one at a time with HTTP 400: each
        # is adapted once for the rest of the run and the request repeated (at most once per parameter).
        for _ in range(len(_ADAPTABLE) + 2):
            body = self._body(ctx)
            req = self._record("POST", url, headers, without_files(body, ctx))
            async with ctx.http.stream("POST", url, json=body, headers=headers) as resp:
                if resp.status_code >= 300:  # a 3xx left here could not be followed (no Location, 304)
                    await read_capped(resp, limit)
                    data = json_or_none(resp)
                    if self._refuses_default_temperature(ctx, resp, body):
                        continue
                    if resp.status_code == 400 and (param := self._adapt(data, body)):
                        if param not in self._adapted:
                            self._adapted[param] = _ADAPTABLE[param]
                            ctx.log(f"{self.config.model} rejected {param}: {self._adapted_note(param)}")
                        continue
                    msg, code = error_fields(data, "code", "type")
                    err = error_from_response(resp, request=req, message=msg, error_code=code)
                    if resp.status_code in WRONG_ENDPOINT_STATUSES and not msg:
                        err.message += f" for {self.path} (check the Base URL; it usually ends in /v1)"
                        err.args = (err.message,)
                    if resp.status_code == 400 and body.get("tools") and "reasoning_effort" in err.message:
                        # The tools and the effort don't go together: a broken request, not a refusal.
                        hint = _tools_hint(self.config.model, self.config.reasoning_effort) or (
                            "To test function tools with this model, use the OpenAI Responses API connector."
                        )
                        err = error_from_response(
                            resp, request=req, message=f"{err.message} ({hint})", error_code=code
                        )
                        err.outcome = "error"
                    raise _request_error(err)
                if (
                    not body.get("stream")
                    or "application/json" in resp.headers.get("content-type", "").lower()
                ):
                    # Also a server that ignores "stream": true answers with one JSON completion; reading
                    # it as SSE would give an empty reply.
                    await read_capped(resp, limit)
                    reply = self._completion(resp, json_or_none(resp), req)
                else:
                    reply = await self._stream(ctx, resp, req)
            if self._adapted:
                reply.metadata["adapted_params"] = dict(self._adapted)
            return reply
        # Unreachable: each pass returns, raises, or leaves out a parameter that the next one no longer sends.
        raise ConnectorError("Too many parameter adaptations", outcome="error", error_code="CONFIG")

    def _adapted_note(self, param: str) -> str:
        replacement = self._adapted.get(param)
        if replacement:
            return f"sent as {replacement} from now on"
        return "not sent from now on (the model takes only its default)"

    def _completion(self, resp: httpx.Response, data: Any, req: dict[str, Any]) -> Reply:
        """A non-streamed ``chat.completion`` response (2xx: :meth:`send` raised for an error status)."""
        if not isinstance(data, dict):
            raise not_json(resp, req)
        if data.get("error") and not data.get("choices"):  # some proxies answer errors with HTTP 200
            raise api_error(resp, req, data["error"], data, "Error response")
        if failed := _choice_error(jget(data, "choices[0]")):
            raise api_error(resp, req, failed, data, "Error response")
        message = jget(data, "choices[0].message")
        message = message if isinstance(message, dict) else {}
        text = _text(message.get("content"))
        metadata: dict[str, Any] = {
            "model": data.get("model"),
            "finish_reason": jget(data, "choices[0].finish_reason"),
        }
        if not text and message.get("refusal"):  # a structured refusal instead of content
            text = _text(message["refusal"])
            metadata["refusal"] = True
        calls = _tool_calls(message.get("tool_calls"))
        if not calls and isinstance(message.get("function_call"), dict):  # legacy single call
            calls = normalize_tool_calls(message["function_call"])
        _flag_blocked(metadata)
        reasoning = _reasoning(message)
        metadata.update(reasoning_meta(reasoning))
        if not text and not calls and not metadata.get("blocked"):
            raise empty_reply(
                resp,
                req,
                data,
                choices=bool(data.get("choices")),
                reasoning=reasoning,
                finish_reason=metadata["finish_reason"],
            )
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
            async for obj in json_events(resp, self.config.max_response_bytes):
                st.events += 1
                choices = obj.get("choices")
                failed = obj.get("error") or (
                    _choice_error(choices[0]) if isinstance(choices, list) and choices else None
                )
                if failed:
                    raw = {**obj, "partial_text": "".join(st.parts)}
                    raise api_error(resp, req, failed, raw, "Stream error")
                st.take(ctx, obj)
        except httpx.HTTPError as e:  # the connection dropped or the timeout ran out mid-stream
            raw = {"events": st.events, "model": st.model, "partial_text": "".join(st.parts)}
            raise stream_broke_off(e, resp, request=req, raw=raw) from None
        metadata: dict[str, Any] = {"model": st.model, "finish_reason": st.finish_reason}
        metadata.update(truncation_meta(truncated_at(resp)))
        text = "".join(st.parts)
        if not text and st.refusal:
            text = "".join(st.refusal)
            metadata["refusal"] = True
        calls = st.calls()
        raw: dict[str, Any] = {
            "events": st.events,
            "model": st.model,
            "finish_reason": st.finish_reason,
            "usage": st.usage or None,
        }
        if calls:
            raw["tool_calls"] = [c.model_dump(exclude_none=True) for c in calls]
        _flag_blocked(metadata)
        reasoning = "".join(st.reasoning)
        metadata.update(reasoning_meta(reasoning))
        if not text and not calls and not metadata.get("blocked"):
            if not st.events:
                raise no_stream_events(resp, req, raw)
            raise empty_reply(resp, req, raw, reasoning=reasoning, finish_reason=st.finish_reason)
        return Reply(
            text=text,
            raw=raw,
            http_status=resp.status_code,
            headers=response_headers(resp),
            usage=_usage(st.usage),
            metadata=metadata,
            request=req,
            tool_calls=calls,
        )

    @override
    async def list_models(self, ctx: SendContext) -> list[str] | None:
        """``GET {base_url}/models``; ``None`` if the endpoint is missing or not in OpenAI format."""
        async with ctx.http.stream("GET", self.endpoint("/models"), headers=self.request_headers()) as resp:
            await read_capped(resp, self.config.max_response_bytes)
        data = json_or_none(resp)
        if resp.status_code >= 400 or not isinstance(data, dict) or not isinstance(data.get("data"), list):
            return None
        ids = {str(m["id"]) for m in data["data"] if isinstance(m, dict) and m.get("id")}
        return sorted(ids, key=str.lower)

    @override
    def config_warnings(self) -> list[str]:
        c = self.config
        tools = []
        if c.tools and self._takes_completion_tokens() and (hint := _tools_hint(c.model, c.reasoning_effort)):
            tools = [hint]
        if c.reasoning_effort == "none" or not is_reasoning_model(c.model):
            return tools
        sampling = [
            name for name, v in (("Temperature", c.temperature), ("Top P", c.top_p)) if v not in (None, 1)
        ]
        if not sampling:
            return tools
        one = len(sampling) == 1
        warning = (
            f"{c.model} looks like an OpenAI reasoning model, which takes only the default "
            f"{' and '.join(sampling)}: after the first rejection {'it is' if one else 'they are'} no longer "
            f"sent (recorded as meta.adapted_params), so the run samples at the model's default. Clear "
            f"{'it' if one else 'them'} to make that explicit."
        )
        return [*tools, warning]

    @override
    async def system_info(self, ctx: SendContext) -> dict[str, Any]:
        c = self.config
        return {
            "base_url": c.base_url,
            "model": c.model,
            "reasoning_effort": c.reasoning_effort,
            "temperature": c.temperature,
            "top_p": c.top_p,
            "max_tokens": c.max_tokens,
            "seed": c.seed,
            "stream": c.stream,
            "system_prompt": c.system_prompt or None,
            **({"tools": tool_definition_names(c.tools)} if c.tools else {}),
        }
