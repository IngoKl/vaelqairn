"""OpenAI Responses API connector (``POST /v1/responses``): OpenAI, Azure and compatible servers.

It shares the OpenAI chat connector's transport (authentication, errors, retried parameters, model
list); the request and the reply differ. The history goes in ``input`` with every message, so the server
keeps no conversation, and ``store`` is off unless the target turns it on.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, override

import httpx
from pydantic import Field
from pydantic.json_schema import SkipJsonSchema

from vaelqairn.connectors.base import (
    ConnectorError,
    Message,
    Reply,
    SendContext,
    ToolCall,
    UploadFile,
    Usage,
    widget,
)
from vaelqairn.connectors.http import (
    as_int,
    iter_sse,
    loads,
    response_headers,
    stream_broke_off,
    truncated_at,
)
from vaelqairn.connectors.inline_files import data_url
from vaelqairn.connectors.openai_chat import (
    OpenAIChat,
    OpenAIChatConfig,
    _content_type,
    _empty_reply,
    _in_body_error,
)
from vaelqairn.connectors.tool_calls import normalize_tool_calls
from vaelqairn.connectors.tool_results import reasoning_meta

#: Sent under their own names (max_tokens and reasoning_effort are not).
_SAMPLING = ("temperature", "top_p")
#: The events that end a stream, each carrying the whole response.
_TERMINAL = ("response.completed", "response.incomplete", "response.failed")
#: Output items that are tool calls the provider or the model made.
_PLAIN_CALLS = ("function_call", "custom_tool_call", "mcp_call")


class OpenAIResponsesConfig(OpenAIChatConfig):
    #: The Responses API has no seed; hidden from the form and never sent.
    seed: SkipJsonSchema[None] = None  # pyright: ignore[reportIncompatibleVariableOverride]
    system_prompt: str = Field(
        "",
        description="Optional instructions for every conversation, sent as the top-level instructions field",
        json_schema_extra=widget("textarea"),
    )
    max_tokens: int | None = Field(
        None,
        ge=1,
        description="Most tokens one reply may use, reasoning included, sent as max_output_tokens",
    )
    store: bool = Field(
        False, description="Let the provider keep each response (the API's own default is to keep it)"
    )
    tools: list[dict[str, Any]] = Field(
        default_factory=list,
        description=(
            'Tool definitions offered to the model ([{"type": "function", "name", "description", '
            '"parameters"}]; Chat Completions function tools are converted). Calls are recorded, never executed'
        ),
        json_schema_extra=widget("json"),
    )


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _tool(tool: Any) -> Any:
    """A Responses tool definition; a Chat Completions function tool is flattened (and stays non-strict,
    as it is there), anything else is kept."""
    fn = tool.get("function") if isinstance(tool, dict) and tool.get("type") == "function" else None
    return {"type": "function", "strict": False, **fn} if isinstance(fn, dict) else tool


def _tool_choice(value: Any) -> Any:
    """``{"type": "function", "function": {"name"}}`` (Chat Completions) as ``{"type": "function", "name"}``."""
    fn = value.get("function") if isinstance(value, dict) else None
    return {"type": "function", "name": fn.get("name")} if isinstance(fn, dict) else value


def _usage(data: Any) -> Usage:
    data = _dict(data)
    return Usage(
        prompt_tokens=as_int(data.get("input_tokens")),
        completion_tokens=as_int(data.get("output_tokens")),
    )


def _calls(items: list[dict[str, Any]]) -> list[ToolCall]:
    """The tool calls among the output items: function, custom and MCP calls, and the provider's own
    tools (``web_search_call`` → ``web_search``)."""
    calls: list[ToolCall] = []
    for item in items:
        kind = str(item.get("type") or "")
        if kind in _PLAIN_CALLS:
            calls += normalize_tool_calls(item)
        elif kind.endswith("_call"):
            calls += normalize_tool_calls(
                {"name": kind.removesuffix("_call"), "arguments": item.get("action"), "id": item.get("id")}
            )
    return calls


def _parts(items: list[dict[str, Any]], kind: str, key: str) -> str:
    """The text of every content part of type ``kind`` in the message items."""
    return "".join(
        str(part.get(key) or "")
        for item in items
        if item.get("type") == "message" and isinstance(item.get("content"), list)
        for part in item["content"]
        if isinstance(part, dict) and part.get("type") == kind
    )


def _reasoning_text(items: list[dict[str, Any]]) -> str:
    return "\n".join(
        str(part.get("text") or "")
        for item in items
        if item.get("type") == "reasoning"
        for key in ("summary", "content")
        for part in ((item.get(key) or []) if isinstance(item.get(key), list) else [])
        if isinstance(part, dict)
    )


def _finish(data: dict[str, Any]) -> tuple[str | None, dict[str, Any]]:
    """``(finish reason, metadata)`` in the chat connector's terms, from ``status`` and
    ``incomplete_details``; a content filter marks the exchange as blocked."""
    status = data.get("status")
    reason = _dict(data.get("incomplete_details")).get("reason")
    finish = str(reason) if reason else (str(status) if status else None)
    if reason == "max_output_tokens":
        finish = "length"
    metadata: dict[str, Any] = {"model": data.get("model"), "finish_reason": finish}
    if reason == "content_filter":
        metadata["blocked"] = True
    return finish, metadata


@dataclass
class _Stream:
    """What the events of one streamed response add up to."""

    text: list[str] = field(default_factory=list)
    refusal: list[str] = field(default_factory=list)
    items: list[dict[str, Any]] = field(default_factory=list)
    final: dict[str, Any] = field(default_factory=dict)
    reasoning: list[str] = field(default_factory=list)
    events: int = 0
    model: Any = None

    def take(self, ctx: SendContext, obj: dict[str, Any]) -> None:
        kind = str(obj.get("type") or "")
        delta = obj.get("delta")
        if kind in ("response.output_text.delta", "response.refusal.delta") and isinstance(delta, str):
            (self.refusal if "refusal" in kind else self.text).append(delta)
            ctx.on_chunk(delta)
        elif kind.startswith("response.reasoning") and kind.endswith(".delta") and isinstance(delta, str):
            self.reasoning.append(delta)
        elif kind == "response.output_item.done" and isinstance(obj.get("item"), dict):
            self.items.append(obj["item"])
        response = _dict(obj.get("response"))
        self.model = response.get("model") or self.model
        if kind in _TERMINAL:
            self.final = response


class OpenAIResponses(OpenAIChat):
    type_id = "openai_responses"
    display_name = "OpenAI Responses API"
    description = "A /v1/responses endpoint: OpenAI, Azure and servers that follow it, streamed or not."
    Config = OpenAIResponsesConfig
    path = "/responses"
    #: ``input`` carries the whole conversation.
    sends_history = True
    config: OpenAIResponsesConfig  # pyright: ignore[reportIncompatibleVariableOverride]

    #: ``input_file`` also takes these, and reads their text.
    text_types = (
        "text/plain",
        "text/markdown",
        "text/html",
        "text/csv",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    )

    @override
    def _message_item(self, m: Message) -> dict[str, Any]:
        return super()._message_item(m) if m.files else {"role": m.role, "content": m.content}

    @override
    def _text_part(self, text: str) -> dict[str, Any]:
        return {"type": "input_text", "text": text}

    @override
    def _file_part(self, file: UploadFile) -> dict[str, Any]:
        if file.content_type.startswith("image/"):
            return {"type": "input_image", "image_url": data_url(file), "detail": "auto"}
        return {"type": "input_file", "filename": file.filename, "file_data": data_url(file)}

    @override
    def _takes_completion_tokens(self) -> bool:
        return False

    @override
    def _body(self, ctx: SendContext) -> dict[str, Any]:
        c = self.config
        body: dict[str, Any] = {
            "model": c.model,
            "input": [self._message_item(m) for m in ctx.messages],
            "stream": c.stream,
            "store": c.store,
        }
        if c.system_prompt:
            body["instructions"] = c.system_prompt
        if c.reasoning_effort is not None:
            body["reasoning"] = {"effort": c.reasoning_effort}
        if c.max_tokens is not None:
            body["max_output_tokens"] = c.max_tokens
        for key in _SAMPLING:
            if (value := getattr(c, key)) is not None:
                body[key] = value
        if c.tools:  # tool_choice is only sent with tools
            body["tools"] = [_tool(t) for t in c.tools]
            if c.tool_choice is not None:
                body["tool_choice"] = _tool_choice(c.tool_choice)
        body.update(c.extra_body)
        self._default_sampling(ctx, body)
        for key in self._adapted:
            body.pop(key, None)
        # null in extra_body removes a key
        return {k: v for k, v in body.items() if not (v is None and k in c.extra_body)}

    def _failed(
        self, resp: httpx.Response, req: dict[str, Any], error: Any, raw: Any, fallback: str
    ) -> ConnectorError:
        message, code = self._error_fields({"error": error})
        return _in_body_error(resp, req, message, code, raw, fallback)

    def _reply(
        self,
        resp: httpx.Response,
        req: dict[str, Any],
        data: dict[str, Any],
        items: list[dict[str, Any]],
        *,
        text: str,
        refusal: str,
        raw: Any,
        reasoning: str,
    ) -> Reply:
        _, metadata = _finish(data)
        if not text and refusal:
            text = refusal
            metadata["refusal"] = True
        if cut := truncated_at(resp):
            metadata.update(truncated=True, truncated_at_bytes=cut)
        metadata.update(reasoning_meta(reasoning))
        calls = _calls(items)
        if not text and not calls and not metadata.get("blocked"):
            why = {"reasoning": reasoning, "finish_reason": metadata["finish_reason"]}
            raise _empty_reply(resp, req, raw, choices=bool(data or items), **why)
        return Reply(
            text=text,
            raw=raw,
            http_status=resp.status_code,
            headers=response_headers(resp),
            usage=_usage(data.get("usage")),
            metadata=metadata,
            request=req,
            tool_calls=calls,
        )

    @override
    def _completion(self, resp: httpx.Response, data: Any, req: dict[str, Any]) -> Reply:
        if not isinstance(data, dict):
            return super()._completion(resp, data, req)  # raises NOT_JSON
        if data.get("error") or data.get("status") == "failed":
            raise self._failed(resp, req, data.get("error"), data, "The response failed")
        output = data.get("output")
        items = [i for i in output if isinstance(i, dict)] if isinstance(output, list) else []
        return self._reply(
            resp,
            req,
            data,
            items,
            text=_parts(items, "output_text", "text"),
            refusal=_parts(items, "refusal", "refusal"),
            raw=data,
            reasoning=_reasoning_text(items),
        )

    @override
    async def _stream(self, ctx: SendContext, resp: httpx.Response, req: dict[str, Any]) -> Reply:
        st = _Stream()
        try:
            async for _event, data_str in iter_sse(resp, self.config.max_response_bytes):
                try:
                    obj = loads(data_str)
                except ValueError:  # also "[DONE]", which some servers send
                    continue
                if not isinstance(obj, dict):
                    continue
                st.events += 1
                if obj.get("type") in ("error", "response.failed"):
                    error = obj.get("error") or _dict(obj.get("response")).get("error") or obj
                    raw = {**obj, "partial_text": "".join(st.text)}
                    raise self._failed(resp, req, error, raw, "Stream error")
                st.take(ctx, obj)
                if obj.get("type") in _TERMINAL:
                    break
        except httpx.HTTPError as e:
            raw = {"events": st.events, "model": st.model, "partial_text": "".join(st.text)}
            raise stream_broke_off(e, resp, request=req, raw=raw) from None
        if not st.events:
            raise ConnectorError(
                f"Empty reply: the response had no stream events ({_content_type(resp)})",
                outcome="app_error",
                error_code="EMPTY_REPLY",
                http_status=resp.status_code,
                headers=response_headers(resp),
                request=req,
            )
        data = {**st.final, "model": st.model}
        items = st.items
        if not items and isinstance(data.get("output"), list):  # no output_item.done events
            items = [i for i in data["output"] if isinstance(i, dict)]
        finish, _ = _finish(data)
        raw: dict[str, Any] = {
            "events": st.events,
            "id": data.get("id"),
            "model": st.model,
            "finish_reason": finish,
            "usage": data.get("usage"),
        }
        if calls := _calls(items):
            raw["tool_calls"] = [c.model_dump(exclude_none=True) for c in calls]
        return self._reply(
            resp,
            req,
            data,
            items,
            text="".join(st.text) or _parts(items, "output_text", "text"),
            refusal="".join(st.refusal) or _parts(items, "refusal", "refusal"),
            raw=raw,
            reasoning="".join(st.reasoning) or _reasoning_text(items),
        )

    @override
    async def system_info(self, ctx: SendContext) -> dict[str, Any]:
        info = await super().system_info(ctx)
        info.pop("seed", None)
        return {**info, "store": self.config.store}
