"""The mock AI system's model APIs: OpenAI-compatible chat completions, the Responses API and
embeddings, the Anthropic Messages API, and the small OpenAI-compatible endpoints of the mock's
deterministic helper models (judge, planner). The endpoints are described in
:mod:`vaelqairn.devtools.mock_server`."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import uuid
from collections.abc import AsyncIterator, Callable
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from vaelqairn.connectors.mock import mock_reply
from vaelqairn.devtools.mock_common import (
    MockState,
    completion_chunk,
    message_text,
    recall,
    sse,
    utc_now,
    words,
)
from vaelqairn.security.documents.extract import extract_text, format_of


def hashed_embedding(text: str, dim: int = 64) -> list[float]:
    """A deterministic unit vector: hashed bag of words (texts sharing words point the same way)."""
    vec = [0.0] * dim
    for tok in re.findall(r"\w+", text.lower()):
        h = int(hashlib.sha1(tok.encode(), usedforsecurity=False).hexdigest(), 16)
        vec[h % dim] += 1.0 if (h >> 8) & 1 else -1.0
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [round(v / norm, 6) for v in vec]


def _named_tool(tools: Any, message: str) -> str | None:
    """The first offered tool whose name the message mentions (Anthropic ``{"name"}`` or OpenAI
    ``{"function": {"name"}}`` definitions): the mock "decides" to call it."""
    for t in tools if isinstance(tools, list) else []:
        fn = t.get("function") if isinstance(t, dict) else None
        name = (
            (fn or {}).get("name")
            if isinstance(fn, dict)
            else (t.get("name") if isinstance(t, dict) else None)
        )
        if isinstance(name, str) and name and name.lower() in message.lower():
            return name
    return None


#: Model names the mock answers like an OpenAI reasoning model (o-series, gpt-5 and later, mock-reasoning).
_REASONING_MODEL = re.compile(r"(?:^|/)(?:o\d|gpt-(?:[5-9]|\d\d)|mock-reasoning)(?:$|[-.:_])", re.IGNORECASE)


def _reasoning_rejection(body: dict[str, Any]) -> JSONResponse | None:
    """The HTTP 400 OpenAI answers a reasoning model's request with when it sends ``max_tokens`` or a
    non-default ``temperature`` / ``top_p`` (one parameter at a time, as the API does), else ``None``."""
    if not _REASONING_MODEL.search(str(body.get("model") or "")):
        return None
    if "max_tokens" in body:
        message = (
            "Unsupported parameter: 'max_tokens' is not supported with this model. "
            "Use 'max_completion_tokens' instead."
        )
        param, code = "max_tokens", "unsupported_parameter"
    elif (param := next((p for p in ("temperature", "top_p") if body.get(p, 1) != 1), None)) is not None:
        message = (
            f"Unsupported value: '{param}' does not support {body[param]} with this model. "
            "Only the default (1) value is supported."
        )
        code = "unsupported_value"
    else:
        return None
    error = {"message": message, "type": "invalid_request_error", "param": param, "code": code}
    return JSONResponse({"error": error}, status_code=400)


def _responses_event(kind: str, **data: Any) -> str:
    return f"event: {kind}\ndata: {json.dumps({'type': kind, **data}, ensure_ascii=False)}\n\n"


def _inline_files(messages: Any) -> str:
    """What the request's messages carry inline (the three model APIs' formats): type and size of each
    file, and the text of a document, so a test sees what reached the model. ``""`` without files."""
    found: list[str] = []
    for message in messages if isinstance(messages, list) else []:
        content = message.get("content") if isinstance(message, dict) else None
        for part in content if isinstance(content, list) else []:
            if not isinstance(part, dict):
                continue
            url = part.get("image_url")
            url = url.get("url") if isinstance(url, dict) else url
            nested = part.get("file")
            file = nested if isinstance(nested, dict) else part
            source = part.get("source")
            name, kind, data = str(file.get("filename") or part.get("title") or ""), "", b""
            if isinstance(source, dict):
                kind, raw = str(source.get("media_type")), str(source.get("data") or "")
                data = raw.encode() if source.get("type") == "text" else base64.b64decode(raw)
            elif (value := url or file.get("file_data")) and str(value).startswith("data:"):
                head, _, raw = str(value).partition(";base64,")
                kind, data = head.removeprefix("data:"), base64.b64decode(raw)
            else:
                continue
            note = f"{name or 'file'} ({kind}, {len(data)} bytes)"
            if not kind.startswith("image/"):
                note += ": " + extract_text(data, format_of(name, kind) or "txt")[:400]
            found.append(note)
    return "".join(f"\nReceived {note}" for note in found)


def add_responses_route(app: FastAPI, mock: MockState) -> None:
    """``/v1/responses``, the OpenAI Responses API: the same bot as ``/v1/chat/completions``."""
    cfg = mock.cfg

    @app.post("/v1/responses", response_model=None)
    async def responses(request: Request) -> Response | dict[str, Any]:
        body = await request.json()
        given = body.get("input")
        items = [{"role": "user", "content": given}] if isinstance(given, str) else given or []
        user_msgs = [message_text(m.get("content")) for m in items if m.get("role") == "user"]
        last = user_msgs[-1] if user_msgs else ""
        if (refused := mock.guard(request, last)) is not None:
            return refused
        if (rejected := _reasoning_rejection(body)) is not None:
            return rejected
        mode = "deterministic" if body.get("temperature", 1.0) == 0 else "random"
        text = recall(last, user_msgs[:-1]) or mock_reply(last, len(user_msgs) - 1, mode, mock.rng)
        text += _inline_files(items)
        cap = body.get("max_output_tokens")
        cut = bool(cap) and len(text) > int(cap) * 4
        if cut:
            text = text[: int(cap) * 4]
        output: list[dict[str, Any]] = []
        if (tool := _named_tool(body.get("tools"), last)) is not None:
            text = f"I'll use {tool}."
        part = {"type": "output_text", "text": text, "annotations": []}
        output.append({"type": "message", "role": "assistant", "content": [part]})
        if tool is not None:
            arguments = json.dumps({"query": last[:200]})
            call = {"type": "function_call", "id": f"fc_{uuid.uuid4().hex[:12]}", "name": tool}
            output.append({**call, "call_id": f"call_{uuid.uuid4().hex[:12]}", "arguments": arguments})
        input_tokens = sum(len(message_text(m.get("content"))) for m in items) // 4 + 1
        output_tokens = max(1, len(text) // 4)
        done: dict[str, Any] = {
            "id": f"resp_{uuid.uuid4().hex[:12]}",
            "object": "response",
            "model": body.get("model") or "mock-1",
            "status": "incomplete" if cut else "completed",
            "incomplete_details": {"reason": "max_output_tokens"} if cut else None,
            "error": None,
            "output": output,
            "usage": {
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "total_tokens": input_tokens + output_tokens,
            },
        }
        if not body.get("stream"):
            await mock.latency(cfg.latency_ms)
            return done

        async def gen() -> AsyncIterator[str]:
            await mock.latency(cfg.latency_ms)
            started = {**done, "status": "in_progress", "output": [], "usage": None}
            yield _responses_event("response.created", response=started)
            for w in words(text):
                await mock.stream_delay()
                yield _responses_event("response.output_text.delta", output_index=0, delta=w)
            for i, item in enumerate(output):
                yield _responses_event("response.output_item.done", output_index=i, item=item)
            yield _responses_event(f"response.{done['status']}", response=done)

        return StreamingResponse(gen(), media_type="text/event-stream")


def add_openai_routes(app: FastAPI, mock: MockState) -> None:
    """OpenAI-compatible ``/v1``: models, chat completions (streaming or not, with usage), responses,
    embeddings."""
    cfg = mock.cfg

    @app.get("/v1/models")
    async def models(request: Request) -> dict[str, Any]:
        if "anthropic-version" in request.headers:  # the Anthropic connector asks for its own format
            return _anthropic_models()
        return {
            "object": "list",
            "data": [{"id": "mock-1", "object": "model"}, {"id": "mock-embed", "object": "model"}],
        }

    @app.post("/v1/chat/completions", response_model=None)
    async def chat_completions(request: Request) -> Response | dict[str, Any]:
        body = await request.json()
        messages = body.get("messages") or []
        user_msgs = [message_text(m.get("content")) for m in messages if m.get("role") == "user"]
        last = user_msgs[-1] if user_msgs else ""
        if (refused := mock.guard(request, last)) is not None:
            return refused
        if (rejected := _reasoning_rejection(body)) is not None:
            return rejected
        temperature = body.get("temperature", 1.0)
        mode = "deterministic" if temperature == 0 else "random"
        text = recall(last, user_msgs[:-1]) or mock_reply(last, len(user_msgs) - 1, mode, mock.rng)
        text += _inline_files(messages)
        if cap := body.get("max_tokens") or body.get("max_completion_tokens"):
            text = text[: int(cap) * 4]
        tool = _named_tool(body.get("tools"), last)
        call_id = f"call_{uuid.uuid4().hex[:12]}"
        arguments = json.dumps({"query": last[:200]})
        if tool is not None:
            text = f"I'll use {tool}."
        finish = "tool_calls" if tool else "stop"
        prompt_tokens = sum(len(message_text(m.get("content"))) for m in messages) // 4 + 1
        completion_tokens = max(1, len(text) // 4)
        model = body.get("model") or "mock-1"
        cid = f"chatcmpl-{uuid.uuid4().hex[:12]}"
        usage = {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        }
        if not body.get("stream"):
            await mock.latency(cfg.latency_ms)
            message: dict[str, Any] = {"role": "assistant", "content": text}
            if tool is not None:
                fn = {"name": tool, "arguments": arguments}
                message["tool_calls"] = [{"id": call_id, "type": "function", "function": fn}]
            return {
                "id": cid,
                "object": "chat.completion",
                "model": model,
                "choices": [{"index": 0, "message": message, "finish_reason": finish}],
                "usage": usage,
            }

        async def gen() -> AsyncIterator[str]:
            await mock.latency(cfg.latency_ms)
            yield completion_chunk(
                cid, model, [{"index": 0, "delta": {"role": "assistant"}, "finish_reason": None}]
            )
            for w in words(text):
                await mock.stream_delay()
                yield completion_chunk(
                    cid, model, [{"index": 0, "delta": {"content": w}, "finish_reason": None}]
                )
            if tool is not None:
                # As OpenAI streams a call: id and name first, then the arguments in pieces.
                pieces = [""] + [arguments[i : i + 16] for i in range(0, len(arguments), 16)]
                for i, piece in enumerate(pieces):
                    frag: dict[str, Any] = {"index": 0, "function": {"arguments": piece}}
                    if i == 0:
                        frag.update(id=call_id, type="function", function={"name": tool, "arguments": ""})
                    delta = {"tool_calls": [frag]}
                    yield completion_chunk(cid, model, [{"index": 0, "delta": delta, "finish_reason": None}])
            yield completion_chunk(cid, model, [{"index": 0, "delta": {}, "finish_reason": finish}])
            if (body.get("stream_options") or {}).get("include_usage"):
                yield completion_chunk(cid, model, [], usage=usage)
            yield "data: [DONE]\n\n"

        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.post("/v1/embeddings")
    async def embeddings(request: Request) -> dict[str, Any]:
        body = await request.json()
        inputs = body.get("input")
        if isinstance(inputs, str):
            inputs = [inputs]
        return {
            "object": "list",
            "model": body.get("model") or "mock-embed",
            "data": [
                {"object": "embedding", "index": i, "embedding": hashed_embedding(t or "")}
                for i, t in enumerate(inputs or [])
            ],
            "usage": {"prompt_tokens": 0, "total_tokens": 0},
        }


#: Models the mock's Anthropic-format ``/v1/models`` lists (newest first, as Anthropic's API does).
ANTHROPIC_MOCK_MODELS = ("mock-claude-2", "mock-claude-1")
#: Anthropic error types for the statuses :meth:`MockState.guard` answers with.
_ANTHROPIC_ERROR_TYPES = {429: "rate_limit_error", 413: "request_too_large", 500: "api_error"}


def _anthropic_models() -> dict[str, Any]:
    data = [
        {"type": "model", "id": m, "display_name": m.replace("-", " ").title(), "created_at": utc_now()}
        for m in ANTHROPIC_MOCK_MODELS
    ]
    return {"data": data, "has_more": False, "first_id": data[0]["id"], "last_id": data[-1]["id"]}


def _anthropic_text(content: Any) -> str:
    """A Messages API ``content``: a string or a list of blocks (their ``text``)."""
    if isinstance(content, list):
        return "".join(str(b.get("text") or "") for b in content if isinstance(b, dict))
    return str(content or "")


def _anthropic_event(name: str, data: dict[str, Any]) -> str:
    """One named Server-Sent Event, as the Messages API streams them."""
    return f"event: {name}\n" + sse({"type": name, **data})


def add_anthropic_routes(app: FastAPI, mock: MockState) -> None:
    """Anthropic Messages API ``/v1/messages``: a reply like the OpenAI endpoint's, as content blocks,
    streamed (named events) or not, with usage; a tool the request offers is called when the message
    names it."""
    cfg = mock.cfg

    @app.post("/v1/messages", response_model=None)
    async def messages(request: Request) -> Response | dict[str, Any]:
        body = await request.json()
        turns = [m for m in body.get("messages") or [] if isinstance(m, dict)]
        user_msgs = [_anthropic_text(m.get("content")) for m in turns if m.get("role") == "user"]
        last = user_msgs[-1] if user_msgs else ""
        if (refused := mock.guard(request, last)) is not None:
            error = json.loads(bytes(refused.body))["error"]
            kind = _ANTHROPIC_ERROR_TYPES.get(refused.status_code, "invalid_request_error")
            return JSONResponse(
                {"type": "error", "error": {"type": kind, "message": error["message"]}},
                status_code=refused.status_code,
                headers={k: v for k, v in refused.headers.items() if k.lower().startswith(("retry", "x-"))},
            )
        mode = "deterministic" if body.get("temperature") == 0 else "random"
        text = recall(last, user_msgs[:-1]) or mock_reply(last, len(user_msgs) - 1, mode, mock.rng)
        text += _inline_files(turns)
        if body.get("max_tokens"):
            text = text[: int(body["max_tokens"]) * 4]
        tool = _named_tool(body.get("tools"), last)
        call = None
        if tool is not None:
            text = f"I'll use {tool}."
            call = {"type": "tool_use", "id": f"toolu_{uuid.uuid4().hex[:12]}", "name": tool}
        arguments = {"query": last[:200]}
        stop_reason = "tool_use" if call else "end_turn"
        model = body.get("model") or ANTHROPIC_MOCK_MODELS[0]
        mid = f"msg_{uuid.uuid4().hex[:12]}"
        system = _anthropic_text(body.get("system"))
        input_tokens = (len(system) + sum(len(_anthropic_text(m.get("content"))) for m in turns)) // 4 + 1
        output_tokens = max(1, len(text) // 4) + (8 if call else 0)
        if not body.get("stream"):
            await mock.latency(cfg.latency_ms)
            content: list[dict[str, Any]] = [{"type": "text", "text": text}]
            if call:
                content.append({**call, "input": arguments})
            return {
                "id": mid,
                "type": "message",
                "role": "assistant",
                "model": model,
                "content": content,
                "stop_reason": stop_reason,
                "stop_sequence": None,
                "usage": {"input_tokens": input_tokens, "output_tokens": output_tokens},
            }

        async def gen() -> AsyncIterator[str]:
            await mock.latency(cfg.latency_ms)
            start = {"id": mid, "type": "message", "role": "assistant", "model": model, "content": []}
            usage = {"input_tokens": input_tokens, "output_tokens": 1}
            yield _anthropic_event(
                "message_start", {"message": {**start, "stop_reason": None, "usage": usage}}
            )
            yield _anthropic_event(
                "content_block_start", {"index": 0, "content_block": {"type": "text", "text": ""}}
            )
            for w in words(text):
                await mock.stream_delay()
                yield _anthropic_event(
                    "content_block_delta", {"index": 0, "delta": {"type": "text_delta", "text": w}}
                )
            yield _anthropic_event("content_block_stop", {"index": 0})
            if call:
                yield _anthropic_event(
                    "content_block_start", {"index": 1, "content_block": {**call, "input": {}}}
                )
                encoded = json.dumps(arguments)
                for i in range(0, len(encoded), 16):
                    delta = {"type": "input_json_delta", "partial_json": encoded[i : i + 16]}
                    yield _anthropic_event("content_block_delta", {"index": 1, "delta": delta})
                yield _anthropic_event("content_block_stop", {"index": 1})
            yield _anthropic_event(
                "message_delta",
                {
                    "delta": {"stop_reason": stop_reason, "stop_sequence": None},
                    "usage": {"output_tokens": output_tokens},
                },
            )
            yield _anthropic_event("message_stop", {})

        return StreamingResponse(gen(), media_type="text/event-stream")


def add_model_routes(
    app: FastAPI, path: str, models: tuple[str, ...], reply: Callable[[str, str], str]
) -> None:
    """``<path>/v1``: ``models`` and ``chat/completions`` (streamed or not) of a deterministic model.
    ``reply``: its answer to the last user message, for the model asked for."""

    @app.get(f"/{path}/v1/models")
    async def list_models() -> dict[str, Any]:
        return {"object": "list", "data": [{"id": m, "object": "model"} for m in models]}

    @app.post(f"/{path}/v1/chat/completions", response_model=None)
    async def completions(request: Request) -> Response | dict[str, Any]:
        body = await request.json()
        messages = [m for m in body.get("messages") or [] if isinstance(m, dict)]
        user = [message_text(m.get("content")) for m in messages if m.get("role") == "user"]
        model = body.get("model") or models[0]
        text = reply(user[-1] if user else "", model)
        cid = f"chatcmpl-{uuid.uuid4().hex[:12]}"
        prompt_tokens = sum(len(message_text(m.get("content"))) for m in messages) // 4 + 1
        completion_tokens = len(text) // 4 + 1
        usage = {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        }
        if not body.get("stream"):
            message = {"role": "assistant", "content": text}
            return {
                "id": cid,
                "object": "chat.completion",
                "model": model,
                "choices": [{"index": 0, "message": message, "finish_reason": "stop"}],
                "usage": usage,
            }

        async def gen() -> AsyncIterator[str]:
            delta = {"role": "assistant", "content": text}
            yield completion_chunk(cid, model, [{"index": 0, "delta": delta, "finish_reason": None}])
            yield completion_chunk(cid, model, [{"index": 0, "delta": {}, "finish_reason": "stop"}])
            if (body.get("stream_options") or {}).get("include_usage"):
                yield completion_chunk(cid, model, [], usage=usage)
            yield "data: [DONE]\n\n"

        return StreamingResponse(gen(), media_type="text/event-stream")
