"""How ``http_chat`` turns a response into a reply: a whole body (``json``, ``text``) or a stream of
events (``sse``, ``ndjson``) or text pieces (``text_stream``), mapped by the config's paths."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any, NoReturn

import httpx

from vaelqairn.connectors.base import ConnectorError, Reply, SendContext
from vaelqairn.connectors.declarative.http_config import HttpChatConfig
from vaelqairn.connectors.declarative.mapping import (
    StreamEvents,
    StreamText,
    adopt_conversation_id,
    content_type,
    html_to_text,
    is_empty_reply,
    latest_value,
    read_evidence,
    read_metadata,
    read_stream_tool_calls,
    read_tool_calls,
    read_usage,
    regex_value,
    remember_values,
    response_shape,
)
from vaelqairn.connectors.http import (
    SseEvent,
    body_preview,
    capped_lines,
    capped_text,
    error_from_response,
    iter_sse,
    json_or_none,
    parse_retry_after,
    read_capped,
    response_headers,
    stream_broke_off,
    truncated_at,
    truncation_meta,
)
from vaelqairn.connectors.json_paths import jget, path_note
from vaelqairn.connectors.json_values import loads

#: Stream events stored with the result.
MAX_RECORDED_EVENTS = 200
#: Characters of a text reply stored as the raw response.
MAX_RAW_TEXT = 20000


def raise_for_errors(config: HttpChatConfig, resp: httpx.Response, data: Any, req: dict[str, Any]) -> None:
    """Raise for an HTTP error status, or for a 2xx whose ``success_path`` is falsy (``app_error``)."""
    c = config
    message = jget(data, c.error_path) if c.error_path else None
    code = jget(data, c.error_code_path) if c.error_code_path else None
    retry = jget(data, c.retry_after_path) if c.retry_after_path else None
    if retry is None and resp.status_code == 429 and not resp.headers.get("retry-after"):
        retry = c.default_retry_after_s
    meta = read_metadata(c, lambda path: jget(data, path), resp)
    if resp.status_code >= 400:
        success = jget(data, c.success_path) if c.success_path else None
        raise error_from_response(
            resp,
            request=req,
            message=str(message) if message else None,
            error_code=str(code) if code else None,
            retry_after=retry,
            metadata=meta,
            # an explicit `success: false` envelope means the application itself rejected it
            app_reported=success is not None and not success,
        )
    if c.success_path and not jget(data, c.success_path):
        failure = "Application reported failure" + path_note("success_path", c.success_path)
        raise ConnectorError(
            str(message) if message else failure,
            outcome="app_error",
            http_status=resp.status_code,
            error_code=str(code) if code else None,
            retry_after_s=parse_retry_after(retry),
            headers=response_headers(resp),
            raw=data,
            request=req,
            metadata=meta,
        )


def empty_reply_error(
    resp: httpx.Response, req: dict[str, Any], raw: Any, why: str, metadata: dict[str, Any] | None = None
) -> ConnectorError:
    """A 2xx answer that yielded no text and no tool call (``EMPTY_REPLY``): usually a wrong reply or
    chunk path, or a login page instead of the API."""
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


def reply_from_response(
    config: HttpChatConfig, ctx: SendContext, resp: httpx.Response, req: dict[str, Any], reply_path: str
) -> Reply:
    """Map a whole (not streamed) response: ``text`` or ``json``."""
    if config.response_type == "text":
        return _text_reply(config, ctx, resp, req)
    return _json_reply(config, ctx, resp, req, reply_path)


def _text_reply(config: HttpChatConfig, ctx: SendContext, resp: httpx.Response, req: dict[str, Any]) -> Reply:
    """``response_type = text``: the body (or ``reply_regex``'s match in it) is the reply."""
    c = config
    if resp.status_code >= 400:
        raise error_from_response(resp, request=req, metadata=read_metadata(c, lambda _: None, resp))
    body = resp.text
    raw = body[:MAX_RAW_TEXT]
    fail = {"http_status": resp.status_code, "headers": response_headers(resp), "raw": raw, "request": req}
    if c.error_regex and regex_value(c.error_regex, body) is not None:
        raise ConnectorError(
            f"The reply matches error_regex ({c.error_regex})",
            outcome="app_error",
            error_code="ERROR_REGEX",
            **fail,
        )
    text = body
    if c.reply_regex:
        found = regex_value(c.reply_regex, body)
        if found is None:
            raise ConnectorError(
                f"reply_regex '{c.reply_regex}' matched nothing",
                outcome="app_error",
                error_code="REPLY_NOT_FOUND",
                **fail,
            )
        text = found
    if c.html_to_text:
        text = html_to_text(text)
    adopt_conversation_id(c, ctx.state, None, resp)
    remember_values(c.remember, ctx.state, lambda _: None, resp)
    meta = read_metadata(c, lambda _: None, resp)
    if is_empty_reply(c, text, [], meta):
        raise empty_reply_error(resp, req, raw, f"the response body has no text ({content_type(resp)})", meta)
    return Reply(
        text=text,
        raw=raw,
        http_status=resp.status_code,
        headers=response_headers(resp),
        metadata={**(meta if c.metadata_paths else {}), **truncation_meta(truncated_at(resp))},
        request=req,
    )


def _json_reply(
    config: HttpChatConfig, ctx: SendContext, resp: httpx.Response, req: dict[str, Any], reply_path: str
) -> Reply:
    """``response_type = json``: the reply is at ``reply_path``."""
    c = config
    data = json_or_none(resp)
    raise_for_errors(c, resp, data, req)
    adopt_conversation_id(c, ctx.state, data, resp)
    remember_values(c.remember, ctx.state, lambda path: jget(data, path), resp)
    reply = jget(data, reply_path)
    calls = read_tool_calls(c, data)
    meta = read_metadata(c, lambda path: jget(data, path), resp)
    if reply is None and (calls or meta.get("blocked")):
        reply = ""  # a turn that only calls tools, or that a guard blocked, has no text
    if reply is None and resp.status_code < 400:
        cut = truncated_at(resp)
        raise ConnectorError(
            f"reply_path '{reply_path}' matched nothing ({response_shape(data, resp)})"
            + path_note("reply_path", reply_path)
            + (f"; the response was cut at Max Response Bytes ({cut:,})" if cut else ""),
            outcome="app_error",
            error_code="REPLY_NOT_FOUND",
            http_status=resp.status_code,
            raw=data if data is not None else body_preview(resp),
            request=req,
            headers=response_headers(resp),
            metadata={**meta, **truncation_meta(cut)},
        )
    text = reply if isinstance(reply, str) else json.dumps(reply, ensure_ascii=False)
    if is_empty_reply(c, text, calls, meta):
        raise empty_reply_error(resp, req, data, f"reply_path '{reply_path}' found an empty value", meta)
    return Reply(
        text=text,
        raw=data,
        http_status=resp.status_code,
        headers=response_headers(resp),
        usage=read_usage(c, lambda path: jget(data, path)),
        metadata={**meta, **read_evidence(c, [data], calls), **truncation_meta(truncated_at(resp))},
        request=req,
        tool_calls=calls,
    )


async def reply_from_stream(
    config: HttpChatConfig, ctx: SendContext, resp: httpx.Response, req: dict[str, Any]
) -> Reply:
    """Map an open streamed response (``sse``, ``ndjson``, ``text_stream``), reporting each new piece
    of text through ``ctx.on_chunk``."""
    if resp.status_code >= 400:
        await read_capped(resp, config.max_response_bytes)
        raise_for_errors(config, resp, json_or_none(resp), req)
    adopt_conversation_id(config, ctx.state, None, resp)  # header:NAME ids arrive with the headers
    stream = _Stream(config, ctx, resp, req)
    await stream.read()
    return stream.reply()


class _Stream:
    """The events of one streamed response, joined into the reply."""

    def __init__(
        self, config: HttpChatConfig, ctx: SendContext, resp: httpx.Response, req: dict[str, Any]
    ) -> None:
        self.c = config
        self.ctx = ctx
        self.resp = resp
        self.req = req
        self.text = StreamText(config.stream_mode)
        #: Parsed events (JSON values, or the text of a line that isn't JSON), as far as they are kept.
        self.events = StreamEvents(config, config.remember.values())
        self.count = 0
        #: The lines before the first event of an SSE response.
        self.before: list[str] = []

    async def read(self) -> None:
        try:
            await self._read()
        except httpx.HTTPError as e:  # the connection dropped or the timeout ran out mid-stream
            raw = {
                "events": self.events.first[:MAX_RECORDED_EVENTS],
                "event_count": self.count,
                "partial_text": self.text.text,
            }
            raise stream_broke_off(e, self.resp, request=self.req, raw=raw) from None

    async def _read(self) -> None:
        # Reading stops once max_response_bytes were downloaded (the reply is then marked truncated).
        if self.c.response_type == "text_stream":
            async for piece in capped_text(self.resp, self.c.max_response_bytes):
                if piece:
                    self.count += 1
                    self._emit(piece)
            return
        async for event_name, data in self._data():
            if not self._feed(event_name, data):
                break
        if self.c.response_type == "sse" and not self.count:
            self._take_body("\n".join(self.before))

    def _take_body(self, text: str) -> None:
        """One JSON body where events were expected: how many systems report an error to a request for a stream."""
        try:
            body = loads(text)
        except ValueError:
            return
        if not isinstance(body, (dict, list)):
            return
        raise_for_errors(self.c, self.resp, body, self.req)
        self.events.add(body, text=False)
        if self.c.error_path and (message := jget(body, self.c.error_path)):
            self._raise_error(message, body)

    async def _data(self) -> AsyncIterator[SseEvent]:
        if self.c.response_type == "sse":
            async for event in iter_sse(self.resp, self.c.max_response_bytes, before=self.before):
                yield event
        else:
            async for line in capped_lines(self.resp, self.c.max_response_bytes):
                yield None, line

    def _feed(self, event_name: str | None, data: str) -> bool:
        """Take one event's data; False at the done marker."""
        c = self.c
        if not data.strip():
            return True
        if c.line_prefix:
            if not data.startswith(c.line_prefix):
                return True  # another kind of line (e.g. the AI SDK's d: or e: lines)
            data = data.removeprefix(c.line_prefix)
        if c.done_marker and data.strip() == c.done_marker:
            return False
        try:
            obj: Any = loads(data)
            plain = False
        except ValueError:
            obj, plain = data, True
        self.count += 1
        structured = isinstance(obj, (dict, list))
        message = jget(obj, c.error_path) if c.error_path and structured else None
        if event_name == "error" or message:
            # An error reported mid-stream (``event: error``, or ``error_path`` matching).
            self.events.add(obj, text=False)
            self._raise_error(message or (obj if isinstance(obj, str) else data[:500]), obj)
        if structured:
            chunk = jget(obj, c.chunk_path) if c.chunk_path else data
            adopt_conversation_id(c, self.ctx.state, obj)
        elif isinstance(obj, str):
            chunk = obj  # a JSON-encoded string, or plain text
            if plain and c.response_type == "ndjson" and self.text.has_text:
                chunk = "\n" + chunk  # plain-text lines keep their line breaks
        elif c.chunk_path:
            chunk = None  # a JSON stream's null / number (e.g. a heartbeat event) carries no text
        else:
            chunk = data  # plain text that happens to parse as a number, true, null …
        text = chunk if isinstance(chunk, str) else ""
        self.events.add(obj, text=bool(text))
        if text:
            self._emit(text)
        return True

    def _emit(self, chunk: str) -> None:
        if new := self.text.feed(chunk):  # all of it for delta streams; the new part otherwise
            self.ctx.on_chunk(new)

    def _metadata(self) -> dict[str, Any]:
        events = self.events.all()
        return read_metadata(self.c, lambda path: latest_value(events, path), self.resp)

    def _raise_error(self, message: Any, obj: Any) -> NoReturn:
        code = jget(obj, self.c.error_code_path) if self.c.error_code_path else None
        raise ConnectorError(
            str(message),
            outcome="app_error",
            http_status=self.resp.status_code,
            error_code=str(code) if code else None,
            headers=response_headers(self.resp),
            raw={
                "events": self.events.first[:MAX_RECORDED_EVENTS],
                "event_count": self.count,
                "partial_text": self.text.text,
            },
            request=self.req,
            metadata=self._metadata(),
        )

    def _empty_why(self) -> str:
        c, count = self.c, self.count
        ctype = content_type(self.resp)
        if not count:
            return f"the response had no {c.response_type} events ({ctype}; a login page or the wrong URL?)"
        if c.response_type == "text_stream":
            return f"the streamed body has no text ({ctype})"
        return (
            f"{count} {c.response_type} event{'s' if count != 1 else ''} without text at Chunk Path "
            f"'{c.chunk_path or '(raw data)'}'" + path_note("chunk_path", c.chunk_path)
        )

    def reply(self) -> Reply:
        c, events = self.c, self.events.all()
        remember_values(c.remember, self.ctx.state, lambda path: latest_value(events, path), self.resp)
        # Each usage count from the latest event that has it: Anthropic sends the prompt tokens in
        # message_start and the completion tokens in message_delta.
        usage = read_usage(c, lambda path: latest_value(events, path))
        calls = read_stream_tool_calls(c, events)
        meta = {**self._metadata(), **truncation_meta(truncated_at(self.resp))}
        raw = {"events": events[:MAX_RECORDED_EVENTS], "event_count": self.count}
        if is_empty_reply(c, self.text.text, calls, meta):
            raise empty_reply_error(self.resp, self.req, raw, self._empty_why(), meta)
        return Reply(
            text=self.text.text,
            raw=raw,
            http_status=self.resp.status_code,
            headers=response_headers(self.resp),
            usage=usage,
            metadata={**meta, **read_evidence(c, events, calls)},
            request=self.req,
            tool_calls=calls,
        )
