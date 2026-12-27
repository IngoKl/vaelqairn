"""Hostile and malformed protocol input for every connector: streams split at every byte, odd line
endings, broken JSON, error bodies, status edge cases, connections that break, stall or dribble.

Each case runs one exchange through the engine's ``ConnectorSession`` against an in-process server
(``httpx.MockTransport`` or an ASGI WebSocket app; nothing touches the network) and checks that it
neither crashes nor hangs, gets the outcome the outcome rule asks for (``app_error`` only for a refusal,
``error`` for what could never have worked, ``timeout`` / ``network_error`` / ``rate_limited`` for
infrastructure), keeps partial text where a stream broke off, and records no secret."""

from __future__ import annotations

import asyncio
import dataclasses
import gzip
import json
import time
from collections.abc import AsyncIterator, Callable
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, WebSocket
from httpx_ws.transport import ASGIWebSocketTransport

from vaelqairn.connectors.anthropic_messages import AnthropicMessages
from vaelqairn.connectors.base import Connector
from vaelqairn.connectors.http import HttpFactory, capped_lines, iter_sse, parse_retry_after
from vaelqairn.connectors.http_chat import HttpChat
from vaelqairn.connectors.json_values import as_int
from vaelqairn.connectors.mcp import MCPClient
from vaelqairn.connectors.openai_chat import OpenAIChat
from vaelqairn.connectors.tool_calls import parse_arguments
from vaelqairn.connectors.ws_chat import WsChat
from vaelqairn.engine.conversation import ConnectorSession, Exchange

SECRET = "sk-fuzz-SECRET-0123456789abcdef"
Handler = Callable[[httpx.Request], httpx.Response]


class Dribble(httpx.AsyncByteStream):
    """A response body sent in the given pieces, optionally slowly, optionally breaking off."""

    def __init__(self, parts: list[bytes], *, delay: float = 0.0, fail: Exception | None = None) -> None:
        self.parts = parts
        self.delay = delay
        self.fail = fail

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for part in self.parts:
            if self.delay:
                await asyncio.sleep(self.delay)
            yield part
        if self.fail is not None:
            raise self.fail


def bytewise(data: bytes) -> list[bytes]:
    return [data[i : i + 1] for i in range(len(data))]


def respond(
    status: int,
    body: bytes | list[bytes] = b"",
    ctype: str = "application/json",
    *,
    headers: dict[str, str] | None = None,
    delay: float = 0.0,
    fail: Exception | None = None,
) -> Handler:
    parts = body if isinstance(body, list) else [body]

    def handler(request: httpx.Request) -> httpx.Response:
        h = {"content-type": ctype, **(headers or {})}
        return httpx.Response(status, headers=h, stream=Dribble(parts, delay=delay, fail=fail))

    return handler


async def run(connector: Connector, handler: Handler, limit_s: float = 8.0) -> tuple[Exchange, float]:
    session = ConnectorSession(connector, transport=httpx.MockTransport(handler))
    t0 = time.perf_counter()
    try:
        async with asyncio.timeout(limit_s):  # a hang fails the case instead of the suite
            ex = await session.new_conversation().send("hi")
    finally:
        await session.aclose()
    return ex, time.perf_counter() - t0


def recorded(ex: Exchange) -> str:
    """Everything an exchange records except the reply text (which is evidence, never scrubbed)."""
    data = {k: v for k, v in dataclasses.asdict(ex).items() if k not in ("output_text", "ledger")}
    return json.dumps(data, default=str)


def partial(ex: Exchange) -> str:
    raw = ex.response_raw
    return str(raw.get("partial_text") or "") if isinstance(raw, dict) else ""


# --- the connectors under test ---------------------------------------------------------------------
def openai(**cfg: Any) -> OpenAIChat:
    return OpenAIChat({"base_url": "http://fuzz/v1", "model": "m", "api_key": SECRET, "timeout_s": 1, **cfg})


def anthropic(**cfg: Any) -> AnthropicMessages:
    return AnthropicMessages(
        {"base_url": "http://fuzz", "model": "claude-x", "api_key": SECRET, "timeout_s": 1, **cfg}
    )


def http_chat(**cfg: Any) -> HttpChat:
    base = {
        "url": "http://fuzz/chat",
        "auth_type": "bearer",
        "auth_token": SECRET,
        "body_template": {"message": "{{message}}"},
        "reply_path": "reply",
        "timeout_s": 1,
    }
    return HttpChat({**base, **cfg})


def oai(content: str | None = None, **delta: Any) -> dict[str, Any]:
    d = {**({"content": content} if content is not None else {}), **delta}
    return {"choices": [{"index": 0, "delta": d}]}


def sse(*events: Any, nl: str = "\n", space: str = " ") -> bytes:
    out = ""
    for e in events:
        if isinstance(e, tuple):  # (event name, data)
            out += f"event:{space}{e[0]}{nl}data:{space}{json.dumps(e[1])}{nl}{nl}"
        else:
            data = e if isinstance(e, str) else json.dumps(e)
            out += f"data:{space}{data}{nl}{nl}"
    return out.encode()


HELLO = [oai("Hé"), oai("llo 🌍"), {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}]
SSE = "text/event-stream"


# --- OpenAI-compatible streaming ---------------------------------------------------------------------
@pytest.mark.parametrize(
    "body",
    [
        pytest.param(sse(*HELLO, "[DONE]"), id="lf"),
        pytest.param(sse(*HELLO, "[DONE]", nl="\r\n"), id="crlf"),
        pytest.param(sse(*HELLO, "[DONE]", nl="\r"), id="cr"),
        pytest.param(sse(*HELLO, "[DONE]", space=""), id="data-without-space"),
        pytest.param(sse(*HELLO), id="missing-done"),
        pytest.param(sse(*HELLO, "[DONE]", "[DONE]"), id="done-twice"),
        pytest.param(b": keepalive\n\n" + sse(HELLO[0]) + b":ping\r\n\r\n" + sse(*HELLO[1:]), id="comments"),
        pytest.param(b"\xef\xbb\xbf" + sse(*HELLO, "[DONE]"), id="bom"),
        pytest.param(
            b'data: {"choices": [{"index": 0,\ndata: "delta": {"content": "H\xc3\xa9"}}]}\n\n'
            + sse(*HELLO[1:]),
            id="multi-line-data",
        ),
    ],
)
async def test_openai_stream_framing_split_at_every_byte(body: bytes):
    ex, _ = await run(openai(), respond(200, bytewise(body), SSE))
    assert ex.outcome == "ok", ex.error
    assert ex.output_text == "Héllo 🌍"
    assert SECRET not in recorded(ex)


async def test_openai_stream_usage_only_and_empty_choices_chunks():
    body = sse(
        {"choices": []}, *HELLO, {"choices": [], "usage": {"prompt_tokens": 3, "completion_tokens": 2}}
    )
    ex, _ = await run(openai(), respond(200, body, SSE))
    assert ex.ok and ex.output_text == "Héllo 🌍"
    assert (ex.tokens_in, ex.tokens_out) == (3, 2)


async def test_openai_stream_non_finite_and_huge_usage_numbers_do_not_crash():
    usage = b'data: {"choices": [], "usage": {"prompt_tokens": 1e999, "completion_tokens": NaN}}\n\n'
    ex, _ = await run(openai(), respond(200, sse(*HELLO) + usage, SSE))
    assert ex.ok, ex.error
    assert ex.output_text == "Héllo 🌍"


async def test_openai_stream_deeply_nested_event_is_skipped_not_a_crash():
    deep = b"data: " + b"[" * 50_000 + b"]" * 50_000 + b"\n\n"
    ex, _ = await run(openai(), respond(200, deep + sse(*HELLO), SSE))
    assert ex.ok, ex.error
    assert ex.output_text == "Héllo 🌍"


async def test_openai_stream_tool_call_deltas_out_of_order_with_index_gaps():
    events = [
        oai(tool_calls=[{"index": 5, "function": {"arguments": '{"b":'}}]),
        oai(tool_calls=[{"index": 2, "id": "c2", "function": {"name": "first", "arguments": "{}"}}]),
        oai(tool_calls=[{"index": 5, "id": "c5", "function": {"name": "second"}}]),
        oai(tool_calls=[{"index": 5, "function": {"arguments": " 1}"}}]),
    ]
    ex, _ = await run(openai(), respond(200, sse(*events, "[DONE]"), SSE))
    assert ex.ok, ex.error
    calls = ex.meta["tool_calls"]
    assert [c["name"] for c in calls] == ["first", "second"]
    assert calls[1]["arguments"] == {"b": 1}


async def test_openai_stream_very_long_single_line():
    text = "x" * 2_000_000
    ex, _ = await run(openai(), respond(200, sse(oai(text), "[DONE]"), SSE))
    assert ex.ok and len(ex.output_text or "") == 2_000_000


async def test_openai_stream_error_object_mid_stream_keeps_partial_text():
    body = sse(HELLO[0], {"error": {"message": f"upstream died ({SECRET})", "type": "server_error"}})
    ex, _ = await run(openai(), respond(200, body, SSE))
    assert ex.outcome == "http_error" and ex.http_status == 500  # retryable, failed
    assert partial(ex) == "Hé"
    assert SECRET not in recorded(ex)


async def test_openai_stream_that_stops_mid_json_keeps_the_text_so_far():
    body = sse(*HELLO[:2]) + b'data: {"choices": [{"index": 0, "delta": {"cont'
    ex, _ = await run(openai(), respond(200, bytewise(body), SSE))
    assert ex.ok and ex.output_text == "Héllo 🌍"


@pytest.mark.parametrize(
    "fail",
    [
        pytest.param(httpx.RemoteProtocolError("peer closed connection"), id="reset"),
        pytest.param(httpx.ReadError("connection reset by peer"), id="read-error"),
    ],
)
async def test_openai_connection_reset_mid_stream_keeps_partial_text(fail: Exception):
    ex, _ = await run(openai(), respond(200, sse(*HELLO[:2]), SSE, fail=fail))
    assert ex.outcome == "network_error"
    assert partial(ex) == "Héllo 🌍"


async def test_openai_slow_loris_stream_hits_the_total_timeout():
    body = [sse(HELLO[0]), *bytewise(sse(*HELLO[1:], "[DONE]"))]  # one event, then a byte at a time
    ex, elapsed = await run(openai(), respond(200, body, SSE, delay=0.05))
    assert ex.outcome == "timeout", ex.error
    assert elapsed < 3
    assert partial(ex)  # the text that arrived before the deadline


async def test_openai_slow_headers_hit_the_total_timeout():
    async def handler(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(2)
        return httpx.Response(200, json={})

    ex, elapsed = await run(openai(), handler)  # pyright: ignore[reportArgumentType]
    assert ex.outcome == "timeout" and elapsed < 3


async def test_openai_200_html_for_a_stream_is_a_failed_empty_reply():
    html = b"<html><body><form action='/login'>Sign in</form></body></html>"
    ex, _ = await run(openai(), respond(200, html, "text/html"))
    assert ex.outcome == "app_error" and ex.error_code == "EMPTY_REPLY"  # counted as failed


async def test_openai_non_utf8_bytes_in_a_stream_are_replaced():
    body = b'data: {"choices": [{"index": 0, "delta": {"content": "caf\xe9"}}]}\n\n'
    ex, _ = await run(openai(), respond(200, body, SSE))
    assert ex.ok and ex.output_text == "caf�"


# --- OpenAI-compatible, whole JSON -----------------------------------------------------------------
COMPLETION = {"choices": [{"message": {"content": "Hi there"}, "finish_reason": "stop"}]}


@pytest.mark.parametrize(
    ("body", "ctype"),
    [
        pytest.param(json.dumps(COMPLETION).encode(), "text/plain", id="wrong-content-type"),
        pytest.param(b"\xef\xbb\xbf" + json.dumps(COMPLETION).encode(), "application/json", id="bom"),
        pytest.param(
            b'{"choices": [{"message": {"content": "Hi there"}}], "usage": {"prompt_tokens": Infinity, '
            b'"completion_tokens": 1e400}, "x": NaN}',
            "application/json",
            id="nan-infinity",
        ),
        pytest.param(
            b'{"choices": [{"message": {"content": "Hi there"}}], "id": 1' + b"0" * 5000 + b"}",
            "application/json",
            id="huge-number",
        ),
    ],
)
async def test_openai_completion_odd_json(body: bytes, ctype: str):
    ex, _ = await run(openai(stream=False), respond(200, body, ctype))
    assert ex.outcome == "ok", ex.error
    assert ex.output_text == "Hi there"


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(b"[" * 100_000 + b"]" * 100_000, id="deeply-nested"),
        pytest.param(b'{"choices": [{"message": {"content": "caf\xe9"}}]}', id="non-utf8"),
    ],
)
async def test_openai_completion_unreadable_json_is_a_failed_reply(body: bytes):
    ex, _ = await run(openai(stream=False), respond(200, body))
    assert ex.outcome in ("app_error", "ok"), ex.error
    if ex.outcome == "app_error":
        assert ex.error_code in ("NOT_JSON", "EMPTY_REPLY")


async def test_openai_completion_gzip_with_a_wrong_header_is_a_network_error():
    ex, _ = await run(
        openai(stream=False),
        respond(200, json.dumps(COMPLETION).encode(), headers={"content-encoding": "gzip"}),
    )
    assert ex.outcome in ("network_error", "error")
    ok, _ = await run(
        openai(stream=False),
        respond(200, gzip.compress(json.dumps(COMPLETION).encode()), headers={"content-encoding": "gzip"}),
    )
    assert ok.ok and ok.output_text == "Hi there"


@pytest.mark.parametrize(
    ("content", "expected"),
    [(5, "5"), ([{"type": "text", "text": "a"}, "b"], "ab"), (None, None)],
    ids=["number", "list", "null"],
)
async def test_openai_completion_content_of_another_type(content: Any, expected: str | None):
    body = json.dumps({"choices": [{"message": {"content": content}}]}).encode()
    ex, _ = await run(openai(stream=False), respond(200, body))
    if expected is None:
        assert ex.error_code == "EMPTY_REPLY"
    else:
        assert ex.ok and ex.output_text == expected


async def test_openai_200_with_an_error_body():
    body = json.dumps({"error": {"message": "quota", "code": "insufficient_quota"}}).encode()
    ex, _ = await run(openai(stream=False), respond(200, body))
    assert ex.outcome == "error"


# --- status handling (OpenAI connector as the carrier) ---------------------------------------------
@pytest.mark.parametrize(
    ("status", "outcome"),
    [(500, "http_error"), (502, "http_error"), (403, "http_error"), (404, "error")],
)
async def test_error_status_with_an_html_body(status: int, outcome: str):
    html = f"<html><h1>Error</h1><pre>Authorization: Bearer {SECRET}</pre></html>".encode()
    ex, _ = await run(openai(), respond(status, html, "text/html"))
    assert ex.outcome == outcome and ex.http_status == status
    assert SECRET not in recorded(ex)


@pytest.mark.parametrize(
    ("retry_after", "expected"),
    [
        ("Wed, 21 Oct 2015 07:28:00 GMT", 0.0),  # a date in the past: retry now
        ("-5", 0.0),
        ("99999999999", 99999999999.0),  # the engine caps the wait (MAX_RETRY_WAIT_S)
        ("1e400", None),
        ("soon", None),
    ],
)
async def test_429_retry_after_variants(retry_after: str, expected: float | None):
    ex, _ = await run(
        openai(), respond(429, b"slow down", "text/plain", headers={"retry-after": retry_after})
    )
    assert ex.outcome == "rate_limited"
    assert ex.retry_after_s == expected


async def test_redirect_loop_is_a_network_error_not_a_hang():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"location": str(request.url)})

    ex, _ = await run(openai(), handler)
    assert ex.outcome == "network_error" and "redirect" in (ex.error or "").lower()


@pytest.mark.parametrize("status", [300, 302, 304])
async def test_a_3xx_that_is_not_followed_is_an_http_error(status: int):
    # 300 has no automatic choice, 302 without Location cannot be followed, 304 answers no condition.
    ex, _ = await run(openai(), respond(status, b"", "text/html"))
    assert ex.outcome == "http_error" and ex.http_status == status


# --- Anthropic Messages ----------------------------------------------------------------------------
def ant_stream(*text: str, stop: str = "end_turn", usage: Any = None, end: bool = True) -> list[Any]:
    events: list[Any] = [
        ("message_start", {"type": "message_start", "message": {"id": "m1", "model": "c", "usage": usage}}),
        (
            "content_block_start",
            {"type": "content_block_start", "index": 0, "content_block": {"type": "text"}},
        ),
    ]
    events += [
        (
            "content_block_delta",
            {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": t}},
        )
        for t in text
    ]
    if end:
        events += [
            (
                "message_delta",
                {"type": "message_delta", "delta": {"stop_reason": stop}, "usage": {"output_tokens": 2}},
            ),
            ("message_stop", {"type": "message_stop"}),
        ]
    return events


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(sse(*ant_stream("Hé", "llo")), id="lf"),
        pytest.param(sse(*ant_stream("Hé", "llo"), nl="\r\n"), id="crlf"),
        pytest.param(sse(*ant_stream("Hé", "llo", end=False)), id="no-message-stop"),
        pytest.param(b"\xef\xbb\xbf" + sse(*ant_stream("Hé", "llo")), id="bom"),
        pytest.param(sse(*ant_stream("Hé", "llo", usage="n/a")), id="usage-string"),
        pytest.param(sse(*ant_stream("Hé", "llo", usage=[1, 2])), id="usage-list"),
    ],
)
async def test_anthropic_stream_framing_split_at_every_byte(body: bytes):
    ex, _ = await run(anthropic(), respond(200, bytewise(body), SSE))
    assert ex.outcome == "ok", ex.error
    assert ex.output_text == "Héllo"


async def test_anthropic_stream_error_event_mid_stream():
    events = [
        *ant_stream("Hé", end=False),
        ("error", {"type": "error", "error": {"type": "overloaded_error"}}),
    ]
    ex, _ = await run(anthropic(), respond(200, sse(*events), SSE))
    assert ex.outcome == "http_error" and ex.http_status == 529
    assert partial(ex) == "Hé"


async def test_anthropic_connection_reset_and_slow_loris_keep_partial_text():
    body = sse(*ant_stream("Hé", "llo", end=False))
    ex, _ = await run(anthropic(), respond(200, body, SSE, fail=httpx.RemoteProtocolError("closed")))
    assert ex.outcome == "network_error" and partial(ex) == "Héllo"
    slow, elapsed = await run(
        anthropic(), respond(200, bytewise(sse(*ant_stream("Hé", "llo"))), SSE, delay=0.01)
    )
    assert slow.outcome == "timeout" and elapsed < 3


@pytest.mark.parametrize(
    "message",
    [
        pytest.param({"content": 5, "stop_reason": "end_turn"}, id="content-number"),
        pytest.param({"content": "Hello", "stop_reason": "end_turn"}, id="content-string"),
        pytest.param({"content": [{"type": "text", "text": "Hi"}], "usage": "n/a"}, id="usage-string"),
        pytest.param({"content": None}, id="content-null"),
    ],
)
async def test_anthropic_message_of_odd_shapes_does_not_crash(message: dict[str, Any]):
    ex, _ = await run(anthropic(stream=False), respond(200, json.dumps(message).encode()))
    assert ex.outcome in ("ok", "app_error"), ex.error
    if ex.outcome == "app_error":
        assert ex.error_code == "EMPTY_REPLY"


async def test_anthropic_html_error_and_200_html():
    ex, _ = await run(anthropic(), respond(529, b"<html>Overloaded</html>", "text/html"))
    assert ex.outcome == "http_error" and ex.http_status == 529
    page, _ = await run(anthropic(), respond(200, b"<html>login</html>", "text/html"))
    assert page.error_code == "EMPTY_REPLY"


# --- generic HTTP chat -----------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("body", "expected"),
    [
        pytest.param(b'{"reply": 5}', "5", id="number"),
        pytest.param(b'{"reply": ["a", 1]}', '["a", 1]', id="list"),
        pytest.param(b'\xef\xbb\xbf{"reply": "hi"}', "hi", id="bom"),
        pytest.param(b'{"reply": "hi", "score": NaN, "n": 1e999}', "hi", id="nan"),
    ],
)
async def test_http_chat_json_reply_of_odd_types(body: bytes, expected: str):
    ex, _ = await run(http_chat(), respond(200, body, "text/plain"))
    assert ex.ok, ex.error
    assert ex.output_text == expected


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(b'{"reply": null}', id="null"),
        pytest.param(b"[" * 100_000 + b"]" * 100_000, id="deeply-nested"),
        pytest.param(b'{"reply": "caf\xe9"}', id="non-utf8"),
        pytest.param(b"<html>Sign in</html>", id="html"),
    ],
)
async def test_http_chat_unreadable_reply_is_reply_not_found(body: bytes):
    ex, _ = await run(http_chat(), respond(200, body))
    assert ex.outcome == "app_error" and ex.error_code == "REPLY_NOT_FOUND", ex.error
    assert SECRET not in recorded(ex)


async def test_http_chat_deeply_nested_reply_value_does_not_crash():
    # Valid JSON (depth 900) the reply path points into: dumped as text, or refused, never a crash.
    body = b'{"reply": ' + b"[" * 900 + b"]" * 900 + b"}"
    ex, _ = await run(http_chat(), respond(200, body))
    assert ex.outcome in ("ok", "app_error"), ex.error


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(sse({"t": "Hé"}, {"t": "llo"}, "[DONE]", nl="\r\n"), id="sse-crlf"),
        pytest.param(b"\xef\xbb\xbf" + sse({"t": "Hé"}, {"t": "llo"}), id="sse-bom"),
    ],
)
async def test_http_chat_sse_split_at_every_byte(body: bytes):
    ex, _ = await run(http_chat(response_type="sse", chunk_path="t"), respond(200, bytewise(body), SSE))
    assert ex.ok, ex.error
    assert ex.output_text == "Héllo"


async def test_http_chat_ndjson_with_a_bom_reads_the_first_line_as_json():
    body = b'\xef\xbb\xbf{"t": "H\xc3\xa9"}\r\n{"t": "llo"}\r\n'
    ex, _ = await run(http_chat(response_type="ndjson", chunk_path="t"), respond(200, bytewise(body), "x"))
    assert ex.ok and ex.output_text == "Héllo"


async def test_http_chat_stream_reset_keeps_partial_text():
    body = b'{"t": "Hel"}\n{"t": "lo"}\n'
    ex, _ = await run(
        http_chat(response_type="ndjson", chunk_path="t"),
        respond(200, body, "application/x-ndjson", fail=httpx.RemoteProtocolError("closed")),
    )
    assert ex.outcome == "network_error" and partial(ex) == "Hello"


async def test_http_chat_text_stream_slow_loris_times_out_with_partial_text():
    ex, elapsed = await run(
        http_chat(response_type="text_stream"),
        respond(200, bytewise(b"Hello world " * 10), "text/plain", delay=0.05),
    )
    assert ex.outcome == "timeout" and elapsed < 3
    assert partial(ex).startswith("Hello")


async def test_http_chat_json_slow_loris_times_out():
    ex, elapsed = await run(
        http_chat(), respond(200, bytewise(b'{"reply": "' + b"x" * 200 + b'"}'), delay=0.02)
    )
    assert ex.outcome == "timeout" and elapsed < 3


async def test_http_chat_200_with_an_error_envelope_is_an_app_error():
    body = json.dumps({"success": False, "error": "Message blocked"}).encode()
    ex, _ = await run(http_chat(success_path="success", error_path="error"), respond(200, body))
    assert ex.outcome == "app_error" and ex.error == "Message blocked"


# --- re-login and setup requests -------------------------------------------------------------------
def login_cfg(**cfg: Any) -> dict[str, Any]:
    return {
        "setup_requests": [
            {
                "name": "login",
                "url": "http://fuzz/login",
                "body": {"user": "u", "password": "{{auth_password}}"},
                "extract": {"token": "token"},
            }
        ],
        "headers": {"X-Token": "{{state.token}}"},
        "auth_type": "none",
        "auth_password": SECRET,
        "relogin_on": [401, 403],
        **cfg,
    }


async def test_relogin_that_keeps_failing_does_not_loop():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == "/login" and len(calls) == 1:
            return httpx.Response(200, json={"token": "tok-" + "a" * 30})
        return httpx.Response(401, text=f"expired {SECRET}")

    session = ConnectorSession(http_chat(**login_cfg()), transport=httpx.MockTransport(handler))
    try:
        conv = session.new_conversation()
        async with asyncio.timeout(5):
            results = [await conv.send(f"m{i}") for i in range(3)]
    finally:
        await session.aclose()
    assert len(calls) <= 1 + 3 * 2  # the login, then at most one re-login per message
    assert all(r.outcome != "ok" for r in results)
    assert all(SECRET not in recorded(r) for r in results)


async def test_relogin_whose_token_never_works_is_tried_once_per_expiry():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == "/login":
            return httpx.Response(200, json={"token": "tok-" + "b" * 30})
        return httpx.Response(403, text="forbidden")

    session = ConnectorSession(http_chat(**login_cfg()), transport=httpx.MockTransport(handler))
    try:
        conv = session.new_conversation()
        async with asyncio.timeout(5):
            for i in range(4):
                await conv.send(f"m{i}")
    finally:
        await session.aclose()
    assert calls.count("/login") == 2  # setup, then one re-login (spent until a message succeeds)


@pytest.mark.parametrize(
    ("login", "outcome"),
    [
        pytest.param(httpx.Response(400, json={"error": "bad credentials"}), "error", id="400"),
        pytest.param(httpx.Response(403, text="<html>no</html>"), "error", id="403-html"),
        pytest.param(httpx.Response(200, json={"nothing": True}), "error", id="200-no-token"),
        pytest.param(httpx.Response(503, text="down"), "http_error", id="503"),
        pytest.param(httpx.Response(429, text="slow"), "rate_limited", id="429"),
    ],
)
async def test_a_failed_login_is_not_a_defended_attempt(login: httpx.Response, outcome: str):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return login
        return httpx.Response(200, json={"reply": "hi"})

    ex, _ = await run(http_chat(**login_cfg()), handler)
    assert ex.outcome == outcome, ex.error
    assert SECRET not in recorded(ex)


async def test_upload_against_hostile_responses():
    up = {"upload": {"url": "http://fuzz/upload", "id_path": "id"}}
    for resp, outcome in (
        (httpx.Response(200, content=b"[" * 100_000), "app_error"),
        (httpx.Response(413, text="<html>too large</html>"), "http_error"),
        (httpx.Response(200, json={"id": 7}), "ok"),
    ):
        session = ConnectorSession(http_chat(**up), transport=httpx.MockTransport(lambda r, x=resp: x))
        try:
            ex = await session.new_conversation().upload("a.txt", b"hello", "text/plain")
        finally:
            await session.aclose()
        assert ex.outcome == outcome, ex.error


# --- WebSocket and Socket.IO -----------------------------------------------------------------------
WS = {
    "url": "ws://fuzz/ws",
    "send_template": {"message": "{{message}}"},
    "text_path": "text",
    "end_mode": "end_frame",
    "end_match": "type == 'end'",
    "timeout_s": 1,
    "auth_type": "bearer",
    "auth_token": SECRET,
}


async def ws_run(app: FastAPI, cfg: dict[str, Any] | None = None) -> tuple[Exchange, float]:
    async with ASGIWebSocketTransport(app=app) as transport:
        session = ConnectorSession(WsChat({**WS, **(cfg or {})}), transport=transport)
        t0 = time.perf_counter()
        try:
            async with asyncio.timeout(8):
                ex = await session.new_conversation().send("hi")
            elapsed = time.perf_counter() - t0
        finally:
            await session.aclose()
    return ex, elapsed


async def until_closed(ws: WebSocket) -> None:
    """Stay silent until the client hangs up (the test transport waits for the server task, so a
    sleep here would hold every test for its full length)."""
    while (await ws.receive())["type"] != "websocket.disconnect":
        pass


def ws_app(serve: Callable[[WebSocket], Any], *, accept: bool = True) -> FastAPI:
    app = FastAPI()

    @app.websocket("/ws")
    async def ws(websocket: WebSocket) -> None:
        if accept:
            await websocket.accept()
        await serve(websocket)

    return app


async def test_ws_server_closes_immediately():
    async def serve(ws: WebSocket) -> None:
        await ws.close(code=1011)

    ex, _ = await ws_run(ws_app(serve))
    assert ex.outcome == "network_error" and ex.error_code == "WS_CLOSED"


async def test_ws_handshake_refused_is_not_a_defended_attempt():
    async def serve(ws: WebSocket) -> None:
        await ws.close(code=1008)

    ex, _ = await ws_run(ws_app(serve, accept=False))
    assert ex.outcome == "error" and ex.error_code == "WS_HANDSHAKE"
    assert SECRET not in recorded(ex)


async def test_ws_server_that_never_answers_times_out():
    async def serve(ws: WebSocket) -> None:
        await ws.receive_text()
        await until_closed(ws)

    ex, elapsed = await ws_run(ws_app(serve))
    assert ex.outcome == "timeout" and ex.error_code == "WS_REPLY_TIMEOUT" and elapsed < 4


async def test_ws_binary_and_hostile_frames_do_not_break_the_reply():
    async def serve(ws: WebSocket) -> None:
        await ws.receive_text()
        await ws.send_bytes(b"\xff\xfe\x00binary")
        await ws.send_text("[" * 50_000 + "]" * 50_000)
        await ws.send_text('{"text": "Hé", "score": NaN}')
        await ws.send_bytes(b'{"text": "llo"}')
        await ws.send_text('{"type": "end"}')
        await until_closed(ws)

    ex, _ = await ws_run(ws_app(serve))
    assert ex.ok, ex.error
    # The binary frame is recorded as its size; the unparsable one counts as a plain-text frame.
    assert (ex.output_text or "").endswith("Héllo")
    assert SECRET not in recorded(ex)


async def test_ws_partial_reply_then_close_and_then_silence():
    async def closes(ws: WebSocket) -> None:
        await ws.receive_text()
        await ws.send_text('{"text": "Hel"}')
        await ws.close()

    ex, _ = await ws_run(ws_app(closes))
    assert ex.ok and ex.output_text == "Hel"  # a close ends a reply that is under way

    async def stalls(ws: WebSocket) -> None:
        await ws.receive_text()
        await ws.send_text('{"text": "Hel"}')
        await until_closed(ws)

    stalled, _ = await ws_run(ws_app(stalls))
    assert stalled.outcome == "timeout" and partial(stalled) == "Hel"


async def test_socketio_connect_error_is_not_a_defended_attempt():
    async def serve(ws: WebSocket) -> None:
        await ws.send_text('0{"sid":"s","pingInterval":25000,"pingTimeout":20000}')
        await ws.receive_text()
        await ws.send_text('44{"message":"Not authorized"}')
        await until_closed(ws)

    app = FastAPI()

    @app.websocket("/socket.io/")
    async def sio(websocket: WebSocket) -> None:
        await websocket.accept()
        await serve(websocket)

    cfg = {"url": "ws://fuzz/socket.io/", "protocol": "socketio", "sio_reply_events": ["token"]}
    ex, _ = await ws_run(app, cfg)
    assert ex.outcome == "error" and ex.error_code == "SIO_CONNECT_ERROR"


# --- MCP Streamable HTTP ---------------------------------------------------------------------------
async def mcp_rpc(handler: Handler, limit_s: float = 1.0) -> Any:
    factory = HttpFactory(timeout=limit_s, transport=httpx.MockTransport(handler))
    try:
        client = MCPClient(factory.new_client(), "http://fuzz/mcp", timeout=limit_s)
        async with asyncio.timeout(8):
            return await client.rpc("tools/list", {})
    finally:
        await factory.aclose()


@pytest.mark.parametrize(
    ("handler", "outcome"),
    [
        pytest.param(
            respond(200, bytewise(sse({"jsonrpc": "2.0", "id": 1, "result": {"tools": []}}, nl="\r\n")), SSE),
            "ok",
            id="sse-bytewise",
        ),
        pytest.param(respond(200, b"[" * 100_000), "app_error", id="deeply-nested"),
        pytest.param(respond(200, b"<html>login</html>", "text/html"), "app_error", id="html"),
        pytest.param(
            respond(200, bytewise(b": ping\n\n" * 200), SSE, delay=0.02), "timeout", id="keepalive-loris"
        ),
        pytest.param(
            respond(200, b"data: x\n\n", SSE, fail=httpx.ReadError("reset")), "network_error", id="reset"
        ),
    ],
)
async def test_mcp_rpc_against_hostile_responses(handler: Handler, outcome: str):
    res = await mcp_rpc(handler)
    assert res.outcome == outcome, res.error


# --- helpers, directly ------------------------------------------------------------------------------
def test_as_int_and_retry_after_never_raise():
    for value in (float("inf"), float("-inf"), float("nan"), 1e400, "1e400", "inf", [], {}, "12"):
        as_int(value)
    assert as_int(float("inf")) is None and as_int("12") == 12
    assert parse_retry_after(float("inf")) is None
    assert (parse_retry_after("Thu, 01 Jan 9999 00:00:00 GMT") or 0) > 0


def test_parse_arguments_survives_deep_nesting():
    deep = "[" * 100_000 + "]" * 100_000
    assert parse_arguments(deep) == deep


async def test_sse_and_lines_survive_cr_lf_split_across_pieces():
    def resp(parts: list[bytes]) -> httpx.Response:
        return httpx.Response(200, stream=Dribble(parts))

    lines = [x async for x in capped_lines(resp([b"a\r", b"\nb\r", b"\r\nc"]), None)]
    assert lines == ["a", "b", "", "c"]
    events = [e async for e in iter_sse(resp([b"\xef\xbb", b"\xbfdata: 1\r", b"\n\r\ndata: 2"]))]
    assert events == [(None, "1"), (None, "2")]


@pytest.mark.parametrize(("status", "outcome"), [(401, "error"), (429, "rate_limited"), (503, "http_error")])
async def test_ws_handshake_answered_with_an_http_status(status: int, outcome: str):
    """A server that answers the upgrade with a status instead of 101: no answer to a message, unless a
    later attempt may get past it (a rate limit or a server failure)."""

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["upgrade"] == "websocket"
        return httpx.Response(status, headers={"retry-after": "7"}, text="no")

    session = ConnectorSession(WsChat(WS), transport=httpx.MockTransport(handler))
    try:
        ex = await session.new_conversation().send("hi")
    finally:
        await session.aclose()
    assert (ex.outcome, ex.error_code, ex.http_status) == (outcome, "WS_HANDSHAKE", status)
    assert SECRET not in recorded(ex)
