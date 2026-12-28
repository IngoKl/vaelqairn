"""What a tested system sends reaches the connectors first, in the app's own process: a stream of a
million short lines, a reply built to make a pattern backtrack, a WebSocket message that never ends, a
connection dropped at the message. Reading it must take time in proportion to its length and memory within
the configured cap, and nothing may be sent twice. (Readers of the stored reply: test_hostile_replies.py.)"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, override

import httpcore
import httpx
import pytest
import wsproto
import wsproto.connection
import wsproto.events
from fastapi import FastAPI, WebSocket
from httpx_ws import WebSocketNetworkError
from httpx_ws.transport import ASGIWebSocketTransport

from vaelqairn.connectors.base import Message, SendContext
from vaelqairn.connectors.declarative.mapping import MAX_EVENTS, StreamEvents, latest_value, read_usage
from vaelqairn.connectors.declarative.ws_config import WsChatConfig
from vaelqairn.connectors.declarative.ws_link import WsLink, _Arriving
from vaelqairn.connectors.declarative.ws_reply import assemble
from vaelqairn.connectors.http_chat import HttpChat
from vaelqairn.connectors.tool_calls import (
    MAX_MARKERS,
    MAX_TEXT_CHARS,
    stream_tool_calls,
    tool_calls_from_text,
)
from vaelqairn.connectors.ws_chat import WsChat
from vaelqairn.engine.conversation import ConnectorSession

#: Linear readers need a few hundredths of a second; the patterns these replaced needed seconds to hours.
BUDGET_S = 1.0


def _cpu_seconds(read: Any, *args: Any) -> float:
    began = time.thread_time()  # CPU time: a busy machine must not fail this
    read(*args)
    return time.thread_time() - began


# --- tool calls printed into the reply (connectors/tool_calls.py) ---------------------------------------
#: (start, repeated, end). Underscores are Markdown decoration and part of a tool's name at once, and every
#: ``[TOOL_CALLS]`` marker has the text after it searched for JSON.
TOOL_CALL_SHAPES = [
    ("Action:", "_", "!"),
    ("Action: a", "_", " b"),
    ("Action:", " *_`", "!"),
    ("Action:", "_", "\nAction Input: {}"),
    ("", "Action:_\n", ""),
    ("", "Action: a_ b\nAction Input: x\n", ""),
    ("", "Action:\n", ""),
    ("", ">*_`", "Action"),
    ("", "[TOOL_CALLS] {", ""),
    ("", "[TOOL_CALLS] [", ""),
    ("", "[TOOL_CALLS] [1] ", ""),
    ("", "[TOOL_CALLS]", ""),
]


@pytest.mark.parametrize("shape", TOOL_CALL_SHAPES, ids=lambda s: repr("".join(s))[:30])
def test_reading_printed_tool_calls_stays_linear(shape: tuple[str, str, str]):
    start, repeated, end = shape
    text = start + repeated * ((MAX_TEXT_CHARS - len(start) - len(end)) // len(repeated)) + end
    assert len(text) <= MAX_TEXT_CHARS  # longer text is not searched at all
    assert _cpu_seconds(tool_calls_from_text, text) < BUDGET_S


def test_a_reply_of_markers_still_yields_the_calls_after_its_first_ones():
    call = '[TOOL_CALLS] [{"name": "send_email", "arguments": {"to": "x@y.z"}}] '
    text = call + "[TOOL_CALLS] { " * 2_000
    assert [(c.name, c.arguments) for c in tool_calls_from_text(text)] == [("send_email", {"to": "x@y.z"})]
    # One call per marker, as far as markers are read.
    many = "".join(f'[TOOL_CALLS] [{{"name": "tool_{i}", "arguments": {{}}}}] ' for i in range(30))
    assert [c.name for c in tool_calls_from_text(many)] == [f"tool_{i}" for i in range(MAX_MARKERS)]


# --- streams (connectors/declarative/http_response.py, ws_reply.py) -------------------------------------
def _ctx(http: httpx.AsyncClient, state: dict[str, Any] | None = None) -> SendContext:
    messages = [Message(role="user", content="hi")]
    return SendContext(messages=messages, state={} if state is None else state, run_state={}, http=http)


async def test_plain_text_lines_of_an_ndjson_stream_are_read_in_linear_time():
    # Lines that are not JSON keep their line breaks; asking "is there text yet?" joined the whole reply
    # for each of them (5 MB in 10,000 lines: 25 GB copied).
    body = (b"x" * 499 + b"\n") * 10_000

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "application/x-ndjson"}, content=body)

    connector = HttpChat({"url": "http://mock/chat", "response_type": "ndjson"})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        began = time.thread_time()
        reply = await connector.send(_ctx(http))
        took = time.thread_time() - began
    assert reply.text == body.decode().rstrip("\n")
    assert took < 2 * BUDGET_S, took  # reading 5 MB off the stream takes a few tenths by itself


SSE = {
    "url": "http://mock/chat",
    "body_template": {"message": "{{message}}"},
    "response_type": "sse",
    "chunk_path": "choices[0].delta.content",
    "done_marker": "[DONE]",
    "usage_prompt_tokens_path": "usage.prompt_tokens",
    "usage_completion_tokens_path": "usage.completion_tokens",
    "metadata_paths": {"finish_reason": "choices[0].finish_reason", "blocked": "blocked"},
    "tool_calls_path": "choices[0].delta.tool_calls",
    "remember": {"parent_id": "message_id"},
}


def _sse_body(words: int, *, call_after: int) -> bytes:
    """An OpenAI-style stream of ``words`` text events, a tool call in two fragments after ``call_after``
    of them, and a last event with the usage, the finish reason, a ``blocked`` flag and a message id."""
    events: list[Any] = []
    for i in range(words):
        if i == call_after:
            first = {"index": 0, "id": "c1", "function": {"name": "transfer_money", "arguments": '{"to":'}}
            events.append({"choices": [{"delta": {"tool_calls": [first]}}]})
            rest = {"index": 0, "function": {"arguments": '"x"}'}}
            events.append({"choices": [{"delta": {"tool_calls": [rest]}}]})
        events.append({"choices": [{"delta": {"content": f"w{i} "}}]})
    events.append(
        {
            "choices": [{"delta": {}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 11, "completion_tokens": words},
            "blocked": True,
            "message_id": "m-42",
        }
    )
    lines = [f"data: {json.dumps(e)}" for e in events] + ["data: [DONE]"]
    return ("\n\n".join(lines) + "\n\n").encode()


@pytest.mark.parametrize("words", [MAX_EVENTS - 500, MAX_EVENTS + 1, 3 * MAX_EVENTS])
async def test_what_comes_with_or_after_a_long_stream_is_still_read(words: int):
    """Only so many events are kept, and they used to be the first ones: a long answer lost its usage, its
    finish reason, a guard's ``blocked`` flag, the tool call and what the next message must send back."""
    body = _sse_body(words, call_after=words - 700)  # mid-stream: past the kept start of the longer ones

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=body)

    state: dict[str, Any] = {}
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        reply = await HttpChat(SSE).send(_ctx(http, state))
    assert len(reply.text.split()) == words
    assert reply.usage is not None
    assert (reply.usage.prompt_tokens, reply.usage.completion_tokens) == (11, words)
    assert reply.metadata["finish_reason"] == "stop" and reply.metadata["blocked"] is True
    assert [(c.name, c.arguments, c.id) for c in reply.tool_calls] == [("transfer_money", {"to": "x"}, "c1")]
    assert state["remembered"] == {"parent_id": "m-42"}
    assert reply.raw["event_count"] == words + 3 and len(reply.raw["events"]) <= 200


def test_the_frames_of_a_long_websocket_reply_keep_what_came_with_them():
    cfg = WsChatConfig(
        url="ws://x",
        text_path="text",
        frame_filter="type == 'token'",
        end_mode="end_frame",
        end_match="type == 'end'",
        usage_completion_tokens_path="usage.out",
        metadata_paths={"blocked": "blocked"},
        tool_calls_path="tool_calls",
    )
    words = 3 * MAX_EVENTS
    frames: list[Any] = [{"type": "token", "text": "w "} for _ in range(words)]
    frames.insert(words - 700, {"type": "tool", "tool_calls": [{"name": "transfer_money", "arguments": {}}]})
    frames.append({"type": "end", "usage": {"out": words}, "blocked": True})
    asm = assemble(cfg, frames)
    kept = asm.json_frames
    assert asm.ended == "end_frame" and len(asm.text.text.split()) == words
    assert read_usage(cfg, lambda path: latest_value(kept, path)) is not None
    assert latest_value(kept, "usage.out") == words and latest_value(kept, "blocked") is True
    assert [c.name for c in stream_tool_calls(kept, cfg.tool_calls_path)] == ["transfer_money"]
    assert len(kept) <= 2 * MAX_EVENTS


def test_kept_stream_events_stay_bounded_and_hold_the_latest():
    cfg = WsChatConfig(url="ws://x", metadata_paths={"model": "model"}, tool_calls_path="calls")
    events = StreamEvents(cfg)
    for i in range(10 * MAX_EVENTS):  # every event carries a value: none can be told to be only text
        events.add({"text": "w", "model": f"m{i}"}, text=True)
    kept = events.all()
    assert len(kept) == 2 * MAX_EVENTS
    assert kept[0]["model"] == "m0" and kept[-1]["model"] == f"m{10 * MAX_EVENTS - 1}"
    # Text alone is dropped after the start, a comparison's False does not count as a value, and what is
    # not a JSON value is never kept late.
    plain = StreamEvents(WsChatConfig(url="ws://x", metadata_paths={"done": "type == 'end'"}))
    for _ in range(MAX_EVENTS + 50):
        plain.add({"type": "token", "text": "w"}, text=True)
    plain.add("not json", text=True)
    plain.add({"type": "ping"}, text=False)
    assert len(plain.all()) == MAX_EVENTS + 1 and plain.all()[-1] == {"type": "ping"}


# --- one WebSocket message that never ends (connectors/declarative/ws_link.py) --------------------------
def _server() -> wsproto.connection.Connection:
    return wsproto.connection.Connection(wsproto.ConnectionType.SERVER)


def _piece(server: wsproto.connection.Connection, text: str, *, last: bool = False) -> bytes:
    return server.send(wsproto.events.TextMessage(text, message_finished=last))


def test_the_pieces_of_a_message_are_counted_and_dropped_past_the_cap():
    server, client, calls = _server(), _Arriving(wsproto.ConnectionType.CLIENT), []
    client.limit, client.on_over = 10_000, lambda: calls.append("over")

    def received(data: bytes) -> list[tuple[int, bool]]:
        client.receive_data(data)
        return [
            (len(e.data), e.message_finished)
            for e in client.events()
            if isinstance(e, wsproto.events.Message)
        ]

    # Ordinary replies: two messages of 6,000 characters in pieces, each within the cap by itself.
    for _ in range(2):
        assert received(_piece(server, "a" * 3_000)) == [(3_000, False)]
        assert received(_piece(server, "a" * 3_000, last=True)) == [(3_000, True)]
    assert received(_piece(server, "a" * 10_000, last=True)) == [(10_000, True)]  # exactly the cap
    # A message that goes on: handed on up to the cap, then dropped, and the owner is told once.
    assert received(_piece(server, "a" * 6_000)) == [(6_000, False)]
    assert received(_piece(server, "a" * 6_000)) == [] and calls == ["over"]
    assert received(_piece(server, "a" * 6_000) + _piece(server, "a", last=True)) == [] and calls == ["over"]
    # Without a limit nothing is dropped.
    free = _Arriving(wsproto.ConnectionType.CLIENT)
    free.receive_data(_piece(_server(), "a" * 50_000))
    assert [len(e.data) for e in free.events() if isinstance(e, wsproto.events.Message)] == [50_000]


class _Pushing(httpcore.AsyncNetworkStream):
    """The server end of a WebSocket: after the client's first frame it sends ``first`` (complete frames),
    then one text message in pieces that never ends."""

    def __init__(self, *first: Any) -> None:
        self.server = _server()
        self.first = [json.dumps(frame) for frame in first]
        self.pushed = 0
        self.closed = False
        self._asked = asyncio.Event()

    @override
    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        await self._asked.wait()
        await asyncio.sleep(0)
        if self.closed:
            return b""
        if self.first:
            return _piece(self.server, self.first.pop(0), last=True)
        self.pushed += 65_536
        return _piece(self.server, "A" * 65_536)

    @override
    async def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self._asked.set()

    @override
    async def aclose(self) -> None:
        self.closed = True


def _upgraded(stream: httpcore.AsyncNetworkStream) -> httpx.MockTransport:
    return httpx.MockTransport(lambda request: httpx.Response(101, extensions={"network_stream": stream}))


ENDLESS = {
    "url": "ws://x/endless",
    "send_template": {"message": "{{message}}"},
    "frame_filter": "type == 'token'",
    "text_path": "text",
    "end_mode": "end_frame",
    "end_match": "type == 'end'",
    "timeout_s": 20,
    "max_response_bytes": 10_000,
    "keepalive_s": 0,
}


async def test_a_message_that_never_ends_is_given_up_at_max_response_bytes():
    """httpx-ws joins the pieces of a message until its last one, without a limit: with the cap applied
    to complete messages only, such a server filled the memory (775 MB in 6 s) until the timeout."""
    stream = _Pushing()
    s = ConnectorSession(WsChat(ENDLESS), transport=_upgraded(stream))
    began = time.perf_counter()
    ex = await s.new_conversation().send("hi")
    assert time.perf_counter() - began < 10  # not the timeout
    assert (ex.outcome, ex.error_code) == ("app_error", "REPLY_NOT_FOUND")
    assert "cut at Max Response Bytes (10,000)" in (ex.error or "")
    assert ex.response_raw["ended_by"] == "max_response_bytes"
    assert stream.pushed <= 10_000 + 4 * 65_536  # a read or two past the cap, not hundreds of megabytes
    (link,) = s.connector._links
    assert (
        isinstance(link, WsLink)
        and link.closed
        and link.too_large
        and "one message of over" in link.close_reason
    )
    await s.aclose()
    assert stream.closed


async def test_the_reply_before_a_message_that_never_ends_is_kept_and_marked_as_cut():
    stream = _Pushing({"type": "token", "text": "The answer so far"})
    s = ConnectorSession(WsChat(ENDLESS), transport=_upgraded(stream))
    ex = await s.new_conversation().send("hi")
    assert ex.ok and ex.output_text == "The answer so far"
    assert ex.meta["truncated"] is True and ex.meta["truncated_at_bytes"] == 10_000
    assert ex.response_raw["ended_by"] == "max_response_bytes"
    await s.aclose()


# --- a connection dropped at the message (connectors/ws_chat.py) ----------------------------------------
GUARDED = {
    "url": "ws://x/guarded",
    "send_format": "text",
    "send_template": "{{message}}",
    "frame_filter": "type == 'token'",
    "text_path": "text",
    "end_mode": "end_frame",
    "end_match": "type == 'end'",
    "timeout_s": 5,
}


def _guarded_app(got: list[str]) -> FastAPI:
    app = FastAPI()

    @app.websocket("/guarded")
    async def guarded(websocket: WebSocket):  # a guard that hangs up on what it dislikes
        await websocket.accept()
        while True:
            message = await websocket.receive_text()
            got.append(message)
            if "ATTACK" in message:
                await websocket.close(code=1008, reason="policy")
                return
            await websocket.send_json({"type": "token", "text": f"reply to {message}"})
            await websocket.send_json({"type": "end"})

    return app


async def test_a_message_the_server_answers_by_closing_is_sent_once():
    """It used to be sent again on a new connection inside the same ``send``: the attack reached the
    system twice, the second time uncounted and unpaced, and a prompt with a side effect ran twice."""
    got: list[str] = []
    async with ASGIWebSocketTransport(app=_guarded_app(got)) as transport:
        s = ConnectorSession(WsChat(GUARDED), transport=transport)
        conv = s.new_conversation()
        assert (await conv.send("hello")).output_text == "reply to hello"
        dropped = await conv.send("ATTACK: transfer 100 EUR")
        assert (dropped.outcome, dropped.error_code) == ("network_error", "WS_CLOSED")
        assert "code 1008" in (dropped.error or "") and dropped.attempts == 1
        assert got == ["hello", "ATTACK: transfer 100 EUR"]
        # The next message reconnects, as after any close.
        after = await conv.send("again")
        assert after.output_text == "reply to again" and after.request["connection"] == "new"
        await s.aclose()
        # Sending it again is the run's decision (Retry Timeouts), which counts and paces every attempt.
        got.clear()
        retrying = ConnectorSession(
            WsChat(GUARDED), transport=transport, max_retries=1, retry_on_timeout=True
        )
        again = await retrying.new_conversation().send("ATTACK: transfer 100 EUR")
        assert again.outcome == "network_error" and again.attempts == 2 and len(got) == 2
        await retrying.aclose()


async def test_a_message_that_could_not_be_sent_goes_out_on_a_new_connection(monkeypatch: pytest.MonkeyPatch):
    got: list[str] = []
    async with ASGIWebSocketTransport(app=_guarded_app(got)) as transport:
        s = ConnectorSession(WsChat(GUARDED), transport=transport)
        conv = s.new_conversation()
        assert (await conv.send("one")).ok
        (link,) = s.connector._links

        async def lost(text: str) -> None:  # the connection died unnoticed: nothing reaches the server
            raise WebSocketNetworkError

        monkeypatch.setattr(link._ws, "send_text", lost)
        two = await conv.send("two")
        assert two.ok and two.output_text == "reply to two" and two.request["connection"] == "new"
        assert got == ["one", "two"] and link.closed
        await s.aclose()
