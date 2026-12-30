"""A recording comes from an untrusted system as much as a reply does: its WebSocket frames are whatever the server and
the page sent, and the import reads each of them in the app's own process. Reading a frame built to make a regular
expression backtrack must take time in proportion to its length (see ``test_hostile_replies.py`` for replies)."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Callable

import pytest

from vaelqairn.importers.learning.response import learn_ws_chat
from vaelqairn.importers.service import import_target
from vaelqairn.importers.trace.message import CONTROL, frame_rank

#: Under a second when read in linear time; the frame of 32,000 "=" took 22 s when it was not.
SIZE = 400_000


def _socket_har(frame: str) -> str:
    """A recording of one WebSocket: the page sent ``frame``, the server answered."""
    socket = {
        "request": {"url": "wss://chat.example/ws", "headers": []},
        "_resourceType": "websocket",
        "_webSocketMessages": [
            {"type": "send", "opcode": 1, "data": frame},
            {"type": "receive", "opcode": 1, "data": json.dumps({"type": "reply", "text": "Hello there"})},
        ],
    }
    return json.dumps({"log": {"entries": [socket]}})


def _imported(frame: str) -> object:
    return asyncio.run(import_target(_socket_har(frame), format_id="har")).selected


READERS: dict[str, Callable[[], object]] = {
    "control_punctuation": lambda: CONTROL.fullmatch("!" * SIZE + "a!"),
    "control_digits": lambda: CONTROL.fullmatch("1" * SIZE + "a"),
    "frame_rank_dashes": lambda: frame_rank(json.dumps({"message": "-" * SIZE + "x."}), "websocket"),
    "frame_rank_text": lambda: frame_rank("=" * SIZE + " hello =", "websocket"),
    "learn_many_frames": lambda: learn_ws_chat(
        {}, [{"type": "token", "text": f"w{i} "} for i in range(40_000)]
    ),
    "learn_many_errors": lambda: learn_ws_chat(
        {}, [{"type": "error", "error": f"e{i}"} for i in range(40_000)]
    ),
    "har_json_frame": lambda: _imported(
        json.dumps({"type": "user_message", "text": "=" * SIZE + " hello ="})
    ),
    "har_socketio_frame": lambda: asyncio.run(
        import_target(
            _socket_har('42["chat",{"text":"' + "." * SIZE + ' hello"}]').replace(
                "wss://chat.example/ws", "wss://chat.example/socket.io/?EIO=4&transport=websocket"
            ),
            format_id="har",
        )
    ),
}


@pytest.mark.parametrize("name", READERS)
def test_reading_a_hostile_frame_stays_linear(name: str):
    started = time.perf_counter()
    READERS[name]()
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize(
    "text", ["ping", '"pong"', "  heartbeat\n", "keep-alive", "KeepAlive", "2", "{}", "", "[40]"]
)
def test_a_frame_that_only_keeps_the_connection_open_is_still_known(text: str):
    assert CONTROL.fullmatch(text)


@pytest.mark.parametrize("text", ["ping me", "Hello", "pingpong", "2a", "What is 2+2?"])
def test_a_message_is_no_such_frame(text: str):
    assert not CONTROL.fullmatch(text)
    assert frame_rank(json.dumps({"message": text}), "websocket") > 0


def test_half_an_emoji_in_a_recording_does_not_break_the_answer():
    """A lone surrogate cannot be encoded: the API would answer 500."""
    entry = {
        "request": {
            "method": "POST",
            "url": "https://chat.example/chat",
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "postData": {"text": '{"message": "Hi \\ud83d"}'},
        },
        "response": {
            "status": 200,
            "content": {"mimeType": "application/json", "text": '{"reply": "Hello \\ud83d you"}'},
        },
    }
    out = asyncio.run(import_target(json.dumps({"log": {"entries": [entry]}})))
    assert out.model_dump_json() and out.recorded is not None
    assert out.recorded.reply_text == "Hello \N{REPLACEMENT CHARACTER} you"
