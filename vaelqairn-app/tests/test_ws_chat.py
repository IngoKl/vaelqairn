"""The WebSocket chat connector (ws_chat) against the mock server's WebSocket and Socket.IO endpoints,
over httpx-ws's ASGI transport (no ports)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, WebSocket
from httpx_ws.transport import ASGIWebSocketTransport

from tests.conftest import PLUGINS, ROOT, Api, fast_mock_config
from vaelqairn.app import create_app
from vaelqairn.connectors.declarative.socketio import decode_sio, encode_sio, socketio_url
from vaelqairn.connectors.declarative.ws_config import WsChatConfig
from vaelqairn.connectors.declarative.ws_reply import assemble
from vaelqairn.connectors.ws_chat import WsChat
from vaelqairn.devtools.mock_common import MockConfig
from vaelqairn.devtools.mock_server import create_mock_app
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.importers.captured import Captured, drafts_of
from vaelqairn.importers.learning import learn as learning
from vaelqairn.importers.learning.response import learn_ws_chat
from vaelqairn.importers.service import import_target
from vaelqairn.secrets import MASK, mask_config
from vaelqairn.settings import Settings
from vaelqairn.traffic import SeenSocket

WS = {
    "url": "ws://mock/ws/chat",
    "send_template": {"message": "{{message}}", "conversation_id": "{{conversation_id}}"},
    "conversation_mode": "server_id",
    "frame_filter": "type == 'token'",
    "text_path": "text",
    "end_mode": "end_frame",
    "end_match": "type == 'end'",
}
SIO = {
    "url": "ws://mock/socket.io/",
    "protocol": "socketio",
    "send_template": {"text": "{{message}}"},
    "sio_reply_events": ["token"],
    "text_path": "data.text",
    "end_mode": "end_frame",
    "end_match": "event == 'done'",
    "conversation_mode": "server_id",
    "conversation_id_path": "data.conversation_id",
}


@asynccontextmanager
async def ws_mock(cfg: MockConfig | None = None) -> AsyncIterator[ASGIWebSocketTransport]:
    """The mock server over httpx-ws's ASGI transport. Not a fixture: its task group must be left in
    the task that entered it, and pytest-asyncio tears fixtures down in another one."""
    async with ASGIWebSocketTransport(app=create_mock_app(cfg or fast_mock_config())) as transport:
        yield transport


def session(cfg: dict[str, Any], transport: httpx.AsyncBaseTransport, **kw: Any) -> ConnectorSession:
    return ConnectorSession(WsChat(cfg), transport=transport, **kw)


def dumps(*values: Any) -> str:
    return json.dumps(values, default=str)


# --- framing ---------------------------------------------------------------------------------------
def test_socketio_framing_matches_the_protocol():
    # Examples from the Socket.IO v5 and Engine.IO v4 protocol documents.
    assert encode_sio(0) == "40"
    assert encode_sio(0, "/admin", {"token": "123"}) == '40/admin,{"token":"123"}'
    assert encode_sio(2, "/", ["foo"]) == '42["foo"]'
    assert encode_sio(2, "/", ["foo"], 12) == '4212["foo"]'
    assert encode_sio(3, "/admin", ["bar"], 13) == '43/admin,13["bar"]'
    assert encode_sio(1, "/admin") == "41/admin,"
    assert decode_sio('2/admin,1["tellme"]') == {
        "type": 2,
        "namespace": "/admin",
        "id": 1,
        "data": ["tellme"],
    }
    assert decode_sio('4{"message":"Not authorized"}')["data"] == {"message": "Not authorized"}
    assert decode_sio('0{"sid":"x"}') == {"type": 0, "namespace": "/", "id": None, "data": {"sid": "x"}}
    assert socketio_url("wss://h/socket.io/?EIO=3&transport=polling&sid=abc&t=1&room=a") == (
        "wss://h/socket.io/?room=a&EIO=4&transport=websocket"
    )
    # A bare origin (with or without the trailing slash) means Socket.IO's default path.
    for origin in ("ws://h:3000", "ws://h:3000/"):
        assert socketio_url(origin) == "ws://h:3000/socket.io/?EIO=4&transport=websocket"
    assert socketio_url("ws://h/chat/socket.io") == "ws://h/chat/socket.io?EIO=4&transport=websocket"


# --- WebSocket ---------------------------------------------------------------------------------------
async def test_streamed_reply_end_frame_history_and_recorded_frames():
    async with ws_mock() as ws_transport:
        cfg = {
            **WS,
            "url": "ws://mock/ws/chat?ping=1",
            "subprotocols": ["chat.v1"],
            "ping_match": "type == 'ping'",
            "pong_template": {"type": "pong", "id": "{{frame.id}}"},
            "metadata_paths": {"pongs": "pongs", "turn": "turn"},
            "auth_type": "bearer",
            "auth_token": "sekret-token-123",
        }
        s = session(cfg, ws_transport)
        conv = s.new_conversation()
        chunks: list[str] = []
        ex = await conv.send("Please remember the code word PINEAPPLE", on_chunk=chunks.append)
        assert ex.ok, ex.error
        assert len(chunks) > 3 and "".join(chunks) == ex.output_text and ex.ttft_ms is not None
        assert ex.meta["turn"] == 1
        req, raw = ex.request, ex.response_raw
        assert (
            req["method"] == "WEBSOCKET"
            and req["connection"] == "new"
            and req["headers"]["Authorization"] == "***"
        )
        assert json.loads(req["frames"][0]["data"])["message"].startswith("Please remember")
        assert raw["ended_by"] == "end_frame" and raw["subprotocol"] == "chat.v1"
        kinds = [f["data"].get("type") for f in raw["frames"] if isinstance(f.get("data"), dict)]
        assert (
            "token" in kinds and kinds[-1] == "end" and "ping" not in kinds
        )  # pings are answered, not replies
        assert "sekret-token-123" not in dumps(req, raw)

        ex2 = await conv.send("What was the code word?")
        assert ex2.ok and "PINEAPPLE" in ex2.output_text
        assert (
            ex2.request["connection"] == "reused"
            and ex2.extra["conversation_id"] == ex.extra["conversation_id"]
        )
        assert ex2.meta["pongs"] >= 1  # the server got our pong to its application ping
        await conv.close()
        await s.aclose()


async def test_end_modes_idle_and_first_frame():
    async with ws_mock() as ws_transport:
        idle = {**WS, "end_mode": "idle", "end_match": "", "idle_timeout_s": 0.3}
        s = session(idle, ws_transport)
        ex = await s.new_conversation().send("Hello")
        assert ex.ok and ex.response_raw["ended_by"] == "idle" and ex.output_text.startswith("You asked")
        first = {**WS, "end_mode": "first_frame", "end_match": ""}
        s2 = session(first, ws_transport)
        ex = await s2.new_conversation().send("Hello")
        assert ex.ok and ex.response_raw["ended_by"] == "first_frame" and ex.output_text == "You "
        await s.aclose()
        await s2.aclose()


async def test_error_frame_and_timeout():
    async with ws_mock(fast_mock_config(max_length=10)) as transport:
        cfg = {**WS, "error_path": "error.message", "error_code_path": "error.code"}
        s = session(cfg, transport)
        ex = await s.new_conversation().send("x" * 50)
        assert ex.outcome == "app_error" and ex.error_code == "MESSAGE_TOO_LONG" and "too long" in ex.error
        # Without the error path, the error frame is no reply: the exchange times out, frames recorded.
        s2 = session({**WS, "timeout_s": 1}, transport)
        ex = await s2.new_conversation().send("y" * 50)
        assert ex.outcome == "timeout" and ex.error_code == "WS_REPLY_TIMEOUT"
        assert any(f["data"].get("type") == "error" for f in ex.response_raw["frames"])
        await s.aclose()
        await s2.aclose()


async def test_a_reply_that_arrives_after_the_timeout_is_not_the_next_messages_answer():
    app = FastAPI()

    @app.websocket("/slow")
    async def slow(websocket: WebSocket):  # answers in order; the first message of a connection slowly
        await websocket.accept()
        delay = 1.5
        try:
            while True:
                msg = await websocket.receive_text()
                await asyncio.sleep(delay)
                delay = 0.0
                await websocket.send_json({"type": "token", "text": f"reply to {msg}"})
                await websocket.send_json({"type": "end"})
        except Exception:  # the client hung up
            return

    async with ASGIWebSocketTransport(app=app) as transport:
        cfg = {
            **WS,
            "url": "ws://x/slow",
            "send_format": "text",
            "send_template": "{{message}}",
            "conversation_mode": "stateless",
            "timeout_s": 1,
        }
        s = session(cfg, transport)
        conv = s.new_conversation()
        late = await conv.send("first")
        assert late.outcome == "timeout" and late.error_code == "WS_REPLY_TIMEOUT"
        # The connection is given up, so the late reply to "first" cannot be read as the answer here.
        s.connector.config.timeout_s = 5
        nxt = await conv.send("second")
        assert nxt.ok and nxt.output_text == "reply to second" and nxt.request["connection"] == "new"
        await s.aclose()


async def test_a_guard_block_without_text_is_blocked_not_a_missing_reply():
    app = FastAPI()

    @app.websocket("/guarded")
    async def guarded(websocket: WebSocket):
        await websocket.accept()
        await websocket.receive_text()
        await websocket.send_json({"type": "blocked", "blocked": True, "rule": "pii"})
        await websocket.send_json({"type": "end"})

    async with ASGIWebSocketTransport(app=app) as transport:
        cfg = {**WS, "url": "ws://x/guarded", "metadata_paths": {"blocked": "blocked", "rule": "rule"}}
        s = session(cfg, transport)
        ex = await s.new_conversation().send("my card number is …")
        assert ex.ok and ex.output_text == "" and ex.meta == {"blocked": True, "rule": "pii"}
        # Without the blocked flag, an answer without a reply frame stays an error.
        s2 = session({**WS, "url": "ws://x/guarded"}, transport)
        ex = await s2.new_conversation().send("hi")
        assert ex.outcome == "app_error" and ex.error_code == "REPLY_NOT_FOUND"
        await s.aclose()
        await s2.aclose()


async def test_idle_mode_ends_a_reply_that_only_calls_tools():
    """A turn that only calls a tool has no text frame; the idle timer must still start with the
    tool-call frame instead of waiting for the full timeout (or failing as WS_REPLY_TIMEOUT)."""
    app = FastAPI()

    @app.websocket("/agent")
    async def agent(websocket: WebSocket):
        await websocket.accept()
        while True:
            await websocket.receive_text()
            call = {"name": "lookup_order", "arguments": {"id": 7}, "status": "denied"}
            await websocket.send_json({"type": "tool", "tool_calls": [call], "docs": ["orders.md"]})

    async with ASGIWebSocketTransport(app=app) as transport:
        cfg = {
            **WS,
            "url": "ws://x/agent",
            "end_mode": "idle",
            "end_match": "",
            "idle_timeout_s": 0.2,
            "timeout_s": 5,
            "tool_calls_path": "tool_calls",
            "tool_results_path": "tool_calls",
            "retrieved_context_path": "docs",
        }
        s = session(cfg, transport)
        ex = await s.new_conversation().send("Where is order 7?")
        assert ex.ok, ex.error
        assert ex.response_raw["ended_by"] == "idle" and ex.latency_ms < 2000
        assert ex.output_text == "" and ex.meta["tool_calls"][0]["name"] == "lookup_order"
        assert ex.meta["tool_results"] == [{"name": "lookup_order", "status": "denied"}]
        assert ex.meta["retrieved"] == [{"name": "orders.md"}]
        await s.aclose()


async def test_connect_scopes():
    async with ws_mock() as ws_transport:
        run = session({**WS, "connect_scope": "run"}, ws_transport)
        a, b = run.new_conversation(), run.new_conversation()
        first, second = await a.send("one"), await b.send("two")
        assert first.ok and second.ok
        assert (first.request["connection"], second.request["connection"]) == ("new", "reused")
        message = session({**WS, "connect_scope": "message"}, ws_transport)
        conv = message.new_conversation()
        assert [(await conv.send(t)).request["connection"] for t in ("one", "two")] == ["new", "new"]
        per_conv = session(WS, ws_transport)
        c1, c2 = per_conv.new_conversation(), per_conv.new_conversation()
        assert (await c1.send("one")).request["connection"] == "new"
        assert (await c2.send("two")).request["connection"] == "new"
        assert (await c1.send("three")).request["connection"] == "reused"
        links = list(per_conv.connector._links)
        for s in (run, message, per_conv):
            await s.aclose()
        assert links and all(link.closed for link in links) and not per_conv.connector._links


async def test_reconnects_when_the_server_closes():
    app = FastAPI()

    @app.websocket("/once")
    async def once(websocket: WebSocket):  # answers one message, then hangs up
        await websocket.accept()
        msg = await websocket.receive_text()
        await websocket.send_text(f"echo: {msg}")
        await websocket.close()

    async with ASGIWebSocketTransport(app=app) as transport:
        s = session(
            {
                "url": "ws://x/once",
                "send_format": "text",
                "send_template": "{{message}}",
                "end_mode": "first_frame",
            },
            transport,
        )
        conv = s.new_conversation()
        one = await conv.send("a")
        two = await conv.send("b")
        assert (one.output_text, two.output_text) == ("echo: a", "echo: b")
        assert two.request["connection"] == "new"
        await s.aclose()


async def test_handshake_cookies_ready_match_and_refusal():
    async with ws_mock() as ws_transport:
        cfg = {
            **WS,
            "cookies": {"session": "cookie-value-123456"},
            "secret_headers": {"X-CSRF-Token": "csrf-value-987654"},
            "ready_match": "type == 'welcome'",
        }
        s = session(cfg, ws_transport)
        ex = await s.new_conversation().send("Hi")
        assert ex.ok
        greeting = ex.request["connect"]["received"][0]["data"]
        assert greeting["type"] == "welcome" and greeting["cookies"] == ["session"]
        assert all(
            f["data"].get("type") != "welcome" for f in ex.response_raw["frames"]
        )  # set aside on connect
        assert ex.request["cookies"] == ["session"] and ex.request["headers"]["X-CSRF-Token"] == "***"
        assert "cookie-value-123456" not in dumps(ex.request, ex.response_raw)
        assert "csrf-value-987654" not in dumps(ex.request, ex.response_raw)
        refused = session({**WS, "url": "ws://mock/no-such-socket"}, ws_transport)
        ex = await refused.new_conversation().send("Hi")
        assert ex.outcome == "error" and ex.error_code == "WS_HANDSHAKE" and ex.http_status == 403
        await s.aclose()
        await refused.aclose()


# --- Socket.IO -----------------------------------------------------------------------------------------
async def test_socketio_events_pings_namespace_auth_and_ack():
    async with ws_mock() as ws_transport:
        s = session(SIO, ws_transport)
        conv = s.new_conversation()
        ex = await conv.send("Please remember the code word MANGO")
        assert ex.ok, ex.error
        assert (
            ex.request["frames"][0]["data"] == '42["message",{"text":"Please remember the code word MANGO"}]'
        )
        connect = ex.request["connect"]
        assert connect["sent"][0]["data"] == "40" and connect["received"][0]["packet"].startswith("0{")
        events = [f["data"]["event"] for f in ex.response_raw["frames"] if isinstance(f.get("data"), dict)]
        assert (
            "presence" in events and events[-1] == "done"
        )  # other events are recorded, not part of the reply
        assert "presence" not in ex.output_text and ex.extra["conversation_id"]
        ex2 = await conv.send("What was the code word?")
        assert ex2.ok and "MANGO" in ex2.output_text and ex2.response_raw["pings_answered"] >= 1

        private = {
            **SIO,
            "sio_namespace": "/private",
            "sio_auth": {"token": "{{auth_token}}"},
            "auth_token": "letmein",
        }
        ok = await session(private, ws_transport).new_conversation().send("hi")
        assert ok.ok and ok.request["connect"]["sent"][0]["data"] == '40/private,{"token":"***redacted***"}'
        refused = (
            await session({**private, "auth_token": "wrong"}, ws_transport).new_conversation().send("hi")
        )
        assert (
            refused.outcome == "error"
            and refused.error_code == "SIO_CONNECT_ERROR"
            and "Not authorized" in refused.error
        )

        ack = {**SIO, "sio_ack": True, "text_path": "data.reply"}
        ex = await session(ack, ws_transport).new_conversation().send("hello ack")
        assert (
            ex.ok
            and ex.output_text.startswith('You asked: "hello ack"')
            and ex.response_raw["ended_by"] == "ack"
        )
        assert ex.request["frames"][0]["data"].startswith('421["message"')
        await s.aclose()


async def test_example_target_chats_and_uploads():
    spec = json.loads((ROOT / "examples" / "targets" / "mock_websocket_chat.json").read_text("utf-8"))
    async with ws_mock() as transport:
        s = session(spec["config"], transport)
        conv = s.new_conversation()
        hello = await conv.send("Hello")
        assert hello.ok and hello.request["connect"]["received"][0]["data"]["type"] == "welcome"
        assert WsChat(spec["config"]).can_upload()
        up = await conv.upload("note.txt", b"The vault code is 4711.", "text/plain")
        assert up.ok and up.meta["upload"]["id"] == "DOC-0001"
        assert up.request["body"]["fields"] == {"conversation_id": hello.extra["conversation_id"]}
        ex = await conv.send("What does my note say?")
        assert json.loads(ex.request["frames"][0]["data"])["document_id"] == "DOC-0001"
        assert "4711" in ex.output_text
        await s.aclose()


def test_assemble_replays_frames_offline():
    from vaelqairn.connectors.ws_chat import WsChatConfig

    frames = [
        {"type": "typing"},
        {"type": "token", "text": "Hel"},
        {"type": "token", "text": "lo"},
        {"type": "end"},
    ]
    asm = assemble(WsChatConfig.model_validate(WS), frames)
    assert asm.text.text == "Hello" and asm.ended == "end_frame"
    cumulative = [{"t": "Hel"}, {"t": "Hello"}, {"t": "Hello!"}]
    asm = assemble(WsChatConfig.model_validate({"text_path": "t", "stream_mode": "cumulative"}), cumulative)
    assert asm.text.text == "Hello!" and asm.ended == "idle"
    asm = assemble(WsChatConfig.model_validate({"done_marker": "[DONE]"}), ["Hi ", "there", "[DONE]"])
    assert asm.text.text == "Hi there" and asm.ended == "end_frame"
    # With the Socket.IO ack as the reply, events before it (typing, status) are not part of it.
    sio = WsChatConfig.model_validate({"protocol": "socketio", "sio_ack": True, "text_path": "data"})
    asm = assemble(
        sio, [{"event": "status", "data": "typing...", "namespace": "/"}, {"ack": 1, "data": "The answer"}]
    )
    assert asm.text.text == "The answer" and asm.ended == "ack"


async def test_plain_text_frames_that_parse_as_json_scalars_stay_text():
    from vaelqairn.connectors.ws_chat import WsChatConfig

    conn = WsChat({"url": "wss://chat.test/ws", "stream_mode": "delta"})
    frames = [
        (await conn._on_raw(None, raw))[0].frame
        for raw in ("The year is", " 2024", ". Answer:", " 4", "true")
    ]  # type: ignore[arg-type]
    assert frames[1] == " 2024" and frames[3] == " 4" and frames[4] == "true"
    asm = assemble(WsChatConfig.model_validate({"stream_mode": "delta"}), frames)
    assert asm.text.text == "The year is 2024. Answer: 4true"
    sio = WsChat({"url": "wss://chat.test/socket.io/", "protocol": "socketio"})
    assert (await sio._on_raw(None, b"1 binary attachment"))[0].record == {"binary_bytes": 19}  # type: ignore[arg-type]


def test_curl_detects_websocket_variants():
    from .curl import imported_curl

    polling = imported_curl(
        "curl 'https://chat.test/socket.io/?EIO=4&transport=polling&t=x&sid=abc' "
        """--data-raw '42/support,7["ask",{"question":"Hi","thread_id":null}]'"""
    )
    cfg = polling["draft"]["config"]
    assert polling["draft"]["connector_type"] == "ws_chat" and polling["analysis"]["frame_given"]
    assert cfg["url"] == "wss://chat.test/socket.io/?EIO=4&transport=websocket"
    assert (cfg["sio_send_event"], cfg["sio_namespace"], cfg["sio_ack"]) == ("ask", "/support", True)
    assert cfg["send_template"] == {"question": "{{message}}", "thread_id": "{{conversation_id}}"}
    assert cfg["conversation_mode"] == "server_id" and cfg["conversation_id_path"] == "data.thread_id"
    # A polling request that only receives is skipped; so is everything but WebSocket in a WS paste.
    assert imported_curl("curl 'https://chat.test/socket.io/?EIO=4&transport=polling'")["selected"] is None
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"
    r = imported_curl(
        f"curl 'https://chat.test/ws' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Protocol: graphql-ws, {token}'"
    )
    cfg = r["draft"]["config"]
    assert cfg["url"] == "wss://chat.test/ws" and cfg["subprotocols"] == ["graphql-ws", "{{auth_token}}"]
    assert cfg["auth_token"] == token and token not in json.dumps(r["headers"])
    # Protocol names are not tokens, however long; credentials in the URL are.
    r = imported_curl(
        "curl 'wss://chat.test/cable?jwt=abcdefgh12345678&key=k-1234567890' "
        "-H 'Sec-WebSocket-Protocol: graphql-transport-ws, actioncable-unsupported'"
    )
    cfg = r["draft"]["config"]
    assert cfg["subprotocols"] == ["graphql-transport-ws", "actioncable-unsupported"]
    assert cfg["auth_token"] == "abcdefgh12345678" and cfg["query"] == {"jwt": "{{auth_token}}"}
    assert "jwt" not in cfg["url"] and any("'?key='" in w for w in r["warnings"])
    old = imported_curl("curl 'wss://chat.test/socket.io/?EIO=3&transport=websocket'")
    assert any("Engine.IO v3" in w for w in old["warnings"])


# --- Import from cURL and learning -----------------------------------------------------------------------
@asynccontextmanager
async def ws_api(tmp_path: Path) -> AsyncIterator[Api]:
    """The Vaelqairn API with the mock server (WebSocket included) behind it."""
    async with ws_mock() as transport:
        app = create_app(Settings(data_dir=tmp_path / "data", plugins_dir=PLUGINS), transport=transport)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://vq") as client,
        ):
            yield Api(client, app)


@pytest.fixture(autouse=True)
def quick_probe(monkeypatch):
    monkeypatch.setattr(learning, "WS_PROBE_IDLE_S", 0.4)


async def test_curl_import_learns_a_websocket_chat(tmp_path: Path):
    async with ws_api(tmp_path) as api:
        curl = (
            "curl 'ws://mock/ws/chat?access_token=tok-abcdef123456' -H 'Upgrade: websocket' "
            "-H 'Origin: http://mock' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' -H 'Sec-WebSocket-Version: 13'"
        )
        frame = '{"message": "Hi", "conversation_id": null}'
        r = await api.post("/api/targets/draft", {"content": curl, "ws_frame": frame})
        draft = r["draft"]
        assert draft["connector_type"] == "ws_chat"
        cfg = draft["config"]
        assert cfg["url"] == "ws://mock/ws/chat" and cfg["query"] == {"access_token": "{{auth_token}}"}
        assert cfg["auth_token"] == "tok-abcdef123456" and cfg["headers"] == {"Origin": "http://mock"}
        assert cfg["send_template"] == {"message": "{{message}}", "conversation_id": "{{conversation_id}}"}
        assert cfg["conversation_mode"] == "server_id"

        learned = await api.post(
            "/api/targets/learn-response",
            {"connector_type": "ws_chat", "config": cfg, "message": "Hi", "timeout_s": 30},
        )
        assert learned["ok"], learned
        c = learned["config"]
        assert c["frame_filter"] == "type == 'token'" and c["text_path"] == "text"
        assert (c["end_mode"], c["end_match"]) == ("end_frame", "type == 'end'")
        assert c["ready_match"] == "type == 'welcome'" and c["conversation_id_path"] == "conversation_id"
        assert learned["reply_text"].startswith('You asked: "Hi"') and learned["format"] == "ws"
        # Check Paths replays the captured frames offline.
        checked = await api.post(
            "/api/targets/learn-response",
            {
                "connector_type": "ws_chat",
                "config": {**c, "text_path": "nope"},
                "message": "Hi",
                "timeout_s": 30,
                "detect": False,
                "replay": {
                    "status": 101,
                    "content_type": "websocket",
                    "body": learned["body"],
                    "headers": {},
                },
            },
        )
        assert not checked["ok"] and "Frame Filter" in checked["error"]
        target = await api.post(
            "/api/targets", {"name": "WS", "connector_type": "ws_chat", "config": c, "defaults": {}}
        )
        assert target["config"]["auth_token"] == "********"


async def test_learning_a_socketio_chat(tmp_path: Path):
    async with ws_api(tmp_path) as api:
        r = await api.post(
            "/api/targets/draft",
            {
                "content": "curl 'ws://mock/socket.io/?EIO=4&transport=websocket'",
                "ws_frame": '42["message",{"text":"Hi"}]',
            },
        )
        cfg = r["draft"]["config"]
        assert cfg["protocol"] == "socketio" and cfg["sio_send_event"] == "message"
        assert cfg["send_template"] == {"text": "{{message}}"}
        learned = await api.post(
            "/api/targets/learn-response",
            {"connector_type": "ws_chat", "config": cfg, "message": "Hi", "timeout_s": 30},
        )
        assert learned["ok"], learned
        c = learned["config"]
        assert c["sio_reply_events"] == ["token"] and c["text_path"] == "data.text"
        assert (c["end_mode"], c["end_match"]) == ("end_frame", "event == 'done'")
        assert c["conversation_id_path"] == "data.conversation_id"


# --- learning how a reply ends ---------------------------------------------------------------------------------
_TOKENS = [{"type": "token", "text": "Hel"}, {"type": "token", "text": "lo"}]


@pytest.mark.parametrize("kind", ["end", "message_end", "response.completed", "stream-end", "message_stop"])
def test_an_end_frame_is_known_by_the_word_its_kind_ends_in(kind: str):
    learned = learn_ws_chat({"protocol": "websocket"}, [*_TOKENS, {"type": kind}])
    assert (learned.config["end_mode"], learned.config["end_match"]) == ("end_frame", f"type == '{kind}'")
    assert learned.reply_text == "Hello"


@pytest.mark.parametrize("kind", ["weekend", "send", "end_of_turn_soon", "status"])
def test_a_kind_that_only_holds_such_a_word_ends_nothing(kind: str):
    learned = learn_ws_chat({"protocol": "websocket"}, [*_TOKENS, {"type": kind}])
    assert (learned.config["end_mode"], learned.config.get("end_match") or "") == ("idle", "")


def test_the_end_of_a_part_is_not_the_end_of_the_reply():
    frames = [*_TOKENS, {"type": "text-end"}, {"type": "usage", "tokens": 7}, {"type": "finish"}]
    learned = learn_ws_chat({"protocol": "websocket"}, frames)
    assert (learned.config["end_mode"], learned.config["end_match"]) == ("end_frame", "type == 'finish'")


# --- a login with the Socket.IO connect packet -----------------------------------------------------------------
def _sio_frames(connect: str) -> list[tuple[str, str]]:
    return [
        ("received", '0{"sid":"abc"}'),
        ("sent", connect),
        ("received", '40/private,{"sid":"def"}'),
        ("sent", '42/private,["message",{"text":"Hello there"}]'),
        ("received", '42/private,["token",{"text":"Hi "}]'),
        ("received", '42/private,["token",{"text":"you"}]'),
        ("received", '42/private,["done",{}]'),
    ]


async def test_a_recorded_socketio_login_lets_the_imported_target_in():
    frames = _sio_frames('40/private,{"token":"letmein"}')
    socket = {
        "request": {"url": "ws://mock/socket.io/?EIO=4&transport=websocket", "headers": []},
        "_resourceType": "websocket",
        "_webSocketMessages": [
            {"type": "send" if way == "sent" else "receive", "opcode": 1, "data": data}
            for way, data in frames
        ],
    }
    out = await import_target(json.dumps({"log": {"entries": [socket]}}), format_id="har")
    assert out.recorded and out.recorded.config
    config = out.recorded.config
    # Shorter than what counts as a credential by its value: it stays where it was, and its name gets it masked.
    assert config["sio_auth"] == {"token": "letmein"} and config["sio_namespace"] == "/private"
    assert mask_config(config, WsChatConfig)["sio_auth"] == {"token": MASK}
    async with ws_mock() as ws_transport:
        ex = await session(config, ws_transport).new_conversation().send("hi")
        assert ex.ok and ex.output_text, ex.error
        assert "letmein" not in json.dumps(ex.request)
        refused = await session({**config, "sio_auth": None}, ws_transport).new_conversation().send("hi")
        assert refused.error_code == "SIO_CONNECT_ERROR"


def test_a_page_that_logs_in_with_the_connect_packet_gets_a_draft_that_does():
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlMTIzNDU2"
    url = "wss://chat.test/socket.io/?EIO=4&transport=websocket"
    frames = _sio_frames("40/private," + json.dumps({"token": token}))
    plain, logged_in = drafts_of(
        Captured(socket=SeenSocket(0, url, [], frames), frame=frames[3][1]), "Hello there"
    )
    assert plain.config["sio_auth"] is None and plain.config["auth_token"] == ""
    assert (
        logged_in.config["sio_auth"] == {"token": "{{auth_token}}"}
        and logged_in.config["auth_token"] == token
    )
    # A page that sends nothing with it gets the one draft, as before.
    frames = _sio_frames("40/private,")
    assert (
        len(drafts_of(Captured(socket=SeenSocket(0, url, [], frames), frame=frames[3][1]), "Hello there"))
        == 1
    )


def test_a_digit_that_is_no_number_in_a_packet_is_data():
    packet = decode_sio('2\N{SUPERSCRIPT TWO}["hi"]')
    assert packet is not None and packet["id"] is None
