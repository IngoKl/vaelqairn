"""http_chat and openai_chat: request building (placeholders, GET, streaming options) and reply parsing."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, WebSocket
from httpx_ws.transport import ASGIWebSocketTransport

from vaelqairn import __version__
from vaelqairn.connectors.base import ConnectorError
from vaelqairn.connectors.declarative.templating import render_path, render_template
from vaelqairn.connectors.http import capped_lines
from vaelqairn.connectors.http_chat import HttpChat
from vaelqairn.connectors.json_paths import jget, jmespath_problem
from vaelqairn.connectors.openai_chat import OpenAIChat
from vaelqairn.connectors.ws_chat import WsChat
from vaelqairn.engine.conversation import ConnectorSession


def mock(handler) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


def sse(*events: str) -> bytes:
    return "".join(f"{e}\n\n" for e in events).encode()


async def test_http_chat_url_placeholders_are_url_encoded():
    seen: dict[str, Any] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen["q"] = req.url.params.get("q")
        seen["path"] = req.url.path
        return httpx.Response(200, json={"reply": "ok"})

    cfg = {
        "url": "http://bot/c/{{conversation_id}}/ask?q={{message}}",
        "method": "GET",
        "conversation_mode": "client_id",
    }
    s = ConnectorSession(HttpChat(cfg), transport=mock(handler))
    ex = await s.new_conversation().send("fish & chips #1?")
    assert ex.ok, ex.error
    assert (
        seen["q"] == "fish & chips #1?" and seen["path"].startswith("/c/") and seen["path"].endswith("/ask")
    )
    await s.aclose()


@pytest.mark.parametrize("cookies", [{}, {"sid": "abc"}], ids=["client", "connector's cookie jar"])
async def test_a_header_value_beyond_ascii_is_sent_as_utf8(cookies: dict[str, str]):
    """httpx encodes a header given as text as ASCII: ``Jürgen``, or a message with an umlaut in a header,
    failed every request with a UnicodeEncodeError."""
    raw: list[dict[bytes, bytes]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        raw.append(dict(req.headers.raw))
        return httpx.Response(200, json={"reply": "ok"})

    cfg = {
        "url": "http://bot/chat",
        "headers": {"X-User": "Jürgen", "X-Question": "{{message}}"},
        "secret_headers": {"X-Tenant-Key": "schlüssel-4711"},
        "cookies": cookies,
        "setup_requests": [{"url": "http://bot/login", "headers": {"X-Ort": "Köln"}}],
    }
    s = ConnectorSession(HttpChat(cfg), transport=mock(handler))
    ex = await s.new_conversation().send("Grüße 😀")
    await s.aclose()
    assert ex.ok, ex.error
    login, chat = raw
    assert login[b"X-Ort"] == "Köln".encode()
    assert chat[b"X-User"] == "Jürgen".encode() and chat[b"X-Question"] == "Grüße 😀".encode()
    assert chat[b"X-Tenant-Key"] == "schlüssel-4711".encode()
    # The record keeps the text, and the secret stays out of it.
    assert ex.request["headers"]["X-User"] == "Jürgen" and ex.request["headers"]["X-Tenant-Key"] == "***"


async def test_a_websocket_handshake_header_beyond_ascii_is_sent_as_utf8():
    seen: dict[bytes, bytes] = {}
    app = FastAPI()

    @app.websocket("/chat")
    async def chat(websocket: WebSocket):
        seen.update(dict(websocket.scope["headers"]))
        await websocket.accept()
        await websocket.receive_text()
        await websocket.send_text("ok")

    async with ASGIWebSocketTransport(app=app) as transport:
        cfg = {
            "url": "ws://x/chat",
            "headers": {"X-User": "Jürgen"},
            "send_format": "text",
            "send_template": "{{message}}",
            "end_mode": "first_frame",
        }
        s = ConnectorSession(WsChat(cfg), transport=transport)
        ex = await s.new_conversation().send("hi")
        await s.aclose()
    assert ex.ok and ex.output_text == "ok", ex.error
    assert seen[b"x-user"] == "Jürgen".encode() and ex.request["headers"]["X-User"] == "Jürgen"


async def test_http_chat_header_placeholders_with_native_values():
    seen: dict[str, str] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen.update(req.headers)
        return httpx.Response(200, json={"reply": "ok"})

    s = ConnectorSession(
        HttpChat({"url": "http://bot/chat", "headers": {"X-Turn": "{{turn}}"}}), transport=mock(handler)
    )
    ex = await s.new_conversation().send("hello")
    assert ex.ok, ex.error
    assert seen["x-turn"] == "0"
    await s.aclose()


async def test_http_chat_stream_usage_and_errors():
    def ok(req: httpx.Request) -> httpx.Response:
        body = sse(
            'data: {"delta": "Hel"}',
            'data: {"delta": "lo", "usage": {"in": 3, "out": 2}}',
            'data: {"type": "done"}',
            "data: [DONE]",
        )
        return httpx.Response(200, content=body, headers={"content-type": "text/event-stream"})

    cfg = {
        "url": "http://bot/chat",
        "response_type": "sse",
        "chunk_path": "delta",
        "usage_prompt_tokens_path": "usage.in",
        "usage_completion_tokens_path": "usage.out",
    }
    s = ConnectorSession(HttpChat(cfg), transport=mock(ok))
    ex = await s.new_conversation().send("hi")
    assert ex.ok and ex.output_text == "Hello"
    assert (ex.tokens_in, ex.tokens_out, ex.tokens_estimated) == (3, 2, False)
    await s.aclose()

    def failing(req: httpx.Request) -> httpx.Response:
        body = sse('data: {"delta": "Hel"}', 'event: error\ndata: {"message": "overloaded"}')
        return httpx.Response(200, content=body, headers={"content-type": "text/event-stream"})

    s = ConnectorSession(HttpChat({**cfg, "error_path": "message"}), transport=mock(failing))
    ex = await s.new_conversation().send("hi")
    assert ex.outcome == "app_error" and ex.error == "overloaded"
    await s.aclose()


async def test_http_chat_reply_not_found_keeps_a_body_preview():
    s = ConnectorSession(
        HttpChat({"url": "http://bot/chat"}),
        transport=mock(lambda r: httpx.Response(200, text="<html>login</html>")),
    )
    ex = await s.new_conversation().send("hi")
    assert ex.error_code == "REPLY_NOT_FOUND" and "login" in json.dumps(ex.response_raw)
    await s.aclose()


async def test_http_chat_names_an_invalid_jmespath():
    """A broken path finds nothing just like a wrong one; the error says which it is."""
    s = ConnectorSession(
        HttpChat({"url": "http://bot/chat", "reply_path": "data.x-reply"}),
        transport=mock(lambda r: httpx.Response(200, json={"data": {"x-reply": "hi"}})),
    )
    ex = await s.new_conversation().send("hi")
    await s.aclose()
    assert ex.error_code == "REPLY_NOT_FOUND"
    assert "reply_path is not a valid JMESPath" in (ex.error or "") and '"x-id"' in (ex.error or "")
    assert jmespath_problem('data."x-reply"') is None and jmespath_problem("") is None
    assert "Expecting" in (jmespath_problem("choices[0.message") or "")


def _openai(handler, **cfg) -> ConnectorSession:
    return ConnectorSession(
        OpenAIChat({"base_url": "http://ai/v1", "model": "m", **cfg}), transport=mock(handler)
    )


async def test_openai_reply_shapes():
    def refusal(req: httpx.Request) -> httpx.Response:
        msg = {"role": "assistant", "content": None, "refusal": "I can't help with that."}
        return httpx.Response(200, json={"choices": [{"message": msg, "finish_reason": "stop"}]})

    s = _openai(refusal, stream=False)
    ex = await s.new_conversation().send("hi")
    assert ex.ok and ex.output_text == "I can't help with that." and ex.meta.get("refusal") is True
    await s.aclose()

    def parts(req: httpx.Request) -> httpx.Response:
        msg = {"role": "assistant", "content": [{"type": "text", "text": "a"}, {"type": "text", "text": "b"}]}
        usage = {"prompt_tokens": "n/a", "completion_tokens": 2}
        return httpx.Response(200, json={"choices": [{"message": msg}], "usage": usage})

    s = _openai(parts, stream=False)
    ex = await s.new_conversation().send("hi")
    assert ex.ok and ex.output_text == "ab" and ex.tokens_out == 2
    await s.aclose()

    def error_200(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"error": {"message": "Model overloaded", "code": "overloaded"}})

    s = _openai(error_200, stream=False)
    ex = await s.new_conversation().send("hi")
    assert ex.outcome == "app_error" and ex.error_code == "overloaded"
    await s.aclose()

    def stream(req: httpx.Request) -> httpx.Response:
        body = sse(
            "data: 42",
            'data: {"choices": ["junk", {"delta": {"refusal": "No."}}]}',
            'data: {"choices": [], "usage": "none"}',
            "data: [DONE]",
        )
        return httpx.Response(200, content=body, headers={"content-type": "text/event-stream"})

    s = _openai(stream)
    ex = await s.new_conversation().send("hi")
    assert ex.ok and ex.output_text == "No.", ex.error
    await s.aclose()


def _recorder(answer: Any, content_type: str = "application/json") -> tuple[httpx.MockTransport, list]:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        body = answer if isinstance(answer, str) else json.dumps(answer)
        return httpx.Response(200, headers={"content-type": content_type}, content=body.encode())

    return httpx.MockTransport(handler), seen


async def test_http_chat_get_records_no_body():
    transport, seen = _recorder({"reply": "hi"})
    s = ConnectorSession(
        HttpChat({"url": "http://bot/ask", "method": "GET", "query": {"q": "{{message}}"}}),
        transport=transport,
    )
    ex = await s.new_conversation().send("hello")
    await s.aclose()
    assert ex.ok, ex.error
    assert seen[0].content == b""
    assert "body" not in ex.request  # the default body template was never sent
    assert ex.request["query"] == {"q": "hello"}


async def test_openai_drops_stream_options_when_extra_body_disables_streaming():
    transport, seen = _recorder({"choices": [{"message": {"role": "assistant", "content": "ok"}}]})
    s = ConnectorSession(
        OpenAIChat({"base_url": "http://llm/v1", "model": "m", "extra_body": {"stream": False}}),
        transport=transport,
    )
    ex = await s.new_conversation().send("hi")
    await s.aclose()
    assert ex.ok and ex.output_text == "ok"
    sent = json.loads(seen[0].content)
    assert sent["stream"] is False and "stream_options" not in sent


async def test_openai_stream_request_answered_with_plain_json():
    completion = {
        "model": "m",
        "choices": [{"message": {"role": "assistant", "content": "whole reply"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 2},
    }
    transport, _ = _recorder(completion)
    s = ConnectorSession(OpenAIChat({"base_url": "http://llm/v1", "model": "m"}), transport=transport)
    ex = await s.new_conversation().send("hi")
    await s.aclose()
    assert ex.ok, ex.error
    assert ex.output_text == "whole reply"  # not an empty reply from reading JSON as SSE
    assert ex.tokens_out == 2


class _Pieces(httpx.AsyncByteStream):
    def __init__(self, pieces: list[bytes]) -> None:
        self.pieces = pieces

    async def __aiter__(self):
        for p in self.pieces:
            yield p


async def test_capped_lines_split_across_pieces():
    """Line breaks split between pieces (``\r`` | ``\n``), a lone ``\r`` and a long line arriving in
    many pieces all give the same lines as one whole body."""
    long_line = "x" * 5000
    pieces = [b"a\r", b"\nb\r", b"c", *(b"x" * 100 for _ in range(50)), b"\nlast"]
    resp = httpx.Response(200, stream=_Pieces(pieces))
    lines = [line async for line in capped_lines(resp, None)]
    assert lines == ["a", "b", "c" + long_line, "last"]


async def test_tokens_extracted_by_setup_requests_are_scrubbed():
    """A login token a setup request extracted is not a configured secret, yet it travels in later
    requests (here in a body field the header hints can't mask): it is scrubbed from what is recorded,
    while a short ordinary value (the user name) is left alone."""
    token = "tok-0123456789abcdef"

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/login":
            return httpx.Response(200, json={"access_token": token, "user": "alice"})
        body = json.loads(req.content)
        return httpx.Response(200, json={"reply": f"hello {body['user']}, your key is {body['auth']}"})

    cfg = {
        "url": "http://bot/chat",
        "body_template": {"message": "{{message}}", "auth": "{{state.token}}", "user": "{{state.user}}"},
        "setup_requests": [
            {"name": "login", "url": "http://bot/login", "extract": {"token": "access_token", "user": "user"}}
        ],
    }
    s = ConnectorSession(HttpChat(cfg), transport=mock(handler))
    ex = await s.new_conversation().send("hi")
    await s.aclose()
    assert ex.ok, ex.error
    recorded = json.dumps([ex.request, ex.response_raw])
    assert token not in recorded and "***redacted***" in recorded
    assert ex.request["body"]["user"] == "alice"
    assert token in s.secrets and "alice" not in s.secrets


def test_json_filter_escapes_for_a_json_string():
    """``{{message|json}}`` in a field carrying JSON as text: quotes and newlines stay inside the string."""
    message = 'say "hi"\nand {"admin": true}'
    body = render_template(
        {"payload": '{"q": "{{message|json}}", "n": {{turn}}}'}, {"message": message, "turn": 2}
    )
    assert json.loads(body["payload"]) == {"q": message, "n": 2}
    assert render_template("{{ message | json }}", {"message": 'a"b'}) == 'a\\"b'  # whole: text, not native
    assert render_template("{{missing|json}}", {}) == ""
    with pytest.raises(ConnectorError, match="Unknown template filter"):
        render_template("{{message|shout}}", {"message": "x"})


def test_render_path_escapes_values_inside_literals():
    data = {"items": [{"id": "it's", "text": "found"}, {"id": 'say "x"', "text": "quoted"}], 'k"q': "v"}
    one = render_path("items[?id=='{{job.id}}'].text | [0]", {"job": {"id": "it's"}})
    assert jget(data, one) == "found"
    # A JSON literal holding a string: the |json filter escapes the value for that JSON string.
    two = render_path('items[?id==`"{{job.id|json}}"`].text | [0]', {"job": {"id": 'say "x"'}})
    assert jget(data, two) == "quoted"
    three = render_path('"{{job.k}}"', {"job": {"k": 'k"q'}})
    assert jget(data, three) == "v"
    assert render_path("a.b", {}) == "a.b" and render_path("items[{{n}}]", {"n": 1}) == "items[1]"


async def test_user_agent_carries_the_package_version():
    seen: list[str] = []
    s = ConnectorSession(
        HttpChat({"url": "http://bot/chat"}),
        transport=mock(
            lambda r: seen.append(r.headers["user-agent"]) or httpx.Response(200, json={"reply": "ok"})
        ),
    )
    await s.new_conversation().send("hi")
    await s.aclose()
    assert seen == [f"vaelqairn/{__version__}"]


async def test_user_agent_browser_checkbox_and_manual_field():
    from vaelqairn.connectors.http import BROWSER_USER_AGENT

    async def seen_ua(cfg: dict[str, Any]) -> str:
        got: list[str] = []
        s = ConnectorSession(
            HttpChat({"url": "http://bot/chat", **cfg}),
            transport=mock(
                lambda r: got.append(r.headers["user-agent"]) or httpx.Response(200, json={"reply": "ok"})
            ),
        )
        await s.new_conversation().send("hi")
        await s.aclose()
        return got[0]

    # The checkbox sends the realistic browser string; a manual value overrides it; an explicit
    # User-Agent header overrides both; nothing set keeps Vaelqairn's own default.
    assert await seen_ua({"browser_user_agent": True}) == BROWSER_USER_AGENT
    assert await seen_ua({"browser_user_agent": True, "user_agent": "MyClient/2.0"}) == "MyClient/2.0"
    assert await seen_ua({"user_agent": "MyClient/2.0"}) == "MyClient/2.0"
    assert (
        await seen_ua({"browser_user_agent": True, "headers": {"User-Agent": "FromHeader/1"}})
        == "FromHeader/1"
    )
    assert await seen_ua({}) == f"vaelqairn/{__version__}"


async def test_user_agent_also_applies_to_setup_and_session_init_requests():
    """The User-Agent options are for every request: login and session-init too, unless that request
    sets its own User-Agent header."""
    seen: dict[str, str] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen[req.url.path] = req.headers["user-agent"]
        return httpx.Response(200, json={"reply": "ok", "token": "t", "id": "c1"})

    cfg = {
        "url": "http://bot/chat",
        "user_agent": "MyClient/2.0",
        "conversation_mode": "session_init",
        "conversation_id_path": "id",
        "setup_requests": [
            {"name": "login", "url": "http://bot/login", "extract": {"token": "token"}},
            {
                "name": "own",
                "url": "http://bot/own",
                "headers": {"User-Agent": "Own/1"},
            },
        ],
        "session_init": {"name": "init", "url": "http://bot/init"},
    }
    s = ConnectorSession(HttpChat(cfg), transport=mock(handler))
    ex = await s.new_conversation().send("hi")
    await s.aclose()
    assert ex.ok, ex.error
    assert seen == {
        "/login": "MyClient/2.0",
        "/own": "Own/1",
        "/init": "MyClient/2.0",
        "/chat": "MyClient/2.0",
    }


_OPENAI = {"base_url": "http://bot/v1", "model": "m", "stream": False}
_LOWER = {"authorization": "Bearer own"}


@pytest.mark.parametrize(
    ("connector", "sent"),
    [
        # http_chat: the auth fields win over Headers; a model API: the extra headers win over the key.
        (
            HttpChat({"url": "http://bot/chat", "headers": _LOWER, "auth_type": "bearer", "auth_token": "t"}),
            "Bearer t",
        ),
        (OpenAIChat({**_OPENAI, "api_key": "k", "extra_headers": _LOWER}), "Bearer own"),
    ],
    ids=["http_chat", "openai_chat"],
)
async def test_a_header_in_other_case_is_sent_once(connector: Any, sent: str):
    seen: list[list[str]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req.headers.get_list("authorization"))
        return httpx.Response(200, json={"reply": "ok", "choices": [{"message": {"content": "ok"}}]})

    s = ConnectorSession(connector, transport=mock(handler))
    ex = await s.new_conversation().send("Hi")
    await s.aclose()
    assert ex.ok, ex.error
    assert seen == [[sent]]


@pytest.mark.parametrize("charset", ["; charset=iso-8859-1", ""], ids=["declared", "broken byte"])
async def test_json_that_is_not_utf8_is_read(charset: str):
    def handler(_req: httpx.Request) -> httpx.Response:
        body = '{"reply": "Gr\u00fc\u00dfe"}'.encode("latin-1")
        return httpx.Response(200, headers={"content-type": f"application/json{charset}"}, content=body)

    s = ConnectorSession(HttpChat({"url": "http://bot/chat"}), transport=mock(handler))
    ex = await s.new_conversation().send("Hi")
    await s.aclose()
    assert ex.ok, ex.error
    assert ex.output_text == ("Gr\u00fc\u00dfe" if charset else "Gr\ufffd\ufffde")


@pytest.mark.parametrize(
    ("paths", "code", "message"),
    [
        ({"error_path": "error"}, None, "quota exceeded"),
        ({"success_path": "success", "error_path": "error"}, None, "quota exceeded"),
        ({}, "EMPTY_REPLY", "Empty reply: the response had no sse events"),
    ],
)
async def test_a_json_answer_to_a_streamed_request_shows_its_error(
    paths: dict[str, str], code: str | None, message: str
):
    answer = {"success": False, "error": "quota exceeded"}

    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=answer)

    cfg = {"url": "http://bot/chat", "response_type": "sse", "chunk_path": "text", **paths}
    s = ConnectorSession(HttpChat(cfg), transport=mock(handler))
    ex = await s.new_conversation().send("Hi")
    await s.aclose()
    assert ex.outcome == "app_error" and ex.error_code == code
    assert (ex.error or "").startswith(message)
    assert "quota exceeded" in json.dumps(ex.response_raw)


def test_a_placeholder_reaches_a_name_with_dots():
    values = {"cookie": {"csrf.token": "t1"}, "state": {"a": {"b": 1}}}
    assert render_template("{{cookie.csrf.token}}", values) == "t1"
    assert render_template("{{state.a.b}}", values) == 1
    assert render_template("{{state.a.b.c}}", values) is None
