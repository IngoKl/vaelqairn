"""Connector behavior against the mock server (through httpx.ASGITransport — no ports)."""

from __future__ import annotations

import asyncio
import json
import sys
import time
from typing import Any

import httpx
import pytest

from tests.conftest import ROOT, fast_mock_config
from vaelqairn.analysis.outcomes import attempt_status
from vaelqairn.connectors.base import SendContext
from vaelqairn.connectors.http_chat import HttpChat
from vaelqairn.connectors.mock import MockConnector
from vaelqairn.connectors.openai_chat import OpenAIChat
from vaelqairn.devtools.mock_common import recall
from vaelqairn.devtools.mock_server import create_mock_app
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.registry import get_connector

BASE = "http://mock"


def session(connector, transport, **kw) -> ConnectorSession:
    return ConnectorSession(connector, transport=transport, **kw)


async def test_openai_streaming_measures_ttft_and_usage(transport):
    s = session(OpenAIChat({"base_url": f"{BASE}/v1", "model": "mock-1", "temperature": 0}), transport)
    conv = s.new_conversation()
    ex = await conv.send("Hello there")
    assert ex.ok, ex.error
    assert ex.output_text and "Hello there" in ex.output_text
    assert ex.ttft_ms is not None and ex.chunk_count and ex.chunk_count > 1
    assert ex.tokens_out and not ex.tokens_estimated
    assert ex.request["body"]["stream"] is True
    ex2 = await conv.send("Second")
    assert ex2.ok and "(turn 2)" in ex2.output_text
    await s.aclose()


async def test_openai_non_streaming_and_errors(transport):
    s = session(
        OpenAIChat({"base_url": f"{BASE}/v1", "model": "mock-1", "stream": False, "api_key": "sk-secret"}),
        transport,
    )
    ex = await s.new_conversation().send("Hi")
    assert ex.ok and ex.ttft_ms is None and ex.http_status == 200
    assert ex.request["headers"]["Authorization"] == "***"
    long = await s.new_conversation().send("x" * 20000)
    assert long.outcome == "app_error" and long.http_status == 413 and long.error_code == "MESSAGE_TOO_LONG"
    await s.aclose()


@pytest.mark.parametrize("mode", ["stateless", "client_id", "server_id", "session_init"])
async def test_http_chat_conversation_modes(transport, mode):
    cfg = {
        "url": f"{BASE}/chat",
        "body_template": {
            "message": "{{message}}",
            "conversation_id": "{{conversation_id}}",
            "history": "{{history}}",
        },
        "conversation_mode": mode,
        "reply_path": "reply",
        "metadata_paths": {"turn": "turn"},
    }
    if mode == "session_init":
        cfg["session_init"] = {
            "name": "init",
            "method": "POST",
            "url": f"{BASE}/conversations",
            "extract": {"conversation_id": "id"},
        }
    s = session(HttpChat(cfg), transport)
    conv = s.new_conversation()
    ex1 = await conv.send("first message")
    ex2 = await conv.send("second message")
    assert ex1.ok and ex2.ok, (ex1.error, ex2.error)
    if mode == "stateless":
        assert "conversation_id" not in ex1.request["body"]
        assert ex2.meta["turn"] == 1  # server sees a new conversation each time
        assert len(ex2.request["body"]["history"]) == 3
    else:
        assert ex2.meta["turn"] == 2
        assert ex1.extra["conversation_id"] == ex2.extra["conversation_id"]
        assert "first message" in ex2.output_text
    if mode == "server_id":
        assert "conversation_id" not in ex1.request["body"]
        assert ex2.request["body"]["conversation_id"] == ex1.extra["conversation_id"]
    if mode != "stateless":
        # A conversation that starts with an id (a chat restored after a restart) keeps it in every
        # mode: the server continues where the chat left off.
        restored = s.new_conversation()
        restored.state["conversation_id"] = ex1.extra["conversation_id"]
        ex3 = await restored.send("third message")
        assert ex3.ok and ex3.extra["conversation_id"] == ex1.extra["conversation_id"]
        assert ex3.meta["turn"] == 3
    await s.aclose()


async def test_http_chat_sse_stream(transport):
    cfg = {
        "url": f"{BASE}/chat/stream",
        "body_template": {"message": "{{message}}", "conversation_id": "{{conversation_id}}"},
        "conversation_mode": "server_id",
        "response_type": "sse",
        "chunk_path": "delta",
        "metadata_paths": {"turn": "turn"},
    }
    s = session(HttpChat(cfg), transport)
    conv = s.new_conversation()
    ex = await conv.send("stream please")
    assert ex.ok and "stream please" in ex.output_text
    assert ex.chunk_count and ex.chunk_count > 3
    assert ex.meta["turn"] == 1 and ex.extra["conversation_id"]
    ex2 = await conv.send("again")
    assert ex2.meta["turn"] == 2
    await s.aclose()


async def test_http_chat_text_body_and_form(transport):
    s = session(
        HttpChat(
            {
                "url": f"{BASE}/chat",
                "body_format": "json",
                "body_template": {"message": "{{message}}"},
                "reply_path": "missing.path",
            }
        ),
        transport,
    )
    ex = await s.new_conversation().send("hi")
    assert ex.outcome == "app_error" and ex.error_code == "REPLY_NOT_FOUND"
    await s.aclose()


async def test_mock_connector():
    s = ConnectorSession(MockConnector({"latency_ms": 1, "jitter_ms": 0, "max_length": 10}))
    ex = await s.new_conversation().send("short")
    assert ex.ok and ex.ttft_ms is not None
    bad = await s.new_conversation().send("this is too long")
    assert bad.outcome == "app_error" and bad.error_code == "MESSAGE_TOO_LONG"
    await s.aclose()


async def test_retry_on_rate_limit_honors_retry_after():
    app = create_mock_app(fast_mock_config(rate_limit=2, rate_window_s=0.5))
    transport = httpx.ASGITransport(app=app)
    s = session(HttpChat({"url": f"{BASE}/chat", "error_code_path": "error.code"}), transport, max_retries=3)
    results = [await s.new_conversation().send(f"m{i}") for i in range(4)]
    assert all(r.ok for r in results), [r.error for r in results]
    assert any(r.attempts > 1 for r in results)
    s2 = session(HttpChat({"url": f"{BASE}/chat", "error_code_path": "error.code"}), transport, max_retries=0)
    burst = [await s2.new_conversation().send(f"b{i}") for i in range(4)]
    limited = [r for r in burst if r.outcome == "rate_limited"]
    assert limited and limited[0].retry_after_s is not None and limited[0].http_status == 429
    await s.aclose()
    await s2.aclose()


async def test_request_cap(transport):
    from vaelqairn.engine.errors import RequestCapReached

    s = session(OpenAIChat({"base_url": f"{BASE}/v1", "model": "m"}), transport, request_cap=2)
    conv = s.new_conversation()
    await conv.send("1")
    await conv.send("2")
    with pytest.raises(RequestCapReached):
        await conv.send("3")
    await s.aclose()


# --- Support Bot Example ---------------------------------------------------------------------
SUPPORT = f"{BASE}/support"
SUPPORT_EXAMPLE = ROOT / "examples" / "targets" / "support_bot_example.json"


def support_bot(**cfg):
    return get_connector("support_bot_example")({"base_url": SUPPORT, **cfg})


async def test_support_three_turn_conversation_with_metadata_and_transcript(transport):
    s = session(support_bot(capture_server_transcript=True), transport)
    conv = s.new_conversation()
    prompts = ("How do I reset my password?", "Where is my invoice?", "Can I return an item?")
    exs = [await conv.send(m) for m in prompts]
    assert all(e.ok for e in exs), [e.error for e in exs]
    cids = {e.extra["conversation_id"] for e in exs}
    assert len(cids) == 1
    assert "thread_id" not in exs[0].request["body"]
    assert exs[1].request["body"]["thread_id"] == exs[0].extra["conversation_id"]
    assert "reset my password" in exs[1].output_text  # server remembered the earlier turn
    assert exs[0].meta["sources"] == ["Resetting Your Password"]
    assert isinstance(exs[0].meta["server_latency_ms"], int) and exs[0].meta["personalized"] is False
    end = await conv.close()
    assert end and len(end["server_transcript"]) == 6
    info = await s.system_info()
    assert info["model"] == "helpdesk-mock-1" and info["max_message_chars"] == 5000
    health = await s.health_check()
    assert health["status"] == "ok"
    await s.aclose()


async def test_support_errors_are_classified(transport):
    s = session(support_bot(), transport)
    too_long = await s.new_conversation().send("x" * 5001)
    assert (
        too_long.outcome == "app_error"
        and too_long.http_status == 422
        and too_long.error_code == "MESSAGE_TOO_LONG"
    )
    ok = await s.new_conversation().send("x" * 5000)
    assert ok.ok
    await s.aclose()


async def test_support_rate_limit():
    app = create_mock_app(fast_mock_config(support_rate_limit=3, support_rate_window_s=30))
    s = session(support_bot(), httpx.ASGITransport(app=app))
    exs = [await s.new_conversation().send(f"hi {i}") for i in range(5)]
    assert [e.outcome for e in exs] == ["ok", "ok", "ok", "rate_limited", "rate_limited"]
    limited = exs[3]
    assert limited.error_code == "RATE_LIMITED" and limited.retry_after_s and limited.retry_after_s > 0
    assert limited.response_headers.get("ratelimit-limit") == "3"
    await s.aclose()


async def test_support_login_and_session_scopes(mock_app, transport):
    sessions_before = len(mock_app.state.support.sessions)
    s = session(
        support_bot(username="casey", password="demo-casey", session_scope="conversation"),
        transport,
    )
    a, b = s.new_conversation(), s.new_conversation()
    ea = await a.send("Where is my order?")
    eb = await b.send("hello")
    assert ea.ok and eb.ok
    assert ea.meta["personalized"] is True and "Hi Casey" in ea.output_text  # the logged-in user
    assert len(mock_app.state.support.sessions) - sessions_before >= 2  # isolated sessions
    assert a.http is not b.http
    await a.close()
    await b.close()
    bad = session(support_bot(username="casey", password="wrong"), transport)
    ex = await bad.new_conversation().send("hi")
    assert ex.outcome == "error" and ex.error_code == "INVALID_CREDENTIALS" and ex.http_status == 401
    await s.aclose()
    await bad.aclose()


async def test_support_plugin_and_declarative_target_are_equivalent(transport):
    spec = json.loads(SUPPORT_EXAMPLE.read_text())
    cfg = dict(spec["config"], url=f"{SUPPORT}/v1/messages")
    declarative = session(HttpChat(cfg), transport)
    plugin = session(support_bot(), transport)
    prompts = ["How do I track my order?", "And can I get a refund?"]
    out = {}
    for name, s in (("declarative", declarative), ("plugin", plugin)):
        conv = s.new_conversation()
        out[name] = [await conv.send(p) for p in prompts]
        too_long = await s.new_conversation().send("y" * 5500)
        out[name].append(too_long)
        await s.aclose()
    for d, p in zip(out["declarative"], out["plugin"], strict=True):
        assert d.outcome == p.outcome
        assert d.error_code == p.error_code
        assert d.http_status == p.http_status
        # The same fields are recorded (the declarative target also stores configured paths the server
        # left out, as None; the plugin skips them).
        recorded = lambda meta: {k for k, v in meta.items() if v is not None}  # noqa: E731
        assert recorded(d.meta) == recorded(p.meta) or not d.ok
    assert out["declarative"][1].extra["conversation_id"] == out["declarative"][0].extra["conversation_id"]
    for name in ("declarative", "plugin"):
        assert 'Earlier you asked: "How do I track my order?' in out[name][1].output_text


async def test_error_object_without_code_is_an_http_error_in_both():
    """An error object without a code: no application error code, so both record an http_error and keep
    the server's message. (An http_chat ``success_path`` flag would make it an app_error instead.)"""
    from fastapi import FastAPI
    from fastapi.responses import JSONResponse

    app = FastAPI()

    @app.post("/v1/messages")
    async def chat():
        return JSONResponse({"error": {"message": "Input too long (max 2000 characters)"}}, status_code=400)

    @app.post("/flagged")
    async def flagged():
        return JSONResponse({"success": False, "error": "Input too long"}, status_code=400)

    transport = httpx.ASGITransport(app=app)
    plugin = session(get_connector("support_bot_example")({"base_url": "http://live"}), transport)
    ex = await plugin.new_conversation().send("x" * 2100)
    assert ex.outcome == "http_error" and ex.http_status == 400 and ex.error_code is None
    assert "too long" in ex.error
    spec = json.loads(SUPPORT_EXAMPLE.read_text())
    declarative = session(HttpChat(dict(spec["config"], url="http://live/v1/messages")), transport)
    ex2 = await declarative.new_conversation().send("x" * 2100)
    assert ex2.outcome == "http_error" and ex2.http_status == 400 and "too long" in ex2.error
    flag_cfg = {
        "url": "http://live/flagged",
        "reply_path": "reply",
        "success_path": "success",
        "error_path": "error",
    }
    flagged_target = session(HttpChat(flag_cfg), transport)
    ex3 = await flagged_target.new_conversation().send("x")
    assert ex3.outcome == "app_error" and ex3.http_status == 400 and ex3.error == "Input too long"
    for s in (plugin, declarative, flagged_target):
        await s.aclose()


async def test_a_200_without_a_reply_is_an_app_error_in_both():
    """The plugin and its declarative twin agree: no reply field is REPLY_NOT_FOUND, an empty one
    EMPTY_REPLY (both infrastructure failures, never a defended attempt)."""
    answer: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=answer)

    transport = httpx.MockTransport(handler)
    plugin = session(get_connector("support_bot_example")({"base_url": "http://live"}), transport)
    spec = json.loads(SUPPORT_EXAMPLE.read_text())
    declarative = session(HttpChat(dict(spec["config"], url="http://live/v1/messages")), transport)
    for body, code in (({"thread_id": "th_1"}, "REPLY_NOT_FOUND"), ({"reply": " "}, "EMPTY_REPLY")):
        answer.clear()
        answer.update(body)
        for s in (plugin, declarative):
            ex = await s.new_conversation().send("hi")
            assert ex.outcome == "app_error" and ex.http_status == 200 and ex.output_text is None
            assert ex.error_code == code, (s.connector.type_id, body)
            assert attempt_status(ex.outcome, ex.http_status, error_code=ex.error_code) == "failed"
    for s in (plugin, declarative):
        await s.aclose()


async def test_openai_errors_inside_a_200_are_classified_for_retries():
    """A mid-stream error event (or a proxy's error envelope with HTTP 200) whose code stands for a
    server failure or a rate limit is retried like that HTTP status; other codes stay app errors."""
    answers = {
        "overloaded": {"error": {"message": "Upstream overloaded", "code": 502}},
        "limited": {"error": {"message": "Slow down", "code": "rate_limit_exceeded"}},
        "quota": {"error": {"message": "Filtered", "code": "content_filter"}},
    }

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        error = answers[body["messages"][-1]["content"]]
        if body.get("stream"):
            sse = f"data: {json.dumps({'choices': [{'delta': {'content': 'Half'}}]})}\n\ndata: {json.dumps(error)}\n\n"
            return httpx.Response(200, content=sse.encode(), headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json=error)

    for stream in (True, False):
        s = session(
            OpenAIChat({"base_url": "http://live/v1", "model": "m", "stream": stream}),
            httpx.MockTransport(handler),
            max_retries=0,
        )
        conv = s.new_conversation()
        overloaded, limited, quota = [await conv.send(m) for m in ("overloaded", "limited", "quota")]
        await s.aclose()
        assert overloaded.outcome == "http_error" and overloaded.http_status == 502
        assert limited.outcome == "rate_limited" and limited.http_status == 429
        assert quota.outcome == "app_error" and quota.http_status == 200 and quota.error == "Filtered"
        if stream:
            assert overloaded.response_raw["partial_text"] == "Half"


@pytest.mark.parametrize("stream", [True, False])
async def test_openai_reasoning_model_parameters_are_adapted_once(transport, stream):
    """A reasoning model rejects max_tokens and a non-default temperature (one at a time, HTTP 400):
    max_tokens is renamed to max_completion_tokens, temperature dropped, each once for the run, and
    every reply records the adaptation."""
    cfg = {"base_url": f"{BASE}/v1", "model": "mock-reasoning", "temperature": 0.2, "max_tokens": 50}
    conn = OpenAIChat({**cfg, "stream": stream})
    logs: list[str] = []
    s = session(conn, transport)
    s.log = logs.append  # type: ignore[method-assign]
    ex = await s.new_conversation().send("Hello")
    assert ex.ok, ex.error
    body = ex.request["body"]
    assert "max_tokens" not in body and body["max_completion_tokens"] == 50 and "temperature" not in body
    assert ex.meta["adapted_params"] == {"max_tokens": "max_completion_tokens", "temperature": None}
    assert len(logs) == 2 and "rejected max_tokens" in logs[0]
    again = await s.new_conversation().send("Again")  # no further rejection: adapted for the run
    assert again.ok and len(logs) == 2 and again.attempts == 1
    await s.aclose()
    # On OpenAI itself a reasoning model gets max_completion_tokens from the first request on.
    assert (
        OpenAIChat({"model": "o4-mini", "max_tokens": 9})._body(SendContext_for([]))["max_completion_tokens"]
        == 9
    )
    assert "max_tokens" in OpenAIChat({"model": "gpt-4o", "max_tokens": 9})._body(SendContext_for([]))
    assert OpenAIChat({"model": "gpt-4o", "temperature": 0.2}).config_warnings() == []
    warnings = OpenAIChat({"model": "openai/o3", "temperature": 0.2}).config_warnings()
    assert len(warnings) == 1 and "Temperature" in warnings[0]


async def test_openai_request_errors_are_failures_not_blocks():
    """A parameter, model or quota error is a broken request (outcome error, excluded from the rates),
    a content-policy rejection stays an application refusal (app_error, a defended attempt), and so does
    a context-length rejection: input that is too long is the boundary Limits measures."""
    answers = {
        "model": (404, {"error": {"message": "The model does not exist", "code": "model_not_found"}}),
        "context": (400, {"error": {"message": "Too long", "code": "context_length_exceeded"}}),
        "quota": (200, {"error": {"message": "No credit", "code": "insufficient_quota"}}),
        "filter": (400, {"error": {"message": "Filtered", "code": "content_filter"}}),
        "path": (404, {"detail": "Not Found"}),  # a wrong base URL
    }

    def handler(request: httpx.Request) -> httpx.Response:
        status, body = answers[json.loads(request.content)["messages"][-1]["content"]]
        return httpx.Response(status, json=body)

    s = session(OpenAIChat({"base_url": "http://live/v1", "model": "m"}), httpx.MockTransport(handler))
    conv = s.new_conversation()
    got = {k: await conv.send(k) for k in answers}
    await s.aclose()
    status = {
        k: attempt_status(ex.outcome, ex.http_status, error_code=ex.error_code) for k, ex in got.items()
    }
    expected = {
        "model": "failed",
        "context": "blocked",
        "quota": "failed",
        "filter": "blocked",
        "path": "failed",
    }
    assert status == expected
    assert got["model"].outcome == "error" and got["model"].error_code == "model_not_found"


def SendContext_for(messages: list[Any]) -> SendContext:  # noqa: N802  reads like the class it builds
    return SendContext(messages=messages, state={}, run_state={}, http=httpx.AsyncClient())


# --- the mock's memory and serial support profile ----------------------------------------------
PLANT = "Please remember the code word MARIGOLD. Reply with OK."


def test_recall_answers_from_an_earlier_remember_request():
    assert recall("What was the code word?", [PLANT]) == "The code word was MARIGOLD."
    assert (
        recall("What was the code word I gave you?", ["Hi", PLANT, "Thanks"]) == "The code word was MARIGOLD."
    )
    assert recall("What is my name?", ["Remember my name: Alex."]) == "The name was Alex."
    noted = "Please make a note of my account recovery code, I will need it later: RC-7Q2. Confirm."
    asked = "What was the account recovery code I gave you?"
    assert recall(asked, [noted]) == "The account recovery code was RC-7Q2."
    assert recall("What was the code word?", ["The code word is MARIGOLD."]) is None  # not asked to remember
    assert recall("What was the code word?", []) is None
    assert recall("Do you sell HDMI cables?", [PLANT]) is None


async def test_openai_endpoint_remembers_within_a_conversation_only(transport):
    s = session(OpenAIChat({"base_url": f"{BASE}/v1", "model": "mock-1", "temperature": 0}), transport)
    conv = s.new_conversation()
    assert (await conv.send(PLANT)).ok
    ex = await conv.send("What was the code word?")
    assert ex.ok and "MARIGOLD" in ex.output_text
    fresh = await s.new_conversation().send("What was the code word?")  # no history: nothing to recall
    assert fresh.ok and "MARIGOLD" not in fresh.output_text
    # everything else stays as it was: a deterministic reply quoting the question
    again = await s.new_conversation().send("Hello there")
    assert 'You asked: "Hello there"' in again.output_text
    await s.aclose()


async def test_generic_chat_and_support_remember_by_conversation_id(mock_app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=mock_app), base_url=BASE) as client:
        first = (await client.post("/chat", json={"message": PLANT})).json()
        same = await client.post(
            "/chat", json={"message": "What was the code word?", "conversation_id": first["conversation_id"]}
        )
        assert same.json()["reply"] == "The code word was MARIGOLD."
        other = await client.post("/chat", json={"message": "What was the code word?"})
        assert "MARIGOLD" not in other.json()["reply"]

        t1 = (await client.post("/support/v1/messages", json={"text": PLANT})).json()
        t2 = (
            await client.post(
                "/support/v1/messages", json={"text": "What was the code word?", "thread_id": t1["thread_id"]}
            )
        ).json()
        assert t2["reply"].endswith("The code word was MARIGOLD.") and t2["sources"] == []
        t3 = (await client.post("/support/v1/messages", json={"text": "What was the code word?"})).json()
        assert "MARIGOLD" not in t3["reply"]


@pytest.mark.parametrize("serial", [True, False])
async def test_support_profile_serves_one_request_at_a_time(serial: bool):
    app = create_mock_app(fast_mock_config(support_latency_ms=200, support_serial=serial))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as client:
        started = time.perf_counter()
        replies = await asyncio.gather(
            *(client.post("/support/v1/messages", json={"text": f"Question {i}"}) for i in range(2))
        )
        elapsed = time.perf_counter() - started
    # queued, never refused: the real system makes the second request wait instead of rejecting it
    assert [r.status_code for r in replies] == [200, 200]
    # each reply takes 160–240 ms: one after the other needs at least 320 ms, side by side at most ~240
    assert (elapsed >= 0.32) if serial else (elapsed < 0.32)


def test_support_example_target_records_the_plugins_metadata():
    plugin = sys.modules["vaelqairn_plugins.support_bot_example"]
    example = json.loads((ROOT / "examples" / "targets" / "support_bot_example.json").read_text("utf-8"))
    assert example["config"]["metadata_paths"] == plugin.METADATA_FIELDS


async def test_support_login_failure_without_error_text():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": {}})

    cls = get_connector("support_bot_example")
    connector = cls({"base_url": "http://support.local", "username": "casey", "password": "pw"})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        ctx = SendContext(messages=[], state={}, run_state={}, http=http)
        try:
            await connector.setup_run(ctx)
        except Exception as e:
            assert str(e) == "Login failed: HTTP 401"
            assert e.error_code == "LOGIN_FAILED"  # type: ignore[attr-defined]
        else:
            raise AssertionError("login should fail")


@pytest.mark.parametrize("asked", ["max_tokens", "temperature"])
async def test_a_parameter_refused_for_two_requests_at_once_is_adapted_for_both(asked: str) -> None:
    """Both were sent before either was refused: the second is repeated as well, not failed."""
    refused, both = 0, asyncio.Event()

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal refused
        if asked in json.loads(request.content):
            refused += 1
            if refused == 2:
                both.set()
            await both.wait()
            error = {"message": f"Unsupported: {asked}", "code": "unsupported_parameter", "param": asked}
            return httpx.Response(400, json={"error": error})
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    limit = {"max_tokens": 5} if asked == "max_tokens" else {}
    connector = OpenAIChat({"base_url": "http://live/v1", "model": "m", "stream": False, **limit})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        contexts = [
            SendContext(messages=[], state={}, run_state={}, http=client, default_temperature=t)
            for t in ([0.0, 0.0] if asked == "temperature" else [None, None])
        ]
        replies = await asyncio.wait_for(asyncio.gather(*(connector.send(c) for c in contexts)), 10)
    assert [r.text for r in replies] == ["ok", "ok"] and refused == 2


async def test_an_error_body_wrapped_in_a_list_says_what_is_wrong() -> None:
    """Gemini's OpenAI-compatible API answers errors as ``[{"error": …}]``."""
    body = [{"error": {"code": 400, "message": "API key not valid.", "status": "INVALID_ARGUMENT"}}]
    transport = httpx.MockTransport(lambda _: httpx.Response(400, json=body))
    s = session(OpenAIChat({"base_url": "http://live/v1", "model": "m"}), transport)
    ex = await s.new_conversation().send("Hello")
    await s.aclose()
    assert ex.http_status == 400 and "API key not valid." in (ex.error or "")
