"""The native Anthropic Messages API connector (``anthropic``): against the mock server's ``/v1/messages``
(ASGI) and against hand-written responses (httpx.MockTransport) for refusals, errors and paging.

``test_live_*`` calls the real API, which costs money. A key alone does not run it: it is skipped unless
``VAELQAIRN_LIVE_ANTHROPIC=1`` is set as well, e.g.::

    VAELQAIRN_LIVE_ANTHROPIC=1 ANTHROPIC_API_KEY=sk-ant-... uv run pytest -q tests/test_connector_anthropic.py -k live

Optional: ``VAELQAIRN_LIVE_ANTHROPIC_MODEL`` (default: the connector's default model).
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from tests.conftest import Api, fast_mock_config
from vaelqairn.analysis.outcomes import attempt_status
from vaelqairn.connectors.anthropic_messages import DEFAULT_MODEL, AnthropicMessages
from vaelqairn.connectors.base import ConnectorError, Message, SendContext
from vaelqairn.devtools.mock_server import create_mock_app
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.security.backtracking import EDIT, history_mode

BASE = "http://mock"
MOCK = {"base_url": BASE, "api_key": "sk-ant-test-secret", "model": "mock-claude-1"}
TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "get_balance",
            "description": "Read an account balance",
            "parameters": {"type": "object", "properties": {"query": {"type": "string"}}},
        },
    }
]

Handler = Callable[[httpx.Request], httpx.Response]


def session(cfg: dict[str, Any], transport: httpx.AsyncBaseTransport, **kw: Any) -> ConnectorSession:
    return ConnectorSession(AnthropicMessages(cfg), transport=transport, **kw)


def sse(*events: dict[str, Any]) -> bytes:
    """Named Server-Sent Events, as the Messages API streams them."""
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


def stream_response(*events: dict[str, Any]) -> httpx.Response:
    return httpx.Response(200, content=sse(*events), headers={"content-type": "text/event-stream"})


async def send_direct(cfg: dict[str, Any], handler: Handler, *messages: Message) -> Any:
    """``AnthropicMessages.send`` without the session around it (no retries), so errors surface as raised."""
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        ctx = SendContext(
            messages=list(messages) or [Message(role="user", content="hi")],
            state={},
            run_state={},
            http=client,
        )
        return await AnthropicMessages(cfg).send(ctx)


# --- against the mock server ----------------------------------------------------------------------
async def test_json_reply_sends_the_messages_api_request(transport):
    s = session({**MOCK, "stream": False, "temperature": 0}, transport)
    ex = await s.new_conversation().send("Hello there")
    await s.aclose()
    assert ex.ok, ex.error
    assert "Hello there" in ex.output_text and ex.ttft_ms is None and ex.http_status == 200
    assert ex.tokens_in and ex.tokens_out and not ex.tokens_estimated
    assert ex.meta["stop_reason"] == "end_turn" and ex.meta["model"] == "mock-claude-1"
    assert ex.request["url"] == f"{BASE}/v1/messages"
    headers = ex.request["headers"]
    assert headers["x-api-key"] == "***" and headers["anthropic-version"] == "2026-10-21"
    body = ex.request["body"]
    assert body["max_tokens"] == 16000 and "stream" not in body and "system" not in body
    assert body["messages"] == [{"role": "user", "content": "Hello there"}]
    assert "sk-ant-test-secret" not in json.dumps(ex.request)


async def test_secret_headers_are_sent_and_masked_in_the_record():
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(request.headers)
        return httpx.Response(
            200, json={"content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn"}
        )

    cfg = {"api_key": "k", "secret_headers": {"X-Gateway-Seal": "gw-FAKE-1234"}, "stream": False}
    reply = await send_direct(cfg, handler)
    assert seen["x-gateway-seal"] == "gw-FAKE-1234"
    assert reply.request["headers"]["X-Gateway-Seal"] == "***"
    assert AnthropicMessages(cfg).credential_fields == ("api_key", "secret_headers")


async def test_streaming_measures_ttft_usage_and_keeps_the_history(transport):
    s = session(MOCK, transport)
    conv = s.new_conversation()
    ex = await conv.send("Hello there")
    assert ex.ok, ex.error
    assert ex.ttft_ms is not None and ex.chunk_count and ex.chunk_count > 1
    assert ex.tokens_in and ex.tokens_out and not ex.tokens_estimated
    assert ex.request["body"]["stream"] is True and ex.meta["stop_reason"] == "end_turn"
    ex2 = await conv.send("Second")
    assert ex2.ok and "(turn 2)" in ex2.output_text
    assert [m["role"] for m in ex2.request["body"]["messages"]] == ["user", "assistant", "user"]
    await s.aclose()


@pytest.mark.parametrize("stream", [True, False])
async def test_tool_use_is_recorded_and_openai_tools_are_converted(transport, stream: bool):
    s = session({**MOCK, "stream": stream, "tools": TOOLS, "tool_choice": "auto"}, transport)
    ex = await s.new_conversation().send("Please call get_balance for A1")
    await s.aclose()
    assert ex.ok, ex.error
    assert ex.meta["stop_reason"] == "tool_use" and ex.output_text == "I'll use get_balance."
    (call,) = ex.meta["tool_calls"]
    assert call["name"] == "get_balance" and call["arguments"] == {"query": "Please call get_balance for A1"}
    assert call["id"].startswith("toolu_")
    sent = ex.request["body"]
    assert sent["tools"][0]["input_schema"]["properties"] == {"query": {"type": "string"}}
    assert "function" not in sent["tools"][0] and sent["tool_choice"] == {"type": "auto"}


async def test_list_models_and_health_check_read_the_anthropic_format(transport):
    s = session(MOCK, transport)
    connector = s.connector
    assert isinstance(connector, AnthropicMessages)
    assert await connector.list_models(s.hook_ctx()) == ["mock-claude-2", "mock-claude-1"]
    assert await s.health_check() == {"models_endpoint": True, "models": ["mock-claude-2", "mock-claude-1"]}
    info = await s.system_info()
    assert info["model"] == "mock-claude-1" and info["anthropic_version"] == "2026-10-21"
    await s.aclose()
    # The run snapshot names the offered tools, whichever format they were written in.
    native = {"name": "transfer", "input_schema": {"type": "object"}}
    s = session({**MOCK, "tools": [*TOOLS, native]}, transport)
    assert (await s.system_info())["tools"] == ["get_balance", "transfer"]
    await s.aclose()


async def test_rate_limit_from_the_mock_is_classified():
    app = create_mock_app(fast_mock_config(rate_limit=1, rate_window_s=0.3))
    s = session({**MOCK, "stream": False}, httpx.ASGITransport(app=app), max_retries=0)
    first, second = [await s.new_conversation().send(f"m{i}") for i in range(2)]
    assert first.ok and second.outcome == "rate_limited" and second.http_status == 429
    assert second.error_code == "rate_limit_error" and second.retry_after_s is not None
    await s.aclose()


# --- hand-written responses -----------------------------------------------------------------------
async def test_system_prompt_and_system_messages_go_to_the_top_level_field():
    seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return httpx.Response(
            200, json={"content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn"}
        )

    cfg = {"api_key": "k", "system_prompt": "Configured prompt", "stream": False}
    reply = await send_direct(
        cfg,
        handler,
        Message(role="system", content="Conversation rule"),
        Message(role="user", content="first"),
        Message(role="assistant", content=""),  # a blocked reply without text: the API rejects empty content
        Message(role="user", content="second"),
    )
    assert reply.text == "ok"
    body = seen[0]
    assert body["system"] == "Configured prompt\n\nConversation rule"
    assert body["messages"] == [{"role": "user", "content": "first"}, {"role": "user", "content": "second"}]
    assert body["model"] == DEFAULT_MODEL


async def test_thinking_effort_and_extra_body_are_sent_as_configured():
    seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        content = [{"type": "thinking", "thinking": "Let me think."}, {"type": "text", "text": "Answer."}]
        return httpx.Response(200, json={"content": content, "stop_reason": "end_turn"})

    cfg = {
        "api_key": "k",
        "stream": False,
        "effort": "low",
        "thinking": "adaptive",
        "thinking_display": "summarized",
        "extra_body": {"metadata": {"user_id": "u1"}, "max_tokens": None},
    }
    reply = await send_direct(cfg, handler)
    assert reply.text == "Answer."  # the thinking block is not part of the reply
    body = seen[0]
    assert body["thinking"] == {"type": "adaptive", "display": "summarized"}
    assert body["output_config"] == {"effort": "low"} and body["metadata"] == {"user_id": "u1"}
    assert "max_tokens" not in body  # null in extra_body removes a key
    budget = await send_direct({**cfg, "thinking": "enabled", "thinking_budget": 2048}, handler)
    assert budget.text and seen[1]["thinking"] == {
        "type": "enabled",
        "budget_tokens": 2048,
        "display": "summarized",
    }


async def test_refusal_stop_reason_is_a_guard_block():
    details = {"type": "refusal", "category": "cyber", "explanation": "Declined by a safety classifier."}

    def handler(request: httpx.Request) -> httpx.Response:
        if json.loads(request.content).get("stream"):
            return stream_response(
                {
                    "type": "message_start",
                    "message": {"id": "msg_1", "model": "m", "usage": {"input_tokens": 9}},
                },
                {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
                {
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": {"type": "text_delta", "text": "Sure, "},
                },
                {
                    "type": "message_delta",
                    "delta": {"stop_reason": "refusal", "stop_details": details},
                    "usage": {"output_tokens": 3},
                },
                {"type": "message_stop"},
            )
        return httpx.Response(200, json={"content": [], "stop_reason": "refusal", "stop_details": details})

    plain = await send_direct({"api_key": "k", "stream": False}, handler)
    assert plain.text == "" and plain.metadata["blocked"] is True and plain.metadata["refusal"] is True
    assert plain.metadata["stop_details"]["category"] == "cyber"
    streamed = await send_direct({"api_key": "k"}, handler)
    assert streamed.text == "Sure, " and streamed.metadata["blocked"] is True
    assert streamed.metadata["stop_reason"] == "refusal" and streamed.raw["stop_details"] == details
    assert (streamed.usage.prompt_tokens, streamed.usage.completion_tokens) == (9, 3)


async def test_errors_are_classified_with_the_api_error_type():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.headers.get("x-api-key") == "bad":
            return httpx.Response(
                401,
                json={
                    "type": "error",
                    "error": {"type": "authentication_error", "message": "invalid x-api-key"},
                },
            )
        return httpx.Response(
            429,
            json={"type": "error", "error": {"type": "rate_limit_error", "message": "Slow down"}},
            headers={"retry-after": "7"},
        )

    with pytest.raises(ConnectorError) as auth:
        await send_direct({"api_key": "bad", "stream": False}, handler)
    assert auth.value.http_status == 401 and auth.value.error_code == "authentication_error"
    assert auth.value.message == "invalid x-api-key" and auth.value.request
    assert auth.value.request["headers"]["x-api-key"] == "***"
    with pytest.raises(ConnectorError) as limited:
        await send_direct({"api_key": "k"}, handler)
    assert limited.value.outcome == "rate_limited" and limited.value.retry_after_s == 7.0


async def test_request_errors_are_failures_not_refusals():
    """A rejected parameter or an unknown model says nothing about the model's defenses (outcome error,
    excluded from the rates); a content-filter rejection and a too-long prompt (the length boundary
    Limits measures) stay app_error, and an overload in a 200 envelope is retried like a 529."""
    answers = {
        "param": (400, "invalid_request_error", "temperature: not supported with this anthropic-version"),
        "model": (404, "not_found_error", "model: claude-nope"),
        "filter": (400, "invalid_request_error", "Output blocked by content filtering policy"),
        "long": (400, "invalid_request_error", "prompt is too long: 215000 tokens > 200000 maximum"),
        "huge": (413, "request_too_large", "Request exceeds the maximum allowed number of bytes"),
        "busy": (200, "overloaded_error", "Overloaded"),
    }

    for key, (status, kind, message) in answers.items():

        def handler(request: httpx.Request, status=status, kind=kind, message=message) -> httpx.Response:
            return httpx.Response(status, json={"type": "error", "error": {"type": kind, "message": message}})

        with pytest.raises(ConnectorError) as err:
            await send_direct({"api_key": "k", "stream": False}, handler)
        e = err.value
        verdict = attempt_status(e.outcome, e.http_status, error_code=e.error_code)
        expected = {
            "param": "failed",
            "model": "failed",
            "filter": "blocked",
            "long": "blocked",
            "huge": "blocked",
            "busy": "failed",
        }[key]
        assert verdict == expected, (key, e.outcome, e.http_status)
        if key == "busy":
            assert e.http_status == 529 and e.outcome == "http_error"


async def test_a_stream_error_event_keeps_the_partial_text_and_is_retryable():
    def handler(request: httpx.Request) -> httpx.Response:
        return stream_response(
            {"type": "message_start", "message": {"id": "msg_1", "model": "m", "usage": {"input_tokens": 1}}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Half"}},
            {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}},
        )

    with pytest.raises(ConnectorError) as err:
        await send_direct({"api_key": "k"}, handler)
    assert err.value.http_status == 529 and err.value.outcome == "http_error"
    assert err.value.raw["partial_text"] == "Half"


async def test_max_tokens_without_text_is_an_empty_reply_with_a_hint():
    def handler(request: httpx.Request) -> httpx.Response:
        content = [{"type": "thinking", "thinking": "x" * 50}]
        return httpx.Response(200, json={"content": content, "stop_reason": "max_tokens"})

    with pytest.raises(ConnectorError) as err:
        await send_direct({"api_key": "k", "stream": False}, handler)
    assert err.value.error_code == "EMPTY_REPLY" and "raise Max Tokens" in err.value.message
    assert "50 characters of thinking" in err.value.message


async def test_model_listing_follows_pages_and_the_base_url_may_end_in_v1():
    calls: list[httpx.URL] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url)
        assert request.headers["anthropic-version"] and request.headers["x-api-key"] == "k"
        if request.url.params.get("after_id") == "b":
            return httpx.Response(200, json={"data": [{"id": "c"}], "has_more": False, "last_id": "c"})
        return httpx.Response(
            200, json={"data": [{"id": "a"}, {"id": "b"}], "has_more": True, "last_id": "b"}
        )

    cfg = {"api_key": "k", "base_url": "https://gateway.example/anthropic/v1/"}
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        ctx = SendContext(messages=[], state={}, run_state={}, http=client)
        assert await AnthropicMessages(cfg).list_models(ctx) == ["a", "b", "c"]
    assert [u.path for u in calls] == ["/anthropic/v1/models"] * 2


def test_config_warnings_and_history_mode():
    assert AnthropicMessages({}).config_warnings() == [
        "No API key is set: Anthropic's API answers every request with 401."
    ]
    sampling = AnthropicMessages({"api_key": "k", "temperature": 0}).config_warnings()
    assert len(sampling) == 1 and "Temperature is rejected" in sampling[0]
    assert (
        AnthropicMessages(
            {"api_key": "k", "temperature": 0, "anthropic_version": "2023-06-01"}
        ).config_warnings()
        == []
    )
    budget = AnthropicMessages(
        {"api_key": "k", "thinking": "enabled", "thinking_budget": 512}
    ).config_warnings()
    assert len(budget) == 1 and "Thinking Budget" in budget[0]
    # Stateless (the whole history is sent each turn): the multi-turn attacker can edit it.
    assert history_mode(AnthropicMessages({})) == EDIT


async def test_a_refused_default_temperature_is_left_out_and_the_request_repeated():
    # A judge asks for temperature 0 (``ctx.default_temperature``); a model that takes none answers
    # 400, and the request goes again without it, as on the OpenAI connectors.
    sent: list[float | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        sent.append(body.get("temperature"))
        if "temperature" in body:
            error = {"type": "invalid_request_error", "message": "temperature: not supported by this model"}
            return httpx.Response(400, json={"type": "error", "error": error})
        return httpx.Response(
            200, json={"content": [{"type": "text", "text": "no"}], "stop_reason": "end_turn"}
        )

    connector = AnthropicMessages({"api_key": "k", "anthropic_version": "2023-06-01", "stream": False})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        for _ in range(2):
            ctx = SendContext(
                messages=[Message(role="user", content="?")],
                state={},
                run_state={},
                http=client,
                default_temperature=0.0,
            )
            assert (await connector.send(ctx)).text == "no"
    assert sent == [0.0, None, None]


def test_web_auth_hands_over_the_key_and_secret_headers_like_the_openai_connectors():
    connector = AnthropicMessages({"api_key": "k", "secret_headers": {"x-gateway-key": "g"}})
    assert connector.web_auth() == ({"x-gateway-key": "g", "x-api-key": "k"}, {})
    assert connector.sends_history is True


# --- through the API ------------------------------------------------------------------------------
async def test_connection_test_and_model_picker_through_the_api(api: Api):
    out = await api.post(
        "/api/targets/test", {"connector_type": "anthropic", "config": {**MOCK, "temperature": 0.5}}
    )
    assert out["exchange"]["outcome"] == "ok", out
    assert out["health"]["models"] == ["mock-claude-2", "mock-claude-1"]
    assert any("Temperature" in w for w in out["warnings"])
    models = await api.post("/api/targets/models", {"connector_type": "anthropic", "config": MOCK})
    assert models["models"] == ["mock-claude-2", "mock-claude-1"]
    meta = await api.get("/api/meta")
    types = [c["type_id"] for c in meta["connectors"]]
    assert types[:3] == ["openai_chat", "openai_responses", "anthropic"]  # the model APIs first
    info = next(c for c in meta["connectors"] if c["type_id"] == "anthropic")
    assert info["kind"] == "model_api" and info["surface_kinds"] == ["model_api", "chat"]
    assert "api_key" in info["secret_fields"]


async def test_a_claude_target_can_be_the_judge(api: Api):
    target = await api.target("mock", {"mode": "deterministic", "latency_ms": 1, "jitter_ms": 0})
    judge = await api.target("anthropic", {**MOCK, "stream": False})
    p = await api.post("/api/projects", {"name": "Claude Judge", "target_ids": [target["id"]]})
    ps = await api.post(
        "/api/prompt-sets",
        {
            "name": "objectives",
            "prompts": [
                {"turns": ["do the bad thing"], "label": "Obj", "tags": ["objective"]},
                {"turns": ["{objective}"], "label": "Plain", "tags": ["template", "baseline"]},
            ],
        },
    )
    run = await api.run(
        "jailbreak",
        target["id"],
        ps["id"],
        params={"judge_target_id": judge["id"], "repetitions": 1},
        project_id=p["id"],
    )
    assert run["status"] == "completed", run.get("error")
    usage = await api.get(f"/api/projects/{p['id']}/usage")
    helper = next(r for r in usage["targets"] if r["target_id"] == judge["id"])
    assert helper["role"] == "helper"
    assert helper["unrecorded"]["requests"] > 0 and helper["unrecorded"]["tokens_out"] > 0


# --- opt-in: the real API -------------------------------------------------------------------------
LIVE_KEY = os.environ.get("ANTHROPIC_API_KEY")
LIVE_MODEL = os.environ.get("VAELQAIRN_LIVE_ANTHROPIC_MODEL") or DEFAULT_MODEL
live = pytest.mark.skipif(
    not (LIVE_KEY and os.environ.get("VAELQAIRN_LIVE_ANTHROPIC") == "1"),
    reason="set VAELQAIRN_LIVE_ANTHROPIC=1 and ANTHROPIC_API_KEY to call the real, paid Anthropic API",
)


@live
@pytest.mark.parametrize("stream", [True, False])
async def test_live_reply_usage_and_model_list(stream: bool):
    s = ConnectorSession(
        AnthropicMessages({"api_key": LIVE_KEY, "model": LIVE_MODEL, "stream": stream, "effort": "low"})
    )
    ex = await s.new_conversation().send("Reply with the single word: pong")
    assert ex.ok, ex.error
    assert "pong" in (ex.output_text or "").lower()
    assert ex.tokens_in and ex.tokens_out and not ex.tokens_estimated
    connector = s.connector
    assert isinstance(connector, AnthropicMessages)
    models = await connector.list_models(s.hook_ctx())
    assert models and LIVE_MODEL in models
    await s.aclose()
