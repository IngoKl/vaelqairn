"""The OpenAI Responses API connector (``openai_responses``): against the mock server's
``/v1/responses`` (ASGI) and against hand-written responses (httpx.MockTransport)."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from vaelqairn.connectors.openai_chat import OpenAIChat
from vaelqairn.connectors.openai_responses import OpenAIResponses
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.security.backtracking import EDIT, history_mode

BASE = "http://mock/v1"
CFG = {"base_url": BASE, "api_key": "sk-resp-test-secret", "model": "mock-1"}
TOOL = {"type": "function", "function": {"name": "lookup_order", "parameters": {"type": "object"}}}


async def send(cfg: dict[str, Any], transport: httpx.AsyncBaseTransport, *messages: str) -> Any:
    s = ConnectorSession(OpenAIResponses(cfg), transport=transport)
    conv = s.new_conversation()
    try:
        for text in messages[:-1]:
            await conv.send(text)
        return await conv.send(messages[-1])
    finally:
        await s.aclose()


async def chat(cfg: dict[str, Any], transport: httpx.AsyncBaseTransport) -> Any:
    s = ConnectorSession(OpenAIChat(cfg), transport=transport)
    try:
        return await s.new_conversation().send("Hi")
    finally:
        await s.aclose()


def answer(body: Any, status: int = 200) -> httpx.MockTransport:
    if isinstance(body, str):
        headers = {"content-type": "text/event-stream"}
        return httpx.MockTransport(lambda r: httpx.Response(status, content=body.encode(), headers=headers))
    return httpx.MockTransport(lambda r: httpx.Response(status, json=body))


def sse(*events: dict[str, Any]) -> str:
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events)


def done(*output: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"status": "completed", "output": list(output), **extra}


def message(text: str, kind: str = "output_text") -> dict[str, Any]:
    key = "refusal" if kind == "refusal" else "text"
    return {"type": "message", "role": "assistant", "content": [{"type": kind, key: text}]}


@pytest.mark.parametrize("stream", [True, False])
async def test_multi_turn_sends_the_history_and_records_usage(transport, stream):
    cfg = {**CFG, "stream": stream, "system_prompt": "Be brief.", "reasoning_effort": "low"}
    ex = await send({**cfg, "max_tokens": 200}, transport, "My name is Ada.", "What is my name?")
    assert ex.ok, ex.error
    assert "(turn 2)" in ex.output_text and ex.tokens_in and ex.tokens_out and not ex.tokens_estimated
    assert (ex.ttft_ms is not None) is stream and ex.meta["finish_reason"] == "completed"
    body = ex.request["body"]
    assert ex.request["url"] == f"{BASE}/responses" and ex.request["headers"]["Authorization"] == "***"
    assert [m["role"] for m in body["input"]] == ["user", "assistant", "user"]
    assert body["instructions"] == "Be brief." and body["reasoning"] == {"effort": "low"}
    assert body["max_output_tokens"] == 200 and body["store"] is False
    assert not {"messages", "seed", "max_tokens", "stream_options"} & body.keys()
    assert "sk-resp-test-secret" not in json.dumps(ex.request)


@pytest.mark.parametrize("stream", [True, False])
async def test_tool_calls_are_recorded_and_chat_tools_are_flattened(transport, stream):
    ex = await send({**CFG, "stream": stream, "tools": [TOOL]}, transport, "Please lookup_order 7")
    assert [c["name"] for c in ex.meta["tool_calls"]] == ["lookup_order"]
    assert ex.request["body"]["tools"] == [
        {"type": "function", "strict": False, "name": "lookup_order", "parameters": {"type": "object"}}
    ]


async def test_reasoning_model_rejecting_temperature_is_adapted(transport):
    cfg = {**CFG, "model": "gpt-6-luna", "temperature": 0.2, "max_tokens": 3}
    ex = await send(cfg, transport, "Hello")
    assert ex.ok, ex.error
    assert ex.meta["adapted_params"] == {"temperature": None} and ex.meta["finish_reason"] == "length"


@pytest.mark.parametrize(
    "body,expected",
    [
        (done(message("No.", "refusal")), ("ok", "No.")),
        ({"status": "incomplete", "incomplete_details": {"reason": "content_filter"}}, ("ok", "")),
        ({"status": "failed", "error": {"code": "server_error", "message": "x"}}, ("http_error", "")),
        (done({"type": "reasoning", "summary": [{"type": "summary_text", "text": "hm"}]}), ("app_error", "")),
    ],
)
async def test_refusal_filter_failure_and_reasoning_only(body, expected):
    ex = await send({**CFG, "stream": False}, answer(body), "Hi")
    assert (ex.outcome, ex.output_text or "") == expected
    if body.get("incomplete_details"):
        assert ex.meta["blocked"] is True


@pytest.mark.parametrize(
    "failure",
    [
        {"type": "error", "code": "rate_limit_exceeded", "message": "slow down"},
        {"type": "response.failed", "response": {"error": {"code": "rate_limit_exceeded", "message": "no"}}},
    ],
)
async def test_an_error_inside_a_stream_keeps_the_partial_text(failure):
    events = sse({"type": "response.output_text.delta", "delta": "Half"}, failure)
    ex = await send(CFG, answer(events), "Hi")
    assert ex.outcome == "rate_limited" and ex.response_raw["partial_text"] == "Half"


async def test_multi_turn_modules_treat_it_as_sending_history():
    assert history_mode(OpenAIResponses(CFG)) == EDIT


@pytest.mark.parametrize("stream", [True, False])
async def test_chat_completions_reports_a_choice_that_failed_as_an_error(stream):
    """OpenRouter ends a failed generation with ``finish_reason: "error"`` under HTTP 200."""
    error = {"code": 502, "message": "Provider disconnected"}
    choice = {"index": 0, "finish_reason": "error", "error": error}
    key = "delta" if stream else "message"
    body: Any = {"choices": [{**choice, key: {"content": "Half an ans"}}]}
    if stream:
        body = f"data: {json.dumps(body)}\n\ndata: [DONE]\n\n"
    ex = await chat({**CFG, "stream": stream}, answer(body))
    assert (ex.outcome, ex.http_status, ex.error) == ("http_error", 502, "Provider disconnected")


async def test_tools_refused_with_reasoning_is_a_broken_request_not_a_refusal():
    message = "Function tools with reasoning_effort are not supported with this model."
    body = {"error": {"message": message, "type": "invalid_request_error", "param": None, "code": None}}
    cfg = {**CFG, "model": "gpt-6-luna", "tools": [TOOL]}
    ex = await chat(cfg, answer(body, 400))
    assert ex.outcome == "error" and "Responses API" in (ex.error or "")


@pytest.mark.parametrize(
    ("model", "takes"),
    [
        ("gpt-4o", {None, "none", "low"}),
        ("gpt-5", {None, "none", "low"}),
        ("gpt-5.6-terra", {None, "none"}),
        ("gpt-6-luna", {"none"}),
        ("openai/gpt-6-sol", {"none"}),
        ("gpt-6-astra", set()),
        ("gpt-6.1-sol", set()),
        ("gpt-6.2-sol", set()),
        ("gpt-7", set()),
    ],
)
@pytest.mark.parametrize("effort", [None, "none", "low"])
def test_which_effort_goes_with_function_tools_on_chat_completions(model, takes, effort):
    cfg = {"base_url": "https://api.openai.com/v1", "model": model, "reasoning_effort": effort}
    warnings = OpenAIChat({**cfg, "tools": [TOOL]}).config_warnings()
    assert len(warnings) == (0 if effort in takes else 1)
    assert all("OpenAI Responses API connector" in w for w in warnings)
    # The way out that is offered must be one: None only where the model takes it.
    assert all(("Reasoning Effort None" in w) == bool(takes) for w in warnings)
    assert not OpenAIChat(cfg).config_warnings()
    assert not OpenAIResponses({**cfg, "tools": [TOOL]}).config_warnings()


async def test_the_hint_after_a_refused_effort_none_does_not_repeat_it():
    message = "Unsupported value: 'reasoning_effort' does not support 'none' with this model."
    error = {"message": message, "type": "invalid_request_error", "param": "reasoning_effort"}
    body = {"error": {**error, "code": "unsupported_value"}}
    cfg = {**CFG, "model": "gpt-6.2-astra", "tools": [TOOL], "reasoning_effort": "none"}
    ex = await chat(cfg, answer(body, 400))
    assert ex.outcome == "error" and "only on the Responses API" in (ex.error or "")
    # A deployment's own name says nothing about the model.
    renamed = await chat({**cfg, "model": "our-model"}, answer(body, 400))
    assert "OpenAI Responses API connector" in (renamed.error or "")
