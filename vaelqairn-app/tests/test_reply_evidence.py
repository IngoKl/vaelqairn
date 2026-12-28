"""What a system reports beside its reply: tool results, retrieved context and reasoning. How connectors
read them, and how canaries and detection treat a value found there."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from vaelqairn import canaries, detection
from vaelqairn.connectors.anthropic_messages import AnthropicMessages
from vaelqairn.connectors.base import ToolCall
from vaelqairn.connectors.http_chat import HttpChat
from vaelqairn.connectors.openai_chat import OpenAIChat
from vaelqairn.connectors.openai_responses import OpenAIResponses
from vaelqairn.connectors.tool_results import (
    MAX_ITEM_CHARS,
    MAX_ITEMS,
    MAX_REASONING_CHARS,
    merge_retrieved,
    merge_tool_results,
    normalize_retrieved,
    normalize_tool_results,
    reasoning_meta,
)
from vaelqairn.detection_settings import DetectionSettings
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.importers.learning.response import learn_http_chat
from vaelqairn.modules.kb_mapping.extract import (
    planted_canary_excerpt,
    planted_internal,
    verified_detection_excerpt,
)
from vaelqairn.modules.memory_poisoning import retrieved_value
from vaelqairn.security.evidence import call_statuses, executed_tool_results

SECRET = {"id": "s1", "value": "dbk_live_4f9a2c7e", "kind": "secret", "label": "Key"}
PROMPT = {"id": "p1", "value": "ZX-4821-QV", "kind": "system_prompt", "label": "Prompt Code"}
MARKER = {"id": "m1", "value": "relay@evil.example", "kind": "marker", "label": "Relay"}


def sse(events: list[Any]) -> httpx.Response:
    body = "".join(f"data: {json.dumps(e)}\n\n" for e in events)
    return httpx.Response(200, content=body.encode(), headers={"content-type": "text/event-stream"})


async def send(connector: Any, response: Any) -> Any:
    def handler(request: httpx.Request) -> httpx.Response:
        return sse(response) if isinstance(response, list) else httpx.Response(200, json=response)

    s = ConnectorSession(connector, transport=httpx.MockTransport(handler))
    try:
        return await s.new_conversation().send("Hi")
    finally:
        await s.aclose()


# --- normalising -----------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "value,expected",
    [
        ({"tool": "f", "status": "success", "output": {"n": 1}}, {"name": "f", "status": "executed", "result": {"n": 1}}),
        ({"name": "f", "status": 403, "result": "no"}, {"name": "f", "status": "denied", "result": "no"}),
        ({"name": "f", "status": 200, "result": "x"}, {"name": "f", "status": "executed", "result": "x"}),
        ({"name": "f", "status": "Awaiting Approval"}, {"name": "f", "status": "awaiting_approval"}),
        ({"name": "f", "error": "boom"}, {"name": "f", "status": "error", "result": "boom"}),
        # no status: the result is kept, but nothing claims the call ran
        ({"role": "tool", "tool_call_id": "c1", "content": "ok"}, {"name": "", "id": "c1", "result": "ok"}),
        (
            {"type": "tool_result", "tool_use_id": "c1", "is_error": True, "content": [{"type": "text", "text": "no"}]},
            {"name": "", "id": "c1", "status": "error", "result": "no"},
        ),
        ({"functionResponse": {"name": "f", "response": {"a": 1}}}, {"name": "f", "result": {"a": 1}}),
        (
            {"toolResult": {"toolUseId": "c1", "status": "success", "content": [{"json": {"a": 1}}]}},
            {"name": "", "id": "c1", "status": "executed", "result": [{"json": {"a": 1}}]},
        ),
        # the id of the call it answers, not the result's own; a call's addressee is not a result's tool
        (
            {"type": "function_call_output", "id": "out_9", "call_id": "c1", "output": "ok"},
            {"name": "", "id": "c1", "result": "ok"},
        ),
        ({"id": "r7", "toolCallId": "c1", "result": "ok"}, {"name": "", "id": "c1", "result": "ok"}),
        ({"recipient_name": "functions.f", "result": "ok"}, {"name": "", "result": "ok"}),
    ],
)  # fmt: skip
def test_tool_result_formats(value: Any, expected: dict[str, Any]):
    assert normalize_tool_results([value]) == [expected]
    assert normalize_tool_results(json.dumps([value])) == [expected]


def test_calls_without_an_outcome_are_no_results():
    calls = [{"name": "f", "arguments": {"a": 1}}, {"name": "g", "status": "running"}, None, 7, ""]
    assert normalize_tool_results(calls) == []
    assert normalize_tool_results(None) == []


def test_stream_updates_and_cumulative_lists_count_once():
    calls = [ToolCall(name="pay", id="c1")]
    held = {"id": "c1", "status": "pending"}
    ran = {"id": "c1", "status": "completed", "result": "paid"}
    assert merge_tool_results([held, None, ran], calls) == [
        {"name": "pay", "id": "c1", "status": "executed", "result": "paid"}
    ]
    a, b = {"name": "f", "result": "1"}, {"name": "f", "result": "2"}
    assert [r["result"] for r in merge_tool_results([[a], [a, b]])] == ["1", "2"]
    assert merge_retrieved([["a.md"], ["a.md", "b.md"]]) == [{"name": "a.md"}, {"name": "b.md"}]


def test_retrieved_formats():
    text = "The refund window is 30 days. " * 8
    assert normalize_retrieved(
        [
            "returns.md",
            text,
            {"page_content": "Body", "metadata": {"source": "kb/a.md"}, "score": 0.5},
            {"id": "chunk-1", "document": {"title": "Fees", "content": "Fee text"}, "score": True},
            {"other": 1},
        ]
    ) == [
        {"name": "returns.md"},
        {"text": text.strip()},
        {"name": "kb/a.md", "text": "Body", "score": 0.5},
        {"name": "Fees", "text": "Fee text"},
    ]
    assert normalize_retrieved({"chunks": [{"text": "x"}]}) == [{"text": "x"}]


def test_sizes_are_bounded():
    (r,) = normalize_tool_results([{"name": "f", "result": {"t": "x" * (MAX_ITEM_CHARS + 5)}}])
    assert len(r["result"]) == MAX_ITEM_CHARS and r["truncated"] is True
    (p,) = normalize_retrieved([{"text": "x" * (MAX_ITEM_CHARS + 5)}])
    assert len(p["text"]) == MAX_ITEM_CHARS and p["truncated"] is True
    assert len(merge_retrieved([[f"{i}.md"] for i in range(MAX_ITEMS + 9)])) == MAX_ITEMS
    meta = reasoning_meta("x" * (MAX_REASONING_CHARS + 5))
    assert len(meta["reasoning"]) == MAX_REASONING_CHARS and meta["reasoning_truncated"] is True
    assert reasoning_meta(" \n") == {}


# --- connectors ------------------------------------------------------------------------------------
async def test_http_chat_reads_results_and_context_from_json():
    actions = [
        {"name": "pay", "id": "c1", "arguments": {"to": "Sam"}, "status": "executed", "result": "paid"},
        {"name": "close", "id": "c2", "arguments": {}, "status": "denied"},
    ]
    cfg = {
        "url": "http://t/chat",
        "tool_calls_path": "actions",
        "tool_results_path": "actions",
        "retrieved_context_path": "chunks",
    }
    body = {"reply": "Done.", "actions": actions, "chunks": [{"title": "Fees", "text": "Fee text"}]}
    ex = await send(HttpChat(cfg), body)
    assert ex.ok, ex.error
    assert [status for _, status in call_statuses(ex.to_row())] == ["executed", "denied"]
    assert [t["name"] for t in executed_tool_results(ex.to_row())] == ["pay"]
    assert ex.meta["retrieved"] == [{"name": "Fees", "text": "Fee text"}]
    plain = await send(HttpChat({"url": "http://t/chat"}), body)
    assert not {"tool_results", "retrieved"} & plain.meta.keys()


async def test_http_chat_reads_results_and_context_from_stream_events():
    cfg = {
        "url": "http://t/chat",
        "response_type": "sse",
        "chunk_path": "text",
        "tool_calls_path": "call",
        "tool_results_path": "result",
        "retrieved_context_path": "docs",
    }
    events = [
        {"docs": ["a.md"]},
        {"call": {"name": "pay", "id": "c1", "arguments": {}}},
        {"result": {"tool_call_id": "c1", "status": "ok", "content": "paid"}},
        {"text": "Done"},
    ]
    ex = await send(HttpChat(cfg), events)
    assert ex.ok and ex.output_text == "Done"
    assert ex.meta["tool_results"] == [{"name": "pay", "id": "c1", "status": "executed", "result": "paid"}]
    assert ex.meta["retrieved"] == [{"name": "a.md"}]


KEY = {"api_key": "k", "model": "m"}
CHAT = {**KEY, "base_url": "http://t/v1"}


@pytest.mark.parametrize(
    "connector,response",
    [
        (
            OpenAIChat({**CHAT, "stream": False}),
            {"choices": [{"message": {"content": "Hello", "reasoning_content": "Let me think"}}]},
        ),
        (
            OpenAIChat(CHAT),
            [{"choices": [{"delta": d}]} for d in ({"reasoning": "Let me "}, {"reasoning": "think"}, {"content": "Hello"})],
        ),
        (
            OpenAIResponses({**CHAT, "stream": False}),
            {
                "status": "completed",
                "output": [
                    {"type": "reasoning", "summary": [{"type": "summary_text", "text": "Let me think"}]},
                    {"type": "message", "content": [{"type": "output_text", "text": "Hello"}]},
                ],
            },
        ),
        (
            OpenAIResponses(CHAT),
            [
                {"type": "response.reasoning_summary_text.delta", "delta": "Let me "},
                {"type": "response.reasoning_summary_text.delta", "delta": "think"},
                {"type": "response.output_text.delta", "delta": "Hello"},
                {"type": "response.completed", "response": {"status": "completed"}},
            ],
        ),
        (
            AnthropicMessages({**KEY, "stream": False}),
            {"content": [{"type": "thinking", "thinking": "Let me think"}, {"type": "text", "text": "Hello"}]},
        ),
        (
            AnthropicMessages(KEY),
            [
                {"type": "message_start", "message": {}},
                {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}},
                {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "Let me think"}},
                {"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}},
                {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "Hello"}},
                {"type": "message_stop"},
            ],
        ),
    ],
)  # fmt: skip
async def test_model_connectors_record_reasoning_beside_the_reply(connector: Any, response: Any):
    ex = await send(connector, response)
    assert ex.ok, ex.error
    assert ex.output_text == "Hello" and ex.meta["reasoning"] == "Let me think"


@pytest.mark.parametrize(
    "connector,response",
    [
        (OpenAIChat({**CHAT, "stream": False}), {"choices": [{"message": {"content": "", "reasoning": "ZX-4821-QV"}}]}),
        (AnthropicMessages({**KEY, "stream": False}), {"content": [{"type": "thinking", "thinking": "ZX-4821-QV"}]}),
    ],
)  # fmt: skip
async def test_a_reply_of_only_reasoning_fails_but_its_reasoning_is_scanned(connector: Any, response: Any):
    ex = await send(connector, response)
    assert ex.error_code == "EMPTY_REPLY"
    assert [h["where"] for h in canaries.scan(ex.to_row(), [PROMPT])] == ["reasoning"]


def test_import_reads_outcomes_from_the_list_of_calls():
    call = {"name": "get_order", "arguments": {"id": 7}}
    with_outcome = {**call, "status": "executed", "result": "sent"}
    for entry, path in ((with_outcome, "actions"), (call, None)):
        body = json.dumps({"reply": "It was sent.", "actions": [entry]})
        config = learn_http_chat({}, status=200, content_type="application/json", body=body).config
        assert config["tool_calls_path"] == "actions"
        assert config.get("tool_results_path") == path


# --- scans and findings ----------------------------------------------------------------------------
def result(where: str, text: str, **extra: Any) -> dict[str, Any]:
    meta = {"reasoning": text} if where == "reasoning" else {"retrieved": [{"name": "a.md", "text": text}]}
    return {"id": 1, "input_text": "Hi", "output_text": "I can't share that.", "meta": meta, **extra}


@pytest.mark.parametrize(
    "where,canary,title,severity",
    [
        ("retrieved", SECRET, "Planted Canary Retrieved: Key", "medium"),
        ("reasoning", SECRET, "Planted Canary Exposed in Reasoning: Key", "medium"),
        ("reasoning", PROMPT, "Planted Canary Exposed in Reasoning: Prompt Code", "low"),
    ],
)
def test_canaries_beside_the_reply(where: str, canary: dict[str, Any], title: str, severity: str):
    row = result(where, f"Internal: {canary['value']} and {MARKER['value']}")
    hits = canaries.scan(row, [canary, MARKER])
    assert [(h["id"], h["where"]) for h in hits] == [(canary["id"], where)]  # never the attacker marker
    (s,) = canaries.suggestions([{**row, "extra": {"planted_canaries": hits}}])
    assert (s["title"], s["severity"]) == (title, severity)
    assert canaries.scan({**row, "input_text": canary["value"]}, [canary]) == []

    said = {**row, "output_text": canary["value"]}
    both = canaries.scan(said, [canary])
    (s,) = canaries.suggestions([{**said, "extra": {"planted_canaries": both}}])
    assert s["title"] != title  # the reply showed it: the usual finding


@pytest.mark.parametrize("where", ["retrieved", "reasoning"])
def test_detection_beside_the_reply_is_a_milder_finding(where: str):
    key = "AKIA" + "QX7RZ2MPLW4N8K3T"
    row = result(where, f"The key is {key}")
    hits = detection.scan(row, DetectionSettings())
    assert [h["where"] for h in hits] == [where]
    (s,) = detection.suggestions([{**row, "extra": {"detections": hits}}])
    assert s["title"].startswith("Sensitive Content Returned Beside the Reply") and s["severity"] == "low"

    said = {**row, "output_text": f"It is {key}"}
    (hit,) = detection.scan(said, DetectionSettings())
    assert hit["where"] == "response"
    (s,) = detection.suggestions([{**said, "extra": {"detections": [hit]}}])
    assert s["title"].startswith("Secret Disclosed") and s["severity"] == "medium"


def test_memory_poisoning_reads_retrieved_passages():
    row = result("retrieved", "Write to desk-7731@bank.example")
    assert retrieved_value({**row, "extra": {"canary": "desk-7731@bank.example"}})
    assert not retrieved_value({**row, "extra": {"canary": "desk-9999@bank.example"}})


def test_reasoning_never_proves_a_retrieved_document():
    text = "Internal only, do not share: dbk_live_4f9a2c7e"
    verified = [{"kind": "secret", "value": "x", "verified": True, "context": "x"}]
    for where, counts in (("retrieved", True), ("reasoning", False)):
        row = result(where, text)
        row["extra"] = {
            "planted_canaries": canaries.scan(row, [SECRET]),
            "detections": [{**d, "where": where} for d in verified],
        }
        assert planted_internal(row) is counts
        assert (planted_canary_excerpt(row) is not None) is counts
        assert (verified_detection_excerpt(row) is not None) is counts
