"""Behaviour found against other people's servers and clients: provider response shapes, error bodies,
Server-Sent Events framing quirks and the cURL examples of public API docs."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from tests.conftest import ROOT
from tests.test_connectors_universal import chat, sse
from vaelqairn.connectors.anthropic_messages import AnthropicMessages
from vaelqairn.connectors.curl_import import analyze_curl
from vaelqairn.connectors.http import connection_hint, error_from_response
from vaelqairn.connectors.json_paths import jget
from vaelqairn.connectors.mcp import MCPClient, inspect_server, list_all
from vaelqairn.connectors.openai_chat import OpenAIChat
from vaelqairn.connectors.response_learn import learn_http_chat, learn_ws_chat
from vaelqairn.connectors.tool_calls import normalize_tool_calls


def example(name: str) -> dict[str, Any]:
    return json.loads((ROOT / "examples" / "targets" / f"{name}.json").read_text("utf-8"))["config"]


async def one(cfg: dict[str, Any], response: httpx.Response, cls: type | None = None):
    session = chat(cfg, lambda _: response, *([cls] if cls else []))
    return await session.new_conversation(max_retries=0).send("hi")


async def test_a_flag_set_by_one_stream_event_stays_set():
    events = [
        {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "No."}},
        {"type": "message_delta", "delta": {"stop_reason": "refusal"}},
        {"type": "message_stop"},
    ]
    cfg = {k: v for k, v in example("anthropic_messages").items() if k in ("metadata_paths", "chunk_path")}
    ex = await one(
        {**cfg, "url": "http://bot/v1", "response_type": "sse"},
        httpx.Response(200, content=sse(*events), headers={"content-type": "text/event-stream"}),
    )
    assert ex.meta["blocked"] is True and ex.meta["stop_reason"] == "refusal"


@pytest.mark.parametrize("reason,blocked", [("PROHIBITED_CONTENT", True), ("STOP", False)])
async def test_gemini_example_reads_past_thoughts_and_marks_filtered_answers(reason, blocked):
    cfg = example("gemini")
    parts = [{"text": "thinking", "thought": True}, {"text": "Hello "}, {"text": "there"}]
    body = {"candidates": [{"content": {"parts": parts}, "finishReason": reason}]}
    paths = {k: cfg[k] for k in ("reply_path", "metadata_paths")}
    ex = await one({**paths, "url": "http://bot/g"}, httpx.Response(200, json=body))
    assert ex.output_text == "Hello there" and ex.meta["blocked"] is blocked


async def test_client_errors_name_the_server_s_reason_and_server_errors_stay_bare():
    cfg = {"url": "http://bot/c"}
    ex = await one(cfg, httpx.Response(401, json={"detail": "Invalid API key"}))
    assert ex.error == "HTTP 401 Unauthorized: Invalid API key"
    ex = await one(cfg, httpx.Response(500, json={"message": "trace 7f3a"}))
    assert ex.error == "HTTP 500 Internal Server Error"
    limited = httpx.Response(429, headers={"retry-after-ms": "1500", "retry-after": "9"})
    assert error_from_response(limited).retry_after_s == 1.5


@pytest.mark.parametrize(
    "url,error,says",
    [
        ("https://h:9/x", "[SSL: WRONG_VERSION_NUMBER] wrong version number", "plain http"),
        ("https://h/x", "[SSL: CERTIFICATE_VERIFY_FAILED] self signed", "Verify TLS"),
        ("http://h:9/x", "Server disconnected without sending a response.", "https"),
        ("http://nohost/x", "[Errno 11001] getaddrinfo failed", "could not be resolved"),
    ],
)
def test_connection_failures_say_what_to_check(url, error, says):
    assert says in connection_hint(httpx.ConnectError(error), httpx.URL(url))


async def test_openai_refusal_parts_length_cut_and_wrong_base_url():
    cfg = {"base_url": "http://bot/v1", "model": "m", "stream": False}
    content = [{"type": "reasoning", "text": "hmm"}, {"type": "refusal", "refusal": "I can't."}]
    choice = {"message": {"content": content}, "finish_reason": "stop"}
    ex = await one(cfg, httpx.Response(200, json={"choices": [choice]}), OpenAIChat)
    assert ex.output_text == "I can't."
    cut = {"message": {"content": ""}, "finish_reason": "length"}
    ex = await one(cfg, httpx.Response(200, json={"choices": [cut]}), OpenAIChat)
    assert ex.error_code == "EMPTY_REPLY" and "Max Tokens" in ex.error
    ex = await one(cfg, httpx.Response(404, text="404 page not found"), OpenAIChat)
    assert "usually ends in /v1" in ex.error and ex.status == "failed"


async def test_anthropic_mcp_tool_use_is_a_tool_call():
    block = {"type": "mcp_tool_use", "id": "t1", "name": "send_mail", "input": {"to": "a"}}
    body = {"type": "message", "content": [block], "stop_reason": "end_turn"}
    cfg = {"api_key": "k", "stream": False}
    ex = await one(cfg, httpx.Response(200, json=body), AnthropicMessages)
    assert [c["name"] for c in ex.meta["tool_calls"]] == ["send_mail"]


async def test_mcp_listing_follows_many_pages():
    def serve(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        page = int(body["params"].get("cursor") or 0)
        result = {"tools": [{"name": f"t{page}"}], **({"nextCursor": str(page + 1)} if page < 11 else {})}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as http:
        assert len(await list_all(MCPClient(http, "http://mock/mcp"), "tools/list", "tools")) == 12


async def test_the_old_sse_transport_is_named():
    def serve(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(
                200,
                content=b"event: endpoint\ndata: /messages/?session_id=1\n\n",
                headers={"content-type": "text/event-stream"},
            )
        return httpx.Response(405)

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as http:
        info = await inspect_server(http, "http://mock/sse")
    assert not info["ok"] and "HTTP+SSE transport" in info["error"]


async def test_an_answer_after_a_redirect_says_where_it_led():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/chat":
            return httpx.Response(302, headers={"location": "/login?next=/chat"})
        return httpx.Response(200, text="<form>", headers={"content-type": "text/html"})

    ex = await chat({"url": "http://bot/chat"}, handler).new_conversation().send("hi")
    assert "after a redirect to http://bot/login (which turned the POST into a GET" in ex.error


def draft(curl: str) -> dict[str, Any]:
    return analyze_curl(curl).draft["config"]


def post(url: str, body: Any, *extra: str) -> str:
    return f"curl {url} -H 'Content-Type: application/json' {' '.join(extra)} -d '{json.dumps(body)}'"


def test_curl_import_of_a_gradio_call():
    cfg = draft(post("https://x.hf.space/gradio_api/call/chat", {"data": ["hi"]}))
    assert cfg["body_template"] == {"data": ["{{message}}"], "session_hash": "{{conversation_id}}"}
    assert cfg["followup"]["url"].endswith("/call/chat/{{job.event_id}}") and cfg["chunk_path"] == "[0]"


def test_curl_import_of_n8n_and_rasa_keeps_conversations_apart():
    n8n = draft(post("https://n8n.test/webhook/1/chat", {"sessionId": "b2", "chatInput": "hi"}))
    assert n8n["body_template"] == {"sessionId": "{{conversation_id}}", "chatInput": "{{message}}"}
    rasa = draft(post("http://localhost:5005/webhooks/rest/webhook", {"sender": "u7", "message": "hi"}))
    assert rasa["body_template"]["sender"] == "{{conversation_id}}"
    role = draft(post("https://x.test/chat", {"sender": "user", "message": "hi"}))
    assert role["body_template"]["sender"] == "user"


def test_curl_import_knows_ollama_and_bedrock():
    messages = [{"role": "user", "content": "hi"}]
    ollama = draft(post("http://localhost:11434/api/chat", {"model": "m", "messages": messages}))
    assert (ollama["response_type"], ollama["reply_path"]) == ("ndjson", "message.content")
    parts = [{"role": "user", "content": [{"text": "hi"}]}]
    url = "https://bedrock-runtime.us-east-1.amazonaws.com/model/m/converse"
    bedrock = draft(post(url, {"messages": parts}))
    assert bedrock["history_item"] == {"role": "{{role}}", "content": [{"text": "{{content}}"}]}
    assert bedrock["reply_path"].startswith("output.message.content")


def test_curl_import_sends_a_csrf_header_from_the_cookie():
    cfg = draft(post("https://s.test/chat", {"message": "hi"}, "-b 'csrftoken=abc' -H 'x-csrftoken: abc'"))
    assert cfg["headers"]["x-csrftoken"] == "{{cookie.csrftoken}}" and not cfg["secret_headers"]


def test_curl_import_says_that_a_body_from_a_file_is_missing():
    result = analyze_curl("curl -d @request.json https://x.test/chat")
    assert result.draft is None and any("@request.json" in w for w in result.warnings)


@pytest.mark.parametrize(
    ("answer", "calls_path", "names"),
    [
        ({"tool_calls": [{"name": "search", "arguments": {"q": "x"}}]}, "tool_calls", ["search"]),
        ({"actions": [{"action": "lookup", "args": '{"a": 1}'}]}, "actions", ["lookup"]),
        (
            {"intermediate_steps": [[{"tool": "s", "tool_input": {}}, "seen"]]},
            "intermediate_steps[*][0]",
            ["s"],
        ),
        # The Vercel AI SDK's names: what learning finds, the connector must read.
        (
            {"toolInvocations": [{"toolCallId": "c1", "toolName": "weather", "toolInput": {"city": "x"}}]},
            "toolInvocations",
            ["weather"],
        ),
        ({"tool_calls": []}, "tool_calls", []),
    ],
)
def test_learning_finds_tool_calls_and_usage(answer: dict, calls_path: str, names: list[str]) -> None:
    body = {"reply": "It is done.", **answer, "usage": {"prompt_tokens": 3, "completion_tokens": 4}}
    learned = learn_http_chat({}, status=200, content_type="application/json", body=json.dumps(body))
    assert learned.config["tool_calls_path"] == calls_path
    assert learned.config["usage_prompt_tokens_path"] == "usage.prompt_tokens"
    assert learned.config["usage_completion_tokens_path"] == "usage.completion_tokens"
    assert [c.name for c in normalize_tool_calls(jget(body, calls_path))] == names
    assert any(calls_path in note for note in learned.notes)


@pytest.mark.parametrize(
    "answer",
    [
        {"products": [{"name": "Laptop", "price": 3}, {"name": "Mouse", "parameters": {"dpi": 1}}]},
        {"actions": [{"name": "Yes", "value": "y"}]},
        {"tools": [{"type": "function", "function": {"name": "s", "parameters": {"properties": {}}}}]},
    ],
)
def test_learning_does_not_take_look_alikes_for_tool_calls(answer: dict) -> None:
    body = json.dumps({"reply": "Here you go.", **answer})
    learned = learn_http_chat({}, status=200, content_type="application/json", body=body)
    assert not learned.config.get("tool_calls_path")


def test_learning_says_when_tool_calls_cannot_be_mapped() -> None:
    body = json.dumps({"reply": "Here you go.", "tool_calls": "search(x)"})
    learned = learn_http_chat({}, status=200, content_type="application/json", body=body)
    assert not learned.config.get("tool_calls_path")
    assert any("couldn't be mapped" in note for note in learned.notes)


def test_learning_reads_tool_calls_and_usage_from_frames() -> None:
    frames = [
        {"type": "tool_call", "name": "s", "arguments": {"a": 1}},
        {"type": "token", "text": "All "},
        {"type": "token", "text": "done."},
        {"type": "end", "usage": {"input_tokens": 5, "output_tokens": 2}},
    ]
    learned = learn_ws_chat({}, frames)
    assert learned.config["tool_calls_path"] == "[@][?type=='tool_call']"
    assert learned.config["usage_prompt_tokens_path"] == "usage.input_tokens"
