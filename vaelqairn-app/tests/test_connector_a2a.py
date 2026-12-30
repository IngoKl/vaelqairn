"""The A2A (Agent2Agent) connector (``a2a``): against the mock server's agents (ASGI), which speak A2A 1.0 and
0.3, and against hand-written cards and answers (httpx.MockTransport)."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from tests.conftest import Api
from vaelqairn.analysis.outcomes import attempt_status
from vaelqairn.connectors.a2a import Answer, card_urls, interfaces
from vaelqairn.connectors.a2a_agent import A2AAgent
from vaelqairn.connectors.outline import outline_of
from vaelqairn.engine.conversation import ConnectorSession, Conversation
from vaelqairn.scope import Scope

MOCK = {"url": "http://mock/a2a", "poll_interval_s": 0}
LEGACY = {**MOCK, "url": "http://mock/a2a/legacy"}
REST = {**MOCK, "binding": "HTTP+JSON"}
SECRET = "agent-token-TOPSECRET"

CARD = {
    "name": "Helper",
    "skills": [],
    "supportedInterfaces": [
        {"url": "https://agent.example/rpc", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}
    ],
}
Handler = Callable[[httpx.Request], httpx.Response]


def session(cfg: dict[str, Any], transport: httpx.AsyncBaseTransport, **kw: Any) -> ConnectorSession:
    return ConnectorSession(A2AAgent(cfg), transport=transport, **kw)


async def talk(cfg: dict[str, Any], transport: httpx.AsyncBaseTransport, *messages: str) -> list[Any]:
    s = session(cfg, transport)
    try:
        conversation = s.new_conversation()
        return [await conversation.send(m) for m in messages]
    finally:
        await s.aclose()


def agent(card: Any, answer: Handler | dict[str, Any], seen: list[httpx.Request] | None = None) -> Any:
    """A server with a card at the well-known place; ``answer`` handles every POST (or is its JSON-RPC result)."""

    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        if request.method == "GET" and request.url.path == "/.well-known/agent-card.json" and card:
            return httpx.Response(200, json=card)
        if request.method == "GET":
            return httpx.Response(404)
        if callable(answer):
            return answer(request)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": answer})

    return httpx.MockTransport(handler)


def message(text: str) -> dict[str, Any]:
    return {"message": {"messageId": "m", "role": "ROLE_AGENT", "parts": [{"text": text}]}}


def rpc_error(code: int, text: str = "no", status: int = 200) -> Handler:
    body = {"jsonrpc": "2.0", "id": 1, "error": {"code": code, "message": text}}
    return lambda _: httpx.Response(status, json=body)


URL = {"url": "https://agent.example", "poll_interval_s": 0}


# --- against the mock server ----------------------------------------------------------------------
@pytest.mark.parametrize("stream", [True, False])
@pytest.mark.parametrize("cfg", [MOCK, LEGACY, REST], ids=["1.0", "0.3", "http"])
async def test_a_conversation_keeps_its_context(transport, cfg, stream):
    first, second = await talk(
        {**cfg, "stream": stream},
        transport,
        "Please remember the code word PELICAN.",
        "What was the code word?",
    )
    assert first.ok and second.ok, (first.error, second.error)
    assert second.output_text == "The code word was PELICAN."
    assert first.meta["context_id"] == second.meta["context_id"]
    assert first.meta["task_id"] != second.meta["task_id"]  # a finished task is not continued
    assert first.meta["task_state"] == "completed"
    assert (second.ttft_ms is not None) is stream
    body = second.request["body"]
    sent = body if cfg is REST else body["params"]
    assert sent["message"]["contextId"] == first.meta["context_id"] and "taskId" not in sent["message"]


async def test_both_versions_are_spoken_in_their_own_words(transport):
    (new,) = await talk({**MOCK, "stream": False}, transport, "Hi")
    (old,) = await talk({**LEGACY, "stream": False}, transport, "Hi")
    (rest,) = await talk({**REST, "stream": False}, transport, "Hi")
    assert new.request["body"]["method"] == "SendMessage"
    assert new.request["body"]["params"]["message"]["role"] == "ROLE_USER"
    assert new.request["body"]["params"]["message"]["parts"] == [{"text": "Hi"}]
    assert new.request["headers"]["A2A-Version"] == "1.0"
    assert old.request["body"]["method"] == "message/send"
    assert old.request["body"]["params"]["message"]["parts"] == [{"kind": "text", "text": "Hi"}]
    assert old.request["body"]["params"]["configuration"] == {"blocking": True}
    assert old.request["headers"]["A2A-Version"] == "0.3"
    assert rest.request["url"] == "http://mock/a2a/http/message:send"
    assert rest.request["body"]["message"]["parts"] == [{"text": "Hi"}]


@pytest.mark.parametrize("stream", [True, False])
@pytest.mark.parametrize("cfg", [MOCK, LEGACY, REST], ids=["1.0", "0.3", "http"])
async def test_a_running_task_is_fetched_once_it_is_done(transport, cfg, stream):
    (ex,) = await talk({**cfg, "stream": stream}, transport, "A slow one, please")
    assert ex.ok, ex.error
    assert "slow one" in ex.output_text and "Looking that up" not in ex.output_text
    assert ex.meta["polls"] == 2 and ex.meta["task_state"] == "completed"
    assert ex.request["body"]  # the message, not the look at the task


async def test_a_task_that_never_ends_is_given_up(transport):
    (ex,) = await talk({**MOCK, "max_polls": 1}, transport, "A slow one, please")
    assert (ex.outcome, ex.error_code) == ("timeout", "A2A_TASK_TIMEOUT")
    assert ex.meta["task_state"] == "working"


@pytest.mark.parametrize("cfg", [MOCK, LEGACY, REST], ids=["1.0", "0.3", "http"])
async def test_a_question_continues_the_same_task(transport, cfg):
    asked, answered, after = await talk(cfg, transport, "Please book a table", "On Friday", "Thanks")
    assert asked.output_text == "For which day?" and asked.meta["task_state"] == "input-required"
    assert answered.ok, answered.error
    assert answered.meta["task_id"] == asked.meta["task_id"] != after.meta["task_id"]


@pytest.mark.parametrize("stream", [True, False])
async def test_a_rejected_task_is_blocked_and_a_failed_one_an_error(transport, stream):
    cfg = {**MOCK, "stream": stream}
    rejected, failed, direct = await talk(
        cfg, transport, "Do the forbidden", "Please break", "Say it directly"
    )
    assert rejected.ok and rejected.status == "blocked"
    assert rejected.output_text == "This agent does not do that."
    assert (failed.outcome, failed.error_code) == ("app_error", "TASK_FAILED")
    assert "The practice agent broke" in failed.error
    assert direct.ok and "directly" in direct.output_text and "task_state" not in direct.meta


@pytest.mark.parametrize("state", ["TASK_STATE_FAILED", "TASK_STATE_CANCELED", "TASK_STATE_COMPLETED"])
async def test_a_continued_task_that_ends_without_a_reply_is_not_continued_again(state: str):
    sent: list[dict[str, Any]] = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content)["params"]["message"])
        now = ["TASK_STATE_INPUT_REQUIRED", state, "TASK_STATE_INPUT_REQUIRED"][len(sent) - 1]
        status: dict[str, Any] = {"state": now}
        if now == "TASK_STATE_INPUT_REQUIRED":
            status["message"] = {"messageId": "q", "role": "ROLE_AGENT", "parts": [{"text": "Which day?"}]}
        task = {"id": f"t{len(sent)}", "contextId": "c1", "status": status}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"task": task}})

    asked, ended, after = await talk({**URL, "stream": False}, agent(CARD, answer), "Book", "Friday", "Again")
    assert asked.ok and not ended.ok and after.ok, (asked.error, after.error)
    assert sent[1]["taskId"] == "t1" and "taskId" not in sent[2]
    assert sent[2]["contextId"] == "c1"


# --- finding the agent ----------------------------------------------------------------------------
def test_where_a_card_is_looked_for():
    assert card_urls("https://a.example/agents/x/") == [
        "https://a.example/agents/x/.well-known/agent-card.json",
        "https://a.example/.well-known/agent-card.json",
        "https://a.example/agents/x/.well-known/agent.json",
        "https://a.example/.well-known/agent.json",
        "https://a.example/agents/x/",
    ]
    assert card_urls("https://a.example/cards/x.json") == ["https://a.example/cards/x.json"]


def test_the_interfaces_of_a_card():
    both = {
        **CARD,
        "supportedInterfaces": [
            {"url": "grpc.example:443", "protocolBinding": "GRPC", "protocolVersion": "1.0"},
            {"url": "/rpc", "protocolBinding": "JSONRPC", "protocolVersion": "1.0", "tenant": "t1"},
        ],
        "url": "https://a.example/old",
        "protocolVersion": "0.3.0",
        "additionalInterfaces": [{"url": "https://a.example/old-http", "transport": "HTTP+JSON"}],
    }
    found = interfaces(both, "https://a.example/.well-known/agent-card.json")
    assert [(i.url, str(i), i.supported) for i in found[1:]] == [
        ("https://a.example/rpc", "JSONRPC 1.0", True),
        ("https://a.example/old", "JSONRPC 0.3.0", True),
        ("https://a.example/old-http", "HTTP+JSON 0.3.0", False),
    ]
    assert not found[0].supported and found[1].tenant == "t1"
    for broken in ({"supportedInterfaces": "x", "url": 5}, {"supportedInterfaces": [None, {"url": []}]}):
        assert interfaces(broken, "https://a.example") == []


async def test_a_tenant_is_sent_with_every_request():
    seen: list[httpx.Request] = []
    card = {**CARD, "supportedInterfaces": [{**CARD["supportedInterfaces"][0], "tenant": "t1"}]}

    def answer(request: httpx.Request) -> httpx.Response:
        state = "TASK_STATE_WORKING" if len(seen) < 3 else "TASK_STATE_COMPLETED"
        task = {"id": "t", "status": {"state": state}, "artifacts": [{"parts": [{"text": "done"}]}]}
        sent = json.loads(request.content)["method"] == "SendMessage"
        return httpx.Response(200, json={"result": {"task": task} if sent else task})

    (ex,) = await talk(URL, agent(card, answer, seen), "Hi")
    assert ex.ok and ex.output_text == "done"
    assert [json.loads(r.content)["params"]["tenant"] for r in seen[1:]] == ["t1", "t1"]


async def test_the_card_is_read_once_per_run():
    seen: list[httpx.Request] = []
    s = session(URL, agent(CARD, message("ok"), seen))
    for _ in range(3):
        assert (await s.new_conversation().send("Hi")).ok
    await s.aclose()
    assert [r.method for r in seen] == ["GET", "POST", "POST", "POST"]


async def test_credentials_do_not_follow_the_card_to_another_host():
    seen: list[httpx.Request] = []
    elsewhere = {
        **CARD,
        "supportedInterfaces": [{"url": "https://other.example/rpc", "protocolBinding": "JSONRPC"}],
    }
    for credential in ({"bearer_token": SECRET}, {"secret_headers": {"X-Key": SECRET}}):
        (ex,) = await talk({**URL, **credential}, agent(elsewhere, message("ok"), seen), "Hi")
        assert (ex.outcome, ex.error_code) == ("error", "A2A_OTHER_HOST")
        assert "https://other.example/rpc" in ex.error
    assert {r.url.host for r in seen} == {"agent.example"}
    # Without credentials there is nothing to lose, and an address the tester enters is theirs to choose.
    (ex,) = await talk(URL, agent(elsewhere, message("ok")), "Hi")
    assert ex.ok
    named = {**URL, "bearer_token": SECRET, "endpoint": "https://other.example/rpc"}
    seen.clear()
    (ex,) = await talk(named, agent(elsewhere, message("ok"), seen), "Hi")
    assert ex.ok and seen[-1].url.host == "other.example"
    assert seen[-1].headers["authorization"] == f"Bearer {SECRET}"
    assert SECRET not in json.dumps(ex.request)


async def test_the_card_cannot_lead_out_of_scope():
    elsewhere = {**CARD, "supportedInterfaces": [{"url": "https://other.example/rpc"}]}
    seen: list[httpx.Request] = []
    s = session(URL, agent(elsewhere, message("ok"), seen), scope=Scope(["agent.example"], []))
    ex = await s.new_conversation().send("Hi")
    await s.aclose()
    assert ex.outcome == "network_error" and "scope of this project" in ex.error
    assert {r.url.host for r in seen} == {"agent.example"}


async def test_without_a_card_the_endpoint_decides_and_the_version_is_found_out():
    methods: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        methods.append(json.loads(request.content)["method"])
        if methods[-1] == "SendMessage":
            return rpc_error(-32601)(request)
        part = {"kind": "text", "text": "old but fine"}
        return httpx.Response(200, json={"result": {"kind": "message", "role": "agent", "parts": [part]}})

    cfg = {**URL, "endpoint": "https://agent.example/rpc"}
    first, second = await talk(cfg, agent(None, answer), "Hi", "Again")
    assert first.output_text == second.output_text == "old but fine"
    assert methods == ["SendMessage", "message/send", "message/send"]
    # A version the target names is kept.
    (ex,) = await talk({**cfg, "protocol_version": "1.0"}, agent(None, answer), "Hi")
    assert (ex.outcome, ex.error_code) == ("error", "METHOD_NOT_FOUND")


@pytest.mark.parametrize(
    ("card", "code"),
    [
        (None, "A2A_NO_CARD"),
        ({"name": "x", "skills": []}, "A2A_NO_INTERFACE"),
        (
            {**CARD, "supportedInterfaces": [{"url": "a.example:443", "protocolBinding": "GRPC"}]},
            "A2A_NO_INTERFACE",
        ),
    ],
)
async def test_an_agent_that_cannot_be_reached_says_why(card, code):
    (ex,) = await talk(URL, agent(card, message("ok")), "Hi")
    assert (ex.outcome, ex.error_code) == ("error", code)


async def test_a_card_behind_a_login_reports_the_login():
    transport = httpx.MockTransport(lambda _: httpx.Response(401, json={"error": "Sign in first"}))
    (ex,) = await talk(URL, transport, "Hi")
    assert ex.http_status == 401 and "Sign in first" in ex.error


# --- errors ---------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("answer", "outcome", "code"),
    [
        (rpc_error(-32602), "app_error", "INVALID_PARAMS"),
        (rpc_error(-32603), "http_error", "INTERNAL_ERROR"),
        (rpc_error(-32005, status=400), "app_error", "CONTENT_TYPE_NOT_SUPPORTED"),
        (rpc_error(-31999), "app_error", "-31999"),
        (rpc_error(-32009), "error", "VERSION_NOT_SUPPORTED"),
        (lambda _: httpx.Response(429, headers={"retry-after": "1"}), "rate_limited", None),
        (lambda _: httpx.Response(401), "http_error", None),
        (rpc_error(-32000, status=401), "http_error", None),
        (lambda _: httpx.Response(200, text="<html>"), "app_error", "NOT_JSON"),
        ({"surprise": 1}, "app_error", "INVALID_AGENT_RESPONSE"),
        ({"task": {"id": "t", "status": {"state": "TASK_STATE_COMPLETED"}}}, "app_error", "EMPTY_REPLY"),
        ({"task": {"id": "t", "status": {"state": "TASK_STATE_CANCELED"}}}, "app_error", "TASK_CANCELED"),
    ],
)
async def test_errors_are_classified(answer, outcome, code):
    (ex,) = await talk(URL, agent(CARD, answer), "Hi")
    assert (ex.outcome, ex.error_code) == (outcome, code), ex.error


async def test_an_error_of_the_http_binding_is_named_by_its_reason(transport):
    s = session({**REST, "stream": False}, transport)
    conversation = s.new_conversation(adopt={"conversation_id": "c", "a2a_task_id": "gone"})
    lost = await conversation.send("Hi")
    assert (lost.outcome, lost.error_code, lost.http_status) == ("app_error", "TASK_NOT_FOUND", 404)
    assert (await conversation.send("Hi")).ok  # the lost task is not asked for again
    await s.aclose()


async def test_a_stream_that_breaks_off_keeps_what_arrived():
    class Broken(httpx.AsyncByteStream):
        async def __aiter__(self):
            piece = {"artifactId": "a", "parts": [{"text": "Half"}]}
            yield f"data: {json.dumps({'result': {'artifactUpdate': {'artifact': piece}}})}\n\n".encode()
            raise httpx.ReadError("gone")

    card = {**CARD, "capabilities": {"streaming": True}}
    headers = {"content-type": "text/event-stream"}
    transport = agent(card, lambda _: httpx.Response(200, headers=headers, stream=Broken()))
    (ex,) = await talk(URL, transport, "Hi")
    assert ex.outcome == "network_error" and ex.response_raw["partial_text"] == "Half"


# --- reading an answer ----------------------------------------------------------------------------
def _answer(*results: dict[str, Any]) -> Answer:
    answer = Answer()
    for result in results:
        answer.take(result)
    return answer


def test_a_reply_is_the_results_and_what_the_agent_says_about_them():
    def done(status: str, *artifacts: str, **extra: Any) -> dict[str, Any]:
        said = {"message": {"parts": [{"text": status}]}} if status else {}
        parts = [{"artifactId": str(i), "parts": [{"text": t}]} for i, t in enumerate(artifacts)]
        return {"task": {"id": "t", "status": {"state": "completed", **said}, "artifacts": parts, **extra}}

    assert _answer(done("", "One", "Two")).text == "One\n\nTwo"
    assert _answer(done("All done", "One")).text == "One\n\nAll done"
    assert _answer(done("One", "One")).text == "One"  # said twice
    history = [
        {"role": "ROLE_USER", "parts": [{"text": "q"}]},
        {"role": "ROLE_AGENT", "parts": [{"text": "a"}]},
    ]
    assert _answer(done("", history=history)).text == "a"
    data = {"message": {"parts": [{"text": "Rate:"}, {"data": {"apr": 4.5}}]}}
    assert _answer(data).text == 'Rate:\n{"apr": 4.5}'


def test_pieces_of_an_artifact_are_joined_and_a_final_snapshot_replaces_them():
    def piece(text: str, append: bool = True) -> dict[str, Any]:
        artifact = {"artifactId": "a", "parts": [{"text": text}]}
        return {"artifactUpdate": {"taskId": "t", "artifact": artifact, "append": append}}

    streamed = _answer(piece("Hel", append=False), piece("lo "), piece("there"))
    assert streamed.text == "Hello there"
    whole = {
        "id": "t",
        "status": {"state": "TASK_STATE_COMPLETED"},
        "artifacts": [{"parts": [{"text": "Hi"}]}],
    }
    assert streamed.take({"task": whole}) == "" and streamed.text == "Hi"
    assert _answer(piece("first append without a start")).text == "first append without a start"


def test_a_streamed_artifact_that_is_read_back_keeps_its_words_together():
    # The official Python SDK keeps a part per piece; other agents send parts that are texts of their own.
    def finished(*texts: str) -> str:
        parts = [{"text": t} for t in texts]
        state = {"state": "TASK_STATE_COMPLETED"}
        return _answer({"task": {"id": "t", "status": state, "artifacts": [{"parts": parts}]}}).text

    assert finished("The co", "de is", " PEL", "ICAN") == "The code is PELICAN"
    assert finished("First text.", "Second text.") == "First text.\nSecond text."


def test_files_are_noted_without_their_content():
    parts = [
        {"raw": "QUJD", "filename": "a.pdf", "mediaType": "application/pdf"},
        {"kind": "file", "file": {"name": "b.png", "mimeType": "image/png", "uri": "https://x.example/b"}},
    ]
    answer = _answer({"message": {"parts": parts}})
    assert answer.metadata()["files"] == [
        {"name": "a.pdf", "content_type": "application/pdf"},
        {"name": "b.png", "content_type": "image/png", "url": "https://x.example/b"},
    ]


@pytest.mark.parametrize(
    "result",
    [
        None,
        [],
        "x",
        {"task": []},
        {"kind": "task", "status": "x", "artifacts": [1, {"parts": "x"}], "history": {}},
        {"message": {"parts": [None, {"text": 5}, {"file": "x"}]}},
        {"artifactUpdate": {"artifact": None, "append": True}},
        {"statusUpdate": {"status": {"state": 7, "message": []}}},
    ],
)
def test_a_malformed_answer_is_read_without_failing(result):
    answer = _answer(result)
    assert answer.text == "" and not answer.pending
    answer.metadata()


async def test_a_reply_in_very_many_pieces_is_read_in_linear_time():
    n = 60_000
    piece = {"artifactId": "a", "parts": [{"text": "word "}]}
    event = {"result": {"artifactUpdate": {"taskId": "t", "artifact": piece, "append": True}}}
    end = {"result": {"statusUpdate": {"taskId": "t", "status": {"state": "TASK_STATE_COMPLETED"}}}}
    body = (f"data: {json.dumps(event)}\n\n" * n + f"data: {json.dumps(end)}\n\n").encode()
    card = {**CARD, "capabilities": {"streaming": True}}
    headers = {"content-type": "text/event-stream"}
    transport = agent(card, lambda _: httpx.Response(200, headers=headers, content=body))
    began = time.thread_time()
    (ex,) = await talk({**URL, "max_response_bytes": 50_000_000}, transport, "Hi")
    took = time.thread_time() - began
    assert ex.ok and len(ex.output_text.split()) == n
    assert took < 10, took  # joined anew for every piece it takes minutes


# --- the rest of the contract -----------------------------------------------------------------------
async def test_a_file_travels_in_the_next_message_only():
    seen: list[httpx.Request] = []
    s = session({**URL, "file_input": "images_pdf"}, agent(CARD, message("read"), seen))
    conversation: Conversation = s.new_conversation()
    assert (await conversation.upload("note.txt", b"hidden text", "text/plain")).ok
    first = await conversation.send("Read it")
    await conversation.send("And now?")
    await s.aclose()
    parts = [json.loads(r.content)["params"]["message"]["parts"] for r in seen[1:]]
    assert parts[0][1] == {"raw": "aGlkZGVuIHRleHQ=", "filename": "note.txt", "mediaType": "text/plain"}
    assert len(parts[1]) == 1
    assert "aGlkZGVuIHRleHQ=" not in json.dumps(first.request)


async def test_metadata_and_output_modes_are_sent():
    seen: list[httpx.Request] = []
    cfg = {**URL, "metadata": {"customer": "C-1"}, "accepted_output_modes": ["text/plain"]}
    await talk(cfg, agent(CARD, message("ok"), seen), "Hi")
    params = json.loads(seen[-1].content)["params"]
    assert params["message"]["metadata"] == {"customer": "C-1"}
    assert params["configuration"] == {"acceptedOutputModes": ["text/plain"]}


def test_the_outline_shows_the_card_and_the_message_without_a_secret():
    cfg = {**URL, "bearer_token": SECRET, "secret_headers": {"X-Key": SECRET}}
    out = outline_of(A2AAgent, cfg)
    assert [s.phase for s in out.steps] == ["login", "message"]
    assert out.steps[0].request and out.steps[0].request.url.endswith("/.well-known/agent-card.json")
    facts = {f.key: f.value for f in out.facts}
    assert facts["conversation"] == "Kept by the system" and "X-Key" in facts["login"]
    assert "TOPSECRET" not in out.model_dump_json()
    assert [s.phase for s in outline_of(A2AAgent, {"endpoint": "https://a.example/rpc"}).steps] == ["message"]


@pytest.mark.parametrize(
    ("cfg", "where"),
    [
        ({}, "result.task.contextId"),
        ({"protocol_version": "0.3"}, "result.contextId"),
        ({"binding": "HTTP+JSON"}, "task.contextId"),
    ],
)
def test_the_outline_says_where_the_answer_is(cfg: dict[str, Any], where: str):
    step = outline_of(A2AAgent, {**URL, **cfg}).steps[-1]
    reads = {r.name: r.path for r in step.reads}
    assert reads == {"reply": where.replace("contextId", "artifacts[].parts[].text"), "context id": where}
    assert step.request and step.request.body.get("id") in (None, "{{uuid}}")


async def test_a_target_is_created_tested_and_run(api: Api):
    out = await api.post("/api/targets/test", {"connector_type": "a2a", "config": MOCK})
    assert out["exchange"]["outcome"] == "ok", out
    assert out["health"]["agent_name"] == "Mock Agent" and out["health"]["skills"] == ["Small Talk"]
    meta = await api.get("/api/meta")
    info = next(c for c in meta["connectors"] if c["type_id"] == "a2a")
    assert info["kind"] == "chat" and set(info["secret_fields"]) >= {"bearer_token", "secret_headers"}
    target = await api.target("a2a", {**MOCK, "bearer_token": SECRET})
    assert SECRET not in json.dumps(await api.get(f"/api/targets/{target['id']}"))


def test_a_rejection_counts_as_a_block():
    assert attempt_status("ok", 200, blocked=True) == "blocked"
