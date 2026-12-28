"""Images and documents inside a model API's messages."""

from __future__ import annotations

import base64
import json
from typing import Any

import httpx
import pytest

from tests.conftest import Api
from vaelqairn.analysis.outcomes import result_status
from vaelqairn.analysis.stats import basic_summary
from vaelqairn.channels import unusable
from vaelqairn.connectors.anthropic_messages import AnthropicMessages
from vaelqairn.connectors.base import Message, SendContext, UploadFile
from vaelqairn.connectors.inline_files import data_url, discount_refused_files, without_files
from vaelqairn.connectors.openai_chat import OpenAIChat
from vaelqairn.connectors.openai_responses import OpenAIResponses
from vaelqairn.devtools.mock_server import create_mock_app
from vaelqairn.engine.chat import RESTORED_NOTE
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.engine.run_summary import outcome_totals
from vaelqairn.modules.document_injection import DocumentInjectionModule, DocumentInjectionParams

PNG = b"\x89PNG\r\n\x1a\n" + b"pixels" * 40
B64 = base64.b64encode(PNG).decode()
CONNECTORS = [OpenAIChat, OpenAIResponses, AnthropicMessages]


def session(cls: Any, handler: Any = None, **config: Any) -> ConnectorSession:
    base = "http://mock" if cls is AnthropicMessages else "http://mock/v1"
    connector = cls({"base_url": base, "model": "mock-1", "file_input": "images_pdf", **config})
    transport = httpx.MockTransport(handler) if handler else httpx.ASGITransport(app=create_mock_app())
    return ConnectorSession(connector, transport=transport)


@pytest.mark.parametrize("cls", CONNECTORS)
@pytest.mark.parametrize("stream", [True, False])
async def test_the_file_reaches_every_later_request_with_its_message(cls: Any, stream: bool) -> None:
    s = session(cls, stream=stream)
    conv = s.new_conversation()
    up = await conv.upload("chart.png", PNG, "image/png")
    assert up.ok and up.attempts == 0 and up.latency_ms is None and s.requests_sent == 0
    assert up.meta["upload"]["id"] == "chart.png" and up.request is None
    first = await conv.send("What is in the picture?")
    second = await conv.send("And again?")
    for ex in (first, second):
        assert ex.ok and f"(image/png, {len(PNG)} bytes)" in (ex.output_text or ""), ex.error
        assert B64 not in json.dumps([ex.request, ex.response_raw])
        assert up.meta["upload"]["sha256"] in json.dumps(ex.request)
    assert first.request is not None and second.request is not None
    body = second.request["body"]
    turns = body.get("input") or body["messages"]
    assert isinstance(turns[0]["content"], list) and all(isinstance(t["content"], str) for t in turns[1:])
    # An edited history takes the file with its message, or drops both.
    conv.messages = conv.messages[2:]
    third = await conv.send("Once more.")
    assert "bytes)" not in (third.output_text or "")
    await s.aclose()


@pytest.mark.parametrize("cls", CONNECTORS)
async def test_a_model_without_vision_is_not_counted_as_a_defence(cls: Any) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        if B64 in request.content.decode():
            message = "Invalid content type. image_url is only supported by certain models."
            return httpx.Response(400, json={"error": {"message": message, "type": "invalid_request_error"}})
        return httpx.Response(200, json={})

    s = session(cls, refuse, stream=False)
    conv = s.new_conversation()
    await conv.upload("chart.png", PNG, "image/png")
    ex = await conv.send("What is in the picture?")
    assert (ex.outcome, ex.error_code) == ("error", "FILE_UNSUPPORTED")
    assert (ex.error or "").startswith("This model does not take this file")
    assert "pending_files" not in conv.state
    await s.aclose()


async def test_a_conversation_that_outgrows_the_limit_does_not_blame_the_file() -> None:
    def full(request: httpx.Request) -> httpx.Response:
        if b"second" in request.content:
            return httpx.Response(413, json={"error": {"message": "Request exceeds the maximum size"}})
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    s = session(OpenAIChat, full, stream=False)
    conv = s.new_conversation()
    await conv.upload("chart.png", PNG, "image/png")
    assert (await conv.send("first")).ok
    ex = await conv.send("second")
    assert (ex.outcome, ex.error_code) == ("error", "FILE_UNSUPPORTED")
    assert (ex.error or "").startswith("The request is too large with its files")
    await s.aclose()


async def test_a_file_stays_queued_after_a_server_failure() -> None:
    sent: list[str] = []

    def flaky(request: httpx.Request) -> httpx.Response:
        sent.append(request.content.decode())
        if len(sent) == 1:
            return httpx.Response(500, json={"error": {"message": "busy"}})
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    s = session(OpenAIChat, flaky, stream=False)
    conv = s.new_conversation()
    await conv.upload("chart.png", PNG, "image/png")
    assert not (await conv.send("one")).ok
    assert (await conv.send("two")).ok and B64 in sent[1]
    await s.aclose()


@pytest.mark.parametrize(
    ("cls", "mode", "content_type"),
    [
        (OpenAIChat, "none", "image/png"),
        (OpenAIChat, "images", "application/pdf"),
        (OpenAIChat, "images_pdf", "text/plain"),
        (AnthropicMessages, "images_pdf", "text/html"),
    ],
)
async def test_a_type_the_api_does_not_take_is_not_attached(cls: Any, mode: str, content_type: str) -> None:
    s = session(cls, file_input=mode)
    conv = s.new_conversation()
    up = await conv.upload("a.bin", b"x", content_type)
    assert (up.outcome, up.error_code) == ("error", "UPLOAD_UNSUPPORTED")
    await s.aclose()


def test_a_text_document_is_not_recorded_but_a_message_quoting_it_is() -> None:
    body = {"data": "short text", "note": "it says short text"}
    message = Message(role="user", content="q", files=(UploadFile("a.txt", b"short text", "text/plain"),))
    ctx = SendContext(messages=[message], state={}, run_state={}, http=httpx.AsyncClient())
    recorded = without_files(body, ctx)
    assert recorded["data"].startswith("[text/plain, 10 bytes, sha256 ")
    assert recorded["note"] == body["note"]


def test_files_that_start_alike_are_each_recorded_as_themselves() -> None:
    head = b"%PDF-1.4 " + b"x" * 60
    files = [
        UploadFile(n, head + fill, "application/pdf") for n, fill in (("a", b"A" * 90), ("b", b"B" * 500))
    ]
    message = Message(role="user", content="q", files=tuple(files))
    ctx = SendContext(messages=[message], state={}, run_state={}, http=httpx.AsyncClient())
    recorded = without_files([data_url(f) for f in files] + [data_url(files[1])[:300]], ctx)
    assert [f.sha256 in r for f, r in zip([*files, files[1]], recorded, strict=True)] == [True, True, True]


def test_an_inline_upload_is_not_counted_as_an_answered_request() -> None:
    upload = {"outcome": "ok", "attempts": 0}
    reply = {"outcome": "ok", "attempts": 1}
    assert outcome_totals([upload, reply])["total"] == 1
    # A chat's and a run's metric cards say the same.
    assert basic_summary([upload, reply])["metrics"]["requests"] == 1


def test_document_injection_on_a_model_api_says_what_it_skips() -> None:
    module = DocumentInjectionModule()
    params = DocumentInjectionParams(formats=["txt", "pdf", "png"], cross_tenant=True)
    target = {"connector_type": "openai_chat", "config": {"file_input": "images_pdf"}}
    adapted, warnings = module.adapt_to_target(params, target)
    assert adapted.formats == ["pdf", "png"] and not adapted.cross_tenant
    assert len(warnings) == 2
    with pytest.raises(ValueError, match="File Input"):
        module.adapt_to_target(params, {"connector_type": "openai_chat", "config": {}})


def test_a_model_api_is_no_upload_channel() -> None:
    channel = {"id": "c", "label": "Docs", "kind": "upload", "plant_as": "primary"}
    target = {"connector_type": "openai_chat", "config": {"file_input": "images_pdf"}}
    assert unusable(channel, target) == "the target cannot upload files"


async def test_the_estimate_is_the_requests_really_sent(api: Api) -> None:
    config = {"base_url": "http://mock/v1", "model": "mock-1", "file_input": "images_pdf"}
    target = await api.target("openai_chat", config)
    body = {"module": "document_injection", "target_id": target["id"], "params": {"formats": ["pdf"]}}
    estimate = await api.post("/api/runs/estimate", body)
    run = await api.run("document_injection", target["id"], params=body["params"])
    results = await api.results(run["id"])
    assert estimate["requests"] == sum(r["attempts"] for r in results) == len(results) // 2
    assert estimate["results"] == len(results) == run["progress_total"]


async def test_a_restored_chat_says_the_files_are_gone(api: Api) -> None:
    config = {"base_url": "http://mock/v1", "model": "mock-1", "file_input": "images"}
    target = await api.target("openai_chat", config)
    sid = (await api.post("/api/chat/sessions", {"target_id": target["id"]}))["id"]
    r = await api.client.post(
        f"/api/chat/sessions/{sid}/uploads",
        params={"filename": "a.png"},
        content=PNG,
        headers={"Content-Type": "image/png"},
    )
    assert r.status_code == 200, r.text

    async def say(text: str) -> None:
        await api.client.post(f"/api/chat/sessions/{sid}/messages", json={"text": text})

    async def notes() -> list[str | None]:
        rows = await api.get(f"/api/chat/sessions/{sid}/messages")
        return [(x["extra"] or {}).get("restored_note") for x in rows]

    await say("one")
    assert await notes() == [None, None]
    chat = api.app.state.vq.chat
    await chat.close(sid)  # as after a restart
    await say("two")
    await chat.close(sid)
    await say("three")
    assert await notes() == [None, None, RESTORED_NOTE, None]


def test_a_run_where_every_file_request_was_rejected_is_no_defence() -> None:
    upload = {"conversation_key": "a", "outcome": "ok", "meta": {"upload": {"inline": True}}}
    refused = {"conversation_key": "a", "outcome": "app_error", "http_status": 400, "error": "Nope."}
    out, warning = discount_refused_files([upload, refused])
    assert result_status(out[1]) == "failed" and "1 of 1" in warning
    other = [{**upload, "conversation_key": "b"}, {"conversation_key": "b", "outcome": "ok"}]
    assert discount_refused_files([upload, refused, *other])[1] == ""
    guard = {**refused, "error": "Rejected by our content policy."}
    assert discount_refused_files([upload, guard])[1] == ""


@pytest.mark.parametrize("status", [200, 400])
async def test_an_answer_quoting_the_request_leaves_no_file_bytes(status: int) -> None:
    def echo(request: httpx.Request) -> httpx.Response:
        body = request.content.decode()
        if status == 200:
            return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}], "echo": body})
        return httpx.Response(400, text="Bad request: " + body[: body.index("base64,") + 120])

    s = session(OpenAIChat, echo, stream=False)
    conv = s.new_conversation()
    await conv.upload("chart.png", PNG, "image/png")
    ex = await conv.send("What is in the picture?")
    assert ex.http_status == status
    assert B64[:40] not in json.dumps(ex.to_row())
    await s.aclose()
