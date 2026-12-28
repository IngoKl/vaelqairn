"""Learning a target from a HAR file: chats built in different ways, recorded by different browsers."""

from __future__ import annotations

import base64
import json
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from tests.conftest import Api
from vaelqairn.browser.har import HarError, read_har
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.engine.har_import import import_har
from vaelqairn.engine.launch import build_connector

SITE = "https://chat.example"
CID = "6f1c2a90b3d4e5f601234567"
CID2 = "6f1c2a90b3d4e5f6012345aa"
MID = "7a1c2a90b3d4e5f601234501"


def entry(
    method: str,
    path: str,
    sent: Any = None,
    got: Any = None,
    *,
    status: int = 200,
    kind: str = "fetch",
    mime: str = "application/json",
    sent_type: str = "application/json",
    headers: dict[str, str] | None = None,
    got_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """One request of a recording; ``got=None``: the file holds no text of the answer."""
    request: dict[str, Any] = {
        "method": method,
        "url": path if "://" in path else SITE + path,
        "headers": [{"name": k, "value": v} for k, v in {"Origin": SITE, **(headers or {})}.items()],
    }
    if sent is not None:
        request["headers"].append({"name": "Content-Type", "value": sent_type})
        request["postData"] = {
            "mimeType": sent_type,
            "text": sent if isinstance(sent, str) else json.dumps(sent),
        }
    content: dict[str, Any] = {"mimeType": mime}
    if got is not None:
        content["text"] = got if isinstance(got, str) else json.dumps(got)
    out = {
        "request": request,
        "response": {
            "status": status,
            "headers": [{"name": k, "value": v} for k, v in (got_headers or {}).items()],
            "content": content,
        },
    }
    if kind:
        out["_resourceType"] = kind
    return out


def har(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"log": {"version": "1.2", "entries": list(entries)}}


async def imported(*entries: dict[str, Any], **kw: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """``(the import's answer, the config to save)``."""
    out = await import_har(har(*entries), **kw)
    return out, (out["recorded"] or {}).get("config") or out["draft"]["config"]


async def talk(config: dict[str, Any], handler: Callable[[httpx.Request], httpx.Response], *messages: str):
    """Send messages of one conversation through the target."""
    connector = build_connector({"connector_type": "http_chat", "config": config})
    session = ConnectorSession(connector, transport=httpx.MockTransport(handler))
    conv = session.new_conversation(paced=False, max_retries=0)
    try:
        return [await conv.send(m) for m in messages]
    finally:
        await conv.close()
        await session.aclose()


# --- one request per message -----------------------------------------------------------------------------------
async def test_a_plain_chat_is_learned_without_sending_anything():
    out, config = await imported(
        entry("GET", "/", None, "<html></html>", kind="document", mime="text/html"),
        entry("GET", "/logo.png", kind="image"),
        entry("GET", "/api/me", None, {"name": "Ada"}),
        entry("POST", "/api/chat", {"message": "Hello there"}, {"answer": "Hi, how can I help?"}),
        entry("POST", "https://stats.example/collect", {"event": "sent", "text": "Hello there"}, status=204),
    )
    assert out["draft"]["config"]["url"] == f"{SITE}/api/chat" and out["omitted"] == 1
    assert out["recorded"]["ok"] and out["recorded"]["reply_text"] == "Hi, how can I help?"
    assert config["reply_path"] == "answer" and config["body_template"] == {"message": "{{message}}"}
    assert out["draft"]["notes"].startswith("Imported from a HAR file.")


async def test_an_id_given_out_with_the_first_reply_is_a_server_id():
    first = entry("POST", "/api/chat", {"message": "Hello"}, {"reply": "Hi there", "conversation_id": CID})
    second = entry(
        "POST",
        "/api/chat",
        {"message": "And now?", "conversation_id": CID},
        {"reply": "Now this", "conversation_id": CID},
    )
    out, config = await imported(first, second, message="And now?")
    assert out["selected"] == 1
    assert (config["conversation_mode"], config["conversation_id_path"]) == ("server_id", "conversation_id")
    assert config["body_template"]["conversation_id"] == "{{conversation_id}}"


async def test_an_id_the_page_made_up_stays_a_client_id():
    out, config = await imported(
        entry("POST", "/api/chat", {"message": "Hello", "session_id": "0b9d6bcd-7d0b-4a55-9a34-0a1b2c3d4e5f"}, {"reply": "Hi there"})
    )  # fmt: skip
    assert (config["conversation_mode"], config["client_id_format"]) == ("client_id", "uuid")
    assert out["recorded"]["ok"]


async def test_a_request_that_creates_the_conversation_is_sent_first():
    out, config = await imported(
        entry("POST", "/api/threads", {"title": "New"}, {"thread": {"id": CID}}),
        entry("POST", f"/api/threads/{CID}/messages", {"text": "Hello"}, {"reply": "Hi there"}),
    )
    assert config["conversation_mode"] == "session_init"
    assert config["url"] == f"{SITE}/api/threads/{{{{conversation_id}}}}/messages"
    assert config["session_init"]["extract"] == {"conversation_id": "thread.id"}
    assert any("created the conversation" in w for w in out["warnings"])


async def test_a_conversation_from_a_list_is_reported():
    out, _ = await imported(
        entry("GET", "/api/threads", None, {"threads": [{"id": CID}]}),
        entry("POST", f"/api/threads/{CID}/messages", {"text": "Hello"}, {"reply": "Hi there"}),
    )
    assert any("existed before the recording" in w for w in out["warnings"])


async def test_a_recorded_stream_is_read():
    body = 'data: {"delta": "Hi "}\n\ndata: {"delta": "there"}\n\ndata: [DONE]\n\n'
    out, config = await imported(
        entry("POST", "/api/chat", {"prompt": "Hello"}, body, mime="text/event-stream")
    )
    assert (config["response_type"], config["chunk_path"]) == ("sse", "delta")
    assert out["recorded"]["reply_text"] == "Hi there"


async def test_a_stream_without_its_text_is_left_to_a_test_message():
    out, _ = await imported(entry("POST", "/api/chat", {"prompt": "Hello"}, None, mime="text/event-stream"))
    assert out["selected"] == 0 and out["recorded"] is None and "test message" in out["recorded_note"]


async def test_form_fields_and_base64_answers():
    chat = entry("POST", "/ask", "x", mime="application/json", sent_type="application/x-www-form-urlencoded")
    chat["request"]["postData"] = {
        "mimeType": "application/x-www-form-urlencoded",
        "params": [{"name": "question", "value": "What is it?"}, {"name": "lang", "value": "en"}],
    }
    chat["response"]["content"].update(
        text=base64.b64encode(json.dumps({"answer": "Ein schönes Ding"}).encode()).decode(), encoding="base64"
    )
    out, config = await imported(chat)
    assert config["body_format"] == "form" and config["body_template"]["question"] == "{{message}}"
    assert out["recorded"]["reply_text"] == "Ein schönes Ding"


# --- the reply with a second request ----------------------------------------------------------------------------
#: A page that lists other conversations before the one that was created.
def _page(cid: str, mid: str) -> dict[str, Any]:
    return {
        "props": {
            "banner": {"content": "Maintenance on Sunday, please save your work before."},
            "recent": [{"id": cid}, {"id": CID2}],
            "thread": {"id": cid, "messages": {mid: {"id": mid, "text": "Hello"}}},
            "trail": f",{mid},",
        }
    }


def _created_by_the_first_message() -> list[dict[str, Any]]:
    r1, m2, r2 = MID[:-1] + "2", MID[:-1] + "3", MID[:-1] + "4"
    return [
        entry("POST", "/threads", {"model": "m-1", "message": {"content": "Hello"}}, status=302, got_headers={"Location": f"/threads/{CID}"}),
        entry("GET", f"/threads/{CID}", None, _page(CID, MID)),
        entry("POST", f"/threads/{CID}/replies", {"trail": f",{MID},"}, {"reply": {"id": r1, "text": "Hi, how can I help?", "role": "assistant"}}),
        entry("POST", f"/threads/{CID}/messages", {"content": "And now?", "trail": f",{MID},{r1},"}, {"id": m2, "text": "And now?", "role": "user"}),
        entry("POST", f"/threads/{CID}/replies", {"trail": f",{MID},{r1},{m2},"}, {"reply": {"id": r2, "text": "Now we go on.", "role": "assistant"}}),
    ]  # fmt: skip


async def test_the_first_message_creates_the_conversation_and_a_second_request_gets_the_reply():
    out, config = await imported(*_created_by_the_first_message())
    assert out["selected"] == 0 and out["recorded"]["reply_text"] == "Hi, how can I help?"
    assert config["reply_path"] == "reply.text" and config["conversation_mode"] == "stateless"
    followup = config["followup"]
    # Not recent[0], which holds the same id only as long as nothing else is newer.
    assert followup["extract"] == {"thread_id": "props.thread.id", "trail": "props.trail"}
    assert followup["url"] == f"{SITE}/threads/{{{{job.thread_id}}}}/replies"
    assert followup["body"] == {"trail": "{{job.trail}}"}
    assert any(w.startswith("Single-turn") for w in out["warnings"])

    # The target works with an application that gives out other ids each time.
    seen: list[str] = []

    def app(request: httpx.Request) -> httpx.Response:
        seen.append(f"{request.method} {request.url.path}")
        cid = f"{'ab' * 11}{len([s for s in seen if s == 'POST /threads']):02d}"
        if request.url.path == "/threads":
            return httpx.Response(302, headers={"Location": f"/threads/{cid}"})
        if request.method == "GET":
            return httpx.Response(200, json=_page(cid, "cd" * 12))
        assert request.url.path == f"/threads/{cid}/replies"
        assert json.loads(request.content) == {"trail": f",{'cd' * 12},"}
        return httpx.Response(200, json={"reply": {"text": "Fresh", "role": "assistant"}})

    replies = await talk(config, app, "One", "Two")
    assert [r.output_text for r in replies] == ["Fresh", "Fresh"], [r.error for r in replies]
    assert len(seen) == 6


async def test_a_later_message_of_such_a_conversation_says_what_cannot_be_repeated():
    out, config = await imported(*_created_by_the_first_message(), message="And now?")
    assert out["selected"] == 3 and out["recorded"]["reply_text"] == "Now we go on."
    assert config["followup"]["body"]["trail"].endswith(",{{job.id}},")
    assert any("still holds ids" in w and "(trail)" in w for w in out["warnings"])
    assert any("itself carries the first message" in w for w in out["warnings"])


async def test_a_job_that_is_polled():
    job = "b7d1c0de"
    out, config = await imported(
        entry("POST", "/api/ask", {"question": "What is it?"}, {"job_id": job}, status=202),
        entry("GET", f"/api/jobs/{job}?full=1", None, {"state": "running"}),
        entry("GET", f"/api/jobs/{job}?full=1", None, {"state": "done", "answer": "It is a test."}),
    )
    followup = config["followup"]
    assert followup["url"] == f"{SITE}/api/jobs/{{{{job.job_id}}}}?full=1"
    assert followup["poll_until"] == "answer" and out["recorded"]["reply_text"] == "It is a test."
    calls = iter([{"job_id": "x1y2z3a4"}, {"state": "running"}, {"state": "done", "answer": "Done"}])
    config["followup"]["poll_interval_s"] = 0.1
    assert (await talk(config, lambda _: httpx.Response(200, json=next(calls)), "Go"))[
        0
    ].output_text == "Done"


async def test_a_confirmation_is_not_taken_for_the_reply():
    out, config = await imported(
        entry("POST", "/api/ask", {"question": "What is it?"}, {"message": "Your question was received", "ticket": "T-20260101"}),
        entry("GET", "/api/answers/T-20260101", None, {"answer": "It is a test of the import."}),
    )  # fmt: skip
    assert config["followup"]["extract"] == {"ticket": "ticket"}
    assert out["recorded"]["reply_text"] == "It is a test of the import."


async def test_a_reply_streamed_by_another_request():
    out, config = await imported(
        entry("POST", "/api/ask", {"question": "What is it?"}, {"stream": "str-884422"}),
        entry("GET", "/api/stream?id=str-884422", None, None, mime="text/event-stream", kind="eventsource"),
    )
    assert config["followup"]["url"] == f"{SITE}/api/stream?id={{{{job.stream}}}}"
    assert config["response_type"] == "sse" and out["recorded"] is None and out["recorded_note"]


@pytest.mark.parametrize(
    "after",
    [
        entry("GET", f"/api/history/{CID}", None, {"messages": [{"role": "user", "content": "Hello"}, {"role": "assistant", "content": "Hi there, my friend"}]}),
        entry("POST", "/api/title", {"conversation_id": CID}, {"title": "A Friendly Greeting"}),
        entry("POST", "/api/suggest", {"conversation_id": CID}, {"suggestions": [{"text": "Ask me about something else"}]}),
        entry("GET", "/api/news", None, {"message": {"content": "A text that has nothing to do with it"}}),
    ],
    ids=["history", "title", "suggestions", "unrelated"],
)  # fmt: skip
async def test_other_requests_after_a_reply_change_nothing(after: dict[str, Any]):
    chat = entry(
        "POST", "/api/chat", {"message": "Hello"}, {"say": "Hi there, my friend", "conversation_id": CID}
    )
    out, config = await imported(chat, after)
    assert config["followup"] is None and out["recorded"]["reply_text"] == "Hi there, my friend"


# --- WebSockets ---------------------------------------------------------------------------------------------------
def _socket(url: str, *frames: tuple[str, Any]) -> dict[str, Any]:
    raw = entry("GET", url, kind="websocket", status=101)
    raw["_webSocketMessages"] = [
        {"type": way, "opcode": 1, "data": d if isinstance(d, str) else json.dumps(d)} for way, d in frames
    ]
    return raw


async def test_a_websocket_chat():
    out, config = await imported(
        entry("GET", "/api/me", None, {"name": "Ada"}),
        _socket(
            "wss://chat.example/ws",
            ("receive", {"type": "welcome"}),
            ("send", {"type": "hello", "client": "web"}),
            ("send", {"type": "ping"}),
            ("send", {"type": "chat", "message": "Hello there"}),
            ("receive", {"type": "token", "text": "Hi "}),
            ("receive", {"type": "token", "text": "you"}),
            ("receive", {"type": "done"}),
            ("send", {"type": "chat", "message": "Next one"}),
            ("receive", {"type": "token", "text": "Not this"}),
            ("receive", {"type": "done"}),
        ),
    )
    assert (
        out["draft"]["connector_type"] == "ws_chat"
        and json.loads(out["ws_frame"])["message"] == "Hello there"
    )
    assert config["init_frames"] == [{"type": "hello", "client": "web"}]
    assert config["send_template"] == {"type": "chat", "message": "{{message}}"}
    assert out["recorded"]["ok"] and out["recorded"]["reply_text"] == "Hi you"


async def test_a_socket_io_chat():
    out, _ = await imported(
        _socket(
            "wss://chat.example/socket.io/?EIO=4&transport=websocket",
            ("receive", '0{"sid":"abc","pingInterval":25000}'),
            ("send", "40"),
            ("receive", '40{"sid":"def"}'),
            ("send", '42["chat message",{"text":"Hello there"}]'),
            ("receive", "2"),
            ("send", "3"),
            ("receive", '42["reply",{"text":"Hi you"}]'),
        )
    )
    assert out["draft"]["connector_type"] == "ws_chat" and "Hello there" in out["ws_frame"]
    assert out["recorded"]["reply_text"] == "Hi you"


async def test_a_socket_without_a_message_is_no_chat():
    out, _ = await imported(
        _socket("wss://chat.example/live", ("send", {"type": "ping"}), ("receive", {"type": "pong"})),
        entry("POST", "/api/chat", {"message": "Hello"}, {"reply": "Hi there"}),
    )
    assert out["selected"] == 1 and not out["requests"][0]["chat_like"]


# --- logins, choosing, broken files --------------------------------------------------------------------------------
async def test_says_when_the_browser_left_out_the_login():
    chat = ("POST", "/api/chat", {"message": "Hello"}, {"reply": "Hi there"})
    without, _ = await imported(entry(*chat))
    assert any("sensitive data" in w for w in without["warnings"])
    out, config = await imported(entry(*chat, headers={"Authorization": "Bearer abcdef123456"}))
    assert not any("sensitive data" in w for w in out["warnings"])
    assert config["auth_token"] == "abcdef123456"


async def test_cookies_that_are_only_in_the_cookie_list():
    chat = entry("POST", "/api/chat", {"message": "Hello"}, {"reply": "Hi there"})
    chat["request"]["cookies"] = [{"name": "session", "value": "s3cr3t-value"}]
    _, config = await imported(chat)
    assert config["cookies"] == {"session": "s3cr3t-value"}


async def test_the_given_request_and_message():
    entries = [
        entry("POST", "/a", {"message": "First"}, {"reply": "One reply"}),
        entry("POST", "/b", {"payload": {"zz": "My words"}}, {"reply": "Two replies"}),
    ]
    assert (await imported(*entries, index=1))[0]["selected"] == 1
    out, config = await imported(*entries, message="My words")
    assert out["selected"] == 1 and config["body_template"] == {"payload": {"zz": "{{message}}"}}
    out, _ = await imported(*entries, message="Never sent")
    assert out["selected"] == 0 and any("No request in the file carries" in w for w in out["warnings"])


async def test_a_file_without_a_chat_lists_its_requests():
    out = await import_har(har(entry("GET", "/api/me", None, {"name": "Ada"})))
    assert out["selected"] is None and out["draft"] is None and len(out["requests"]) == 1


@pytest.mark.parametrize("data", [None, [], {}, {"log": []}, {"log": {"entries": {}}}, {"log": {"entries": [1, {}, {"request": 3}]}}])  # fmt: skip
def test_other_files_are_refused(data: Any):
    with pytest.raises(HarError):
        read_har(data)


async def test_odd_entries_do_not_stop_the_import():
    out, _ = await imported(
        {"request": {"url": "https://chat.example/x", "headers": "no", "postData": 4}, "response": None},
        {"request": {"url": "chrome-extension://abc/x", "method": "GET"}},
        entry("GET", "/loop", None, None, status=302, got_headers={"Location": "/loop"}),
        entry("GET", "/bad", None, None, status=302, got_headers={"Location": "http://[broken"}),
        entry("POST", "/api/chat", {"message": "Hello"}, {"reply": "Hi there"}),
    )
    assert out["recorded"]["ok"] and out["omitted"] == 1


async def test_a_large_recording_is_read_quickly():
    noise = [
        entry("POST", f"/api/log/{i}", {"note": "x" * 200, "id": f"id-{i:08d}"}, {"id": f"id-{i:08d}", "a": ["y" * 50] * 20})
        for i in range(1500)
    ]  # fmt: skip
    big = {"reply": "word " * 100_000, "items": [{"id": f"item-{i:08d}"} for i in range(5000)]}
    start = time.perf_counter()
    out, _ = await imported(*noise, entry("POST", "/api/chat", {"message": "Hello"}, big), *noise)
    assert out["recorded"]["ok"] and time.perf_counter() - start < 15


# --- the API ---------------------------------------------------------------------------------------------------------
async def test_endpoint(api: Api):
    file = har(entry("POST", "/api/chat", {"message": "Hello"}, {"reply": "Hi there"}))
    r = await api.client.post("/api/targets/from-har", json={"har": file})
    assert r.status_code == 200 and r.json()["recorded"]["reply_path"] == "reply"
    for body, word in (
        ({"har": {}}, "no HAR file"),
        ({"har": file, "index": 7}, "in the file"),
    ):
        r = await api.client.post("/api/targets/from-har", json=body)
        assert r.status_code == 400 and word in r.json()["detail"], r.text
    deep: Any = "x"
    for _ in range(400):
        deep = [deep]
    r = await api.client.post("/api/targets/from-har", json={"har": har(entry("POST", "/api/chat", {"message": "Hello", "a": deep}, {"reply": "Hi there"}))})  # fmt: skip
    assert r.status_code in (200, 400)
