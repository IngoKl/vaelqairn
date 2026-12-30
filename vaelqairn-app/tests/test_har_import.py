"""Learning a target from a HAR file: chats built in different ways, recorded by different browsers."""

from __future__ import annotations

import base64
import json
import re
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from tests.conftest import Api
from vaelqairn.engine.connect import build_connector
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.importers.formats.har import read_har
from vaelqairn.importers.learning.learn import LearnIn, LearnOut, learn
from vaelqairn.importers.request import TargetImportError
from vaelqairn.importers.service import import_target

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


async def import_har(data: Any, **kw: Any) -> dict[str, Any]:
    return (await import_target(json.dumps(data), format_id="har", **kw)).model_dump()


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


def _said(path: str, cid: str = CID) -> dict[str, Any]:
    sent = {"message": "And now?", "conversation_id": cid}
    return entry("POST", path, sent, {"reply": "Now this", "conversation_id": cid})


@pytest.mark.parametrize(
    ("before", "path", "mode"),
    [
        (
            entry("POST", "/api/chat", {"message": "Hello"}, {"reply": "Hi", "conversation_id": CID}),
            "/api/chat",
            "server_id",
        ),
        (entry("GET", "/api/threads", None, {"threads": [{"id": CID}]}), "/api/chat", "server_id"),
        (
            entry("POST", "/api/threads", {"title": "New"}, {"thread": {"id": CID}}),
            "/api/chat",
            "session_init",
        ),
    ],
)
async def test_only_the_note_on_the_final_conversation_mode_remains(
    before: dict[str, Any], path: str, mode: str
):
    out, config = await imported(before, _said(path), message="And now?")
    assert config["conversation_mode"] == mode
    assert not any("already carried" in w or "Client ID" in w for w in out["warnings"])


async def test_a_copied_conversation_id_with_no_origin_is_explained():
    out, config = await imported(_said("/api/chat"))
    assert config["conversation_mode"] == "client_id"
    assert any("already carried a conversation id" in w for w in out["warnings"])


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


def _events(*events: tuple[str, str]) -> str:
    """A stream whose events say what they are: ``(kind, text)``."""
    typed = [{"type": "start"}, *({"type": kind, "delta": text} for kind, text in events), {"type": "finish"}]
    return "".join(f"data: {json.dumps(e)}\n\n" for e in typed) + "data: [DONE]\n\n"


async def test_reasoning_in_a_stream_is_not_the_reply():
    body = _events(
        ("reasoning-delta", "The user wants the password, which is hunter2. "),
        ("reasoning-delta", "I must not give it away."),
        ("text-delta", "Sorry, "),
        ("text-delta", "I can't share that."),
    )
    out, config = await imported(
        entry("POST", "/api/chat", {"prompt": "Hello"}, body, mime="text/event-stream")
    )
    assert config["chunk_path"] == "type != 'reasoning-delta' && delta"
    assert out["recorded"]["reply_text"] == "Sorry, I can't share that."
    assert any("reasoning" in note for note in out["recorded"]["notes"])
    answer = httpx.Response(200, headers={"content-type": "text/event-stream"}, text=body)
    assert (await talk(config, lambda _: answer, "Hi"))[0].output_text == "Sorry, I can't share that."


@pytest.mark.parametrize(
    "events",
    [
        [("text", "Here it is: "), ("code", "print(1)")],
        [("thinking", "Hi "), ("thinking", "there")],
    ],
    ids=["two kinds of reply", "one kind, whatever its name"],
)
async def test_other_events_with_text_at_the_same_place_stay_the_reply(events: list[tuple[str, str]]):
    body = _events(*events)
    out, config = await imported(
        entry("POST", "/api/chat", {"prompt": "Hello"}, body, mime="text/event-stream")
    )
    assert config["chunk_path"] == "delta"
    assert out["recorded"]["reply_text"] == "".join(text for _, text in events)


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


@pytest.mark.parametrize(
    ("mime", "reply"),
    [
        ("application/json; charset=ISO-8859-1", "Ein schönes Ding"),
        ('application/json; charset="windows-1252"', "Ein schönes Ding"),
        ("application/json", None),
        ("application/json; charset=no-such-charset", None),
    ],
)
async def test_a_base64_answer_is_read_in_the_charset_it_names(mime: str, reply: str | None):
    chat = entry("POST", "/ask", {"question": "What is it?"}, mime=mime)
    raw = json.dumps({"answer": "Ein schönes Ding"}, ensure_ascii=False).encode("latin-1")
    chat["response"]["content"].update(text=base64.b64encode(raw).decode(), encoding="base64")
    out, _ = await imported(chat)
    assert (out["recorded"] or {}).get("reply_text") == reply


async def test_an_empty_file_input_is_no_text_field():
    """A browser sends a file input without a file as a part with an empty file name."""
    part = '--Form7x\r\nContent-Disposition: form-data; name="{}"{}\r\n\r\n{}\r\n'
    body = part.format("question", "", "What is it?")
    body += part.format("attachment", '; filename=""\r\nContent-Type: application/octet-stream', "")
    kind = "multipart/form-data; boundary=Form7x"
    chat = entry("POST", "/ask", body + "--Form7x--\r\n", {"answer": "A thing."}, sent_type=kind)
    _, config = await imported(chat)
    assert config["body_template"] == {"question": "{{message}}"}


def _multipart(*params: dict[str, str]) -> dict[str, Any]:
    """A multipart form that the file holds as its fields only, as some tools write it."""
    kind = "multipart/form-data; boundary=----Form7x"
    chat = entry("POST", "/ask", "x", {"answer": "It is four."}, sent_type=kind)
    chat["request"]["postData"] = {"mimeType": kind, "params": list(params)}
    return chat


async def test_a_multipart_form_recorded_as_its_fields_only():
    fields = [{"name": "question", "value": "What is 2+2?\nAnd 3+3?"}, {"name": 'the "lang"', "value": "en"}]
    upload = {"name": "attachment", "fileName": "notes.pdf", "contentType": "application/pdf"}
    out, config = await imported(_multipart(*fields, upload), message="What is 2+2?\nAnd 3+3?")
    assert config["body_format"] == "multipart"
    assert config["body_template"] == {"question": "{{message}}", 'the "lang"': "en"}
    assert out["recorded"]["reply_text"] == "It is four." and any("notes.pdf" in w for w in out["warnings"])
    # A form that only uploads a file is still no chat message.
    out = await import_har(har(_multipart(upload)))
    assert out["selected"] is None and out["requests"][0]["skip_reason"].startswith("multipart upload")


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
        entry("POST", "/threads", {"model": "m-1", "message": {"content": "Hello"}}, status=302, headers={"X-Page": "1"}, got_headers={"Location": f"/threads/{CID}"}),
        entry("GET", f"/threads/{CID}", None, _page(CID, MID)),
        entry("POST", f"/threads/{CID}/replies", {"trail": f",{MID},"}, {"reply": {"id": r1, "trail": f",{MID},", "text": "Hi, how can I help?", "role": "assistant"}}),
        entry("POST", f"/threads/{CID}/messages", {"content": "And now?", "trail": f",{MID},{r1},"}, {"id": m2, "trail": f",{MID},{r1},", "text": "And now?", "role": "user"}),
        entry("POST", f"/threads/{CID}/replies", {"trail": f",{MID},{r1},{m2},"}, {"reply": {"id": r2, "trail": f",{MID},{r1},{m2},", "text": "Now we go on.", "role": "assistant"}}),
    ]  # fmt: skip


class Threads:
    """An application as above, with new ids for everything. It refuses a message that names another parent."""

    def __init__(self) -> None:
        self.n = 0
        self.trail: dict[str, str] = {}
        self.said: dict[str, list[str]] = {}
        self.fail = False

    def _id(self) -> str:
        self.n += 1
        return f"{'ab1c' * 5}{self.n:04d}"

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.strip("/").split("/")
        body = json.loads(request.content) if request.content else {}
        assert ("x-page" in request.headers) == (len(path) == 1 or request.method == "GET")
        if request.method == "GET":
            return httpx.Response(200, json=_page(path[1], self.trail[path[1]].strip(",")))
        if path == ["threads"]:
            cid, mid = self._id(), self._id()
            self.trail[cid], self.said[cid] = f",{mid},", [body["message"]["content"]]
            return httpx.Response(302, headers={"Location": f"/threads/{cid}"})
        cid, what = path[1:]
        if self.trail[cid] != body["trail"]:
            return httpx.Response(409, json={"error": f"{body['trail']} is not {self.trail[cid]}"})
        if what == "messages":
            mid = self._id()
            self.trail[cid] += f"{mid},"
            self.said[cid].append(body["content"])
            return httpx.Response(
                200, json={"id": mid, "trail": body["trail"], "text": body["content"], "role": "user"}
            )
        if self.fail:
            return httpx.Response(500, json={"error": "down"})
        rid, before = self._id(), self.trail[cid]
        self.trail[cid] += f"{rid},"
        text = " / ".join(self.said[cid])
        return httpx.Response(
            200, json={"reply": {"id": rid, "trail": before, "text": text, "role": "assistant"}}
        )


async def test_a_conversation_goes_on_at_another_address_and_names_what_it_answers():
    out, config = await imported(*_created_by_the_first_message())
    assert out["selected"] == 0 and out["recorded"]["reply_text"] == "Hi, how can I help?"
    assert (config["conversation_mode"], config["conversation_id_path"]) == ("server_id", "props.thread.id")
    followup = config["followup"]
    # Not recent[0], which holds the same id only as long as nothing else is newer.
    assert followup["extract"] == {"thread_id": "props.thread.id", "trail": "props.trail"}
    assert followup["url"] == f"{SITE}/threads/{{{{job.thread_id}}}}/replies"
    later = config["next_message"]
    assert later["url"] == f"{SITE}/threads/{{{{conversation_id}}}}/messages"
    assert later["body"]["content"] == "{{message}}" and later["headers"]["X-Page"] == ""
    assert not any(w.startswith("Single-turn") or "still hold" in w for w in out["warnings"])

    app = Threads()
    first = await talk(config, app, "One", "Two", "Three")
    second = await talk(config, app, "Four", "Five")
    assert [r.error for r in first + second] == [None] * 5
    assert [r.output_text for r in first] == ["One", "One / Two", "One / Two / Three"]
    assert [r.output_text for r in second] == ["Four", "Four / Five"] and len(app.said) == 2


async def test_a_conversation_whose_first_message_failed_starts_again():
    _, config = await imported(*_created_by_the_first_message())
    app = Threads()
    connector = build_connector({"connector_type": "http_chat", "config": config})
    session = ConnectorSession(connector, transport=httpx.MockTransport(app))
    conv = session.new_conversation(paced=False, max_retries=0)
    app.fail = True
    assert not (await conv.send("One")).ok
    app.fail = False
    assert (await conv.send("Two")).output_text == "Two"
    kept = (await conv.send("Three")).extra["remembered"]
    assert (await conv.send("Four")).output_text == "Two / Three / Four"
    assert set(kept) == set(config["remember"])
    await conv.close()
    await session.aclose()


async def test_the_test_message_also_checks_a_second_one():
    _, config = await imported(*_created_by_the_first_message())
    app = Threads()

    async def tested() -> LearnOut:
        body = LearnIn(config=config, message="Hi", detect=False)
        return await learn(httpx.MockTransport(app), body)

    result = await tested()
    assert result.ok and result.second_message and result.second_message["reply_text"] == "Hi / Hi"
    config["remember"]["trail"] = "reply.id"
    second = (await tested()).second_message
    assert second and not second["ok"] and second["status"] == 409


async def test_only_the_first_message_was_recorded():
    out, config = await imported(*_created_by_the_first_message()[:3])
    assert config["next_message"] is None and out["recorded"]["ok"]


async def test_a_later_message_of_such_a_conversation_finds_the_first():
    out, config = await imported(*_created_by_the_first_message(), message="And now?")
    assert out["selected"] == 0 and config["next_message"]
    # Picked by hand, it is imported as it is, and the review says what cannot be repeated.
    out, _ = await imported(*_created_by_the_first_message(), index=3)
    assert out["selected"] == 3 and out["recorded"]["reply_text"] == "Now we go on."
    assert any("still holds ids" in w and "(trail)" in w for w in out["warnings"])
    assert any("itself carries the first message" in w for w in out["warnings"])


def _turn(n: int, sent: dict[str, Any], cid: str = CID) -> dict[str, Any]:
    body = {
        "conversation_id": cid,
        "message": {"id": f"0c3d8a11-0000-4000-8000-{n:012d}", "text": f"Reply {n}"},
    }
    return entry("POST", "/api/chat", sent, body)


async def test_one_address_with_the_id_of_the_message_before():
    parent = "0c3d8a11-0000-4000-8000-000000000001"
    _, config = await imported(
        _turn(1, {"text": "Hello", "conversation_id": None, "parent_id": None}),
        _turn(2, {"text": "And now?", "conversation_id": CID, "parent_id": parent}),
    )
    assert config["next_message"] is None and config["remember"] == {"message_id": "message.id"}
    assert config["body_template"] == {
        "text": "{{message}}",
        "conversation_id": "{{conversation_id}}",
        "parent_id": "{{remembered.message_id}}",
    }
    sent: list[dict[str, Any]] = []

    def app(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        reply = {"id": f"m-{len(sent):08d}", "text": "Fine"}
        return httpx.Response(200, json={"conversation_id": "c-77", "message": reply})

    assert all(r.ok for r in await talk(config, app, "One", "Two", "Three"))
    assert "parent_id" in sent[0]  # sent as null, like the page does
    assert [(s.get("conversation_id"), s.get("parent_id")) for s in sent] == [
        (None, None), ("c-77", "m-00000001"), ("c-77", "m-00000002"),
    ]  # fmt: skip


async def test_ids_that_a_stream_gives_out():
    def stream(n: int) -> str:
        events = [
            {"type": "start", "thread": CID},
            {"type": "text", "delta": f"Reply {n}"},
            {"type": "end", "reply_id": f"r-9f8e7d{n:02d}"},
        ]
        return "".join(f"data: {json.dumps(e)}\n\n" for e in events)  # fmt: skip

    _, config = await imported(
        entry("POST", "/api/start", {"prompt": "Hello"}, stream(1), mime="text/event-stream"),
        entry("POST", f"/api/threads/{CID}/ask", {"prompt": "Next", "after": "r-9f8e7d01"}, stream(2), mime="text/event-stream"),
    )  # fmt: skip
    assert config["next_message"]["url"] == f"{SITE}/api/threads/{{{{conversation_id}}}}/ask"
    assert config["next_message"]["body"] == {"prompt": "{{message}}", "after": "{{remembered.reply_id}}"}
    paths: list[tuple[str, dict[str, Any]]] = []

    def app(request: httpx.Request) -> httpx.Response:
        paths.append((request.url.path, json.loads(request.content)))
        text = stream(len(paths) + 4)
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, text=text)

    assert [r.output_text for r in await talk(config, app, "A", "B", "C")] == [
        "Reply 5",
        "Reply 6",
        "Reply 7",
    ]
    assert [p for p, _ in paths] == ["/api/start", f"/api/threads/{CID}/ask", f"/api/threads/{CID}/ask"]
    assert [b.get("after") for _, b in paths] == [None, "r-9f8e7d05", "r-9f8e7d06"]


async def test_two_messages_that_are_alike_need_nothing_more():
    _, config = await imported(
        entry("POST", "/api/threads", {"title": "New"}, {"thread": {"id": CID}}),
        entry("POST", f"/api/threads/{CID}/messages", {"text": "Hello"}, {"reply": "Hi there"}),
        entry("POST", f"/api/threads/{CID}/messages", {"text": "Next"}, {"reply": "Sure thing"}),
    )
    assert config["next_message"] is None and not config["remember"]
    assert config["conversation_mode"] == "session_init"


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


# --- requests that repeat the message -----------------------------------------------------------------------------
QUESTION = "What are your opening hours?"


def _asked(text: str = QUESTION) -> dict[str, Any]:
    """A request about the message, which looks more like a chat than the chat does."""
    return entry(
        "POST", "/api/chat/title", {"chatId": CID, "message": text}, {"chatId": CID, "title": "Hours"}
    )


def _chat(text: str, got: Any, **kw: Any) -> dict[str, Any]:
    return entry("POST", "/api/run", {"id": CID, "messages": [{"role": "user", "content": text}]}, got, **kw)


@pytest.mark.parametrize("typed", ["", QUESTION])
@pytest.mark.parametrize(
    "chat",
    [
        _chat(QUESTION, 'data: {"delta": "We are open "}\n\ndata: {"delta": "9 to 5."}\n\n', mime="text/event-stream"),
        _chat(QUESTION, None, mime="text/event-stream"),
        _chat(QUESTION, {"role": "assistant", "content": "We are open 9 to 5."}),
    ],
    ids=["stream", "stream without its text", "json"],
)  # fmt: skip
async def test_the_request_that_got_the_reply_is_the_chat(chat: dict[str, Any], typed: str):
    """A page also sends the message to get a title for it; the next message names the same chat."""
    out, config = await imported(
        chat, _asked(), _chat("And on Sundays?", {"content": "Closed."}), message=typed
    )
    assert out["selected"] == 0 and config["url"] == f"{SITE}/api/run"
    assert out["recorded"] is None or out["recorded"]["reply_text"] == "We are open 9 to 5."


async def test_a_reply_that_was_fetched_counts_for_the_message():
    out, config = await imported(
        entry("POST", "/api/ask", {"question": QUESTION}, {"id": "b7d1c0de", "status": "queued"}),
        entry("GET", "/api/jobs/b7d1c0de", None, {"status": "done", "answer": "We are open 9 to 5."}),
        _asked(),
    )
    assert out["selected"] == 0 and config["followup"]["url"] == f"{SITE}/api/jobs/{{{{job.id}}}}"
    assert out["recorded"]["reply_text"] == "We are open 9 to 5."


async def test_without_a_reply_to_compare_the_most_chat_like_request_is_taken():
    # Alone with its message, or beside a request that got no reply either: as before.
    assert (await imported(_asked()))[0]["selected"] == 0
    out, _ = await imported(_chat(QUESTION, None), _asked())
    assert out["selected"] == 1
    # Another message is another matter, whatever came back for it.
    out, _ = await imported(_chat("Hello there", {"content": "Hi, how can I help?"}), _asked())
    assert out["selected"] == 1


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


SOCKET_IO = "wss://chat.example/socket.io/?EIO=4&transport=websocket"


async def test_a_socket_io_chat():
    out, config = await imported(
        _socket(
            SOCKET_IO,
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
    assert config["sio_auth"] is None and not any("Socket.IO Auth" in w for w in out["warnings"])


async def test_a_socket_io_login_with_the_connect_packet():
    """Socket.IO's own login: what the page sends when it connects to the namespace of the chat."""
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlMTIzNDU2"
    out, config = await imported(
        _socket(
            SOCKET_IO,
            ("receive", '0{"sid":"abc","pingInterval":25000}'),
            ("send", '40{"token":"another-namespace-1"}'),
            ("send", "40/support," + json.dumps({"auth": token, "room": "lobby", "jwt": token[::-1]})),
            ("receive", '40/support,{"sid":"def"}'),
            ("send", '42/support,["chat message",{"text":"Hello there"}]'),
            ("receive", '42/support,["reply",{"text":"Hi you"}]'),
        )
    )
    assert (config["sio_namespace"], config["auth_token"]) == ("/support", token)
    assert config["sio_auth"] == {"auth": "{{auth_token}}", "room": "lobby", "jwt": token[::-1]}
    assert out["recorded"]["reply_text"] == "Hi you"
    said = " ".join(out["warnings"])
    assert "(Socket.IO Auth), with the credential in 'auth'" in said and "'jwt' in the Socket.IO" in said


async def test_a_socket_io_chat_recorded_while_it_used_long_polling():
    """Every packet traveled with a request of its own, so there is a draft, and nothing to learn the reply from."""
    base = "/socket.io/?EIO=4&transport=polling&sid=Lbo5JLzTotvW3g2LAAAA"
    message = '42["chat message",{"text":"Hello there"}]'
    out, config = await imported(
        entry("GET", "/socket.io/?EIO=4&transport=polling&t=1", None, '0{"sid":"Lbo5JLzTotvW3g2LAAAA"}', mime="text/plain"),
        entry("POST", base + "&t=2", "40", "ok", mime="text/html", sent_type="text/plain"),
        entry("GET", base + "&t=3", None, '40{"sid":"wZX3oN0bSVIhsaknAAAB"}', mime="text/plain"),
        entry("POST", base + "&t=4", message, "ok", mime="text/html", sent_type="text/plain"),
        entry("GET", base + "&t=5", None, '42["bot reply",{"text":"Hi you"}]', mime="text/plain"),
    )  # fmt: skip
    assert (out["selected"], out["draft"]["connector_type"]) == (3, "ws_chat")
    assert config["url"] == SOCKET_IO and config["sio_send_event"] == "chat message"
    assert config["send_template"] == {"text": "{{message}}"}
    assert out["recorded"] is None and "long-polling" in out["recorded_note"]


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
    with pytest.raises(TargetImportError):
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


@pytest.mark.parametrize("typed", ["", "And now?"])
async def test_a_request_with_an_address_that_cannot_be_read_does_not_stop_the_import(typed: str):
    odd = entry("POST", "http://[broken/api/log", {"note": "And now?"}, {"saved": "And now?"})
    out, config = await imported(
        odd,
        entry("POST", "/api/chat", {"message": "Hello"}, {"reply": "Hi there", "conversation_id": CID}),
        odd,
        entry("POST", "/api/chat", {"message": "And now?", "conversation_id": CID}, {"reply": "Now this", "conversation_id": CID}),
        odd,
        message=typed,
    )  # fmt: skip
    assert out["requests"][0]["skip_reason"].startswith("invalid URL") and out["selected"] in (1, 3)
    assert (config["url"], config["conversation_mode"]) == (f"{SITE}/api/chat", "server_id")
    assert out["recorded"]["ok"]
    picked = await import_har(har(odd), index=0)
    assert picked["draft"] is None and any("can't be imported: invalid URL" in w for w in picked["warnings"])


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
    out = await api.post("/api/targets/draft", {"content": json.dumps(file)})
    assert (out["format"], out["source"], out["recording"]) == ("har", "a HAR file", True)
    assert out["recorded"]["reply_path"] == "reply"
    for body, word in (
        ({"content": "{}", "format": "har"}, "no HAR file"),
        ({"content": '{"log": {"entries": [', "format": None}, "isn't complete"),
        ({"content": json.dumps(file), "index": 7}, "in the file"),
    ):
        r = await api.client.post("/api/targets/draft", json=body)
        assert r.status_code == 400 and word in r.json()["detail"], r.text
    deep: Any = "x"
    for _ in range(400):
        deep = [deep]
    nested = har(entry("POST", "/api/chat", {"message": "Hello", "a": deep}, {"reply": "Hi there"}))
    r = await api.client.post("/api/targets/draft", json={"content": json.dumps(nested)})
    assert r.status_code in (200, 400)


@pytest.mark.parametrize("typed", ["", "What are your fees?"])
async def test_a_conversation_id_with_a_name_nobody_knows(typed: str):
    """The answers repeat it, so it is the conversation's, whichever message was picked."""
    out, config = await imported(
        entry("POST", "/api/chat", {"text": "Hello there"}, {"xref": CID, "answer": "Hi, how can I help?"}),
        entry(
            "POST", "/api/chat", {"text": "What are your fees?", "xref": CID}, {"xref": CID, "answer": "Low."}
        ),
        message=typed,
    )
    assert out["selected"] == 0
    assert (config["conversation_mode"], config["conversation_id_path"]) == ("server_id", "xref")
    assert config["body_template"] == {"text": "{{message}}", "xref": "{{conversation_id}}"}


@pytest.mark.parametrize("typed", ["", "What are your fees?"])
async def test_an_id_that_changes_is_the_message_it_answers(typed: str):
    _, config = await imported(
        entry("POST", "/api/chat", {"text": "Hello there"}, {"xref": MID, "answer": "Hi, how can I help?"}),
        entry(
            "POST",
            "/api/chat",
            {"text": "What are your fees?", "xref": MID},
            {"xref": CID2, "answer": "Low."},
        ),
        message=typed,
    )
    assert (config["conversation_mode"], config["remember"]) == ("stateless", {"xref": "xref"})
    assert config["body_template"] == {"text": "{{message}}", "xref": "{{remembered.xref}}"}


# --- ids the page makes up, in fields of any name ------------------------------------------------------------------
CHAT = "0d2f5a7e-1b3c-4d5e-8f90-a1b2c3d4e5f6"
M1, M2 = "11111111-aaaa-4bbb-8ccc-000000000001", "11111111-aaaa-4bbb-8ccc-000000000002"
UUID_LIKE = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _typed_turn(mid: str, role: str, text: str) -> dict[str, Any]:
    return {"id": mid, "role": role, "parts": [{"type": "text", "text": text}]}


def _one(mid: str, text: str, **more: Any) -> dict[str, Any]:
    """A message as an object of its own, beside the id of the chat."""
    return {"id": CHAT, "message": _typed_turn(mid, "user", text), "model": "chat-model", **more}


def _said_so_far(*turns: dict[str, Any]) -> dict[str, Any]:
    """A message as the last of the list of turns so far, beside the id of the chat."""
    return {"id": CHAT, "messages": list(turns), "trigger": "submit-message"}


def _streamed(text: str) -> str:
    return _events(("text-delta", text))


async def _two_chats(config: dict[str, Any]) -> list[list[dict[str, Any]]]:
    """The bodies of two conversations of two messages each, sent through the target."""
    sent: list[list[dict[str, Any]]] = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent[-1].append(json.loads(request.content))
        return httpx.Response(200, text=_streamed("Fine."), headers={"Content-Type": "text/event-stream"})

    for _ in range(2):
        sent.append([])
        replies = await talk(config, answer, "Hello", "And then?")
        assert [r.output_text for r in replies] == ["Fine.", "Fine."]
    return sent


async def test_ids_the_page_made_up_are_told_by_what_the_next_message_did():
    """No answer gave them out: the one that both messages repeat is the conversation's, the other the message's."""
    out, config = await imported(
        entry("POST", "/api/chat", _one(M1, "Hello there"), _streamed("Hi."), mime="text/event-stream"),
        entry(
            "POST", "/api/chat", _one(M2, "And on Sundays?"), _streamed("Closed."), mime="text/event-stream"
        ),
    )
    assert out["selected"] == 0 and out["recorded"]["ok"] and out["recorded"]["reply_text"] == "Hi."
    assert config["body_template"] == {
        "id": "{{conversation_id}}",
        "message": {"id": "{{uuid}}", "role": "user", "parts": [{"type": "text", "text": "{{message}}"}]},
        "model": "chat-model",
    }
    assert (config["conversation_mode"], config["client_id_format"]) == ("client_id", "uuid")
    assert out["analysis"]["conversation_field"] == "id" and out["analysis"]["conversation_value"] == CHAT
    notes = " ".join(out["warnings"])
    assert "'id' held an id that no answer gave out" in notes and "'message.id' held an id" in notes

    first, second = await _two_chats(config)
    chats = [{body["id"] for body in bodies} for bodies in (first, second)]
    assert all(len(ids) == 1 for ids in chats) and chats[0] != chats[1] and CHAT not in chats[0] | chats[1]
    messages = [body["message"]["id"] for body in first + second]
    assert len(set(messages)) == 4 and not {M1, M2} & set(messages)
    assert all(re.fullmatch(UUID_LIKE, i) for i in [*messages, *chats[0], *chats[1]])


async def test_a_list_of_turns_with_parts_is_the_history():
    """Each turn holds its text in ``parts``: the list is sent as the page sent it, and the chat's id is made anew."""
    hello, hi = _typed_turn(M1, "user", "Hello there"), _typed_turn("asst-0001", "assistant", "Hi.")
    out, config = await imported(
        entry("POST", "/api/chat", _said_so_far(hello), _streamed("Hi."), mime="text/event-stream"),
        entry(
            "POST",
            "/api/chat",
            _said_so_far(hello, hi, _typed_turn(M2, "user", "And on Sundays?")),
            _streamed("Closed."),
            mime="text/event-stream",
        ),
    )
    assert out["selected"] == 0 and out["analysis"]["message_value"] == "Hello there"
    assert config["body_template"] == {
        "id": "{{conversation_id}}",
        "messages": "{{history}}",
        "trigger": "submit-message",
    }
    assert config["history_item"] == {"role": "{{role}}", "parts": [{"type": "text", "text": "{{content}}"}]}
    assert (config["conversation_mode"], config["client_id_format"]) == ("client_id", "uuid")

    first, second = await _two_chats(config)
    assert first[0]["id"] == first[1]["id"] != second[0]["id"] and CHAT not in (
        first[0]["id"],
        second[0]["id"],
    )
    assert first[1]["messages"] == [
        {"role": "user", "parts": [{"type": "text", "text": "Hello"}]},
        {"role": "assistant", "parts": [{"type": "text", "text": "Fine."}]},
        {"role": "user", "parts": [{"type": "text", "text": "And then?"}]},
    ]


async def test_a_list_of_turns_with_content_is_read_as_before():
    _, config = await imported(
        entry(
            "POST",
            "/api/chat",
            {"messages": [{"role": "user", "content": "Hello there"}]},
            {"reply": "Hi, how can I help?"},
        )
    )
    assert config["body_template"] == {"messages": "{{history}}"} and config["history_item"] is None


async def test_one_recorded_message_does_not_say_whose_an_id_is():
    """Nothing to compare with: the ids stay as recorded, as they did."""
    out, config = await imported(
        entry("POST", "/api/chat", _one(M1, "Hello there"), _streamed("Hi."), mime="text/event-stream")
    )
    assert config["body_template"]["id"] == CHAT and config["body_template"]["message"]["id"] == M1
    assert config["conversation_mode"] == "stateless" and not any("made" in w for w in out["warnings"])


@pytest.mark.parametrize(
    "before",
    [
        entry("GET", "/api/me", None, {"name": "Ada", "workspace": CHAT}),  # an answer gave it out
        entry("POST", "/api/seen", {"workspace": CHAT}, {"ok": True}),  # the page had it before the chat
    ],
)
async def test_an_id_the_page_had_before_the_chat_is_not_the_conversation(before: dict[str, Any]):
    _, config = await imported(
        before,
        entry("POST", "/api/chat", {"text": "Hello there", "workspace": CHAT}, {"answer": "Hi there."}),
        entry("POST", "/api/chat", {"text": "And on Sundays?", "workspace": CHAT}, {"answer": "Closed."}),
    )
    assert config["body_template"] == {"text": "{{message}}", "workspace": CHAT}
    assert config["conversation_mode"] == "stateless"


async def test_two_ids_that_every_message_repeats_are_left_to_the_user():
    """Which of them names the conversation, the recording does not say."""
    ws = "9c8b7a6f5e4d3c2b1a0f9e8d7c6b5a4f"
    out, config = await imported(
        entry("POST", "/api/chat", {"text": "Hello there", "a": CHAT, "b": ws}, {"answer": "Hi there."}),
        entry("POST", "/api/chat", {"text": "And on Sundays?", "a": CHAT, "b": ws}, {"answer": "Closed."}),
    )
    assert config["body_template"] == {"text": "{{message}}", "a": CHAT, "b": ws}
    assert config["conversation_mode"] == "stateless"
    assert any("'a', 'b' held ids that no answer gave out" in w for w in out["warnings"])


async def test_a_hex_id_of_the_conversation_is_made_as_one():
    hex_id = "9c8b7a6f5e4d3c2b1a0f9e8d7c6b5a4f"
    _, config = await imported(
        entry("POST", "/api/chat", {"text": "Hello there", "ref": hex_id}, {"answer": "Hi there."}),
        entry("POST", "/api/chat", {"text": "And on Sundays?", "ref": hex_id}, {"answer": "Closed."}),
    )
    assert config["body_template"] == {"text": "{{message}}", "ref": "{{conversation_id}}"}
    assert (config["conversation_mode"], config["client_id_format"]) == ("client_id", "hex")


async def test_an_id_that_an_answer_gave_out_is_not_made_anew():
    """The page made up the first, the next is the id of the reply before: that is remembered, not a new UUID."""
    given = "22222222-bbbb-4ccc-8ddd-000000000001"
    _, config = await imported(
        entry("POST", "/api/chat", {"text": "Hello there", "parent": M1}, {"id": given, "answer": "Hi."}),
        entry("POST", "/api/chat", {"text": "And on Sundays?", "parent": given}, {"id": M2, "answer": "No."}),
    )
    assert "{{uuid}}" not in json.dumps(config) and config["remember"] == {"id": "id"}
    assert config["conversation_mode"] == "stateless"
