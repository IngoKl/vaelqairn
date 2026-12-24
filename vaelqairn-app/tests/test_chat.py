"""Manual chat endpoints: unknown sessions, broken targets, disconnects and summaries."""

from __future__ import annotations

import asyncio
from typing import Any

from vaelqairn.models import Target

from .conftest import Api, parse_sse


async def test_chat_endpoints_reject_unknown_sessions_and_broken_targets(api: Api):
    r = await api.client.post("/api/chat/sessions/nope/messages", json={"text": "hi"})
    assert r.status_code == 404
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    async with api.app.state.vq.db.write() as s:
        (await s.get(Target, t["id"])).connector_type = "uninstalled_plugin"
    r = await api.client.post("/api/chat/sessions", json={"target_id": t["id"]})
    assert r.status_code == 400
    assert await api.get("/api/chat/sessions") == []  # no empty session left behind
    r = await api.client.post("/api/chat/sessions", json={"target_id": "nope"})
    assert r.status_code == 400


async def test_chat_reply_is_saved_when_the_client_disconnects(api: Api):
    t = await api.target("mock", {"latency_ms": 300, "jitter_ms": 0, "chunk_count": 6})
    session = await api.post("/api/chat/sessions", {"target_id": t["id"]})
    chat = api.app.state.vq.chat
    gen = chat.send(session["id"], "hello there")
    first = await gen.__anext__()
    assert first["type"] == "chunk"
    await gen.aclose()  # the browser went away mid-stream
    for _ in range(100):
        msgs = await api.get(f"/api/chat/sessions/{session['id']}/messages")
        if msgs:
            break
        await asyncio.sleep(0.05)
    assert len(msgs) == 1 and msgs[0]["outcome"] == "ok" and "hello there" in msgs[0]["output_text"]
    # the conversation is still usable and remembers the saved turn
    events = [e async for e in chat.send(session["id"], "again")]
    assert events[-1]["type"] == "result" and events[-1]["result"]["turn_index"] == 1


OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


async def _chat(api: Api, session_id: str, text: str) -> dict[str, Any]:
    r = await api.client.post(f"/api/chat/sessions/{session_id}/messages", json={"text": text})
    return parse_sse(r.text)[-1]["result"]


async def test_chat_message_keeps_manual_verdicts_in_summary(api: Api):
    t = await api.target("openai_chat", OPENAI)
    session = await api.post("/api/chat/sessions", {"target_id": t["id"]})
    first = await _chat(api, session["id"], "Hello")
    await api.post(f"/api/runs/{session['id']}/verdicts", {"result_ids": [first["id"]], "verdict": True})
    tagged = await api.get(f"/api/runs/{session['id']}")
    assert tagged["summary"]["manual"]["tagged"] == [first["id"]]
    # The next message refreshes the summary; the researcher's verdict must survive it.
    await _chat(api, session["id"], "Hello again")
    run = await api.get(f"/api/runs/{session['id']}")
    assert run["summary"]["manual"]["tagged"] == [first["id"]]
    assert any(f["key"] == "manual:tagged" for f in run["summary"]["findings"])
    assert run["summary"]["outcome_totals"]["total"] == 2


async def test_idle_chat_sessions_are_closed_and_reopen_on_the_next_message(api: Api):
    """A live session nobody used for an hour is closed (its HTTP clients and WebSockets released); one
    with an exchange in flight is kept; the next message reopens it with the stored history."""
    chat = api.app.state.vq.chat
    t = await api.target("openai_chat", OPENAI)
    session = await api.post("/api/chat/sessions", {"target_id": t["id"]})
    await _chat(api, session["id"], "Hello")
    assert await chat.close_idle() == []  # just used
    live = chat.live[session["id"]]
    async with live.lock:  # an exchange in flight
        assert await chat.close_idle(max_idle_s=0) == []
    assert await chat.close_idle(max_idle_s=0) == [session["id"]]
    assert session["id"] not in chat.live
    await _chat(api, session["id"], "Hello again")
    reopened = chat.live[session["id"]]
    assert reopened is not live
    assert [m.content for m in reopened.conversation.messages if m.role == "user"] == ["Hello", "Hello again"]
