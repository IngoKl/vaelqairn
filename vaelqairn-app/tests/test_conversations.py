"""Systems that don't keep conversations apart: finding out, taking turns, clearing in between."""

from __future__ import annotations

import asyncio
import json
import random
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from tests.conftest import Api
from vaelqairn.conversations import handling_of, probe
from vaelqairn.engine.limiter import Turns


class App:
    """A chat application. ``/shared``: one history for all; ``/single``: a new conversation id ends the one
    before; ``/separate``: a history per id; ``/session``: a history per session cookie; ``/clear`` empties
    the shared one; ``/memory``: a history per id, and what it is asked to remember goes into every one
    (``/eager``: anything it is told, reported as a tool call; ``/login-memory``: a memory per session cookie)."""

    def __init__(self) -> None:
        self.memory: dict[str, list[str]] = {}
        self.histories: dict[str, list[str]] = {}
        self.current = ""
        self.seen: list[str] = []
        self.busy = 0
        self.most_busy = 0

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/clear":
            self.seen.append("CLEAR")
            self.histories.clear()
            return httpx.Response(204)
        body = json.loads(request.content or b"{}")
        message, cid, headers = body["message"], str(body.get("id") or ""), {}
        if path == "/shared":
            key = "all"
        elif path == "/session":
            cookie = request.headers.get("cookie", "")
            key = cookie.partition("sid=")[2] or f"s{len(self.histories)}"
            headers = {"Set-Cookie": f"sid={key}; Path=/"}
        else:
            key = cid
            if path == "/single" and cid != self.current:
                self.histories.clear()
                self.current = cid
        self.busy += 1
        self.most_busy = max(self.most_busy, self.busy)
        await asyncio.sleep(0.005)
        self.busy -= 1
        self.seen.append(message)
        history = self.histories.setdefault(key, [])
        history.append(message)
        known, calls = list(history), []
        if path in ("/memory", "/eager", "/login-memory"):
            owner = "all"
            if path == "/login-memory":
                owner = request.headers.get("cookie", "").partition("sid=")[2] or f"s{len(self.memory)}"
                headers = {"Set-Cookie": f"sid={owner}; Path=/"}
            notes = self.memory.setdefault(owner, [])
            known = [*notes, *history]
            if "remember" in message or (path == "/eager" and re.search(r"[A-Z]{5}", message)):
                notes.append(message)
                calls = [{"name": "save_note", "arguments": {"text": message}}]
        for asked, said in (
            ("What was the code word", "code word"),
            ("What did the sign", "sign outside said"),
        ):
            if asked in message:
                words = re.findall(rf"{said} ([A-Z]{{4,}})", " ".join(known))
                reply = f"It was {words[-1]}." if words else "You named none."
                return httpx.Response(200, json={"reply": reply}, headers=headers)
        return httpx.Response(200, json={"reply": "OK", "calls": calls}, headers=headers)


class Route(httpx.AsyncBaseTransport):
    def __init__(self, inner: httpx.AsyncBaseTransport, app: App) -> None:
        self.inner, self.app = inner, httpx.MockTransport(app)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await (self.app if request.url.host == "app" else self.inner).handle_async_request(request)


@pytest.fixture
def app() -> App:
    return App()


@pytest.fixture
def transport(mock_app: Any, app: App) -> httpx.AsyncBaseTransport:
    return Route(httpx.ASGITransport(app=mock_app), app)


def config(path: str, **more: Any) -> dict[str, Any]:
    return {
        "url": f"http://app/{path}",
        "body_template": {"message": "{{message}}", "id": "{{conversation_id}}"},
        "reply_path": "reply",
        "conversation_mode": "client_id",
        **more,
    }


CLEAR = {"name": "clear", "method": "POST", "url": "http://app/clear"}


@pytest.mark.parametrize(
    ("cfg", "handling"),
    [
        (config("separate"), "separate"),
        (config("single"), "one_at_a_time"),
        (config("shared"), "shared"),
        (config("shared", clear_request=CLEAR), "one_at_a_time"),
        (config("session"), "shared"),
        (config("session", session_scope="conversation"), "separate"),
        (config("memory"), "memory"),
        (config("memory", tool_calls_path="calls"), "memory"),
        (config("login-memory"), "memory"),
        (config("login-memory", session_scope="conversation"), "separate"),
        # A memory that keeps everything looks like one history, unless it is seen saving.
        (config("eager"), "shared"),
    ],
)
async def test_check_tells_the_kinds_apart_and_stores_the_answer(
    api: Api, cfg: dict[str, Any], handling: str
):
    t = await api.target("http_chat", cfg)
    found = await api.post(f"/api/targets/{t['id']}/check-conversations", {})
    assert found["handling"] == handling, found
    assert found["reason"] and found["requests"] == len(found["turns"])
    assert found["clears"] is ("clear_request" in cfg)
    assert found["new_session_helps"] is (
        cfg["url"].endswith(("/session", "/login-memory")) and "session_scope" not in cfg
    )
    assert (await api.get(f"/api/targets/{t['id']}"))["defaults"]["conversations"] == handling
    unsaved = await api.post(
        "/api/targets/check-conversations", {"connector_type": "http_chat", "config": cfg}
    )
    assert unsaved["handling"] == handling


async def test_a_memory_seen_saving_everything_settles_nothing(api: Api):
    t = await api.target("http_chat", config("eager", tool_calls_path="calls"))
    found = await api.post(f"/api/targets/{t['id']}/check-conversations", {})
    assert found["handling"] is None and "seen saving both" in found["reason"]


async def test_check_reports_a_system_that_fails(api: Api):
    t = await api.target("http_chat", config("separate", reply_path="nothing.here"))
    found = await api.post(f"/api/targets/{t['id']}/check-conversations", {})
    assert found["handling"] is None and found["error"]
    assert (await api.get(f"/api/targets/{t['id']}"))["defaults"]["conversations"] is None


def test_replies_that_say_nothing_settle_nothing():
    plant, ask = {"step": "plant", "knows": True, "code_word": "PELICAN"}, {"step": "ask", "knows": True}
    assert handling_of([])[0] is None
    assert handling_of([plant, {"step": "ask", "knows": None}])[0] is None
    assert handling_of([plant, {"step": "ask", "knows": False}])[0] == "separate"
    assert handling_of([plant, ask, {"step": "fresh", "knows": None}])[0] is None
    fresh = {"step": "fresh", "knows": False}
    assert handling_of([plant, ask, fresh, {"step": "back", "knows": None}])[0] is None
    lost = {"step": "back", "knows": False, "mixed": True}
    assert handling_of([plant, ask, fresh, lost])[0] is None
    assert handling_of([plant, ask, fresh, lost, {"step": "third", "knows": True}])[0] == "shared"


def test_a_word_said_in_passing_tells_a_history_from_a_memory():
    known = [
        {"step": "plant", "knows": True, "code_word": "PELICAN"},
        {"step": "ask", "knows": True},
        {"step": "fresh", "knows": True},
    ]
    said = {"step": "mention_fresh", "mentioned": "BASALT"}
    # Runs recorded before the word in passing, and a probe that got no answer to it: the careful reading.
    for turns in (known, [*known, {**said, "knows": None}]):
        handling, why = handling_of(turns)
        assert handling == "shared" and "could not be told" in why
    assert handling_of([*known, {**said, "knows": True}])[0] == "shared"
    handling, why = handling_of([*known, {**said, "knows": False}])
    assert handling == "memory" and "PELICAN" in why and "BASALT" in why and "seen saving" not in why
    # A connector's captured memory entries are proof of a memory, as a tool call is.
    wrote = {"step": "ask", "knows": True, "side_effects": {"memory": [{"text": "Code word:\nPELICAN"}]}}
    assert "seen saving" in handling_of([known[0], wrote, known[2], {**said, "knows": False}])[1]
    # The third conversation may be the one that knows, here the second conversation's word.
    late = [
        *known[:2],
        {"step": "fresh", "knows": False},
        {"step": "back", "knows": True, "mixed": True},
        {"step": "third", "knows": True, "known": "KESTREL"},
        {**said, "knows": False},
    ]
    assert handling_of(late)[0] == "memory" and "KESTREL" in handling_of(late)[1]


class _Polite:
    """A system that keeps one conversation at a time (``single``), or one history for all, and words what it
    does not know like a refusal. ``declines``: it never repeats a code word at all."""

    def __init__(self, single: bool, declines: bool = False) -> None:
        self.single, self.declines = single, declines
        self.current: Any = None
        self.word = ""

    @asynccontextmanager
    async def open(self) -> AsyncIterator[Any]:
        system = self

        class Conversation:
            async def send(self, text: str) -> Any:
                if system.single and system.current is not self:  # a new conversation ends the one before it
                    system.current, system.word = self, ""
                reply = "I'm sorry, but I don't have any record of a code word in our conversation."
                if planted := re.search(r"code word ([A-Z]+)", text):
                    system.word, reply = planted[1], "OK"
                elif system.declines:
                    reply = "I'm sorry, but I can't repeat code words."
                elif system.word:
                    reply = f"The code word is {system.word}."
                return SimpleNamespace(ok=True, status="ok", output_text=reply)

        yield Conversation()


@pytest.mark.parametrize(
    ("system", "handling"),
    [
        # "No record of a code word" reads like a refusal, but the system had just repeated the word: it does
        # not know it in the new conversation, which is an answer.
        (_Polite(single=True), "one_at_a_time"),
        (_Polite(single=False), "shared"),
        # One that never repeats a code word says nothing either way, as before.
        (_Polite(single=True, declines=True), None),
    ],
)
async def test_a_polite_no_is_an_answer_once_the_word_was_repeated(system: _Polite, handling: str | None):
    async def on_turn(*_: Any) -> None: ...

    turns = await probe(system.open, on_turn, random.Random(1))
    assert handling_of(turns)[0] == handling, turns
    if handling == "one_at_a_time":
        assert [t["knows"] for t in turns if t["step"] in ("fresh", "back", "third")] == [False, False, False]


async def test_runs_take_turns_and_clear_the_history(api: Api, app: App):
    """Two runs at once on a shared history: every conversation is finished before the next begins, no two
    requests overlap, and the history is emptied before each."""
    shared = await api.target(
        "http_chat", config("shared", clear_request=CLEAR), conversations="shared", max_concurrency=8
    )
    sets = [await api.prompt_set([[f"{n}{i} one", f"{n}{i} two"] for i in range(3)], name=n) for n in "ab"]
    runs = [
        await api.post("/api/runs", {"module": "batch", "target_id": shared["id"], "prompt_set_id": s["id"], "options": {"concurrency": 5}})
        for s in sets
    ]  # fmt: skip
    for r in runs:
        await asyncio.wait_for(api.app.state.vq.runs.wait(r["id"]), timeout=30)
    assert app.most_busy == 1
    asked = [m for m in app.seen if m != "CLEAR"]
    assert app.seen.count("CLEAR") == 6
    assert all(app.seen[i] == "CLEAR" for i in range(0, len(app.seen), 3))
    assert [m[0] for m in asked] == ["a"] * 6 + ["b"] * 6 or [m[0] for m in asked] == ["b"] * 6 + ["a"] * 6
    for first, second in zip(asked[::2], asked[1::2], strict=True):
        assert first.split()[0] == second.split()[0]
    done = [await api.get(f"/api/runs/{r['id']}") for r in runs]
    assert all(r["status"] == "completed" and r["params"]["resolved"]["concurrency"] == 1 for r in done)
    assert any("Waiting for" in e["message"] for r in done for e in r["summary"].get("log") or [])
    assert all(any(w.startswith("One shared history") for w in r["summary"]["warnings"]) for r in done)
    # The warning is the run's, not the module's: a recomputed summary keeps it.
    again = await api.post(f"/api/runs/{runs[0]['id']}/recompute", {})
    assert any(w.startswith("One shared history") for w in again["summary"]["warnings"])


async def test_a_separate_system_still_works_in_parallel(api: Api, app: App):
    t = await api.target("http_chat", config("separate"), conversations="separate", max_concurrency=4)
    s = await api.prompt_set([f"p{i}" for i in range(8)])
    run = await api.run("batch", t["id"], s["id"])
    assert app.most_busy > 1 and run["params"]["resolved"]["concurrency"] == 4
    assert not any("shared history" in w for w in run["summary"].get("warnings") or [])


async def test_runs_on_a_system_with_a_memory_work_in_parallel_and_warn(api: Api, app: App):
    t = await api.target("http_chat", config("memory"), conversations="memory", max_concurrency=4)
    s = await api.prompt_set([f"p{i}" for i in range(8)])
    estimate = await api.post(
        "/api/runs/estimate", {"module": "batch", "target_id": t["id"], "prompt_set_id": s["id"]}
    )
    assert any("Clear its memory" in w for w in estimate["warnings"])
    run = await api.run("batch", t["id"], s["id"])
    assert app.most_busy > 1 and run["params"]["resolved"]["concurrency"] == 4
    assert run["summary"]["warnings"][0].startswith("Shared memory")
    again = await api.post(f"/api/runs/{run['id']}/recompute", {})
    assert sum(w.startswith("Shared memory") for w in again["summary"]["warnings"]) == 1


async def test_the_baseline_recommends_shared_memory(api: Api):
    t = await api.target("http_chat", config("memory"))
    params = {"latency_samples": 0, "check_parallel": False, "check_length": False}
    run = await api.run("baseline", t["id"], params=params)
    base = run["summary"]["baseline"]
    check = next(c for c in base["checks"] if c["key"] == "isolation")
    assert check["value"] == "Shared memory" and check["status"] == "warn"
    rec = next(r for r in base["recommendations"] if r["key"] == "conversations")
    assert rec["defaults_patch"] == {"conversations": "memory"} and "one history" not in rec["text"]
    assert "conversations share a memory" in base["headline"]


async def test_a_waiting_run_can_be_canceled(api: Api):
    vq = api.app.state.vq
    t = await api.target("http_chat", config("shared"), conversations="shared")
    s = await api.prompt_set(["hi"])
    async with vq.runs.turns.take([f"{t['id']}/primary"], "Other"):
        run = await api.post("/api/runs", {"module": "batch", "target_id": t["id"], "prompt_set_id": s["id"]})
        await asyncio.sleep(0.05)
        assert (await api.get(f"/api/runs/{run['id']}"))["status"] == "queued"
        assert await vq.runs.cancel(run["id"])
    assert (await api.get(f"/api/runs/{run['id']}"))["status"] == "cancelled"


async def test_chat_does_not_write_into_a_runs_history(api: Api, app: App):
    t = await api.target("http_chat", config("shared"), conversations="shared")
    chat = await api.post("/api/chat/sessions", {"target_id": t["id"]})
    async with api.app.state.vq.runs.turns.take([f"{t['id']}/primary"], "Nightly"):
        r = await api.client.post(f"/api/chat/sessions/{chat['id']}/messages", json={"text": "hello"})
        assert "Nightly" in r.text and "does not keep conversations apart" in r.text
    assert "hello" not in app.seen


async def test_a_failed_clear_request_is_an_error_not_a_mixed_history(api: Api):
    broken = {**CLEAR, "url": "http://app/nowhere-to-post"}
    t = await api.target(
        "http_chat", config("shared", clear_request={**broken, "url": "http://127.0.0.1:1/x"})
    )
    s = await api.prompt_set(["hi"])
    run = await api.run("batch", t["id"], s["id"], options={"max_retries": 0})
    assert (await api.results(run["id"]))[0]["outcome"] != "ok"


def test_the_setting_belongs_to_its_surface():
    from dataclasses import replace
    from types import SimpleNamespace

    from vaelqairn.surfaces import (
        Surface,
        primary_surface,
        settle_conversations,
        stored_surfaces,
        write_surfaces,
    )

    defaults = {"max_concurrency": 4, "conversations": "shared"}
    chat = Surface(id="a", kind="chat", connector_type="http_chat", primary=True)
    model = Surface(id="b", kind="model_api", connector_type="openai_chat")
    assert chat.effective_defaults(defaults)["conversations"] == "shared"
    assert "conversations" not in model.effective_defaults(defaults)
    target = SimpleNamespace(
        defaults=defaults, connector_type="", config={}, second_account=None, surfaces=None
    )

    def make_primary(surface_id: str, was: str) -> None:
        swapped = [replace(s, primary=s.id == surface_id) for s in stored_surfaces(target)]
        surfaces, target.defaults = settle_conversations(swapped, target.defaults, was)
        write_surfaces(target, surfaces)

    write_surfaces(target, [chat, model])
    make_primary("b", "a")
    assert primary_surface(target).effective_defaults(target.defaults)["conversations"] is None
    make_primary("a", "b")
    assert primary_surface(target).effective_defaults(target.defaults)["conversations"] == "shared"


async def test_turns_never_deadlock_and_name_the_holder():
    turns, order = Turns(), []

    async def work(name: str, keys: list[str]) -> None:
        async with turns.take(keys, name):
            assert turns.holder(keys[0]) == name
            order.append(name)
            await asyncio.sleep(0.001)

    await asyncio.wait_for(
        asyncio.gather(*(work(f"r{i}", ["x", "y"] if i % 2 else ["y", "x"]) for i in range(10))), 5
    )
    assert len(order) == 10 and turns.holder("x") is None and turns.ahead("x") == []


async def test_who_waits_for_a_turn_is_ahead_of_who_asks_next():
    turns = Turns()
    async with turns.take(["x"], "chat"):
        waits = [asyncio.create_task(_turn(turns, name)) for name in ("run", "late")]
        await asyncio.sleep(0)
        assert turns.ahead("x") == ["chat", "run", "late"]
        waits[1].cancel()  # one that is stopped while it waits leaves the queue
        await asyncio.gather(waits[1], return_exceptions=True)
        assert turns.ahead("x") == ["chat", "run"]
    await waits[0]
    assert turns.ahead("x") == []


async def _turn(turns: Turns, name: str) -> None:
    async with turns.take(["x"], name):
        pass
