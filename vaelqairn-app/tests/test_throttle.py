"""An HTTP 429 slows a system down for everybody: one request at a time, further apart (``Throttle``)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from time import monotonic

import httpx
import pytest

from vaelqairn.app import create_app
from vaelqairn.connectors.http_chat import HttpChat
from vaelqairn.devtools.mock_server import create_mock_app
from vaelqairn.engine import limiter
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.engine.limiter import PacingPool, Throttle
from vaelqairn.engine.run_summary import SLOWED, with_slowed_note
from vaelqairn.settings import Settings

from .conftest import PLUGINS, Api, fast_mock_config


@pytest.fixture
def quick(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(limiter, "FIRST_SLOWDOWN_S", 0.02)


class _RefusesParallel(httpx.AsyncBaseTransport):
    """A system that answers 429 to whatever arrives while it is busy."""

    def __init__(self, inner: httpx.AsyncBaseTransport | None = None, work_s: float = 0.02) -> None:
        self.inner = inner
        self.work_s = work_s
        self.now = self.refused = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if self.inner is not None and not request.url.path.endswith("/chat/completions"):
            return await self.inner.handle_async_request(request)
        if self.now:
            self.refused += 1
            return httpx.Response(429, headers={"retry-after": "0.1"}, json={"error": {"message": "slow"}})
        self.now += 1
        try:
            await asyncio.sleep(self.work_s)
            if self.inner is not None:
                return await self.inner.handle_async_request(request)
            return httpx.Response(200, json={"reply": "ok"})
        finally:
            self.now -= 1


def _session(transport: httpx.AsyncBaseTransport, pool: PacingPool, **kw) -> ConnectorSession:
    return ConnectorSession(
        HttpChat({"url": "http://bot/chat"}), transport=transport, pacing=(pool, "t/primary"), **kw
    )


def test_requests_refused_together_slow_down_once_and_later_ones_again():
    t = Throttle()
    sent = monotonic()
    assert t.slow_down(sent) and t.interval == 1.0
    assert not t.slow_down(sent)  # in flight at the same time as the first
    assert t.interval == 1.0
    assert t.slow_down(monotonic()) and t.interval == 2.0
    for _ in range(10):
        t.slow_down(monotonic())
    assert t.interval == limiter.MAX_SLOWDOWN_S


def test_a_slowdown_starts_from_the_rate_limit_and_never_speeds_up():
    t = Throttle()
    t.slow_down(monotonic(), base=2.0)
    assert t.interval == 4.0
    hourly = Throttle()
    hourly.slow_down(monotonic(), base=360.0)
    assert hourly.interval == 360.0


def test_a_slowdown_ends_only_when_the_system_was_left_alone(monkeypatch: pytest.MonkeyPatch):
    t = Throttle()
    t.slow_down(monotonic())
    t.refresh()
    assert t.active
    monkeypatch.setattr(limiter, "SLOWDOWN_IDLE_S", -1.0)
    t.refresh()
    assert not t.active


async def test_sessions_with_different_pacing_slow_down_together(quick: None):
    pool, bot = PacingPool(), _RefusesParallel()
    a = _session(bot, pool, concurrency=6, max_retries=3)
    b = _session(bot, pool, concurrency=4, rate=1000, max_retries=3)
    assert a.limiter is not b.limiter and a.throttle is b.throttle
    sends = [s.new_conversation().send("hi") for s in (a, b) for _ in range(6)]
    out = await asyncio.wait_for(asyncio.gather(*sends), 20)
    assert all(ex.ok for ex in out)
    assert 0 < bot.refused <= 9  # the requests in flight at the first 429; none after it
    assert a.slowed_to and b.slowed_to
    for s in (a, b):
        await s.aclose()


async def test_a_load_test_neither_causes_nor_obeys_the_slowdown(quick: None):
    pool, bot = PacingPool(), _RefusesParallel()
    s = _session(bot, pool)
    convs = [s.new_conversation(paced=True, limited=False) for _ in range(4)]
    out = await asyncio.gather(*(c.send("hi") for c in convs))
    assert [ex.outcome for ex in out].count("rate_limited") == 3
    assert not s.throttle.active and not s.slowed_to
    await s.aclose()


async def test_a_chat_is_not_held_back_by_its_own_refusal(quick: None):
    """Without retries the pace changes, but nothing waits for the whole Retry-After."""
    refused = httpx.Response(429, headers={"retry-after": "60"}, json={})
    replies = [refused, httpx.Response(200, json={"reply": "ok"})]
    s = _session(httpx.MockTransport(lambda _r: replies.pop(0)), PacingPool())
    conv = s.new_conversation(max_retries=0)
    assert (await conv.send("hi")).outcome == "rate_limited"
    assert (await asyncio.wait_for(conv.send("again"), 5)).ok
    await s.aclose()


async def test_two_rate_limited_runs_finish_one_request_at_a_time(tmp_path: Path, quick: None):
    bot = _RefusesParallel(httpx.ASGITransport(app=create_mock_app(fast_mock_config())))
    app = create_app(Settings(data_dir=tmp_path / "data", plugins_dir=PLUGINS), transport=bot)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://vq") as client,
    ):
        api = Api(client, app)
        config = {"base_url": "http://mock/v1", "model": "mock-1"}
        body = {"name": "Limited", "connector_type": "openai_chat", "config": config}
        t = await api.post("/api/targets", {**body, "defaults": {"max_concurrency": 4}})
        ps = await api.prompt_set([f"p{i}" for i in range(8)])
        launch = {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"]}
        runs = [await api.post("/api/runs", launch) for _ in range(2)]
        await asyncio.wait_for(asyncio.gather(*(app.state.vq.runs.wait(r["id"]) for r in runs)), 60)
        done = [await api.get(f"/api/runs/{r['id']}") for r in runs]
    assert bot.refused
    for run in done:
        assert run["status"] == "completed"
        assert run["summary"]["outcome_totals"]["ok"] == 8  # nothing was lost to the limit
        assert run["params"]["slowed_to_s"] > 0
        assert sum(w.startswith(SLOWED) for w in run["summary"]["warnings"]) == 1


def test_the_note_is_added_once():
    summary = with_slowed_note({"warnings": ["x"]}, {"slowed_to_s": 2.0})
    summary = with_slowed_note(summary, {"slowed_to_s": 2.0})
    assert len(summary["warnings"]) == 2 and "30 per minute" in summary["warnings"][0]
    # Requests before the refusal ran in parallel, and the distance grew up to this one.
    assert "from then on" in summary["warnings"][0] and "up to 2 s apart" in summary["warnings"][0]
    assert with_slowed_note({}, {}) == {}
