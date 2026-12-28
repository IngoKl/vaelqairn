"""ConnectorSession and connector setup: pacing and retries, login retries and caching, the per-target
proxy, and ``${ENV:NAME}`` references (an unset one fails at launch instead of becoming empty)."""

from __future__ import annotations

import asyncio
import itertools
import traceback
from time import monotonic
from typing import Any

import httpx
import pytest
from pydantic import BaseModel, Field

from vaelqairn.connectors import http
from vaelqairn.connectors.base import Connector, ConnectorError, Reply, SendContext
from vaelqairn.connectors.http_chat import HttpChat
from vaelqairn.engine.connect import build_connector
from vaelqairn.engine.conversation import ConnectorSession, _Attempt
from vaelqairn.engine.errors import LaunchError
from vaelqairn.engine.launch import resolve_options
from vaelqairn.engine.limiter import RateLimiter, interval_for
from vaelqairn.modules.batch import BatchModule
from vaelqairn.schemas import RunOptions

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


def test_unset_env_reference_fails_at_launch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VQ_TEST_UNSET_KEY", raising=False)
    target = {"connector_type": "openai_chat", "config": {**OPENAI, "api_key": "${ENV:VQ_TEST_UNSET_KEY}"}}
    with pytest.raises(LaunchError, match="VQ_TEST_UNSET_KEY"):
        build_connector(target)


def test_set_env_reference_resolves(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VQ_TEST_SET_KEY", "sk-test-123")
    target = {"connector_type": "openai_chat", "config": {**OPENAI, "api_key": "${ENV:VQ_TEST_SET_KEY}"}}
    assert build_connector(target).config.api_key == "sk-test-123"


def test_hourly_rate_unit_spaces_requests() -> None:
    assert interval_for(60, "hour") == 60.0
    assert interval_for(30, "minute") == 2.0
    assert interval_for(2, "second") == 0.5
    assert interval_for(None, "hour") == 0.0


def test_a_run_rate_unit_applies_only_with_a_run_rate() -> None:
    target = {"rate_limit": 30, "rate_unit": "minute"}

    def resolved(**options: Any) -> tuple[float | None, str]:
        r = resolve_options(target, RunOptions(**options), BatchModule)
        return r.rate_limit, r.rate_unit

    assert resolved() == (30, "minute")
    # A unit without a rate keeps the target's own pair (not 30 per second).
    assert resolved(rate_unit="second") == (30, "minute")
    assert resolved(rate_limit=5, rate_unit="second") == (5, "second")
    assert resolved(rate_limit=5) == (5, "minute")  # the run's rate in the target's unit
    assert resolved(rate_limit=0, rate_unit="hour")[0] is None  # 0 turns pacing off


@pytest.mark.parametrize("outcome", ["timeout", "network_error"])
def test_timeouts_are_retried_only_when_asked(outcome: str) -> None:
    att = _Attempt(outcome)
    assert not att.retryable()
    assert att.retryable(include_timeouts=True)


def test_rate_limits_and_server_errors_are_always_retryable() -> None:
    assert _Attempt("rate_limited").retryable()
    server = _Attempt("http_error", error=ConnectorError("boom", outcome="http_error", http_status=503))
    assert server.retryable()
    client = _Attempt("http_error", error=ConnectorError("nope", outcome="http_error", http_status=400))
    assert not client.retryable(include_timeouts=True)


async def test_target_proxy_reaches_the_http_factory(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(http, "_transport_override", None)  # a test transport is never proxied
    target = {"connector_type": "openai_chat", "config": {**OPENAI, "proxy_url": "http://127.0.0.1:8080"}}
    session = ConnectorSession(build_connector(target))
    try:
        router = session.factory._transport
        assert isinstance(router, http._ProxyRouter)
        assert router.explicit == "http://127.0.0.1:8080"
    finally:
        await session.aclose()


def mock(handler) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


async def test_rate_limiter_honours_a_pause_set_while_waiting():
    lim = RateLimiter(rate=10)  # one request every 0.1 s
    await lim.acquire()

    async def pause_soon() -> None:
        await asyncio.sleep(0.02)
        lim.pause_for(0.4)  # e.g. a 429 with Retry-After from another conversation

    t0 = monotonic()
    pauser = asyncio.create_task(pause_soon())
    await lim.acquire()  # was already waiting for its 0.1 s slot when the pause arrived
    await pauser
    assert monotonic() - t0 >= 0.38


class _NoConfig(BaseModel):
    pass


class _FlakyLogin(Connector):
    """Login answers 429 once, then works."""

    Config = _NoConfig

    def __init__(self, config: Any = None, *, fail: str = "rate_limited", times: int = 1):
        super().__init__(config or {})
        self.fail, self.times, self.logins = fail, times, 0

    async def setup_run(self, ctx: SendContext) -> None:
        self.logins += 1
        if self.logins <= self.times:
            if self.fail == "rate_limited":
                raise ConnectorError(
                    "Too many logins", outcome="rate_limited", http_status=429, retry_after_s=0
                )
            raise ConnectorError("Wrong password", outcome="app_error", http_status=401, error_code="AUTH")

    async def send(self, ctx: SendContext) -> Reply:
        return Reply(text="hi", http_status=200)


async def test_transient_login_failure_is_retried_not_cached():
    c = _FlakyLogin()
    s = ConnectorSession(c, max_retries=2)
    ex = await s.new_conversation().send("hello")
    assert ex.ok and ex.attempts == 2 and c.logins == 2
    await s.aclose()


async def test_permanent_login_failure_is_cached_without_growing_tracebacks():
    c = _FlakyLogin(fail="auth", times=99)
    s = ConnectorSession(c, max_retries=0)
    for _ in range(5):
        ex = await s.new_conversation().send("hello")
        assert ex.outcome == "error" and ex.error_code == "AUTH"  # no message was refused
    assert c.logins == 1  # wrong credentials are not hammered
    assert s._setup_error is not None
    assert len(traceback.extract_tb(s._setup_error.__traceback__)) < 10
    await s.aclose()


async def test_exchanges_record_when_the_final_attempt_was_sent():
    calls = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(429, headers={"retry-after": "0.2"}, json={})
        return httpx.Response(200, json={"reply": "ok"})

    s = ConnectorSession(HttpChat({"url": "http://bot/chat"}), transport=mock(handler), max_retries=1)
    ex = await s.new_conversation().send("hi")
    await s.aclose()
    assert ex.ok and ex.attempts == 2
    e = ex.extra
    assert e["t_sent_ms"] - e["t_start_ms"] >= 190  # waited for the Retry-After before the final attempt
    assert abs((e["t_received_ms"] - e["t_sent_ms"]) - ex.latency_ms) < 0.05


class _Timed(Connector):
    """Records when each request went out; the first two take long and end together."""

    Config = _NoConfig

    def __init__(self) -> None:
        super().__init__({})
        self.sent: list[float] = []

    async def send(self, ctx: SendContext) -> Reply:
        self.sent.append(monotonic())
        if len(self.sent) == 1:
            await asyncio.sleep(0.45)
        elif len(self.sent) == 2:
            await asyncio.sleep(0.35)  # started 0.1 s later: both slots free up at the same moment
        return Reply(text="ok", http_status=200)


async def test_requests_waiting_for_a_concurrency_slot_still_go_out_evenly_spaced():
    c = _Timed()
    s = ConnectorSession(c, concurrency=2, rate=10)  # one request every 0.1 s, two at a time
    try:
        await asyncio.gather(*(s.new_conversation().send(f"m{i}") for i in range(4)))
    finally:
        await s.aclose()
    gaps = [b - a for a, b in itertools.pairwise(c.sent)]
    assert min(gaps) >= 0.08, gaps  # not two requests at once when both slots free up


class _Chatty(Connector):
    """A plugin connector that logs its own credentials."""

    class Config(BaseModel):
        api_key: str = Field("", json_schema_extra={"x-secret": True})

    async def send(self, ctx: SendContext) -> Reply:
        ctx.log(f"calling with key {self.config.api_key}")
        return Reply(text="ok", http_status=200)


async def test_connector_log_lines_are_scrubbed_of_secrets():
    lines: list[str] = []
    s = ConnectorSession(_Chatty({"api_key": "sk-very-secret-123"}), log=lines.append)
    try:
        await s.new_conversation().send("hi")
    finally:
        await s.aclose()
    assert lines and all("sk-very-secret-123" not in line for line in lines)
    assert "***redacted***" in lines[0]


class _LoginPerConversation(Connector):
    """Logs in when a conversation starts (as with ``session_scope = conversation``) and, like a careless
    plugin, also mints a new conversation id there."""

    Config = _NoConfig

    def __init__(self) -> None:
        super().__init__({})
        self.sent: list[tuple[str | None, str | None]] = []

    async def start_conversation(self, ctx: SendContext) -> None:
        ctx.state["token"] = "tok"
        ctx.state["conversation_id"] = "minted"

    async def send(self, ctx: SendContext) -> Reply:
        self.sent.append((ctx.state.get("token"), ctx.state.get("conversation_id")))
        return Reply(text="ok", http_status=200)


async def test_an_adopted_conversation_that_authenticates_still_logs_in_and_keeps_its_id():
    """Session hijacking as a second account: the other session's id, with this account's login."""
    c = _LoginPerConversation()
    s = ConnectorSession(c)
    try:
        await s.new_conversation(isolated=True, adopt={"conversation_id": "theirs"}).send("hi")
        # an anonymous client adopts the id and sends it without any login
        await s.new_conversation(isolated=True, authenticate=False, adopt={"conversation_id": "theirs"}).send(
            "hi"
        )
        # not isolated (the run's own session): the hook is skipped, as before
        await s.new_conversation(adopt={"conversation_id": "mine"}).send("hi")
    finally:
        await s.aclose()
    assert c.sent == [("tok", "theirs"), (None, "theirs"), (None, "mine")]


async def test_a_plugin_login_that_is_refused_is_an_error_not_a_refusal():
    class Login(Connector):
        Config = _NoConfig

        async def setup_run(self, ctx):
            raise ConnectorError("Wrong password", outcome="app_error", http_status=401)

        async def send(self, ctx):
            raise AssertionError("no message may be sent without the login")

    session = ConnectorSession(Login({}))
    try:
        ex = await session.new_conversation().send("hi")
    finally:
        await session.aclose()
    assert ex.outcome == "error" and "Wrong password" in (ex.error or "")
