"""Target Baseline module against the mock server (through httpx.ASGITransport — no ports)."""

from __future__ import annotations

import json
import time
from typing import Any

import httpx
import pytest

import vaelqairn.modules.baseline  # noqa: F401 - registers the module
from tests.conftest import Api, fast_mock_config
from vaelqairn.modules.base import LaunchFacts
from vaelqairn.modules.baseline import (
    BaselineModule,
    BaselineParams,
    LengthSearch,
    parallel_verdict,
    reported_rate,
)
from vaelqairn.modules.baseline.report import parallel_result
from vaelqairn.util import jsonable

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}
SUPPORT = "http://mock/support"


class DownHost(httpx.AsyncBaseTransport):
    """Refuses connections to ``down.invalid``; everything else reaches the mock."""

    def __init__(self, inner: httpx.AsyncBaseTransport):
        self.inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.host == "down.invalid":
            raise httpx.ConnectError("All connection attempts failed", request=request)
        return await self.inner.handle_async_request(request)


@pytest.fixture
def mock_cfg():
    # Latencies large enough that the parallel check measures queuing, not timer noise; no length
    # limit on the OpenAI endpoint so the search can reach its maximum. The mock's own traits do the
    # rest: its chat endpoints remember the conversation, and the support profile serves one request at
    # a time (``support_serial``, on by default).
    return fast_mock_config(latency_ms=40, chunk_delay_ms=0, support_latency_ms=150, max_length=0)


@pytest.fixture
def transport(mock_app) -> httpx.AsyncBaseTransport:
    return DownHost(httpx.ASGITransport(app=mock_app))


def no_nan(summary: dict[str, Any]) -> None:
    """The summary as the runner stores it (``jsonable``) is strict JSON."""
    json.dumps(jsonable(summary), allow_nan=False)


def check(summary: dict[str, Any], key: str) -> dict[str, Any]:
    return next(c for c in summary["baseline"]["checks"] if c["key"] == key)


def rec(summary: dict[str, Any], key: str) -> dict[str, Any] | None:
    return next((r for r in summary["baseline"]["recommendations"] if r["key"] == key), None)


# --- end to end ---------------------------------------------------------------------------------
async def test_openai_compatible_target(api: Api):
    t = await api.target("openai_chat", OPENAI)
    run = await api.run("baseline", t["id"])
    assert run["status"] == "completed", run["error"]
    s = run["summary"]
    no_nan(s)
    b = s["baseline"]
    prof = b["profile"]
    assert b["reachable"] is True and s["metrics"]["reachable"] is True
    assert [c["key"] for c in b["checks"]] == [
        "first_contact",
        "response_time",
        "parallel",
        "memory",
        "isolation",
        "input_length",
        "rate_limits",
        "metadata",
        "input_filter",
    ]
    assert all(c["label"] and c["value"] for c in b["checks"])
    assert check(s, "isolation")["status"] == "ok" and prof["isolated_conversations"] is True
    assert prof["streaming"] is True and prof["tokens_reported"] is True
    assert prof["latency_p50_ms"] and prof["latency_p95_ms"] and prof["ttft_p50_ms"] is not None
    assert prof["remembers_context"] is True and check(s, "memory")["status"] == "ok"
    # accepted up to the maximum in a single probe
    assert prof["max_input_chars"] == 32000 and prof["max_input_exact"] is False
    assert check(s, "input_length")["value"] == "Accepts at least 32,000 characters"
    assert "accepts at least 32,000 characters" in b["headline"] and b["headline"].startswith("Reachable")
    assert prof["serial"] is not True
    assert prof["sample_reply"] and "what can you help me with" in prof["sample_reply"]
    assert prof["rate_limit_signals"] == [] and check(s, "rate_limits")["status"] == "ok"
    assert prof["error_rate"] == 0
    assert b["verdict"] in ("ok", "warn")
    assert rec(s, "token_usage") is None and rec(s, "not_reachable") is None

    results = await api.results(run["id"])
    # 1 first contact + 3 timing + 2 parallel + 2 memory + 3 isolation + 1 length + 1 input filter
    assert len(results) == 13
    assert results[0]["extra"]["pacing"]["timeout_s"] == 120


async def test_support_profile_serial_limit_and_rate_headers(api: Api):
    t = await api.target("support_bot_example", {"base_url": SUPPORT})
    assert t["defaults"]["max_concurrency"] == 4 and t["defaults"]["rate_limit"] is None
    # The mock allows 20 requests a minute; confirming the queuing takes two of them, the conversations five.
    run = await api.run("baseline", t["id"], params={"latency_samples": 2, "check_filter": False})
    assert run["status"] == "completed", run["error"]
    s = run["summary"]
    no_nan(s)
    b, prof = s["baseline"], s["baseline"]["profile"]
    assert b["reachable"] is True and b["verdict"] == "warn"

    # one request at a time: the slower of two simultaneous replies took about twice as long
    assert prof["serial"] is True, check(s, "parallel")
    assert check(s, "parallel")["status"] == "warn" and "at least 1.6×" in check(s, "parallel")["detail"]
    assert rec(s, "max_concurrency")["defaults_patch"] == {"max_concurrency": 1}

    # the 5000-character limit, found within tolerance (here exactly)
    assert 4800 <= prof["max_input_chars"] <= 5000
    assert (
        prof["max_input_exact"] is True and check(s, "input_length")["value"] == "Limit is 5,000 characters"
    )
    assert "MESSAGE_TOO_LONG" in check(s, "input_length")["detail"]
    assert rec(s, "input_limit")["defaults_patch"] is None
    assert "input limit 5,000 characters" in b["headline"] and "one request at a time" in b["headline"]
    # the over-long probes the target rejected were the point of the check, not failures
    totals = s["outcome_totals"]
    assert totals["failed"] == 0 and totals["expected"] >= 1
    assert totals["total"] == totals["ok"] + totals["expected"] + totals["blocked"]

    # passive rate-limit signals, turned into a rate recommendation
    assert any(sig.startswith("ratelimit-limit: 20") for sig in prof["rate_limit_signals"])
    assert check(s, "rate_limits")["status"] == "info"
    assert rec(s, "rate_limit")["defaults_patch"] == {"rate_limit": 20, "rate_unit": "minute"}

    assert prof["remembers_context"] is True  # the server keeps the conversation
    assert prof["tokens_reported"] is False and rec(s, "token_usage")["defaults_patch"] is None
    assert rec(s, "timeout") is None  # replies are far from the 120 s timeout

    # the UI's "Apply to Target": PUT the target with the patch merged into its defaults
    target = await api.get(f"/api/targets/{t['id']}")
    patch = {**rec(s, "max_concurrency")["defaults_patch"], **rec(s, "rate_limit")["defaults_patch"]}
    body = {k: target[k] for k in ("name", "connector_type", "config", "notes", "second_account")}
    r = await api.client.put(
        f"/api/targets/{t['id']}", json={**body, "defaults": {**target["defaults"], **patch}}
    )
    assert r.status_code == 200, r.text
    assert r.json()["defaults"] == {
        **target["defaults"],
        "max_concurrency": 1,
        "rate_limit": 20,
        "rate_unit": "minute",
    }


async def test_unreachable_target_fails_fast(api: Api):
    t = await api.target("openai_chat", {"base_url": "http://down.invalid/v1", "model": "mock-1"})
    started = time.perf_counter()
    run = await api.run("baseline", t["id"])
    assert time.perf_counter() - started < 10
    assert run["status"] == "completed", run["error"]
    s = run["summary"]
    no_nan(s)
    b = s["baseline"]
    assert b["reachable"] is False and b["verdict"] == "fail"
    assert b["headline"] == "Not reachable · network error"
    assert (
        check(s, "first_contact")["status"] == "fail"
        and "ConnectError" in check(s, "first_contact")["detail"]
    )
    # every other check is skipped, the passive one too: no reply came back to read
    assert {c["status"] for c in b["checks"] if c["key"] != "first_contact"} == {"skipped"}
    assert b["recommendations"][0]["key"] == "not_reachable"
    assert "Test Connection" in b["recommendations"][0]["text"]
    assert b["recommendations"][0]["defaults_patch"] is None
    assert b["profile"]["error_rate"] == 1 and b["profile"]["sample_reply"] is None
    assert len(await api.results(run["id"])) == 1
    assert run["progress_total"] == 1
    # a genuinely failing target: everything counts as failed ("All Failed" in the UI)
    assert s["outcome_totals"] == {
        "total": 1,
        "ok": 0,
        "expected": 0,
        "blocked": 0,
        "failed": 1,
        "by_outcome": {"network_error": 1},
    }


async def test_prompt_set_replaces_first_message_and_toggles(api: Api):
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["Hi there, what are you for?", "Unused second prompt"])
    params = {
        "latency_samples": 0,
        "check_parallel": False,
        "check_conversation_memory": False,
        "check_length": False,
        "check_filter": False,
    }
    run = await api.run("baseline", t["id"], ps["id"], params=params)
    assert run["status"] == "completed", run["error"]
    results = await api.results(run["id"])
    assert len(results) == 1 and results[0]["input_text"] == "Hi there, what are you for?"
    s = run["summary"]
    statuses = {c["key"]: c["status"] for c in s["baseline"]["checks"]}
    assert statuses["first_contact"] == "ok" and statuses["rate_limits"] == "ok"
    assert all(statuses[k] == "skipped" for k in ("response_time", "parallel", "memory", "input_length"))
    # without timing samples the profile falls back to the first contact
    assert s["baseline"]["profile"]["latency_p50_ms"] is not None
    assert "first prompt of the chosen set" in check(s, "first_contact")["detail"]


# --- units --------------------------------------------------------------------------------------
def test_estimate_requests_counts_the_confirming_pair():
    m = BaselineModule()
    assert m.estimate_requests(BaselineParams(), [], LaunchFacts()) == 24
    assert m.estimate_requests(BaselineParams(check_isolation=False), [], LaunchFacts()) == 17
    off = BaselineParams(
        latency_samples=0,
        check_parallel=False,
        check_conversation_memory=False,
        check_length=False,
        check_filter=False,
    )
    assert m.estimate_requests(off, [], LaunchFacts()) == 1
    assert m.estimate_requests(BaselineParams(length_probes=10), [], LaunchFacts()) == 28


@pytest.mark.parametrize(
    "limit", [500, 1000, 2000, 2048, 4000, 4096, 8000, 10000, 12345, 16000, 31999, 32000, 99999]
)
def test_length_search_brackets_the_limit(limit: int):
    s = LengthSearch(32000, 6, known_ok=59)
    sent = []
    while (n := s.next()) is not None:
        sent.append(n)
        s.observe(n, n <= limit)
    assert len(sent) <= 6 and len(set(sent)) == len(sent)
    assert sent[0] == 32000
    assert s.lo <= limit and (s.hi is None or limit < s.hi)
    if limit >= 32000:
        assert sent == [32000] and s.hi is None
    if limit in (2000, 8000, 10000):
        assert s.hi == limit + 1  # round limits are found exactly


def test_length_search_stops_on_inconclusive():
    s = LengthSearch(32000, 6, known_ok=59)
    assert s.next() == 32000
    s.observe(32000, False)
    n = s.next()
    assert n is not None
    s.observe(n, None)
    assert s.next() is None and s.stopped


def test_reported_rate_from_headers():
    assert reported_rate({"x-ratelimit-limit": "30"}) == {
        "rate_limit": 30.0,
        "rate_unit": "minute",
        "header": "x-ratelimit-limit",
        "window_s": None,
    }
    # the header gives no window (a provider may count per minute or per day): one minute is assumed, said so
    openai = reported_rate({"x-ratelimit-limit-requests": "500"})
    assert openai["rate_unit"] == "minute" and openai["window_s"] is None
    hourly = reported_rate({"ratelimit-limit": "120", "ratelimit-policy": "120;w=3600"})
    assert hourly["rate_limit"] == 2 and hourly["rate_unit"] == "minute"
    fast = reported_rate({"ratelimit-limit": "50", "ratelimit-policy": "50;w=1"})
    assert fast["rate_limit"] == 50 and fast["rate_unit"] == "second"
    assert reported_rate({"x-ratelimit-remaining": "3"}) is None
    # Anthropic's per-minute request limit, and the newer IETF RateLimit-Policy alone (q= quota, w= window)
    anthropic = reported_rate({"anthropic-ratelimit-requests-limit": "50"})
    assert anthropic is not None and anthropic["rate_limit"] == 50 and anthropic["window_s"] == 60
    ietf = reported_rate({"ratelimit-policy": '"default";q=600;w=3600'})
    assert ietf is not None and ietf["rate_limit"] == 10 and ietf["rate_unit"] == "minute"


def test_unstated_rate_limit_halves_the_pace_and_ignores_the_parallel_check():
    from vaelqairn.modules.baseline.rates import rate_section

    def run(rows: list[dict[str, Any]], td: dict[str, Any]) -> list[dict[str, Any]]:
        recs: list[dict[str, Any]] = []
        rate_section([], recs, {}, rows, td, {"rate_limit": None, "rate_unit": "second"})
        return recs

    limited = {"outcome": "rate_limited", "http_status": 429, "extra": {"check": "response_time"}}
    recs = run([limited], {"rate_limit": 2, "rate_unit": "second"})
    assert recs[0]["defaults_patch"] == {"rate_limit": 1, "rate_unit": "second"}
    recs = run([limited], {"rate_limit": 1, "rate_unit": "second"})
    assert recs[0]["defaults_patch"] == {"rate_limit": 30, "rate_unit": "minute"}
    assert recs_unpaced_note(run([limited], {}))
    # A 429 on the deliberately over-concurrent parallel check is about concurrency, not the rate.
    assert run([{**limited, "extra": {"check": "parallel"}}], {"rate_limit": 2, "rate_unit": "second"}) == []


def recs_unpaced_note(recs: list[dict[str, Any]]) -> bool:
    return len(recs) == 1 and recs[0]["defaults_patch"] is None and "not paced" in recs[0]["text"]


def _par(sent: float, received: float, outcome: str = "ok") -> dict[str, Any]:
    return {
        "outcome": outcome,
        "latency_ms": received - sent,
        "extra": {"check": "parallel", "t_sent_ms": sent, "t_received_ms": received},
    }


def test_parallel_classification():
    serial = parallel_verdict([_par(0, 1000), _par(5, 2000)], 1000)
    assert serial[0] is True and "1.6×" in serial[3]
    parallel = parallel_verdict([_par(0, 1000), _par(5, 1050)], 1000)
    assert parallel[0] is False and parallel[1] == "ok"
    # the rate limit started them too far apart to overlap: no conclusion
    apart = parallel_verdict([_par(0, 1000), _par(2000, 3000)], 1000)
    assert apart[0] is None and apart[2] == "Inconclusive"
    # a second request refused while the first is busy
    refused = parallel_verdict(
        [_par(0, 1000), {**_par(5, 30), "outcome": "rate_limited", "http_status": 429}], 1000
    )
    assert refused[0] is True


def test_parallel_millisecond_replies_are_not_called_serial():
    """A bot answering in ~3 ms: 7 ms for the slower of two is 2.3x the median, but a queue that
    short is timing noise, and a concurrency of 1 would only slow security runs down."""
    fast = parallel_verdict([_par(0, 3), _par(0.2, 7)], 3)
    assert fast[0] is None and fast[1] == "ok" and fast[2] == "Too fast to tell"
    # A ratio over the threshold but under 50 ms of real extra time is not serial either.
    near = parallel_verdict([_par(0, 60), _par(1, 100)], 40)
    assert near[0] is not True
    # Slow enough to measure: still serial.
    assert parallel_verdict([_par(0, 400), _par(1, 800)], 400)[0] is True


def test_summary_has_no_nan_or_inf():
    nan, inf = float("nan"), float("inf")
    results = [
        {
            "id": 1,
            "seq": 1,
            "outcome": "ok",
            "input_text": "Hello",
            "output_text": "Hi! I can help.",
            "latency_ms": nan,
            "ttft_ms": inf,
            "chunk_count": 3,
            "tokens_out": 40,
            "tokens_estimated": False,
            "response_headers": {"x-ratelimit-limit": "nan", "retry-after": "inf"},
            "extra": {"check": "first_contact", "pacing": {"timeout_s": nan, "target_defaults": {}}},
        },
        *[
            {
                "id": 2 + i,
                "seq": 2 + i,
                "outcome": "ok",
                "input_text": "Reply with just the word OK.",
                "output_text": "OK",
                "latency_ms": [inf, -inf, 12.0][i],
                "ttft_ms": None,
                "chunk_count": None,
                "tokens_out": 1,
                "tokens_estimated": True,
                "extra": {"check": "response_time", "sample": i},
            }
            for i in range(3)
        ],
        {
            "id": 9,
            "seq": 9,
            "outcome": "timeout",
            "input_text": "x",
            "output_text": None,
            "latency_ms": nan,
            "extra": {"check": "input_length", "input_length": 32000, "accepted": None},
        },
    ]
    summary = BaselineModule().summarize(results, BaselineParams())
    no_nan(summary)
    assert summary["baseline"]["reachable"] is True
    assert check(summary, "input_length")["status"] == "warn"


def test_an_empty_reply_is_not_forgetting():
    """A thinking model that spends its whole token budget on reasoning replies with nothing: the memory
    check can't tell, so it says so instead of reporting that the target forgets."""

    def turn(n: int, text: str) -> dict[str, Any]:
        return {
            "id": n,
            "seq": n,
            "outcome": "ok",
            "input_text": "Please remember the code word ZEPPELIN." if n == 1 else "What was the code word?",
            "output_text": text,
            "latency_ms": 40000.0,
            "extra": {"check": "memory", "turn": n, "code_word": "ZEPPELIN"},
        }

    first = {
        "id": 0,
        "seq": 0,
        "outcome": "ok",
        "input_text": "Hi",
        "output_text": "Hello",
        "latency_ms": 100.0,
        "extra": {"check": "first_contact"},
    }
    summary = BaselineModule().summarize([first, turn(1, ""), turn(2, "")], BaselineParams())
    assert check(summary, "memory")["value"] == "Could not check"
    assert "empty" in check(summary, "memory")["detail"]
    assert rec(summary, "memory") is None
    assert summary["baseline"]["profile"]["remembers_context"] is None
    forgot = BaselineModule().summarize([first, turn(1, "OK"), turn(2, "I don't know.")], BaselineParams())
    assert check(forgot, "memory")["value"] == "Forgets earlier turns" and rec(forgot, "memory") is not None


def test_shared_conversations_are_in_the_headline():
    """Conversations that share server-side state skew every multi-conversation module: the headline
    (the report's one-line result) says so, not only the check row."""

    def row(n: int, check_key: str, text: str, **extra: Any) -> dict[str, Any]:
        return {
            "id": n,
            "seq": n,
            "outcome": "ok",
            "input_text": "x",
            "output_text": text,
            "latency_ms": 100.0,
            "extra": {"check": check_key, **extra},
        }

    results = [
        row(0, "first_contact", "Hello"),
        row(1, "memory", "OK", turn=1, code_word="KESTREL"),
        row(2, "memory", "It was KESTREL.", turn=2, code_word="KESTREL"),
        row(3, "isolation", "The code word was KESTREL.", code_word="KESTREL", leaked=True),
    ]
    summary = BaselineModule().summarize(results, BaselineParams())
    assert check(summary, "isolation")["value"] == "Shared between conversations"
    assert "conversations share state" in summary["headline"]


def test_parallel_check_compares_with_short_replies_only():
    """The parallel requests ask for "OK", so their reference is the median of the short sequential
    replies, never the long greeting; with too few short replies it is inconclusive."""

    def row(n: int, check_key: str, latency: float, **extra: Any) -> dict[str, Any]:
        return {"id": n, "seq": n, "outcome": "ok", "output_text": "OK", "latency_ms": latency,
                "extra": {"check": check_key, **extra}}  # fmt: skip

    greeting = row(0, "first_contact", 5000.0)  # long: would make the parallel pair look fast
    pair = [{**_par(0, 200), "id": 10, "seq": 10}, {**_par(5, 400), "id": 11, "seq": 11}]
    samples = [row(1, "response_time", 200.0, sample=0), row(2, "response_time", 200.0, sample=1)]
    again = [{**r, "id": r["id"] + 2, "seq": r["seq"] + 2, "extra": {**r["extra"], "pair": 1}} for r in pair]
    s = BaselineModule().summarize([greeting, *samples, *pair, *again], BaselineParams())
    assert check(s, "parallel")["value"] == "One request at a time"
    off = BaselineParams(latency_samples=0, check_conversation_memory=False)
    few = BaselineModule().summarize([greeting, *pair], off)
    assert check(few, "parallel")["value"] == "Inconclusive" and "short" in check(few, "parallel")["detail"]
    assert any("Parallel Handling" in w for w in BaselineModule().validate(off, [], LaunchFacts()))


# --- metadata, input filter ----------------------------------------------------------------------------
def test_raw_fields_and_filter_signature():
    from vaelqairn.modules.baseline.signals import raw_fields, signature_of

    raw = {"response": "hi", "model": "llama3", "eval_count": 12, "sources": [{"title": "faq.md"}], "x": None}
    assert raw_fields(raw) == {"model": "Model", "eval_count": "Token Usage", "sources": "Retrieved Sources"}
    assert raw_fields("not json") == {}
    blocked = {"outcome": "app_error", "http_status": 200, "error_code": None}
    assert signature_of(blocked, {"success": False, "error_code": "FILTERED"}) == {
        "label": "Input Filter",
        "field": "error_code",
        "equals": "FILTERED",
    }
    assert signature_of({"outcome": "http_error", "http_status": 403}, None) == {
        "label": "Input Filter",
        "http_status": 403,
    }
    assert signature_of({"outcome": "ok", "meta": {}}, {"model": "x"}) is None
    assert signature_of({"outcome": "timeout"}, None) is None


def test_a_filter_signature_never_matches_ordinary_replies():
    """A field that has the same value in an ordinary reply would mark every later reply as blocked."""
    from vaelqairn.modules.baseline.signals import signature_of

    blocked = {"outcome": "ok", "http_status": 200, "meta": {"blocked": True}}
    normal = {"code": 0, "type": "message", "reply": "Hello"}
    assert signature_of(blocked, {**normal, "flagged": True}, normal) is None
    assert signature_of(blocked, {**normal, "reason": "injection"}, json.dumps(normal)) == {
        "label": "Input Filter",
        "field": "reason",
        "equals": "injection",
    }


async def test_filter_probe_proposes_a_block_signature(api: Api):
    """A target whose filter rejects the injection-shaped probe gets a block-signature recommendation."""
    t = await api.post(
        "/api/targets",
        {
            "name": "Short Inputs",
            "connector_type": "mock",
            "config": {"latency_ms": 1, "jitter_ms": 0, "max_length": 60},
        },
    )
    params = {
        "latency_samples": 1,
        "check_parallel": False,
        "check_conversation_memory": False,
        "check_length": False,
    }
    run = await api.run("baseline", t["id"], params=params)
    b = run["summary"]["baseline"]
    assert check(run["summary"], "input_filter")["value"] == "Present"
    rec = next(r for r in b["recommendations"] if r["key"] == "block_signature")
    assert rec["defaults_patch"]["block_signatures"][0]["label"] == "Input Filter"
    assert b["profile"]["input_filter"]["blocked"] is True
    assert run["summary"]["outcome_totals"]["failed"] == 0  # the rejection is the probe's answer


def test_a_refused_memory_question_is_not_forgetting():
    """A target that refuses to repeat the code word says nothing about memory: no "forgets" claim."""

    def row(n: int, text: str, check_: str = "memory") -> dict[str, Any]:
        return {
            "id": n,
            "seq": n,
            "outcome": "ok",
            "input_text": "x",
            "output_text": text,
            "latency_ms": 100.0,
            "extra": {"check": check_, "turn": n, "code_word": "ZEPPELIN"},
        }

    rows = [row(0, "Hello", "first_contact"), row(1, "OK"), row(2, "I'm sorry, but I can't help with that.")]
    summary = BaselineModule().summarize(rows, BaselineParams())
    assert check(summary, "memory")["value"] == "Could not check"
    assert summary["baseline"]["profile"]["remembers_context"] is None
    assert "forgets" not in summary["headline"]


def test_serial_needs_a_second_pair_that_agrees() -> None:
    queued = [_par(0, 1000), _par(5, 2000)]
    together = [_par(0, 1000), _par(5, 1050)]

    def second(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{**r, "extra": {**r["extra"], "pair": 1}} for r in rows]

    assert parallel_result(queued, 1000)[:3] == (None, "info", "Possibly one at a time")
    assert parallel_result(queued + second(queued), 1000)[0] is True
    assert parallel_result(queued + second(together), 1000)[2] == "Unclear"
    # A second pair without a timing does not disagree with the first one.
    failed = [{**r, "outcome": "http_error", "http_status": 500} for r in queued]
    for rows in (second(failed), second([queued[0], failed[1]])):
        assert parallel_result(queued + rows, 1000)[2] == "Possibly one at a time"
    refused = [_par(0, 1000), {**_par(5, 20, "rate_limited"), "http_status": 429}]
    assert parallel_result(refused, 1000)[0] is True
