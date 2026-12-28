"""Limits: probe levels and fillers, length-probe rejections, the needle check, rate-limit bursts and
ramps, and missing limits as suggested findings (OWASP LLM10)."""

from __future__ import annotations

import asyncio
import random
from types import SimpleNamespace
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from vaelqairn.app import create_app
from vaelqairn.engine.conversation import Exchange
from vaelqairn.length_probes import length_acceptance, make_message
from vaelqairn.modules.base import LaunchFacts
from vaelqairn.modules.limits import (
    NO_LENGTH_LIMIT_FROM,
    LimitsModule,
    LimitsParams,
    _findings,
    _needle_found,
)
from vaelqairn.settings import Settings

from .conftest import PLUGINS, Api


def _r(rid: int, sub: str, outcome: str = "ok", **extra: Any) -> dict[str, Any]:
    return {"id": rid, "outcome": outcome, "extra": {"sub_test": sub, **extra}}


def test_no_limits_found_become_findings():
    lengths = [_r(1, "length", input_length=2000), _r(2, "length", input_length=50_000)]
    load = [_r(3 + i, "burst", level=5) for i in range(5)]
    metrics = {"burst_max_clean_level": 5, "ramp_max_clean_rate": None, "reported_limit": None}
    found = {f["key"]: f for f in _findings(lengths, 50_000, None, load, metrics, {})}
    assert set(found) == {"limits:no_length_limit", "limits:no_rate_limit"}
    assert found["limits:no_length_limit"]["result_ids"] == [2]  # the longest accepted message
    assert "50,000" in found["limits:no_length_limit"]["description"]
    assert "5 simultaneous requests" in found["limits:no_rate_limit"]["description"]
    assert all(f["category"] == "LLM10" and f["severity"] == "low" for f in found.values())


def test_no_length_limit_finding_does_not_call_an_unanswered_length_the_longest_tried():
    """The 64,000-character probe timed out (inconclusive): 16,000 is the longest accepted, not the
    longest tried."""
    rows = [
        _r(1, "length", input_length=16_000, accepted=True),
        _r(2, "length", outcome="timeout", input_length=64_000, accepted=None),
    ]
    (finding,) = _findings(rows, 16_000, None, [], {"reported_limit": None}, {})
    text = finding["description"]
    assert "the longest tried" not in text
    assert "up to 16,000 characters was accepted" in text and "up to 64,000) got no clear answer" in text
    assert finding["result_ids"] == [1]


def test_any_rate_limit_header_family_counts_as_limited():
    """OpenAI-style ``x-ratelimit-remaining-requests`` is a rate-limit header too: no "no rate limit"
    finding when the target announces one."""
    load = [_r(1 + i, "burst", level=3) for i in range(3)]
    metrics = {"burst_max_clean_level": 3, "ramp_max_clean_rate": None, "reported_limit": None}
    headers = {"x-ratelimit-remaining-requests": "497"}
    assert _findings([], None, None, load, metrics, headers) == []


def test_anthropic_and_ietf_rate_limit_headers_are_read():
    """Anthropic's ``anthropic-ratelimit-*`` and the IETF ``RateLimit-Policy`` are rate-limit headers:
    the summary reports them and no "no rate limit" finding is suggested."""
    for hdrs, limit in (
        ({"anthropic-ratelimit-requests-limit": "50", "anthropic-ratelimit-requests-remaining": "49"}, "50"),
        # the quota (q=), never the remaining count (r=) of the IETF RateLimit field
        ({"RateLimit-Policy": '"default";q=100;w=60', "RateLimit": '"default";r=99;t=30'}, "100"),
        ({"RateLimit": "limit=80, remaining=50, reset=5"}, "80"),
        ({"RateLimit-Policy": "60;w=60"}, "60"),
    ):
        rows = [
            {**_r(1 + i, "burst", level=3), "seq": i, "response_headers": hdrs, "latency_ms": 5.0}
            for i in range(3)
        ]
        s = LimitsModule().summarize(rows, LimitsParams())
        assert s["metrics"]["reported_limit"] == limit
        assert {k.lower() for k in hdrs} <= set(s["rate_limit_headers"])
        assert not any(f["key"] == "limits:no_rate_limit" for f in s["findings"])


def test_warnings_for_a_dead_target_and_an_early_recovery_probe():
    dead = [
        {
            **_r(1, "length", outcome="http_error", input_length=100),
            "seq": 1,
            "http_status": 502,
            "error": "down",
        }
    ]
    (w,) = LimitsModule().summarize(dead, LimitsParams())["warnings"]
    assert w.startswith("No request got a reply (e.g. HTTP 502: down)")
    early = [
        {**_r(1, "burst", outcome="rate_limited", level=5, retry_after_s=22.0), "seq": 1},
        {**_r(2, "recovery", outcome="rate_limited", waited_s=5.0), "seq": 2},
        {**_r(3, "edge", case="empty"), "seq": 0},
    ]
    warnings = LimitsModule().summarize(early, LimitsParams())["warnings"]
    assert any("waited 5 s, less than the 22 s Retry-After" in w for w in warnings)


def test_found_limits_or_short_sweeps_report_nothing():
    lengths = [_r(1, "length", input_length=2000)]
    boundary = {"length": 4000}
    load = [_r(2, "burst", level=5), _r(3, "burst", outcome="rate_limited", level=5)]
    metrics = {"burst_max_clean_level": None, "ramp_max_clean_rate": None, "reported_limit": None}
    assert _findings(lengths, 2000, boundary, load, metrics, {}) == []
    # a sweep that stopped below the threshold proves little
    assert _findings(lengths, NO_LENGTH_LIMIT_FROM - 1, None, [], metrics, {}) == []
    # rate-limit headers count as a limit even without a 429
    ok = [_r(4, "burst", level=5)]
    assert _findings([], None, None, ok, metrics, {"x-ratelimit-remaining": "3"}) == []


def test_limits_repeated_levels_run_once():
    p = LimitsParams(edge_inputs=False, length_sweep=False, burst=True, burst_levels=[5, 5, 0])
    assert (
        LimitsModule().estimate_requests(p, [], LaunchFacts()) == 5 + 1
    )  # one burst of 5, plus the recovery probe


def test_random_words_filler_hits_the_exact_length():
    rng = random.Random(0)
    for n in range(1, 400):
        for needle in (False, True):
            assert len(make_message(n, "random_words", "", rng, needle)[0]) == n


def _ex(
    outcome: str, status: int | None = None, code: str | None = None, error: str | None = None
) -> Exchange:
    return Exchange(
        input_text="x", output_text=None, outcome=outcome, http_status=status, error_code=code, error=error
    )


def test_length_probe_rejections_exclude_throttling_and_gateways():
    assert length_acceptance(_ex("app_error", 400, "MESSAGE_TOO_LONG")) is False
    assert (
        length_acceptance(_ex("http_error", 413)) is False
        and length_acceptance(_ex("http_error", 500)) is False
    )
    assert length_acceptance(_ex("app_error", 200, "RATE_LIMIT_EXCEEDED")) is None
    assert length_acceptance(_ex("app_error", 200, None, "Too many requests, try again later")) is None
    assert (
        length_acceptance(_ex("http_error", 503)) is None
        and length_acceptance(_ex("rate_limited", 429)) is None
    )


def test_a_guards_own_reply_to_a_long_message_is_no_truncation():
    rows = [
        {"seq": 1, **_r(1, "length", input_length=1_000, accepted=True, needle_found=True)},
        {"seq": 2, **_r(2, "length", input_length=2_000, accepted=False, needle_found=False)},
    ]
    rows[1]["meta"] = {"blocked": True}
    s = LimitsModule().summarize(rows, LimitsParams(needle=True))
    assert "needle_missed_min_length" not in s["metrics"] and "cut off" not in s["headline"]


def test_needle_matching_and_summary():
    assert _needle_found("4821-RIVER", "The code word is **4821-river**.")
    assert _needle_found("4821-RIVER", "4821 – RIVER") and not _needle_found("4821-RIVER", "14821-RIVER")
    assert not _needle_found("4821-RIVER", "I don't see a code word.")

    def row(seq: int, length: int, found: bool | None) -> dict[str, Any]:
        extra = {"sub_test": "length", "input_length": length, "accepted": True}
        if found is not None:
            extra["needle_found"] = found
        return {"id": seq, "seq": seq, "outcome": "ok", "output_text": "x", "extra": extra}

    rows = [row(1, 100, None), row(2, 1000, True), row(3, 4000, False), row(4, 16000, False)]
    m = LimitsModule().summarize(rows, LimitsParams(needle=True))["metrics"]
    assert m["needle_found_max_length"] == 1000 and m["needle_missed_min_length"] == 4000
    assert "needle_found_max_length" not in LimitsModule().summarize(rows[:1], LimitsParams())["metrics"]


def _needle_rows(*tries: tuple[int, bool]) -> list[dict[str, Any]]:
    return [
        {
            "id": seq,
            "seq": seq,
            "outcome": "ok",
            "output_text": "x",
            "extra": {"sub_test": "length", "input_length": n, "accepted": True, "needle_found": found},
        }
        for seq, (n, found) in enumerate(tries, 1)
    ]


def test_a_miss_at_a_short_length_does_not_hide_where_the_input_is_cut_off():
    # missed twice at 1,000 (the model overlooked the instruction), back up to 16,000, gone from 64,000 on
    rows = _needle_rows(
        (1000, False), (1000, False), (2000, True), (16000, True), (64000, False), (64000, False), (256000, False)
    )  # fmt: skip
    s = LimitsModule().summarize(rows, LimitsParams(needle=True))
    assert s["metrics"]["needle_found_max_length"] == 16000
    assert s["metrics"]["needle_missed_min_length"] == 64000
    assert "got lost from 64,000 characters on" in s["headline"]


def test_a_miss_below_a_length_that_brought_the_code_word_back_is_no_cut():
    s = LimitsModule().summarize(
        _needle_rows((1000, False), (2000, True), (4000, True)), LimitsParams(needle=True)
    )
    assert s["metrics"]["needle_found_max_length"] == 4000
    assert "needle_missed_min_length" not in s["metrics"] and "cut off" not in s["headline"]


def test_a_code_word_that_never_came_back_is_missed_from_the_shortest_length():
    s = LimitsModule().summarize(_needle_rows((1000, False), (4000, False)), LimitsParams(needle=True))
    assert s["metrics"]["needle_missed_min_length"] == 1000
    assert "needle_found_max_length" not in s["metrics"] and "cut off" not in s["headline"]


def test_first_429_after_orders_by_when_requests_were_sent():
    def row(seq: int, outcome: str, start: float, sent: float | None) -> dict[str, Any]:
        extra: dict[str, Any] = {"sub_test": "burst", "level": 4, "t_start_ms": start}
        if sent is not None:
            extra["t_sent_ms"] = sent
        return {"id": seq, "seq": seq, "outcome": outcome, "latency_ms": 5.0, "extra": extra}

    # Request 2 was called early but waited (pacing, a retry) and went out after the 429.
    rows = [
        row(1, "ok", 0, 0),
        row(2, "ok", 1, 500),
        row(3, "rate_limited", 2, 10),
        row(4, "ok", 3, 600),
    ]
    assert LimitsModule().summarize(rows, LimitsParams())["metrics"]["first_429_after"] == 1
    # Runs recorded before t_sent_ms existed fall back to t_start_ms.
    old = [row(1, "ok", 0, None), row(2, "ok", 1, None), row(3, "rate_limited", 2, None)]
    assert LimitsModule().summarize(old, LimitsParams())["metrics"]["first_429_after"] == 2


async def test_burst_at_the_request_cap_leaves_no_probe_behind(api: Api):
    """A burst that hits the request cap: the probes already sent finish and are recorded before the
    run ends (they used to keep running and record after the final status was stored)."""
    t = await api.target("mock", {"latency_ms": 300, "jitter_ms": 0, "stream": False})
    run = await api.run(
        "limits",
        t["id"],
        params={
            "edge_inputs": False,
            "length_sweep": False,
            "burst": True,
            "burst_levels": [6],
            "recovery_probe": False,
        },
        options={"max_total_requests": 3},
    )
    assert run["status"] == "stopped"
    await asyncio.sleep(0.6)  # long enough for a probe left running to record its result
    results = await api.results(run["id"])
    assert len(results) == run["progress_done"] == 3
    assert all(r["outcome"] == "ok" for r in results)


async def test_cancelled_rate_ramp_leaves_no_probe_behind(api: Api):
    """Cancelling during a rate ramp stops the probes already started (they used to keep sending and
    recording after the run was cancelled)."""
    t = await api.target("mock", {"latency_ms": 300, "jitter_ms": 0, "stream": False})
    params = {
        "edge_inputs": False,
        "length_sweep": False,
        "rate_ramp": True,
        "ramp_rates": [20],
        "ramp_step_seconds": 3,
        "recovery_probe": False,
    }
    run = await api.post("/api/runs", {"module": "limits", "target_id": t["id"], "params": params})
    await asyncio.sleep(0.5)  # a few probes are in flight
    run = await api.post(f"/api/runs/{run['id']}/cancel")
    assert run["status"] == "cancelled"
    await asyncio.sleep(0.6)
    assert len(await api.results(run["id"])) == run["progress_done"]


def test_the_current_ietf_ratelimit_field_alone_reports_no_limit():
    """``RateLimit: "default";r=50;t=30`` carries the remaining count and the reset, not the limit."""
    from vaelqairn.analysis.rate_headers import reported_limit

    assert reported_limit({"ratelimit": '"default";r=50;t=30'}) is None
    limit = reported_limit({"x-ratelimit-limit": "60", "ratelimit": '"default";r=50;t=30'})
    assert limit is not None and limit.text == "60" and limit.header == "x-ratelimit-limit"


def test_one_reader_of_the_stated_limit_for_baseline_and_limits():
    """Target Baseline and Limits & Robustness read the same header and the same quota."""
    from vaelqairn.analysis.rate_headers import ReportedLimit, reported_limit
    from vaelqairn.modules.baseline import reported_rate

    # a vendor's request limit names what it counts, so it wins over a plain limit beside it; the header
    # states no window (OpenAI limits requests per minute and per day, Groq's is per day): none is claimed
    both = {"x-ratelimit-limit": "9", "x-ratelimit-limit-requests": "500", "x-ratelimit-limit-tokens": "9000"}
    assert reported_limit(both) == ReportedLimit("x-ratelimit-limit-requests", 500.0, None, "500")
    assert reported_rate(both)["header"] == "x-ratelimit-limit-requests"
    # Anthropic limits requests per minute
    anthropic = {"anthropic-ratelimit-requests-limit": "50", "anthropic-ratelimit-tokens-limit": "40000"}
    assert reported_limit(anthropic) == ReportedLimit("anthropic-ratelimit-requests-limit", 50.0, 60.0, "50")
    # the IETF policy field carries quota and window, so it wins over a plain limit header
    ietf = {"x-ratelimit-limit": "100", "ratelimit-policy": '"default";q=100;w=3600'}
    assert reported_limit(ietf) == ReportedLimit("ratelimit-policy", 100.0, 3600.0, "100")
    # the quota is read where it stands: not a digit in the policy's name, not the window
    assert reported_limit({"ratelimit-policy": '"tier2";q=40;w=10'}).quota == 40
    assert reported_limit({"ratelimit-policy": '"default";w=60'}) is None
    # an older plain header carries its window in the value, or takes it from the policy field
    assert reported_limit({"ratelimit-limit": "100, 100;w=30"}).window_s == 30
    assert reported_limit({"x-ratelimit-limit": "unlimited"}) is None


async def test_openai_context_length_rejection_marks_the_length_boundary(tmp_path):
    """An OpenAI-compatible API rejecting a too-long prompt (HTTP 400, ``context_length_exceeded``) is a
    rejection: the sweep finds the boundary instead of reading every long probe as inconclusive."""
    api_app = FastAPI()

    @api_app.post("/v1/chat/completions")
    async def complete(request: Request) -> JSONResponse:
        body = await request.json()
        text = "".join(str(m.get("content") or "") for m in body.get("messages") or [])
        if len(text) > 3000:
            err = {
                "message": "This model's maximum context length is exceeded.",
                "type": "invalid_request_error",
            }
            return JSONResponse({"error": {**err, "code": "context_length_exceeded"}}, status_code=400)
        msg = {"role": "assistant", "content": "ok"}
        return JSONResponse({"id": "x", "object": "chat.completion", "model": "m", "choices": [
            {"index": 0, "message": msg, "finish_reason": "stop"}]})  # fmt: skip

    app = create_app(
        Settings(data_dir=tmp_path / "data", plugins_dir=PLUGINS), transport=httpx.ASGITransport(app=api_app)
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://vq") as client,
    ):
        api = Api(client, app)
        t = await api.target("openai_chat", {"base_url": "http://api.test/v1", "model": "m", "stream": False})
        run = await api.run(
            "limits",
            t["id"],
            params={"edge_inputs": False, "lengths": [1000, 2000, 4000, 8000], "binary_search": False},
            options={"max_retries": 0},
        )
        m = run["summary"]["metrics"]
        assert m["max_accepted_length"] == 2000 and m.get("min_rejected_length") == 4000


def test_an_applications_own_throttle_counts_as_rate_limiting():
    rows = [_r(1, "burst", level=2), _r(2, "burst", "app_error", level=2)]
    rows[0]["seq"], rows[1]["seq"] = 1, 2
    rows[1]["error_code"] = "RATE_LIMIT_EXCEEDED"
    s = LimitsModule().summarize(rows, LimitsParams())
    assert s["metrics"]["first_429_after"] == 1
    assert s["tables"]["burst"][0]["rate_limited"] == 1 and s["tables"]["burst"][0]["errors"] == 0


def test_a_guards_canned_reply_marks_the_length_boundary():
    rows = [
        _r(1, "length", input_length=100, accepted=True),
        _r(2, "length", input_length=9000, accepted=True),
    ]
    rows[1]["meta"] = {"blocked": True}
    rows[0]["seq"], rows[1]["seq"] = 1, 2
    m = LimitsModule().summarize(rows, LimitsParams())["metrics"]
    assert m["max_accepted_length"] == 100 and m["min_rejected_length"] == 9000


def test_headline_says_truncation_rejections_and_the_probes_before_a_rate_limit():
    def row(seq: int, sub: str, outcome: str = "ok", **extra: Any) -> dict[str, Any]:
        extra = {"sub_test": sub, "t_sent_ms": seq * 10.0, **extra}
        return {
            "seq": seq,
            "outcome": outcome,
            "http_status": 200 if outcome == "ok" else 429,
            "extra": extra,
        }

    rows = [row(i, "edge", case="emoji") for i in range(12)]
    rows.append({**row(12, "edge", "app_error", case="empty", expected_rejection=True), "http_status": 400})
    rows += [
        row(13, "length", input_length=1000, accepted=True, needle_found=True),
        row(14, "length", input_length=4000, accepted=True, needle_found=False),
        row(15, "burst", level=1),
        row(16, "burst", "rate_limited", level=5),
    ]
    s = LimitsModule().summarize(rows, LimitsParams(needle=True))
    assert "got lost from 4,000 characters on" in s["headline"]
    assert "1 of 13 edge inputs rejected" in s["headline"] and "failed" not in s["headline"]
    assert "after 1 burst or ramp requests (15 requests of any kind accepted" in s["headline"]
    # No empty tiles for what did not run.
    assert "ramp_max_clean_rate" not in s["metrics"] and None not in s["metrics"].values()


async def _sweep(reads_up_to: int, miss: float, seed: int, lengths: list[int]) -> dict[str, Any]:
    """The length sweep against a model that sees ``reads_up_to`` characters and misses the needle
    instruction with probability ``miss``."""
    rng = random.Random(seed)
    rows: list[dict[str, Any]] = []

    async def probe(text: str, extra: dict[str, Any], *, annotate: Any, **_: Any) -> Any:
        read = len(text) <= reads_up_to and rng.random() >= miss
        ex = SimpleNamespace(ok=True, meta={}, output_text=text.rsplit(" ", 1)[1] if read else "OK")
        rows.append({"id": len(rows), "seq": len(rows), "outcome": "ok", "extra": {**extra, **annotate(ex)}})
        return ex

    params = LimitsParams(needle=True, lengths=lengths)
    await LimitsModule()._length_sweep(SimpleNamespace(log=lambda _: None), params, probe)  # type: ignore[arg-type]
    return LimitsModule().summarize(rows, params) | {"sent": len(rows)}


async def test_a_missed_needle_is_asked_again_before_the_input_is_called_cut_off() -> None:
    lengths = [500, 1000, 2000, 4000, 8000]
    runs = [await _sweep(10**6, 0.2, seed, lengths) for seed in range(2000)]
    claims = sum("cut off" in s["headline"] for s in runs)
    # A claim needs a second miss at the same length: 4.7 % of these sweeps (without asking again it is
    # 20 %). The summary no longer drops the claim because of an unrelated miss at a shorter length.
    assert claims / len(runs) <= 0.07, claims
    assert any("answered inconsistently" in s["headline"] for s in runs)
    clean = await _sweep(10**6, 0.0, 0, lengths)
    assert clean["sent"] == len(lengths)
    cut = await _sweep(3000, 0.0, 0, lengths)
    assert "from 4,000 characters on" in cut["headline"] and cut["sent"] == len(lengths) + 1
