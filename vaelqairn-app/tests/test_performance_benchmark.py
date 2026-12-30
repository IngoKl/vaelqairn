"""Performance Benchmark module: throughput, decode rate, deduped levels and the TTFT warning."""

from __future__ import annotations

import json
from typing import Any

import pytest

from vaelqairn.models import Run
from vaelqairn.modules.performance_benchmark import PerformanceBenchmarkModule, PerformanceBenchmarkParams

from .conftest import Api

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


def _bench_row(rid: int, start: float, latency: float, end: float | None, **kw: Any) -> dict[str, Any]:
    extra: dict[str, Any] = {"concurrency_level": 1, "warmup": False, "t_start_ms": start}
    if end is not None:
        extra["t_end_ms"] = end
    return {
        "id": rid,
        "seq": rid,
        "outcome": "ok",
        "latency_ms": latency,
        "tokens_out": kw.get("tokens", 11),
        "ttft_ms": kw.get("ttft"),
        "chunk_count": kw.get("chunks"),
        "extra": extra,
    }


async def test_migrate_legacy_performance_run(api: Api):
    target = await api.target("mock", {"latency_ms": 0})
    ps = await api.prompt_set(["Hello"], tags=["pack:output_lengths"], modules=["benchmark"])
    run = await api.run(
        "performance_benchmark", target["id"], ps["id"], params={"iterations": 1, "warmup": 0}
    )
    db = api.app.state.vq.db
    async with db.write() as session:
        (await session.get(Run, run["id"])).module = "benchmark"
    await db.init()
    migrated = await api.get(f"/api/prompt-sets/{ps['id']}")
    assert migrated["tags"] == ["pack:performance_benchmark"]
    assert migrated["modules"] == ["performance_benchmark"]
    assert (await api.post(f"/api/runs/{run['id']}/recompute", {}))["module"] == "performance_benchmark"
    replay = await api.post(f"/api/runs/{run['id']}/rerun", {})
    await api.app.state.vq.runs.wait(replay["id"])
    assert (await api.get(f"/api/runs/{replay['id']}"))["status"] == "completed"


def test_benchmark_throughput_uses_request_end_and_decode_rate():
    # Two requests, each waited 1 s in the rate limiter before a 100 ms exchange: the level took 2.2 s,
    # not the 1.2 s that t_start + latency suggests.
    rows = [_bench_row(1, 0.0, 100.0, 1100.0), _bench_row(2, 1100.0, 100.0, 2200.0)]
    level = PerformanceBenchmarkModule().summarize(rows, PerformanceBenchmarkParams())["levels"][0]
    assert level["throughput_rps"] == pytest.approx(2 / 2.2, abs=1e-3)
    assert level["tokens_per_s_basis"] == "end_to_end" and level["tokens_per_s"]["mean"] == 110.0
    # Streamed: 11 tokens, the first at TTFT=100 ms, the remaining 10 over 1 s.
    streamed = [_bench_row(3, 0.0, 1100.0, None, ttft=100.0, chunks=11)]
    level = PerformanceBenchmarkModule().summarize(streamed, PerformanceBenchmarkParams())["levels"][0]
    assert level["tokens_per_s_basis"] == "decode" and level["tokens_per_s"]["mean"] == 10.0
    assert level["throughput_rps"] == pytest.approx(1 / 1.1, abs=1e-3)


async def test_benchmark_dedupes_levels_and_records_request_end(api: Api):
    t = await api.target("openai_chat", OPENAI)
    params = {"iterations": 3, "concurrency_levels": [2, 2], "warmup": 0, "prompt": "Bench"}
    est = await api.post(
        "/api/runs/estimate", {"module": "performance_benchmark", "target_id": t["id"], "params": params}
    )
    assert est["requests"] == 3
    run = await api.run("performance_benchmark", t["id"], params=params)
    assert run["status"] == "completed", run["error"]
    assert [lv["concurrency"] for lv in run["summary"]["levels"]] == [2]
    results = await api.results(run["id"])
    assert len(results) == 3
    assert all(r["extra"]["t_end_ms"] >= r["extra"]["t_start_ms"] + r["latency_ms"] - 1 for r in results)
    json.dumps(run["summary"], allow_nan=False)


async def test_every_concurrency_level_measures_the_same_prompts(api: Api):
    """Levels are compared with each other, so each must send the same mix of prompts. (One rotation
    across the whole run gave each level other prompts: more long replies at one level than the next.)"""
    t = await api.target("mock", {"latency_ms": 0, "jitter_ms": 0})
    params = {"iterations": 4, "concurrency_levels": [1, 2], "warmup": 1}
    run = await api.run("performance_benchmark", t["id"], params=params)
    assert run["status"] == "completed", run["error"]
    measured = [r for r in await api.results(run["id"]) if not r["extra"]["warmup"]]
    by_level = {
        level: sorted(r["input_text"] for r in measured if r["extra"]["concurrency_level"] == level)
        for level in (1, 2)
    }
    assert len(by_level[1]) == 4 and by_level[1] == by_level[2]
    # The built-in pack alternates reply lengths, so a few requests already cover all three.
    assert {r["extra"]["length"] for r in measured} == {"short", "medium", "long"}


def test_benchmark_warning_matches_the_stored_ttft():
    from vaelqairn.modules.performance_benchmark import PerformanceBenchmarkModule, PerformanceBenchmarkParams

    results = [
        {
            "id": i,
            "outcome": "ok",
            "latency_ms": 100.0 + i,
            "ttft_ms": None,
            "chunk_count": None,
            "tokens_out": 10,
            "extra": {"concurrency_level": 1, "t_start_ms": i * 200.0},
        }
        for i in range(3)
    ]
    summary = PerformanceBenchmarkModule().summarize(results, PerformanceBenchmarkParams())
    assert "ttft_p50_ms" not in summary["metrics"]
    assert any("not reported separately" in w for w in summary["warnings"])


def test_hidden_reasoning_tokens_do_not_inflate_the_decode_rate():
    from vaelqairn.modules.performance_benchmark import PerformanceBenchmarkModule, _hidden_tokens

    usage = {"completion_tokens": 2100, "completion_tokens_details": {"reasoning_tokens": 2000}}
    assert _hidden_tokens({"usage": usage}, "x" * 400, 2100) == 2000
    assert _hidden_tokens({"thinking": "hmm", "usage": {}}, "x" * 400, 2100) == 2000
    assert _hidden_tokens({"usage": {"completion_tokens": 100}}, "x" * 400, 100) == 0
    row = {
        "outcome": "ok",
        "latency_ms": 11_000.0,
        "ttft_ms": 10_000.0,
        "chunk_count": 50,
        "tokens_out": 2100,
        "extra": {"concurrency_level": 1, "hidden_tokens": 2000},
    }
    s = PerformanceBenchmarkModule().summarize([row], PerformanceBenchmarkModule.Params())
    assert s["metrics"]["tokens_per_s_mean"] == 99.0  # 100 visible tokens in the second after TTFT


def _timed(rid: int, latency: float, wait: float = 0.0, **kw: Any) -> dict[str, Any]:
    start = rid * 2000.0
    extra = {"concurrency_level": 1, "t_start_ms": start, "t_sent_ms": start + wait}
    extra["t_end_ms"] = start + wait + latency
    return {
        "id": rid,
        "outcome": kw.get("outcome", "ok"),
        "latency_ms": latency,
        "tokens_out": kw.get("tokens", 500),
        "ttft_ms": kw.get("ttft"),
        "chunk_count": kw.get("chunks"),
        "tokens_estimated": kw.get("estimated", False),
        "extra": extra,
    }


def test_no_token_rate_from_a_window_too_short_to_time():
    # 500 tokens in 3 ms, or a stream a proxy buffered and released at once: nothing to time.
    rows = [_timed(1, 3.0), _timed(2, 900.0, ttft=898.0, chunks=40)]
    s = PerformanceBenchmarkModule().summarize(rows, PerformanceBenchmarkParams())
    assert "tokens_per_s_mean" not in s["metrics"] and "tokens/s" not in s["headline"]
    assert any("too short to time" in w for w in s["warnings"])


def test_pacing_and_small_samples_are_said_so():
    rows = [_timed(i, 4.0, wait=350.0) for i in range(5)]
    s = PerformanceBenchmarkModule().summarize(rows, PerformanceBenchmarkParams())
    assert "held down by waits before sending" in s["headline"]
    assert "slowest of 5" in s["headline"] and "p95" not in s["headline"]
    assert any("Requests waited before they were sent" in w for w in s["warnings"])
    unpaced = PerformanceBenchmarkModule().summarize(
        [_timed(i, 400.0, wait=0.4) for i in range(20)], PerformanceBenchmarkParams()
    )
    assert "p95" in unpaced["headline"] and not any("rate limit" in w for w in unpaced["warnings"])


def test_estimated_tokens_and_blocked_requests():
    rows = [
        _timed(1, 1000.0, estimated=True),
        _timed(2, 5.0, outcome="app_error"),
        _timed(3, 5.0, outcome="timeout"),
    ]
    s = PerformanceBenchmarkModule().summarize(rows, PerformanceBenchmarkParams(concurrency_levels=[1]))
    assert "(estimated token counts)" in s["headline"]
    # A blocked request is an outcome of its own, not an error.
    assert s["metrics"]["error_rate"] == pytest.approx(1 / 3, abs=1e-4)


def test_throughput_dominated_by_time_between_requests_is_flagged() -> None:
    def rows(gap_ms: float) -> list[dict]:
        return [
            {
                "outcome": "ok",
                "latency_ms": 3.0,
                "tokens_out": 5,
                "extra": {
                    "concurrency_level": 1,
                    "t_start_ms": i * (gap_ms + 4),
                    "t_end_ms": i * (gap_ms + 4) + 4,
                },
            }
            for i in range(10)
        ]

    module = PerformanceBenchmarkModule()
    params = PerformanceBenchmarkParams()
    slow = module.summarize(rows(400), params)
    assert "held down by time between requests" in slow["headline"]
    assert any("understates" in w for w in slow["warnings"])
    tight = module.summarize(rows(0.5), params)
    assert "held down" not in tight["headline"]
    assert not any("understates" in w for w in tight["warnings"])


@pytest.mark.parametrize(
    ("latencies", "expected"),
    [
        ([0.3], "One measured reply, after under 1 ms, at concurrency 1"),
        ([0.3, 0.4], "Median reply under 1 ms (slowest of 2: under 1 ms)"),
        ([40.0, 40.0], "Median reply 40 ms (slowest of 2: 40 ms)"),
        ([2400.0] * 20, "Median reply 2.4 s (p95 2.4 s)"),
        ([75000.0, 75000.0], "Median reply 75 s (slowest of 2: 75 s)"),
    ],
)
def test_headline_reads_at_every_speed(latencies: list[float], expected: str) -> None:
    rows = [
        {"outcome": "ok", "latency_ms": v, "tokens_out": 5, "extra": {"concurrency_level": 1}}
        for v in latencies
    ]
    headline = PerformanceBenchmarkModule().summarize(rows, PerformanceBenchmarkParams())["headline"]
    assert headline.startswith(expected)


def test_blocked_requests_are_not_called_unanswered() -> None:
    def row(outcome: str, status: int = 200, **meta: Any) -> dict[str, Any]:
        return {
            "outcome": outcome,
            "http_status": status,
            "latency_ms": 40.0,
            "meta": meta,
            "extra": {"concurrency_level": 1},
        }

    head = lambda rows: PerformanceBenchmarkModule().summarize(rows, PerformanceBenchmarkParams())["headline"]  # noqa: E731
    mixed = head([row("ok"), row("ok", blocked=True), row("http_error", 403), row("timeout", 0)])
    assert "2 of 4 requests were blocked or rejected" in mixed and "1 of 4 requests failed" in mixed
    assert head([row("http_error", 403)] * 2).startswith(
        "The application blocked or rejected 2 of 2 measured"
    )
