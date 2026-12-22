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
    assert summary["metrics"]["ttft_p50_ms"] is None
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
