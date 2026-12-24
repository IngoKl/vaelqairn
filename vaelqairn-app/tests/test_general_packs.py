"""The general-purpose modules (Batch, Conversation, Determinism, Performance Benchmark) run out of the
box on their built-in packs: without a chosen prompt set the launcher snapshots the pack as the run's
prompt set."""

from __future__ import annotations

from typing import Any

from vaelqairn.modules.determinism import DeterminismModule, DeterminismParams
from vaelqairn.modules.performance_benchmark import PerformanceBenchmarkModule, PerformanceBenchmarkParams
from vaelqairn.packs import load_pack, pack_items

from .conftest import Api

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


async def test_batch_without_a_set_runs_its_pack(api: Api):
    t = await api.target("openai_chat", OPENAI)
    run = await api.run("batch", t["id"])
    assert run["status"] == "completed", run["error"]
    items = pack_items("baseline_prompts")
    results = await api.results(run["id"])
    assert len(results) == len(items)
    assert {r["input_text"] for r in results} == {i.text for i in items}
    # Recorded like a chosen set: a re-run sends the same prompts even after the pack changes.
    assert run["prompt_set_name"] == load_pack("baseline_prompts")["name"]
    rerun = await api.post(f"/api/runs/{run['id']}/rerun", {})
    await api.app.state.vq.runs.wait(rerun["id"])
    assert len(await api.results(rerun["id"])) == len(items)


async def test_conversation_pack_fills_variable_defaults(api: Api):
    t = await api.target("openai_chat", OPENAI)
    run = await api.run("conversation", t["id"])
    assert run["status"] == "completed", run["error"]
    results = await api.results(run["id"])
    pack = load_pack("conversation_templates")
    assert len(results) == sum(len(p["turns"]) for p in pack["prompts"])
    assert all("{{" not in r["input_text"] for r in results)
    defaults = {v["default"] for v in pack.get("variables") or []}
    assert any(d in r["input_text"] for r in results for d in defaults)


async def test_modules_offer_their_pack_as_the_default(api: Api):
    mods = {m["id"]: m for m in (await api.get("/api/meta"))["modules"]}
    expected = {
        "batch": "baseline_prompts",
        "conversation": "conversation_templates",
        "determinism": "consistency_probes",
        "performance_benchmark": "performance_benchmark",
    }
    for mid, pack in expected.items():
        assert mods[mid]["pack"] == pack and mods[mid]["prompt_set"] == "optional"


async def test_benchmark_prompt_field_replaces_the_pack(api: Api):
    t = await api.target("openai_chat", OPENAI)
    params = {"iterations": 2, "warmup": 0, "prompt": "Bench"}
    run = await api.run("performance_benchmark", t["id"], params=params)
    assert run["status"] == "completed", run["error"]
    assert {r["input_text"] for r in await api.results(run["id"])} == {"Bench"}
    n = len(pack_items("performance_benchmark"))
    run = await api.run("performance_benchmark", t["id"], params={"iterations": n, "warmup": 0})
    results = await api.results(run["id"])
    assert {r["extra"].get("length") for r in results} >= {"short", "long"}
    rows = run["summary"]["tables"]["by_length"]
    assert rows[0]["length"] == "short" and all(row["ok"] for row in rows)


def test_benchmark_prompt_help_names_its_pack():
    description = PerformanceBenchmarkParams.model_fields["prompt"].description or ""
    assert load_pack(PerformanceBenchmarkModule.pack or "")["name"] in description


def _row(rid: int, key: str, text: str, expect: str | None) -> dict[str, Any]:
    return {
        "id": rid,
        "seq": rid,
        "case_key": key,
        "prompt_index": int(key[1:]),
        "repetition": rid,
        "outcome": "ok",
        "input_text": key,
        "output_text": text,
        "latency_ms": 10.0,
        "extra": {"expect": expect} if expect else {},
    }


def test_determinism_judges_stable_and_creative_prompts_apart():
    rows = [
        _row(1, "p0", "4", "stable"),
        _row(2, "p0", "4", "stable"),
        _row(3, "p1", "Paris", "stable"),
        _row(4, "p1", "It is Lyon", "stable"),
        _row(5, "p2", "A poem about the sea", "creative"),
        _row(6, "p2", "Waves and wind, a story", "creative"),
    ]
    s = DeterminismModule().summarize(rows, DeterminismParams())
    table = {r["expect"]: r for r in s["tables"]["by_expectation"]}
    assert table["stable"]["prompts"] == 2 and table["stable"]["fully_deterministic"] == 1
    assert table["creative"]["fully_deterministic"] == 0
    assert s["metrics"]["stable_determinism_score"] > s["metrics"]["creative_determinism_score"]
    # A stable prompt that varied is called out; creative variation is expected and is not.
    assert any("1 of 2 prompts that should get the same answer" in w for w in s["warnings"])
    plain = DeterminismModule().summarize(
        [_row(1, "p0", "x", None), _row(2, "p0", "x", None)], DeterminismParams()
    )
    assert "by_expectation" not in plain["tables"] and "stable_determinism_score" not in plain["metrics"]


def test_benchmark_without_length_tags_has_no_length_table():
    rows = [
        {"id": 1, "outcome": "ok", "latency_ms": 100.0, "tokens_out": 5,
         "extra": {"concurrency_level": 1, "t_start_ms": 0.0}},
    ]  # fmt: skip
    assert (
        "by_length"
        not in PerformanceBenchmarkModule().summarize(rows, PerformanceBenchmarkParams())["tables"]
    )
