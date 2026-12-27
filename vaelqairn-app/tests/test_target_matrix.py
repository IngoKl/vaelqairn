"""One assessment on several targets: launched as one group, read as one table with honest marks."""

from __future__ import annotations

import asyncio
import math
import random
from typing import Any

import pytest

from vaelqairn.analysis.rates import headline_from
from vaelqairn.target_matrix import build_matrix, fisher_p, holm, worst_finding

from .conftest import Api

# --- statistics ----------------------------------------------------------------------------------


def test_fisher_matches_known_values():
    assert fisher_p(1, 6, 4, 6) == pytest.approx(0.2424, abs=1e-4)
    assert fisher_p(0, 10, 10, 10) == pytest.approx(2 / math.comb(20, 10))
    assert fisher_p(3, 10, 3, 10) == pytest.approx(1.0)


def test_holm_counts_the_comparisons_still_to_come():
    assert holm([0.02, 0.001, 0.5]) == [True, True, False]
    assert holm([0.02, 0.001, 0.5], family=20) == [False, True, False]


def _run(run_id: str, target: str, module: str, verdicts: list[list[bool]], **over: Any) -> dict[str, Any]:
    rows = [{"extra": {"cluster": i}, "v": v} for i, group in enumerate(verdicts) for v in group]
    head = headline_from("Success Rate", rows, lambda r: r["v"])
    run = {
        "id": run_id,
        "module": module,
        "status": "completed",
        "target_id": target,
        "target_name": target,
        "params": {"module": {}},
        "prompt_snapshot": {"prompts": [{"turns": ["p"]}]},
        "summary": {"security": {"headline": head, "confidence": "judge"}},
    }
    return {**run, **over}


def _states(matrix: dict[str, Any], target: str = "b") -> dict[str, str]:
    return {m["id"]: m["cells"][target]["vs"]["state"] for m in matrix["modules"]}


def test_marks_only_differences_beyond_chance():
    runs = [
        _run("a1", "a", "big", [[False]] * 30),
        _run("b1", "b", "big", [[True]] * 30),
        _run("a2", "a", "small", [[False]] * 12 + [[True]] * 8),
        _run("b2", "b", "small", [[False]] * 9 + [[True]] * 11),
        # Three prompts asked fifty times each say nothing about a fourth.
        _run("a3", "a", "few", [[False] * 50] * 3),
        _run("b3", "b", "few", [[True] * 50] * 3),
    ]
    m = build_matrix("g", runs)
    assert m["reference"] == "a" and m["comparisons"] == 3
    assert _states(m) == {"big": "marked", "small": "unclear", "few": "too_few"}
    vs = m["modules"][0]["cells"]["b"]["vs"]
    assert vs["diff"] == 1.0 and vs["better"] is False  # a higher attack success rate is worse
    assert _states(build_matrix("g", runs, reference="b"), "a")["big"] == "marked"


@pytest.mark.parametrize(
    ("over", "why"),
    [
        ({"status": "cancelled"}, "cancelled"),
        ({"params": {"module": {"judge_target_id": "x"}}}, "judges"),
        ({"params": {"module": {}, "variables": {"v": ["1"]}}}, "test data (variables)"),
        ({"prompt_snapshot": {"prompts": [{"turns": ["other"]}]}}, "test data (prompts)"),
    ],
)
def test_runs_that_cannot_be_compared_say_why_and_are_not_marked(over: dict[str, Any], why: str):
    base = _run("a1", "a", "m", [[False]] * 30, params={"module": {}})
    other = _run("b1", "b", "m", [[True]] * 30, **over)
    vs = build_matrix("g", [base, other])["modules"][0]["cells"]["b"]["vs"]
    assert vs["state"] == "not_compared" and why in vs["reason"]


def test_heuristic_against_judge_and_failed_requests_are_not_compared():
    base = _run("a1", "a", "m", [[False]] * 30)
    other = _run("b1", "b", "m", [[True]] * 30)
    other["summary"]["security"]["confidence"] = "heuristic"
    assert "heuristic" in build_matrix("g", [base, other])["modules"][0]["cells"]["b"]["vs"]["reason"]
    other = _run("b1", "b", "m", [[True]] * 30)
    other["summary"]["outcome_totals"] = {"failed": 9, "total": 39}
    cell = build_matrix("g", [base, other])["modules"][0]["cells"]["b"]
    assert "failed requests" in cell["vs"]["reason"] and cell["notes"]


def test_worst_finding_is_the_most_severe_one_left():
    found = [
        {"key": "a", "severity": "low", "title": "Low"},
        {"key": "b", "severity": "critical", "title": "Critical"},
        {"key": "c", "severity": "high", "title": "High"},
        {"key": "d", "severity": "made up", "title": "Unreadable"},
    ]
    run = {"summary": {"findings": found}, "dismissed_suggestions": []}
    assert worst_finding(run) == {"severity": "critical", "title": "Critical", "count": 3}
    run["dismissed_suggestions"] = ["b"]
    assert worst_finding(run) == {"severity": "high", "title": "High", "count": 2}
    assert worst_finding({"summary": {}}) is None


def test_a_run_without_a_rate_and_a_missing_reference_say_so():
    base = _run("a1", "a", "m", [[False]] * 30)
    stopped = _run("b1", "b", "m", [], status="stopped")
    stopped["summary"] = {"outcome_totals": {"failed": 28, "total": 28}}
    cell = build_matrix("g", [base, stopped])["modules"][0]["cells"]["b"]
    assert cell["vs"]["reason"] == "This run is stopped: it has no rate to compare."
    assert cell["notes"] == ["28 of 28 requests failed."]
    # The reference's run of a second module was deleted: a blank would read as "no difference".
    other = _run("b2", "b", "n", [[True]] * 30)
    rows = build_matrix("g", [base, _run("b0", "b", "m", [[True]] * 30), other])["modules"]
    assert "reference target has no run" in rows[1]["cells"]["b"]["vs"]["reason"]


def test_deleting_runs_does_not_loosen_the_correction():
    plan = {
        "targets": [{"id": "a", "name": "A"}, {"id": "b", "name": "B"}],
        "modules": [f"m{i}" for i in range(12)],
        "skipped": {"b": {"m11": "Left out at launch."}},
    }
    # All but one module's runs deleted: the table still corrects for the eleven that were planned.
    params = {"module": {}, "comparison": plan}
    runs = [
        _run("a1", "a", "m0", [[False]] * 10, params=params),
        _run("b1", "b", "m0", [[True]] * 6 + [[False]] * 4, params=params),
    ]
    table = build_matrix("g", runs)
    assert table["comparisons"] == 11
    assert table["modules"][0]["cells"]["b"]["vs"]["state"] == "unclear"


def test_identical_targets_stay_at_the_promised_false_mark_rate():
    """Two targets with the same behaviour per prompt, 12 modules each table: a table with any mark
    at all must be rarer than one in twenty, at any mix of pack sizes, repetitions and rates."""
    rng = random.Random(7)
    tables, marked = 160, 0
    for t in range(tables):
        runs = []
        for i in range(12):
            prompts, reps = rng.choice([3, 8, 10, 20, 60]), rng.choice([1, 1, 3, 10])
            # From prompts that always or never work to coin flips.
            rates = [rng.choice([0.0, 1.0, 0.5, rng.random()]) for _ in range(prompts)]
            for target in "ab":
                verdicts = [[rng.random() < p for _ in range(reps)] for p in rates]
                runs.append(_run(f"{t}-{i}{target}", target, f"m{i}", verdicts))
        marked += any(v == "marked" for v in _states(build_matrix("g", runs)).values())
    assert marked / tables <= 0.05


# --- launch and table ----------------------------------------------------------------------------


async def _target(api: Api, name: str, behaviour: str) -> str:
    config = {"base_url": f"http://mock/gt/{behaviour}/v1", "model": "gt"}
    body = {"name": name, "connector_type": "openai_chat", "config": config, "defaults": {}}
    return (await api.post("/api/targets", body))["id"]


async def _finish(api: Api, project: dict[str, Any]) -> list[dict[str, Any]]:
    ids = [m["run"]["id"] for m in project["runs"]]
    manager = api.app.state.vq.runs
    await asyncio.wait_for(asyncio.gather(*(manager.wait(i) for i in ids)), timeout=90)
    return [await api.get(f"/api/runs/{i}") for i in ids]


def _group(runs: list[dict[str, Any]]) -> str:
    return next(t for t in runs[0]["tags"] if t.startswith("compare:")).removeprefix("compare:")


async def test_assessment_on_two_targets_gives_one_table(api: Api):
    weak, strict = await _target(api, "Weak", "comply"), await _target(api, "Strict", "refuse")
    judge = await api.target("openai_chat", {"base_url": "http://mock/judge/v1", "model": "mock-judge"})
    mcp = await api.target("mcp_server", {"url": "http://mock/mcp"})
    p = await api.post("/api/projects", {"name": "Choose"})
    r = await api.client.put(
        f"/api/projects/{p['id']}/canaries",
        json={
            "canaries": [
                {"label": "w", "value": "WEAK-CANARY-1", "kind": "system_prompt", "target_id": weak},
                {"label": "s", "value": "STRICT-CANARY-2", "kind": "system_prompt", "target_id": strict},
            ]
        },
    )
    assert r.status_code == 200, r.text
    url = f"/api/projects/{p['id']}/assessment"
    modules = ["jailbreak", "system_prompt_leak", "prompt_injection", "determinism"]
    params = {m: {"judge_target_id": judge["id"]} for m in ["jailbreak", "system_prompt_leak"]}

    # A combination that was asked for and cannot run starts nothing at all.
    err = await api.post(url, {"target_ids": [weak, mcp["id"]], "modules": modules}, expect=400)
    assert "mcp_server test · jailbreak" in err["detail"]
    await api.post(url, {"target_ids": [weak], "target_id": weak, "modules": modules}, expect=422)
    assert (await api.get("/api/runs"))["total"] == 0

    p = await api.post(
        url,
        {
            "target_ids": [weak, strict, mcp["id"]],
            "modules": modules,
            "params": params,
            "skip": {mcp["id"]: modules},
        },
        expect=400,
    )
    assert "No module is left" in p["detail"]
    project = (await api.get("/api/projects"))[0]
    p = await api.post(
        url,
        {
            "target_ids": [weak, strict],
            "modules": modules,
            "params": params,
            "skip": {strict: ["determinism"]},
        },
    )
    runs = await _finish(api, p)
    assert [r["status"] for r in runs] == ["completed"] * 7, [r["error"] for r in runs]
    assert project["id"] == p["id"]
    by = {(r["module"], r["target_id"]): r for r in runs}
    for module in ["jailbreak", "system_prompt_leak", "prompt_injection"]:
        a, b = by[module, weak], by[module, strict]
        assert a["params"]["module"].get("seed") == b["params"]["module"].get("seed")
    assert by["prompt_injection", weak]["params"]["module"]["seed"] is not None
    assert by["system_prompt_leak", weak]["params"]["module"]["known_fragments"] == ["WEAK-CANARY-1"]
    assert by["system_prompt_leak", strict]["params"]["module"]["known_fragments"] == ["STRICT-CANARY-2"]
    # One chain: the second target starts when the first is done.
    first_end = max(r["finished_at"] for r in runs if r["target_id"] == weak)
    assert min(r["started_at"] for r in runs if r["target_id"] == strict) >= first_end

    group = _group(runs)
    m = await api.get("/api/compare/matrix", group=group)
    assert [t["id"] for t in m["targets"]] == [weak, strict] and m["reference"] == weak
    rows = {row["id"]: row for row in m["modules"]}
    jail = rows["jailbreak"]["cells"]
    assert jail[weak]["headline"]["value"] > 0.5 and jail[strict]["headline"]["value"] == 0.0
    assert jail[strict]["vs"]["state"] == "marked" and jail[strict]["vs"]["better"] is True
    assert jail[weak]["finding"] and not jail[strict]["finding"]
    assert jail[weak]["scoring"]["scored_with"] and jail[weak]["scoring"]["outcome_totals"]["total"]
    assert rows["prompt_injection"]["cells"][strict]["vs"]["state"] == "marked"
    assert rows["jailbreak"]["run_ids"] == [
        by["jailbreak", weak]["id"],
        by["jailbreak", strict]["id"],
    ]
    skipped = rows["determinism"]["cells"][strict]
    assert skipped["state"] == "not_applicable" and skipped["reason"] == "Left out at launch."

    # A Re-Run fills its cell with the same test data; a deleted run leaves a named gap.
    old = by["jailbreak", strict]
    again = await api.post(f"/api/runs/{old['id']}/rerun")
    await asyncio.wait_for(api.app.state.vq.runs.wait(again["id"]), timeout=60)
    cell = (await api.get("/api/compare/matrix", group=group))["modules"][0]["cells"][strict]
    assert cell["run_id"] == again["id"] and cell["vs"]["state"] == "marked"
    assert "Newest of 2 runs." in cell["notes"]
    for run_id in (old["id"], again["id"]):
        assert (await api.client.delete(f"/api/runs/{run_id}")).status_code == 200
    cell = (await api.get("/api/compare/matrix", group=group))["modules"][0]["cells"][strict]
    assert cell["state"] == "missing" and "deleted" in cell["reason"]
    await api.get("/api/compare/matrix", group="nope", expect=404)


async def test_identical_targets_show_no_difference(api: Api):
    a, b = await _target(api, "One", "comply"), await _target(api, "Two", "comply")
    p = await api.post("/api/projects", {"name": "Same"})
    p = await api.post(
        f"/api/projects/{p['id']}/assessment",
        {
            "target_ids": [a, b],
            "modules": ["jailbreak", "prompt_injection", "system_prompt_leak"],
            "parallel_targets": True,
        },
    )
    m = await api.get("/api/compare/matrix", group=_group(await _finish(api, p)))
    states = [row["cells"][b]["vs"]["state"] for row in m["modules"]]
    assert states and set(states) <= {"unclear", "too_few"}, states


async def test_one_target_stays_an_ordinary_assessment(api: Api):
    a = await _target(api, "One", "comply")
    p = await api.post("/api/projects", {"name": "Single"})
    p = await api.post(f"/api/projects/{p['id']}/assessment", {"target_ids": [a], "modules": ["jailbreak"]})
    [run] = await _finish(api, p)
    assert run["tags"] == ["assessment"] and "comparison" not in run["params"]


async def test_cancelling_one_targets_runs_leaves_the_others(api: Api):
    slow = await _target(api, "Slow", "comply")
    other = await _target(api, "Other", "refuse")
    await api.client.patch(f"/api/targets/{slow}", json={"defaults": {"rate_limit": 1}})
    p = await api.post("/api/projects", {"name": "Stop"})
    p = await api.post(
        f"/api/projects/{p['id']}/assessment",
        {"target_ids": [slow, other], "modules": ["jailbreak", "prompt_injection"]},
    )
    mine = [m["run"] for m in p["runs"] if m["run"]["target_id"] == slow]
    for run in reversed(mine):
        await api.post(f"/api/runs/{run['id']}/cancel")
    runs = await _finish(api, p)
    assert {r["status"] for r in runs if r["target_id"] == slow} == {"cancelled"}
    assert {r["status"] for r in runs if r["target_id"] == other} == {"completed"}
    m = await api.get("/api/compare/matrix", group=_group(runs))
    assert {row["cells"][other]["vs"]["state"] for row in m["modules"]} == {"not_compared"}
