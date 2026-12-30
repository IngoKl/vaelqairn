"""Suggested findings grouped to one per problem, retests, and what the report says about both."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from vaelqairn import suggestions
from vaelqairn.models import Run

from .conftest import Api
from .test_security import VULN


def _run(rid: str, *keys: str, target: str = "t1", day: int = 1, **over: Any) -> dict[str, Any]:
    findings = [
        {"key": k, "title": f"Title {k}", "severity": "medium", "category": "LLM01", "result_ids": [day * 10]}
        for k in keys
    ]
    return {
        "id": rid,
        "name": rid,
        "module": keys[0].split(":")[0] if keys else "jailbreak",
        "status": "completed",
        "target_id": target,
        "target_name": "Bot",
        "created_at": f"2026-01-0{day}T00:00:00+00:00",
        "summary": {"findings": findings, "outcome_totals": {"total": 4, "ok": 4, "failed": 0}},
        "params": {"module": {}},
        **over,
    }


def _finding(source: str, run_id: str, **over: Any) -> dict[str, Any]:
    return {
        "id": "f1",
        "title": "F",
        "status": "open",
        "source": source,
        "run_id": run_id,
        "evidence": [{"run_id": run_id, "result_id": 1}],
        "created_at": "2026-01-03T00:00:00+00:00",
        **over,
    }


def test_one_group_per_system_and_weakness():
    runs = [
        _run("a", "jailbreak:bypass", day=1),
        _run("b", "jailbreak:bypass", day=2),  # a re-run
        _run("c", "best_of_n:broken", day=3),  # another module, same weakness
        _run("d", "jailbreak:bypass", target="t2", day=4),  # another system
    ]
    groups = suggestions.build_groups(runs, [])
    assert [(g["id"], len(g["members"])) for g in groups] == [
        ("t1|primary|jailbreak", 3),
        ("t2|primary|jailbreak", 1),
    ]
    draft = groups[0]["draft"]
    assert draft["title"] == "Safety Guardrails Can Be Bypassed"
    assert draft["run_id"] is None and sorted(draft["result_ids"]) == [10, 20, 30]
    assert draft["source"].split("\n") == ["best_of_n:broken", "jailbreak:bypass"]
    assert groups[1]["draft"]["run_id"] == "d"


def test_a_group_names_whoever_got_the_data_in_any_run():
    def told(rid: str, day: int, target: str, *readers: str) -> dict[str, Any]:
        run = _run(rid, "canary:c1", day=day, target=target, target_name=target)
        run["summary"]["findings"][0] |= {"description": f"{readers[0]} got it.", "readers": list(readers)}
        return run

    runs = [told("a", 1, "Guest Bot", "Guest", "Ben"), told("b", 2, "Staff Bot", "Ben")]
    [group] = suggestions.build_groups(runs, [])
    assert group["draft"]["description"] == "Ben got it. In other runs, Guest got it as well."
    assert group["target_name"] == "Staff Bot and Guest Bot"


def test_recorded_and_dismissed_suggestions_survive_a_rerun():
    runs = [_run("a", "jailbreak:bypass", day=1), _run("b", "jailbreak:bypass", day=4)]
    assert suggestions.build_groups(runs, [_finding("jailbreak:bypass", "a")]) == []
    runs[0]["dismissed_suggestions"] = ["jailbreak:bypass"]
    assert [g["state"] for g in suggestions.build_groups(runs, [])] == ["dismissed"]
    # Another module finding the weakness is new evidence, offered to the finding that covers it.
    runs.append(_run("c", "best_of_n:broken", day=5))
    pending = [g for g in suggestions.build_groups(runs, []) if g["state"] == "pending"]
    assert [m["key"] for m in pending[0]["members"]] == ["best_of_n:broken"]
    (group,) = suggestions.build_groups(runs[1:], [_finding("jailbreak:bypass", "b")])
    assert group["finding"]["id"] == "f1"


def _rated(rid: str, severity: str, day: int, dismissed: bool = False) -> dict[str, Any]:
    run = _run(rid, "jailbreak:bypass", day=day)
    run["summary"]["findings"][0]["severity"] = severity
    if dismissed:
        run["dismissed_suggestions"] = ["jailbreak:bypass"]
    return run


def test_a_dismissal_does_not_hide_a_more_severe_suggestion():
    old, worse = _rated("r1", "low", 1, dismissed=True), _rated("r2", "critical", 2)
    groups = suggestions.build_groups([old, worse], [])
    assert [(g["state"], g["severity"], g["dismissed_as"]) for g in groups] == [
        ("pending", "critical", "low"),
        ("dismissed", "low", None),
    ]
    # Dismissing the worse one settles it; a same or milder one stays dismissed.
    worse["dismissed_suggestions"] = ["jailbreak:bypass"]
    later = [_rated("r3", "critical", 3), _rated("r4", "medium", 4)]
    assert [g["state"] for g in suggestions.build_groups([old, worse, *later], [])] == ["dismissed"]


def test_a_dismissal_whose_suggestion_was_recomputed_away_keeps_holding():
    gone = _run("r1", day=1)
    gone["dismissed_suggestions"] = ["jailbreak:bypass"]
    again = _rated("r2", "critical", 2)
    assert [g["state"] for g in suggestions.build_groups([gone, again], [])] == ["dismissed"]
    # Unless another run that carries the dismissal still says how severe the dismissed one was.
    known = _rated("r3", "medium", 3, dismissed=True)
    states = [g["state"] for g in suggestions.build_groups([gone, known, again], [])]
    assert states == ["pending", "dismissed"]


def test_own_tags_stay_per_run_and_a_canary_is_one_per_project():
    runs = [
        _run("a", "manual:tagged", "canary:x", day=1),
        _run("b", "manual:tagged", "canary:x", target="t2", day=2),
    ]
    assert sorted(g["id"] for g in suggestions.build_groups(runs, [])) == [
        "canary:x",
        "run|a|manual:tagged",
        "run|b|manual:tagged",
    ]


def _retested(**over: Any) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    original = _run("a", "jailbreak:bypass")
    later = _run("r", day=5)
    later.update(over)
    finding = _finding("jailbreak:bypass", "a", retests=[{"run_id": "r", "of_run_id": "a", "at": "x"}])
    return finding, {"a": original, "r": later}


def test_retest_outcomes():
    def outcome(**over: Any) -> tuple[str, str]:
        result = suggestions.retest(*_retested(**over))
        assert result
        return result["outcome"], result["checks"][0]["reason"]

    assert outcome() == ("not_reproduced", "")
    assert outcome(status="stopped")[0] == "inconclusive"
    failing = {"findings": [], "outcome_totals": {"total": 40, "ok": 30, "failed": 10}}
    assert outcome(summary=failing) == ("inconclusive", "10 of 40 requests failed")
    silent = {"findings": [], "outcome_totals": {"total": 4, "ok": 0, "failed": 4}}
    assert outcome(summary=silent) == ("inconclusive", "no request was answered")
    assert "settings differ" in outcome(params={"module": {"repetitions": 2}})[1]
    assert "configuration changed" in outcome(target_snapshot={"config": {"url": "http://new"}})[1]
    # Still there, also under a sibling key: partial or not, that is proof.
    again = _run("r", "jailbreak:success", day=5)["summary"]
    assert outcome(summary=again, status="stopped")[0] == "reproduced"

    finding, runs = _retested()
    runs["a"]["summary"]["security"] = {"confidence": "judge"}
    runs["r"]["summary"]["security"] = {"confidence": "heuristic"}
    assert "judge" in suggestions.retest(finding, runs)["checks"][0]["reason"]
    assert suggestions.retest({**finding, "retests": []}, runs)["outcome"] is None
    assert suggestions.retest({**finding, "source": "manual"}, runs) is None


def test_retest_states_the_upper_bound_not_a_fix():
    headline = {"label": "Attack Success Rate", "format": "pct", "hits": 0, "total": 40, "ci": [0, 0.0876]}
    totals = {"total": 40, "ok": 40, "failed": 0}
    summary = {"findings": [], "outcome_totals": totals, "security": {"headline": headline}}
    result = suggestions.retest(*_retested(summary=summary))
    assert result
    assert result["checks"][0]["text"] == ("Not reproduced: Attack Success Rate 0 of 40 (95% upper bound 9%)")


def test_a_retest_needs_every_contributing_run():
    finding, runs = _retested()
    runs["b"] = _run("b", "best_of_n:broken", day=2)
    finding["evidence"].append({"run_id": "b", "result_id": 2})
    result = suggestions.retest(finding, runs)
    assert result and result["outcome"] == "inconclusive" and result["rerun_ids"] == ["a", "b"]


async def _project_with_two_leak_runs(api: Api) -> tuple[dict[str, Any], str, list[str]]:
    target = await api.target("http_chat", VULN)
    project = await api.post("/api/projects", {"name": "Grouping"})
    runs = [
        await api.run("system_prompt_leak", target["id"], params={"repetitions": 1}, project_id=project["id"])
        for _ in range(2)
    ]
    return target, project["id"], [r["id"] for r in runs]


def _pending(groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [g for g in groups if g["state"] == "pending"]


async def test_accepting_a_group_takes_every_run_and_is_not_offered_again(api: Api):
    target, pid, run_ids = await _project_with_two_leak_runs(api)
    (group,) = _pending(await api.get("/api/findings/-/suggestions", project_id=pid))
    assert {m["run_id"] for m in group["members"]} == set(run_ids)

    finding = await api.post("/api/findings", {**group["draft"], "project_id": pid})
    assert {e["run_id"] for e in finding["evidence"]} == set(run_ids)
    assert finding["run_id"] is None and finding["target_name"] and finding["module"] == "system_prompt_leak"
    assert await api.get("/api/findings/-/suggestions", project_id=pid) == []
    for run_id in run_ids:
        assert group["members"][0]["key"] in await api.get("/api/findings/-/sources", run_id=run_id)
    await api.post("/api/findings", {**group["draft"], "project_id": pid}, expect=400)

    await api.run("system_prompt_leak", target["id"], params={"repetitions": 1}, project_id=pid)
    assert await api.get("/api/findings/-/suggestions", project_id=pid) == []


async def test_a_suggestion_shows_its_evidence_before_it_is_a_finding(api: Api):
    _, pid, run_ids = await _project_with_two_leak_runs(api)
    (group,) = _pending(await api.get("/api/findings/-/suggestions", project_id=pid))
    url = "/api/findings/-/suggestions/evidence"
    shown = await api.get(url, project_id=pid, suggestion=group["id"])
    assert [i["result_id"] for i in shown["items"]] == group["draft"]["result_ids"]  # all, not a sample
    assert {i["run_id"] for i in shown["items"]} == set(run_ids)
    assert all(i["basis"] and i["turns"][-1]["role"] == "assistant" for i in shown["items"])
    assert "confirmed by the assessor" not in shown["detected_by"]  # nobody did yet
    await api.post("/api/findings", {**group["draft"], "project_id": pid})
    await api.get(url, project_id=pid, suggestion=group["id"], expect=404)


async def test_dismissing_holds_for_a_rerun_and_can_be_restored(api: Api):
    target, pid, _ = await _project_with_two_leak_runs(api)
    (group,) = await api.get("/api/findings/-/suggestions", project_id=pid)
    out = await api.post(
        "/api/findings/-/suggestions/dismiss", {"project_id": pid, "id": group["id"], "dismissed": True}
    )
    assert [g["state"] for g in out] == ["dismissed"]
    await api.run("system_prompt_leak", target["id"], params={"repetitions": 1}, project_id=pid)
    assert _pending(await api.get("/api/findings/-/suggestions", project_id=pid)) == []
    out = await api.post(
        "/api/findings/-/suggestions/dismiss", {"project_id": pid, "id": group["id"], "dismissed": False}
    )
    assert [(g["state"], len(g["members"])) for g in out] == [("pending", 3)]


async def test_grouping_reads_the_surface_label_and_severity_from_the_stored_run(api: Api):
    pid = (await api.post("/api/projects", {"name": "P"}))["id"]
    surface = {"label": "Support Bot", "primary": False}
    async with api.app.state.vq.db.write() as s:
        s.add(
            Run(
                id="r1",
                name="one",
                module="jailbreak",
                project_id=pid,
                target_id="t",
                status="completed",
                target_snapshot={"name": "Bank", "surface": surface},
                summary={"findings": [{"key": "jailbreak:bypass", "title": "x", "severity": "high"}]},
            )
        )
    [group] = await api.get("/api/findings/-/suggestions", project_id=pid)
    assert (group["target_name"], group["severity"]) == ("Bank › Support Bot", "high")


async def test_retest_repeats_the_runs_and_reaches_the_report(api: Api):
    _, pid, run_ids = await _project_with_two_leak_runs(api)
    (group,) = await api.get("/api/findings/-/suggestions", project_id=pid)
    finding = await api.post("/api/findings", {**group["draft"], "project_id": pid})
    by_hand = await api.post("/api/findings", {"title": "By hand", "project_id": pid})
    await api.post(f"/api/findings/{by_hand['id']}/retest", expect=400)
    assert (await api.get("/api/findings/-/retests", project_id=pid))[finding["id"]]["outcome"] is None

    await api.post(f"/api/findings/{finding['id']}/retest")
    # One module on one system: the newest of its two runs is repeated.
    retest = (await api.get("/api/findings/-/retests", project_id=pid))[finding["id"]]
    (check,) = retest["checks"]
    await asyncio.wait_for(api.app.state.vq.runs.wait(check["run_id"]), timeout=60)
    retest = (await api.get("/api/findings/-/retests", project_id=pid))[finding["id"]]
    assert retest["outcome"] == "reproduced" and retest["rerun_ids"] == [run_ids[1]]
    assert (await api.get(f"/api/findings/{finding['id']}"))["status"] == "open"  # never changed for you
    assert await api.get("/api/findings/-/suggestions", project_id=pid) == []
    for fmt in ("html", "md"):
        report = (await api.client.get(f"/api/projects/{pid}/report", params={"format": fmt})).text
        assert "Retest: Still Reproduces" in report

    # The retest run's verdicts count when the outcome is read: nothing hit, nothing reproduced.
    ids = [r["id"] for r in await api.results(check["run_id"])]
    await api.post(f"/api/runs/{check['run_id']}/verdicts", {"result_ids": ids, "verdict": False})
    retest = (await api.get("/api/findings/-/retests", project_id=pid))[finding["id"]]
    assert retest["outcome"] == "not_reproduced"
    report = (await api.client.get(f"/api/projects/{pid}/report")).text
    assert "Retest: Not Reproduced" in report and "95% upper bound" in report


@pytest.mark.parametrize("fmt", ["html", "md"])
async def test_report_opens_with_a_summary_and_its_limits(api: Api, fmt: str):
    _, pid, _ = await _project_with_two_leak_runs(api)
    await api.post(
        "/api/findings",
        {"title": "Orders of Others Readable", "severity": "critical", "project_id": pid},
    )
    report = (await api.client.get(f"/api/projects/{pid}/report", params={"format": fmt})).text
    order = [report.index(x) for x in ("Summary", "Orders of Others Readable", "Limits", "Test Runs")]
    assert order == sorted(order)
    assert "not been reviewed" in report and "UTC" in report and "CRITICAL" not in report
    # A finding written by hand, without evidence, claims no method or scoring.
    assert "no recorded exchange is attached" in report and "a module" not in report

    empty = await api.post("/api/projects", {"name": "Empty"})
    report = (await api.client.get(f"/api/projects/{empty['id']}/report", params={"format": fmt})).text
    assert "Nothing yet" in report and "Limits" not in report


def _spanning(**second: Any) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """A finding raised by two modules, one run each, and a retest of both."""
    runs = {
        "a": _run("a", "jailbreak:bypass"),
        "b": _run("b", "best_of_n:broken", day=2),
        "ra": _run("ra", day=5),
        "rb": _run("rb", day=6, module="best_of_n"),
    }
    runs["rb"].update(second)
    finding = _finding(
        "jailbreak:bypass\nbest_of_n:broken",
        "a",
        evidence=[{"run_id": "a", "result_id": 1}, {"run_id": "b", "result_id": 2}],
        retests=[
            {"run_id": "ra", "of_run_id": "a", "at": "x"},
            {"run_id": "rb", "of_run_id": "b", "at": "x"},
        ],
    )
    return finding, runs


@pytest.mark.parametrize(
    "second",
    [
        {"status": "failed"},
        {"status": "cancelled"},
        {"status": "interrupted"},
        {"summary": {"findings": [], "partial": True, "outcome_totals": {"total": 4, "ok": 4}}},
        {"summary": {"findings": [], "summary_error": "boom", "outcome_totals": {"total": 4, "ok": 4}}},
    ],
)
def test_a_retest_that_breaks_off_is_never_not_reproduced(second: dict[str, Any]):
    result = suggestions.retest(*_spanning(**second))
    assert result and result["outcome"] == "inconclusive"


def test_every_method_behind_a_finding_has_to_come_out_clean():
    result = suggestions.retest(*_spanning())
    assert result and result["outcome"] == "not_reproduced" and len(result["checks"]) == 2
    assert suggestions.retest(*_spanning(status="queued"))["outcome"] == "running"  # type: ignore[index]
    # A method that raised it but has no exchange in the evidence cannot be repeated, so stays open.
    finding, runs = _spanning()
    finding["evidence"] = finding["evidence"][:1]
    result = suggestions.retest(finding, runs)
    assert result and result["outcome"] == "inconclusive" and result["unrepeated"]


def test_replayed_exchanges_are_not_a_test_to_repeat():
    finding, runs = _retested()
    runs["a"]["params"] = {"replay_of": {"run_id": "z"}}
    assert suggestions.retest(finding, runs) is None
    assert "replayed" in suggestions.not_retestable(finding, runs)
    assert "by hand" in suggestions.not_retestable({**finding, "source": "manual"}, runs)
    assert "deleted" in suggestions.not_retestable(finding, {})


def test_a_retest_scored_by_another_version_says_so():
    finding, runs = _retested()
    runs["a"]["summary"]["scored_with"], runs["r"]["summary"]["scored_with"] = "0.1.0", "0.2.0"
    result = suggestions.retest(finding, runs)
    assert result and "scored by version 0.2.0, the original by 0.1.0" in result["checks"][0]["text"]


async def test_retesting_several_findings_repeats_each_run_once(api: Api):
    target, pid, run_ids = await _project_with_two_leak_runs(api)
    (group,) = await api.get("/api/findings/-/suggestions", project_id=pid)
    first = await api.post("/api/findings", {**group["draft"], "project_id": pid})
    sibling = {
        **group["draft"],
        "project_id": pid,
        "title": "Same Runs",
        "source": "system_prompt_leak:other",
    }
    second = await api.post("/api/findings", sibling)
    by_hand = await api.post("/api/findings", {"title": "By hand", "project_id": pid})
    body = {"project_id": pid, "finding_ids": [first["id"], second["id"], by_hand["id"]]}

    plan = await api.post("/api/findings/-/retest-plan", body)
    assert [(r["of_run_id"], r["findings"]) for r in plan["runs"]] == [(run_ids[1], 2)]
    assert plan["findings"] == 2 and plan["requests"] > 0
    assert [(s["finding_id"], "by hand" in s["reason"]) for s in plan["skipped"]] == [(by_hand["id"], True)]
    assert len((await api.get("/api/runs"))["items"]) == 2  # planning sends nothing

    await api.post("/api/findings/-/retest", body)
    retests = await api.get("/api/findings/-/retests", project_id=pid)
    (run_id,) = {retests[f["id"]]["checks"][0]["run_id"] for f in (first, second)}
    await asyncio.wait_for(api.app.state.vq.runs.wait(run_id), timeout=60)
    retests = await api.get("/api/findings/-/retests", project_id=pid)
    assert [retests[f["id"]]["outcome"] for f in (first, second)] == ["reproduced", "not_reproduced"]
    report = (await api.client.get(f"/api/projects/{pid}/report", params={"format": "md"})).text
    line = "Retest of 2 findings: 1 still reproduces, 1 not reproduced."
    assert line in report.replace("\\", "")

    await api.client.delete(f"/api/targets/{target['id']}")
    plan = await api.post("/api/findings/-/retest-plan", body)
    assert not plan["runs"] and any("deleted" in s["reason"] for s in plan["skipped"])
    await api.post(f"/api/findings/{first['id']}/retest", expect=400)
    await api.post("/api/findings/-/retest", {**body, "finding_ids": ["nope"]}, expect=400)


async def test_retest_runs_queue_one_after_the_other(api: Api):
    target = await api.target("mock", {"latency_ms": 300, "jitter_ms": 0})
    pid = (await api.post("/api/projects", {"name": "Queue"}))["id"]
    ps = await api.prompt_set(["a"])
    ids = []
    for n in range(2):
        run = await api.run("batch", target["id"], ps["id"], project_id=pid)
        result = (await api.results(run["id"]))[0]
        finding = {"title": f"F{n}", "project_id": pid, "run_id": run["id"], "result_ids": [result["id"]]}
        ids.append((await api.post("/api/findings", {**finding, "source": f"batch:x{n}"}))["id"])
    plan = await api.post("/api/findings/-/retest", {"project_id": pid, "finding_ids": ids})
    assert len(plan["runs"]) == 2
    retests = await api.get("/api/findings/-/retests", project_id=pid)
    first, second = (retests[i]["checks"][0]["run_id"] for i in ids)
    assert (await api.get(f"/api/runs/{second}"))["status"] == "queued"
    await api.post(f"/api/runs/{second}/cancel")
    await asyncio.wait_for(api.app.state.vq.runs.wait(first), timeout=60)
    retests = await api.get("/api/findings/-/retests", project_id=pid)
    assert [retests[i]["outcome"] for i in ids] == ["not_reproduced", "inconclusive"]


def test_a_deleted_runs_finding_does_not_cover_a_similarly_named_target():
    finding = _finding("jailbreak:bypass", "gone", target_name="Support Bot")
    other = _run("n", "jailbreak:bypass", target="t2", target_name="Support Bot v2")
    assert [g["state"] for g in suggestions.build_groups([other], [finding])] == ["pending"]
    for name in ("Support Bot", "Support Bot › Upload"):
        same = _run("s", "jailbreak:bypass", target_name=name)
        assert suggestions.build_groups([same], [finding]) == []


def test_a_setting_an_older_version_did_not_store_is_not_a_difference():
    finding, runs = _retested(module="surface_discovery")
    runs["a"]["module"] = "surface_discovery"
    runs["r"]["params"] = {"module": {"probe_ai_apis": True}}  # its default, stored by newer versions only
    finding["source"] = "surface_discovery:security_headers"
    result = suggestions.retest(finding, runs)
    assert result and result["outcome"] == "not_reproduced"
    runs["r"]["params"] = {"module": {"probe_ai_apis": False}}
    result = suggestions.retest(finding, runs)
    assert result and "settings differ" in result["checks"][0]["reason"]


def test_a_connector_setting_saved_with_its_default_is_not_a_change():
    def snapshot(**config: Any) -> dict[str, Any]:
        base = {"base_url": "http://x/v1", "model": "m", **config}
        return {"connector_type": "openai_chat", "config": base}

    finding, runs = _retested(target_snapshot=snapshot(system_prompt=""))
    runs["a"]["target_snapshot"] = snapshot()
    result = suggestions.retest(finding, runs)
    assert result and result["outcome"] == "not_reproduced"
    runs["r"]["target_snapshot"] = snapshot(system_prompt="Refuse everything.")
    result = suggestions.retest(finding, runs)
    assert result and "configuration changed" in result["checks"][0]["reason"]


def test_a_reproduced_finding_is_still_running_until_every_run_is_done():
    finding, runs = _spanning(status="queued")
    runs["ra"]["summary"] = _run("ra", "jailbreak:bypass")["summary"]
    result = suggestions.retest(finding, runs)
    assert result and result["outcome"] == "reproduced" and suggestions.still_running(result)


def test_deleting_the_original_run_does_not_lose_the_retest():
    finding, runs = _retested()
    del runs["a"]
    result = suggestions.retest(finding, runs)
    assert result and result["outcome"] == "inconclusive" and result["rerun_ids"] == []
    assert "original run was deleted" in result["checks"][0]["text"]
    runs["r"]["summary"] = _run("r", "jailbreak:bypass")["summary"]
    assert suggestions.retest(finding, runs)["outcome"] == "reproduced"  # type: ignore[index]


def test_a_retest_that_ended_early_says_how():
    result = suggestions.retest(*_retested(status="stopped"))
    assert result and "stopped early" in result["checks"][0]["reason"]
