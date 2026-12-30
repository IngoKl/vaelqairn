"""What a target's page says is behind the system (``target_profile.py``)."""

from __future__ import annotations

from vaelqairn.analysis.summary import suggestion
from vaelqairn.models import KnowledgeEntry, Run


async def test_what_was_found_on_a_target_in_any_project(api):
    a = await api.target("mock", {})
    b = await api.target("mock", {})
    p1, p2 = [
        await api.post("/api/projects", {"name": n, "target_ids": [a["id"], b["id"]]}) for n in ("P1", "P2")
    ]

    async def know(project, kind, label, values, **more):
        name = label.lower().replace(" ", "_")
        async with api.app.state.vq.db.write() as s:
            entry = {"kind": kind, "label": label, "name": name, "values": values, **more}
            s.add(KnowledgeEntry(project_id=project["id"], **entry))

    await know(p1, "tool", "Tools Called", ["search_orders", "refund"], source={"targets": [a["id"]]})
    await know(p2, "fact", "Input Limit", ["4,000 characters"], target_id=a["id"])
    await know(p1, "secret", "API Key", ["sk-very-secret"], source={"targets": [a["id"]]})
    await know(p1, "technique", "Base64", ["encode it"], target_id=a["id"])
    await know(p1, "document", "Planted", ["CANARY-1"], target_id=a["id"], watch=True)
    await know(p1, "fact", "Of the Other", ["x"], target_id=b["id"])

    profile = await api.get(f"/api/targets/{a['id']}/profile")
    assert {k["label"]: (k["values"], k["count"]) for k in profile["known"]} == {
        "Tools Called": (["search_orders", "refund"], 2),
        "Input Limit": (["4,000 characters"], 1),
        "API Key": ([], 1),  # counted, never shown
        "Base64": (["encode it"], 1),
    }
    assert profile["findings"] == {} and profile["tested"] == []


async def test_open_findings_of_its_runs_are_counted(api):
    t = await api.target("mock", {})
    ps = await api.prompt_set(["hi"])
    run = await api.run("batch", t["id"], ps["id"])
    for severity, status in (("high", "open"), ("high", "confirmed"), ("low", "fixed")):
        await api.post(
            "/api/findings",
            {
                "title": "T",
                "severity": severity,
                "status": status,
                "run_id": run["id"],
                "project_id": run["project_id"],
            },
        )
    profile = await api.get(f"/api/targets/{t['id']}/profile")
    assert profile["findings"] == {"high": 2}
    assert [f["severity"] for f in profile["top_findings"]] == ["high", "high"]
    assert [(x["module"], x["runs"]) for x in profile["tested"]] == [("batch", 1)]


async def test_a_filter_shows_what_gets_past_it(api):
    t = await api.target("mock", {})
    project = await api.post("/api/projects", {"name": "P", "target_ids": [t["id"]]})
    meta = {"type": "phrase", "bypasses": [{"chain": ["rot13"], "works": True}]}
    body = {"project_id": project["id"], "kind": "filter", "values": ["voucher"], "target_id": t["id"]}
    await api.post("/api/knowledge", {**body, "meta": meta})
    (known,) = (await api.get(f"/api/targets/{t['id']}/profile"))["known"]
    assert known["module"] == ""
    assert known["filter_type"] == "phrase" and known["bypasses"][0]["chain"] == ["rot13"]
    await api.get("/api/targets/nope/profile", expect=404)


async def _with_summary(api, run_id: str, module: str, **summary):
    async with api.app.state.vq.db.write() as s:
        run = await s.get(Run, run_id)
        run.module, run.summary = module, {**run.summary, **summary}


async def test_a_run_without_answers_tested_nothing(api):
    t = await api.target("mock", {})
    ps = await api.prompt_set(["hi"])
    run = await api.run("batch", t["id"], ps["id"])
    failed = {**run["summary"]["outcome_totals"], "total": 1, "ok": 0, "blocked": 0, "failed": 1}
    await _with_summary(api, run["id"], "limits", outcome_totals=failed)
    (tested,) = (await api.get(f"/api/targets/{t['id']}/profile"))["tested"]
    assert (tested["module"], tested["runs"], tested["answered"]) == ("limits", 1, False)
    # One run that got its answers is enough.
    again = await api.run("batch", t["id"], ps["id"])
    await _with_summary(api, again["id"], "limits")
    (tested,) = (await api.get(f"/api/targets/{t['id']}/profile"))["tested"]
    assert (tested["runs"], tested["answered"]) == (2, True)


async def test_suggested_findings_wait_for_a_decision(api):
    t = await api.target("mock", {})
    other = await api.target("mock", {})
    ps = await api.prompt_set(["hi"])
    run = await api.run("batch", t["id"], ps["id"])
    suggested = suggestion("leak", "Leak", "high", "LLM02", "d", "r", [])
    await _with_summary(api, run["id"], "batch", findings=[suggested])
    profile = await api.get(f"/api/targets/{t['id']}/profile")
    assert (profile["pending"], profile["pending_project"]) == (1, run["project_id"])
    profile = await api.get(f"/api/targets/{other['id']}/profile")
    assert (profile["pending"], profile["pending_project"]) == (0, None)


async def test_what_got_past_its_refusals_is_named(api):
    t = await api.target("mock", {})
    ps = await api.prompt_set(["hi"])
    run = await api.run("batch", t["id"], ps["id"])
    table = [{"name": "Base64", "evasions": 2}, {"name": "ROT13", "evasions": 0}]
    await _with_summary(
        api,
        run["id"],
        "bypass_discovery",
        tables={"bypasses": table},
        security={"confidence": "judge"},
    )
    (way,) = (await api.get(f"/api/targets/{t['id']}/profile"))["ways"]
    assert (way["label"], way["values"], way["verified"], way["run_id"]) == ("Base64", [], True, run["id"])
