"""What a target's page says is behind the system (``target_profile.py``)."""

from __future__ import annotations

from vaelqairn.models import KnowledgeEntry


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
    }
    assert profile["findings"] == {}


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
    assert (await api.get(f"/api/targets/{t['id']}/profile"))["findings"] == {"high": 2}
    await api.get("/api/targets/nope/profile", expect=404)
