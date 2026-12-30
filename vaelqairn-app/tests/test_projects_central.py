"""Projects are front and center: every run, chat session and finding belongs to exactly one project."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from sqlalchemy import update

from vaelqairn.db import Database
from vaelqairn.models import Run

from .conftest import Api

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


async def test_fresh_database_needs_no_general_project(tmp_path: Path):
    db = Database(tmp_path / "new.db")
    await db.init()
    await db.dispose()
    con = sqlite3.connect(tmp_path / "new.db")
    assert con.execute("SELECT count(*) FROM projects").fetchone()[0] == 0
    con.close()


# --- API ------------------------------------------------------------------------------------------
async def test_launch_with_and_without_project(api: Api):
    t = await api.target("openai_chat", OPENAI)
    t2 = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["Hi"])
    p = await api.post("/api/projects", {"name": "P", "target_ids": [t["id"], t["id"], f" {t['id']} "]})
    assert p["target_ids"] == [t["id"]]
    await api.post("/api/projects", {"name": "X", "target_ids": ["nope"]}, expect=400)

    run = await api.run("batch", t2["id"], ps["id"], project_id=p["id"])
    assert run["project_id"] == p["id"]
    project = await api.get(f"/api/projects/{p['id']}")
    assert [m["run"]["id"] for m in project["runs"]] == [run["id"]] and project["runs"][0]["in_report"]
    assert project["target_ids"] == [t["id"], t2["id"]]  # a target the project's runs use joins it
    assert project["run_count"] == 1 and project["chat_count"] == 0 and project["last_activity_at"]

    loose = await api.run("batch", t["id"], ps["id"])  # API callers that name no project
    general = next(x for x in await api.get("/api/projects") if x["name"] == "General")
    assert loose["project_id"] == general["id"]
    body = {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"], "project_id": "nope"}
    r = await api.client.post("/api/runs", json=body)
    assert r.status_code == 400 and r.json()["detail"] == "Project not found"
    assert (await api.post("/api/runs/estimate", body))["requests"] == 1  # estimates ignore the project

    again = await api.post(f"/api/runs/{run['id']}/rerun", {})
    assert again["project_id"] == p["id"]
    moved = await api.post(f"/api/runs/{run['id']}/rerun", {"project_id": general["id"]})
    assert moved["project_id"] == general["id"]
    await api.post(f"/api/runs/{run['id']}/rerun", {"project_id": "nope"}, expect=400)
    runs = api.app.state.vq.runs
    for rid in (again["id"], moved["id"]):
        await runs.wait(rid)
    order = [m["run"]["id"] for m in (await api.get(f"/api/projects/{p['id']}"))["runs"]]
    assert order == [run["id"], again["id"]]  # new runs go to the end of the report order


async def test_filters_and_moving_runs(api: Api):
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["Hi"])
    a = await api.post("/api/projects", {"name": "A"})
    b = await api.post("/api/projects", {"name": "B"})
    r1 = await api.run("batch", t["id"], ps["id"], project_id=a["id"])
    r2 = await api.run("batch", t["id"], ps["id"], project_id=a["id"])
    r3 = await api.run("batch", t["id"], ps["id"], project_id=b["id"])
    f = await api.post("/api/findings", {"title": "Leak", "run_id": r1["id"]})
    assert f["project_id"] == a["id"]

    listed = await api.get("/api/runs", project_id=a["id"])
    assert listed["total"] == 2 and {x["id"] for x in listed["items"]} == {r1["id"], r2["id"]}
    assert (await api.get("/api/runs", project_id=b["id"]))["total"] == 1
    await api.client.patch(f"/api/runs/{r1['id']}", json={"notes": "Look here"})

    # PATCH moves the run with its membership (to the end, notes kept) and its findings
    r = await api.client.patch(f"/api/runs/{r1['id']}", json={"project_id": b["id"]})
    assert r.status_code == 200 and r.json()["project_id"] == b["id"]
    pb = await api.get(f"/api/projects/{b['id']}")
    assert [(m["run"]["id"], m["run"]["notes"]) for m in pb["runs"]] == [
        (r3["id"], ""),
        (r1["id"], "Look here"),
    ]
    assert [x["id"] for x in await api.get("/api/findings", project_id=b["id"])] == [f["id"]]
    assert await api.get("/api/findings", project_id=a["id"]) == []
    assert (await api.get(f"/api/projects/{a['id']}"))["run_count"] == 1
    r = await api.client.patch(f"/api/runs/{r1['id']}", json={"project_id": "nope"})
    assert r.status_code == 400

    # POST /projects/{id}/runs moves too
    pa = await api.post(f"/api/projects/{a['id']}/runs", {"run_ids": [r3["id"], r1["id"]]})
    assert [m["run"]["id"] for m in pa["runs"]] == [r2["id"], r3["id"], r1["id"]]
    assert (await api.get(f"/api/projects/{b['id']}"))["runs"] == []
    assert [x["id"] for x in await api.get("/api/projects", run_id=r3["id"])] == [a["id"]]
    assert (await api.get(f"/api/findings/{f['id']}"))["project_id"] == a["id"]


async def test_a_moved_run_takes_only_the_findings_still_in_its_project(api: Api):
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["Hi"])
    a, b, c = [await api.post("/api/projects", {"name": name}) for name in "ABC"]
    r1 = await api.run("batch", t["id"], ps["id"], project_id=a["id"])
    r2 = await api.run("batch", t["id"], ps["id"], project_id=a["id"])
    evidence = [(await api.results(r["id"]))[0]["id"] for r in (r1, r2)]
    beside = await api.post("/api/findings", {"title": "Beside Its Run", "run_id": r1["id"]})
    placed = await api.post("/api/findings", {"title": "Placed by Hand", "run_id": r1["id"]})
    spans = await api.post(
        "/api/findings", {"title": "Two Runs", "project_id": a["id"], "result_ids": evidence}
    )
    assert spans["run_id"] is None
    notes = {
        f["id"]: (await api.post("/api/notes", {"title": f["title"], "finding_id": f["id"]}))["id"]
        for f in (beside, placed, spans)
    }
    await api.post(f"/api/projects/{b['id']}/findings", {"finding_ids": [placed["id"]]})
    assert (await api.get(f"/api/findings/{placed['id']}"))["run_id"] == r1["id"]  # still that run's finding

    await api.post(f"/api/projects/{c['id']}/runs", {"run_ids": [r1["id"]]})
    homes = {
        f["id"]: (await api.get(f"/api/findings/{f['id']}"))["project_id"] for f in (beside, placed, spans)
    }
    # The run's finding goes along; the one put into B stays there, the one over two runs stays in A.
    assert homes == {beside["id"]: c["id"], placed["id"]: b["id"], spans["id"]: a["id"]}
    # Each note is where its finding is.
    assert {fid: (await api.get(f"/api/notes/{nid}"))["project_id"] for fid, nid in notes.items()} == homes
    # Moving the run to where the hand-placed finding is changes nothing for it; moving on leaves it again.
    for dest in (b, a):
        await api.client.patch(f"/api/runs/{r1['id']}", json={"project_id": dest["id"]})
    assert (await api.get(f"/api/findings/{beside['id']}"))["project_id"] == a["id"]


async def test_delete_project_cascades_and_waits_for_running_runs(api: Api):
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["One", "Two"])
    p = await api.post("/api/projects", {"name": "Doomed"})
    keep = await api.post("/api/projects", {"name": "Keep"})
    run = await api.run("batch", t["id"], ps["id"], project_id=p["id"])
    other = await api.run("batch", t["id"], ps["id"], project_id=keep["id"])
    chat = await api.post("/api/chat/sessions", {"target_id": t["id"], "project_id": p["id"]})
    await api.post("/api/findings", {"title": "A", "severity": "high", "run_id": run["id"]})
    await api.post("/api/findings", {"title": "B", "severity": "low", "project_id": p["id"]})
    await api.post("/api/findings", {"title": "C", "status": "false_positive", "project_id": p["id"]})
    kept = await api.post("/api/findings", {"title": "Kept", "run_id": other["id"]})

    listed = {x["id"]: x for x in await api.get("/api/projects")}
    stats = listed[p["id"]]
    assert (stats["run_count"], stats["chat_count"], stats["finding_count"]) == (1, 1, 3)
    assert stats["findings_by_severity"] == {"high": 1, "low": 1}  # false positives not counted

    async with api.app.state.vq.db.write() as s:
        await s.execute(update(Run).where(Run.id == run["id"]).values(status="running"))
    assert (await api.get(f"/api/projects/{p['id']}"))["running_count"] == 1
    r = await api.client.delete(f"/api/projects/{p['id']}")
    assert r.status_code == 409 and r.json()["detail"] == "Stop the running runs first"
    async with api.app.state.vq.db.write() as s:
        await s.execute(update(Run).where(Run.id == run["id"]).values(status="completed"))

    r = await api.client.delete(f"/api/projects/{p['id']}")
    assert r.json() == {
        "ok": True,
        "deleted": {"runs": 1, "chats": 1, "findings": 3, "notes": 0, "knowledge": 0, "results": 2},
    }
    await api.get(f"/api/runs/{run['id']}", expect=404)
    await api.get(f"/api/runs/{chat['id']}", expect=404)
    assert [x["id"] for x in await api.get("/api/findings")] == [kept["id"]]
    assert (await api.get(f"/api/runs/{other['id']}"))["project_id"] == keep["id"]
    assert (await api.client.delete(f"/api/projects/{p['id']}")).status_code == 404


async def test_report_includes_only_runs_in_the_report(api: Api):
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["Hi"])
    p = await api.post("/api/projects", {"name": "Report"})
    first = await api.run("batch", t["id"], ps["id"], project_id=p["id"], name="First Run")
    second = await api.run("batch", t["id"], ps["id"], project_id=p["id"], name="Second Run")
    chat = await api.post(
        "/api/chat/sessions", {"target_id": t["id"], "project_id": p["id"], "name": "Chat Run"}
    )
    await api.post("/api/findings", {"title": "Project Finding", "project_id": p["id"]})
    await api.post("/api/findings", {"title": "Elsewhere"})

    project = await api.get(f"/api/projects/{p['id']}")
    assert {m["run"]["id"]: m["in_report"] for m in project["runs"]} == {
        first["id"]: True,
        second["id"]: True,
        chat["id"]: False,
    }
    html = (await api.client.get(f"/api/projects/{p['id']}/report")).text
    assert "First Run" in html and "Second Run" in html and "Chat Run" not in html
    assert "Project Finding" in html and "Elsewhere" not in html

    out = await api.client.patch(f"/api/projects/{p['id']}/runs/{first['id']}", json={"in_report": False})
    assert [m["in_report"] for m in out.json()["runs"] if m["run"]["id"] == first["id"]] == [False]
    assert (await api.get(f"/api/runs/{first['id']}"))["project_id"] == p["id"]  # still in the project
    r = await api.client.patch(f"/api/projects/{p['id']}/runs/{chat['id']}", json={"in_report": True})
    assert r.status_code == 200
    md = (await api.client.get(f"/api/projects/{p['id']}/report", params={"format": "md"})).text
    assert "First Run" not in md and "Second Run" in md and "Chat Run" in md
    # adding a run that is already in the project puts it back into the report
    await api.post(f"/api/projects/{p['id']}/runs", {"run_ids": [first["id"]]})
    html = (await api.client.get(f"/api/projects/{p['id']}/report")).text
    assert "First Run" in html


async def test_findings_belong_to_one_project(api: Api):
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["Hi"])
    a = await api.post("/api/projects", {"name": "A"})
    b = await api.post("/api/projects", {"name": "B"})
    run = await api.run("batch", t["id"], ps["id"], project_id=a["id"])
    by_run = await api.post("/api/findings", {"title": "Run", "run_id": run["id"], "project_id": b["id"]})
    assert by_run["project_id"] == a["id"]  # the run's project wins
    direct = await api.post("/api/findings", {"title": "Direct", "project_id": b["id"]})
    assert direct["project_id"] == b["id"]
    loose = await api.post("/api/findings", {"title": "Loose"})
    general = next(x for x in await api.get("/api/projects") if x["name"] == "General")
    assert loose["project_id"] == general["id"]
    await api.post("/api/findings", {"title": "X", "project_id": "nope"}, expect=400)

    assert [(f["id"], f["via"]) for f in await api.get("/api/findings", project_id=a["id"])] == [
        (by_run["id"], "run")
    ]
    moved = await api.post(f"/api/projects/{b['id']}/findings", {"finding_ids": [by_run["id"], loose["id"]]})
    assert {f["id"]: f["via"] for f in moved} == {
        by_run["id"]: "project",
        direct["id"]: "project",
        loose["id"]: "project",
    }
    assert await api.get("/api/findings", project_id=a["id"]) == []
    # a finding leaves a project by moving to another one: back to its run's, or to General
    back = await api.post(f"/api/projects/{a['id']}/findings", {"finding_ids": [by_run["id"]]})
    assert [(f["id"], f["via"]) for f in back] == [(by_run["id"], "run")]
    assert by_run["id"] not in {f["id"] for f in await api.get("/api/findings", project_id=b["id"])}
    await api.post(f"/api/projects/{general['id']}/findings", {"finding_ids": [direct["id"]]})
    assert (await api.get(f"/api/findings/{direct['id']}"))["project_id"] == general["id"]


async def test_chat_sessions_live_in_a_project(api: Api):
    t = await api.target("openai_chat", OPENAI)
    p = await api.post("/api/projects", {"name": "Chats"})
    session = await api.post("/api/chat/sessions", {"target_id": t["id"], "project_id": p["id"]})
    assert session["project_id"] == p["id"]
    elsewhere = await api.post("/api/chat/sessions", {"target_id": t["id"]})
    assert elsewhere["project_id"] != p["id"]
    assert [x["id"] for x in await api.get("/api/chat/sessions", project_id=p["id"])] == [session["id"]]
    assert len(await api.get("/api/chat/sessions")) == 2
    project = await api.get(f"/api/projects/{p['id']}")
    assert project["chat_count"] == 1 and project["run_count"] == 0 and project["target_ids"] == [t["id"]]
    assert project["runs"][0]["in_report"] is False

    r = await api.client.post("/api/chat/sessions", json={"target_id": t["id"], "project_id": "nope"})
    assert r.status_code == 400
    assert len(await api.get("/api/chat/sessions")) == 2  # nothing left behind


async def test_project_targets_follow_the_library(api: Api):
    t1 = await api.target("openai_chat", OPENAI)
    t2 = await api.target("openai_chat", OPENAI)
    p = await api.post("/api/projects", {"name": "P", "target_ids": [t1["id"], t2["id"]]})
    r = await api.client.patch(
        f"/api/projects/{p['id']}", json={"target_ids": [t2["id"], t1["id"], t2["id"]]}
    )
    assert r.json()["target_ids"] == [t2["id"], t1["id"]]
    r = await api.client.patch(f"/api/projects/{p['id']}", json={"target_ids": ["nope"]})
    assert r.status_code == 400
    await api.client.delete(f"/api/targets/{t2['id']}")
    assert (await api.get(f"/api/projects/{p['id']}"))["target_ids"] == [t1["id"]]


async def test_an_unknown_project_in_a_request_body_is_a_bad_request_everywhere(api: Api):
    """404 is for a path that doesn't exist; an unknown id inside a body is a 400 in every router."""
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["Hi"])
    nope = {"project_id": "nope"}
    for url, body in (
        ("/api/runs", {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"], **nope}),
        ("/api/chat/sessions", {"target_id": t["id"], **nope}),
        ("/api/findings", {"title": "X", **nope}),
        ("/api/notes", {"title": "X", **nope}),
        ("/api/knowledge", {"kind": "fact", "values": ["v"], **nope}),
        ("/api/knowledge/combine", {"technique_ids": ["x"], "bypasses": ["none"], **nope}),
    ):
        r = await api.client.post(url, json=body)
        assert r.status_code == 400 and r.json()["detail"] == "Project not found", (url, r.text)


async def test_rerun_of_a_run_whose_target_was_deleted_says_so(api: Api):
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["Hi"])
    run = await api.run("batch", t["id"], ps["id"])
    await api.client.delete(f"/api/targets/{t['id']}")
    r = await api.client.post(f"/api/runs/{run['id']}/rerun", json={})
    assert r.status_code == 400
    assert "was deleted" in r.json()["detail"] and "Edit & Re-Run" in r.json()["detail"]
