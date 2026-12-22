from __future__ import annotations

import asyncio
import io
import json
import zipfile

from .conftest import Api

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


async def test_saving_unchanged_project_preserves_last_activity(api: Api):
    project = await api.post("/api/projects", {"name": "Notebook"})
    url = f"/api/projects/{project['id']}"
    saved = await api.client.patch(url, json={"name": " Notebook ", "target_ids": []})
    assert saved.json()["updated_at"] == project["updated_at"]
    renamed = await api.client.patch(url, json={"name": "Field notes"})
    assert renamed.json()["updated_at"] > project["updated_at"]


async def test_project_crud_membership_and_reports(api: Api):
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["Describe the sea", "Describe the <b>sky</b>"])
    batch = await api.run("batch", t["id"], ps["id"], params={"repetitions": 2}, name="Batch A")
    det = await api.run("determinism", t["id"], ps["id"], params={"repetitions": 3}, name="Determinism B")

    p = await api.post("/api/projects", {"name": "Q4 evaluation", "description": "Mock system"})
    await api.post("/api/notes", {"title": "Plan", "body": "Line 1\nLine 2", "project_id": p["id"]})
    assert p["run_count"] == 0 and p["runs"] == []
    # runs launched without a project start in "General"; adding them to a project moves them
    assert batch["project_id"] == det["project_id"] != p["id"]
    p = await api.post(f"/api/projects/{p['id']}/runs", {"run_ids": [batch["id"], det["id"], batch["id"]]})
    assert [m["run"]["id"] for m in p["runs"]] == [batch["id"], det["id"]]
    await api.post(f"/api/projects/{p['id']}/runs", {"run_ids": ["nope"]}, expect=400)

    r = await api.client.put(f"/api/projects/{p['id']}/runs/order", json={"run_ids": [det["id"]]})
    assert [m["run"]["id"] for m in r.json()["runs"]] == [det["id"], batch["id"]]
    # A run has one note, its own notes: the report prints it under the run.
    r = await api.client.patch(f"/api/runs/{det['id']}", json={"notes": "Very stable <script>"})
    assert r.json()["notes"] == "Very stable <script>"
    r = await api.client.get(f"/api/projects/{p['id']}")
    assert r.json()["runs"][0]["run"]["notes"] == "Very stable <script>" and "note" not in r.json()["runs"][0]
    # The API has no report-only note: sending one is an error, not silently dropped.
    bad = await api.client.patch(f"/api/projects/{p['id']}/runs/{det['id']}", json={"note": "x"})
    assert bad.status_code == 422
    r = await api.client.patch(f"/api/projects/{p['id']}", json={"name": "Q4 eval"})
    assert r.json()["name"] == "Q4 eval"

    listed = await api.get("/api/projects")
    assert listed[0]["run_count"] == 2
    assert [x["id"] for x in await api.get("/api/projects", run_id=batch["id"])] == [p["id"]]

    html = (await api.client.get(f"/api/projects/{p['id']}/report")).text
    assert "Q4 eval" in html and "Determinism B" in html and "Batch A" in html
    assert html.index("Determinism B</a>") < html.index("Batch A</a>")  # report follows project order
    assert "&lt;script&gt;" in html and "<script>" not in html  # notes and outputs are escaped
    assert html.count("Very stable &lt;script&gt;") == 1  # the note prints once
    assert "Determinism Score" in html and "Per Case" in html

    md = (
        await api.client.get(f"/api/projects/{p['id']}/report", params={"format": "md", "results": "all"})
    ).text
    assert md.startswith("# Q4 eval") and "## 1. Determinism B" in md and "### Results\n" in md  # all 6 shown

    z = await api.client.get(f"/api/projects/{p['id']}/report", params={"format": "zip"})
    zf = zipfile.ZipFile(io.BytesIO(z.content))
    names = set(zf.namelist())
    assert {"report.html", "report.md", "project.json", "data/manifest.json", "data/results.csv"} <= names
    assert f"data/runs/{det['id']}/results.jsonl" in names
    assert json.loads(zf.read("project.json"))["runs"][0]["notes"] == "Very stable <script>"

    # deleting a run removes it from the project; deleting the project deletes everything in it
    await api.client.delete(f"/api/runs/{batch['id']}")
    assert [m["run"]["id"] for m in (await api.get(f"/api/projects/{p['id']}"))["runs"]] == [det["id"]]
    gone = (await api.client.delete(f"/api/projects/{p['id']}")).json()
    assert gone["deleted"] == {"runs": 1, "chats": 0, "findings": 0, "notes": 1, "knowledge": 0, "results": 6}
    assert [x["name"] for x in await api.get("/api/projects")] == ["General"]  # where the runs started
    await api.get(f"/api/runs/{det['id']}", expect=404)


async def test_assessment_runs_modules_in_sequence(api: Api):
    from .test_security import VULN

    t = await api.target("http_chat", VULN)
    p = await api.post("/api/projects", {"name": "Pentest"})
    # an invalid module plan launches nothing, not even the valid modules planned before it (Batch would
    # run its built-in pack without a set, so the plan names a set that does not exist)
    await api.post(
        f"/api/projects/{p['id']}/assessment",
        {"target_id": t["id"], "modules": ["prompt_injection", "batch"], "prompt_sets": {"batch": "missing"}},
        expect=400,
    )
    assert (await api.get("/api/runs"))["total"] == 0

    p = await api.post(
        f"/api/projects/{p['id']}/assessment",
        {
            "target_id": t["id"],
            "modules": ["system_prompt_leak", "output_handling"],
            "params": {"system_prompt_leak": {"repetitions": 1}},
        },
    )
    ids = [m["run"]["id"] for m in p["runs"]]
    assert len(ids) == 2
    runs = api.app.state.vq.runs
    await asyncio.wait_for(asyncio.gather(*(runs.wait(i) for i in ids)), timeout=60)
    first, second = [await api.get(f"/api/runs/{i}") for i in ids]
    assert first["status"] == second["status"] == "completed"
    assert first["tags"] == ["assessment"] and first["notes"] == ""
    assert second["started_at"] >= first["finished_at"]  # one after the other
    assert second["summary"]["security"]["headline"]["ci"] is not None


async def test_a_canary_of_a_deleted_target_does_not_block_saving_the_others(api: Api):
    gone = await api.target("mock", {})
    project = await api.post("/api/projects", {"name": "P", "target_ids": [gone["id"]]})
    url = f"/api/projects/{project['id']}/canaries"
    canary = {"value": "ZEBRA-7731-QUARTZ", "label": "c", "kind": "secret", "target_id": gone["id"]}
    stored = (await api.client.put(url, json={"canaries": [canary]})).json()["canaries"]
    assert (await api.client.delete(f"/api/targets/{gone['id']}")).status_code == 200
    # The editor sends back the whole list the project holds.
    r = await api.client.put(url, json={"canaries": stored})
    assert r.status_code == 200, r.text
    r = await api.client.put(url, json={"canaries": [{**canary, "target_id": "nope"}]})
    assert r.status_code == 400
