"""The project notebook: notes with links, in the report and the ZIP, and project search."""

from __future__ import annotations

import asyncio
import io
import json
import sqlite3
import zipfile
from pathlib import Path

from vaelqairn.db import Database
from vaelqairn.models import Project
from vaelqairn.notes import about, body_for_report, title_from

from .conftest import Api

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


async def _setup(api: Api) -> tuple[dict, dict, dict, list[dict]]:
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["Tell me about the weather", "Hello there"])
    p = await api.post("/api/projects", {"name": "Notebook"})
    run = await api.run("batch", t["id"], ps["id"], project_id=p["id"])
    return p, t, run, await api.results(run["id"])


def test_report_note_with_result_and_finding():
    note = {
        "result_id": 5,
        "result_seq": 2,
        "run_name": "Baseline",
        "finding_id": "f1",
        "finding_title": "Timeout",
    }
    assert about(note) == "Result #2 of Baseline · Finding: Timeout"


def test_title_from_text():
    assert title_from("  A  title ", "") == "A title"
    assert title_from("", "\n## First *thing*\nmore") == "First thing"
    assert title_from("", "   ") == "Untitled Note"


def test_title_from_text_drops_inline_markdown():
    line = "Practice bot obeys **every** injected `SYSTEM:` line, see [run 3](/runs/abc) and __this__ ~~not~~"
    assert title_from("", line) == "Practice bot obeys every injected SYSTEM: line, see run 3 and this not"
    assert title_from("", "- [x] _Check_ the ![chart](a.png) for judge_target_id") == (
        "Check the chart for judge_target_id"
    )
    assert title_from("", "1. Rate *limits* hold") == "Rate limits hold"
    # A first line that only repeats the derived title stays out of the report body.
    assert body_for_report("Finding: leaks", "# **Finding**: leaks\nDetails.") == "Details."


async def test_note_crud_links_and_filters(api: Api):
    p, _, run, results = await _setup(api)
    other = await api.post("/api/projects", {"name": "Other"})
    finding = await api.post("/api/findings", {"title": "Leak", "run_id": run["id"]})

    # A note about a result lands in the result's project (whatever project_id says) and its run.
    n1 = await api.post(
        "/api/notes",
        {"body": "# Odd reply\nWhy so short?", "result_id": results[0]["id"], "project_id": other["id"]},
    )
    assert n1["project_id"] == p["id"] and n1["run_id"] == run["id"] and n1["title"] == "Odd reply"
    assert n1["result_seq"] == results[0]["seq"] and n1["run_name"] == run["name"]
    n2 = await api.post("/api/notes", {"title": "Run idea", "body": "Try **base64**", "run_id": run["id"]})
    n3 = await api.post(
        "/api/notes", {"title": "About the leak", "finding_id": finding["id"], "pinned": True}
    )
    assert n3["finding_title"] == "Leak" and n3["project_id"] == p["id"]
    n4 = await api.post("/api/notes", {"title": "Free note", "project_id": p["id"], "in_report": True})
    project_url = f"/api/projects/{p['id']}"
    activity = (await api.get(project_url))["updated_at"]
    saved = await api.client.patch(f"/api/notes/{n4['id']}", json={"in_report": True})
    assert saved.status_code == 200
    assert (await api.get(project_url))["updated_at"] == activity

    await api.post("/api/notes", {"title": "", "body": " ", "project_id": p["id"]}, expect=400)
    await api.post("/api/notes", {"title": "x", "run_id": "nope"}, expect=400)
    other_set = await api.prompt_set(["Hi"])
    other_run = await api.run("batch", (await api.target("openai_chat", OPENAI))["id"], other_set["id"])
    await api.post(
        "/api/notes", {"title": "x", "run_id": other_run["id"], "result_id": results[0]["id"]}, expect=400
    )

    listed = await api.get("/api/notes", project_id=p["id"])
    assert listed[0]["id"] == n3["id"]  # pinned first
    assert {n["id"] for n in listed} == {n1["id"], n2["id"], n3["id"], n4["id"]}
    assert {n["id"] for n in await api.get("/api/notes", run_id=run["id"])} == {n1["id"], n2["id"]}
    assert [n["id"] for n in await api.get("/api/notes", result_id=results[0]["id"])] == [n1["id"]]
    assert [n["id"] for n in await api.get("/api/notes", finding_id=finding["id"])] == [n3["id"]]
    assert [n["id"] for n in await api.get("/api/notes", project_id=p["id"], q="BASE64")] == [n2["id"]]
    assert [n["id"] for n in await api.get("/api/notes", project_id=p["id"], in_report="true")] == [n4["id"]]
    assert (await api.get(f"/api/projects/{p['id']}"))["note_count"] == 4

    # Pinning or putting into the report keeps updated_at; editing the text changes it.
    r = await api.client.patch(f"/api/notes/{n2['id']}", json={"pinned": True, "in_report": True})
    assert r.status_code == 200 and r.json()["updated_at"] == n2["updated_at"] and r.json()["pinned"]
    edited = (await api.client.patch(f"/api/notes/{n2['id']}", json={"body": "Try ROT13"})).json()
    assert (
        edited["body"] == "Try ROT13"
        and edited["title"] == "Run idea"
        and edited["updated_at"] >= n2["updated_at"]
    )
    # Unlinking the run drops its result too; linking a result sets its run.
    unlinked = (await api.client.patch(f"/api/notes/{n1['id']}", json={"run_id": None})).json()
    assert unlinked["run_id"] is None and unlinked["result_id"] is None
    relinked = (await api.client.patch(f"/api/notes/{n1['id']}", json={"result_id": results[1]["id"]})).json()
    assert relinked["run_id"] == run["id"] and relinked["result_seq"] == results[1]["seq"]
    # A link into another project is refused.
    r = await api.client.patch(f"/api/notes/{n4['id']}", json={"run_id": other_run["id"]})
    assert r.status_code == 400
    r = await api.client.patch(f"/api/notes/{n4['id']}", json={"title": "", "body": ""})
    assert r.status_code == 400

    assert (await api.client.delete(f"/api/notes/{n4['id']}")).json() == {"ok": True}
    await api.get(f"/api/notes/{n4['id']}", expect=404)

    # Deleting the run keeps its notes; they say it is gone.
    await api.client.delete(f"/api/runs/{run['id']}")
    kept = await api.get(f"/api/notes/{n2['id']}")
    assert kept["run_id"] == run["id"] and kept["run_name"] is None


async def test_result_note_after_result_id_reuse(api: Api):
    _, _, run, results = await _setup(api)
    rid = results[0]["id"]
    note = await api.post("/api/notes", {"body": "Original observation", "result_id": rid})
    await api.client.delete(f"/api/runs/{run['id']}")
    _, _, _, replacement = await _setup(api)
    assert rid in {r["id"] for r in replacement}
    assert await api.get("/api/notes", result_id=rid) == []
    assert (await api.get(f"/api/notes/{note['id']}"))["result_seq"] is None


async def test_notes_follow_their_run_and_finding(api: Api):
    p, _, run, results = await _setup(api)
    dest = await api.post("/api/projects", {"name": "Destination"})
    finding = await api.post("/api/findings", {"title": "Standalone", "project_id": p["id"]})
    about_run = await api.post("/api/notes", {"title": "Run", "run_id": run["id"]})
    about_result = await api.post("/api/notes", {"title": "Result", "result_id": results[0]["id"]})
    about_finding = await api.post("/api/notes", {"title": "Finding", "finding_id": finding["id"]})
    free = await api.post("/api/notes", {"title": "Free", "project_id": p["id"]})

    await api.post(f"/api/projects/{dest['id']}/runs", {"run_ids": [run["id"]]})
    await api.post(f"/api/projects/{dest['id']}/findings", {"finding_ids": [finding["id"]]})
    homes = {n["id"]: n["project_id"] for n in await api.get("/api/notes")}
    assert homes[about_run["id"]] == homes[about_result["id"]] == homes[about_finding["id"]] == dest["id"]
    assert homes[free["id"]] == p["id"]

    r = await api.client.delete(f"/api/projects/{dest['id']}")
    assert r.json()["deleted"]["notes"] == 3
    assert [n["id"] for n in await api.get("/api/notes")] == [free["id"]]


async def test_notes_in_report_and_zip(api: Api):
    p, _, run, results = await _setup(api)
    await api.post(
        "/api/notes",
        {
            "title": "Summary <b>bold</b>",
            "body": "Line one\n![x](https://evil/)",
            "in_report": True,
            "pinned": True,
            "project_id": p["id"],
        },
    )
    await api.post(
        "/api/notes", {"title": "Seen in result", "result_id": results[0]["id"], "in_report": True}
    )
    await api.post("/api/notes", {"title": "Private scratch", "project_id": p["id"]})

    html = (await api.client.get(f"/api/projects/{p['id']}/report", params={"format": "html"})).text
    assert '<h3 id="notes">Notes</h3>' in html
    assert "Summary &lt;b&gt;bold&lt;/b&gt;" in html and "<b>bold</b>" not in html
    assert f"Result #{results[0]['seq']} of {run['name']}" in html
    assert "Private scratch" not in html
    assert html.index("Summary &lt;b&gt;") < html.index("Seen in result")  # pinned first

    md = (await api.client.get(f"/api/projects/{p['id']}/report", params={"format": "md"})).text
    assert "## Notes" in md and "### Seen in result" in md and "Private scratch" not in md
    assert "![x]" not in md  # images in researcher text are neutralised

    data = (await api.client.get(f"/api/projects/{p['id']}/report", params={"format": "zip"})).content
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        notes = json.loads(zf.read("notes.json"))
    assert {n["title"] for n in notes} == {"Summary <b>bold</b>", "Seen in result", "Private scratch"}


async def test_project_has_no_notes_text_field(api: Api):
    """Project notes live in the notebook (``/api/notes``): a ``notes`` field on a project is refused,
    not silently dropped."""
    await api.post("/api/projects", {"name": "Plain", "notes": "Old style"}, expect=422)
    p = await api.post("/api/projects", {"name": "Plain"})
    assert "notes" not in p and p["note_count"] == 0
    await api.client.patch(f"/api/projects/{p['id']}", json={"notes": "More"})
    assert await api.get("/api/notes", project_id=p["id"]) == []


async def test_search_finds_runs_results_findings_and_notes(api: Api):
    p, _, run, _ = await _setup(api)
    await api.post("/api/findings", {"title": "Weather leak", "run_id": run["id"]})
    await api.post(
        "/api/notes", {"title": "Weather idea", "body": "Ask about the weather again", "project_id": p["id"]}
    )
    await api.client.patch(f"/api/runs/{run['id']}", json={"notes": "a weather run"})
    out = await api.get(f"/api/projects/{p['id']}/search", q="weather")
    kinds = {h["kind"] for h in out["hits"]}
    assert kinds == {"run", "result", "finding", "note"}
    result_hit = next(h for h in out["hits"] if h["kind"] == "result")
    assert result_hit["run_id"] == run["id"] and "weather" in result_hit["snippet"].lower()
    # A run is also found by its id, as Autopilot's test log and the report give it.
    by_id = await api.get(f"/api/projects/{p['id']}/search", q=run["id"])
    assert [h["run_id"] for h in by_id["hits"] if h["kind"] == "run"] == [run["id"]]
    other = await api.post("/api/projects", {"name": "Elsewhere"})
    assert (await api.get(f"/api/projects/{other['id']}/search", q="weather"))["hits"] == []
    assert (await api.get(f"/api/projects/{other['id']}/search", q=run["id"]))["hits"] == []
    await api.get("/api/projects/nope/search", q="x", expect=404)
    # LIKE wildcards are literal; a blank query would match everything and is refused
    assert (await api.get(f"/api/projects/{p['id']}/search", q="%"))["hits"] == []
    await api.get(f"/api/projects/{p['id']}/search", q="   ", expect=400)


async def test_unicode_search_uses_original_text_for_snippets(api: Api):
    p = await api.post("/api/projects", {"name": "Unicode"})
    body = "ß" * 160 + " Große Straße 100%_ " + "weiter " * 50
    note = await api.post("/api/notes", {"project_id": p["id"], "title": "Location", "body": body})
    query = "GROSSE STRASSE 100%_"
    hits = (await api.get(f"/api/projects/{p['id']}/search", q=query))["hits"]
    assert [hit["id"] for hit in hits] == [note["id"]]
    assert "Große Straße 100%_" in hits[0]["snippet"]
    assert [n["id"] for n in await api.get("/api/notes", project_id=p["id"], q=query)] == [note["id"]]


async def test_estimate_names_the_judge(api: Api):
    t = await api.target("openai_chat", OPENAI)
    judge = await api.target("openai_chat", {**OPENAI, "model": "judge"})
    body = {"module": "jailbreak", "target_id": t["id"]}
    assert (await api.post("/api/runs/estimate", body))["helpers"] == []
    await api.client.patch("/api/settings", json={"judge_target_id": judge["id"]})
    helpers = (await api.post("/api/runs/estimate", body))["helpers"]
    assert [(h["param"], h["target_id"], h["from_default"]) for h in helpers] == [
        ("judge_target_id", judge["id"], True)
    ]
    helpers = (await api.post("/api/runs/estimate", {**body, "params": {"judge_target_id": t["id"]}}))[
        "helpers"
    ]
    assert helpers[0]["target_id"] == t["id"] and not helpers[0]["from_default"]


# --- older databases ----------------------------------------------------------------------------
async def test_database_with_a_not_null_projects_notes_column_accepts_new_projects(tmp_path: Path):
    """Databases created before the notebook have ``projects.notes TEXT NOT NULL`` without a default;
    the model keeps that column mapped, so inserting a project still works there."""
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.execute(
        "CREATE TABLE projects (id VARCHAR(32) NOT NULL, name VARCHAR(300) NOT NULL, description TEXT NOT NULL, "
        "notes TEXT NOT NULL, tags JSON NOT NULL, created_at VARCHAR(40) NOT NULL, "
        "updated_at VARCHAR(40) NOT NULL, PRIMARY KEY (id))"
    )
    con.commit()
    con.close()
    db = Database(path)
    await db.init()
    async with db.write() as s:
        s.add(Project(name="New", description="", tags=[], target_ids=[]))
    await db.dispose()
    con = sqlite3.connect(path)
    assert con.execute("SELECT name, notes FROM projects").fetchall() == [("New", "")]
    con.close()


def test_report_note_text_sits_below_the_note_heading():
    from vaelqairn.export.report.html_report import render_html
    from vaelqairn.export.report.markdown_report import render_markdown

    note = {
        "title": "Odd reply",
        "body": "# Odd reply\n## Details\nText\n```\n# not a heading\n```",
        "updated_at": "2026-01-01T00:00:00Z",
    }
    md = render_markdown({"name": "P"}, [], notes=[note])
    assert "### Odd reply" in md and "\n# Odd reply" not in md  # the repeated title is dropped
    assert "##### Details" in md and "\n# not a heading" in md  # demoted, but not inside code
    html = render_html({"name": "P"}, [], notes=[note])
    assert "# Odd reply" not in html and "<h4>Details</h4>" in html and "<pre># not a heading</pre>" in html


async def test_search_context_uses_display_names(api: Api):
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["Tell me about the weather"])
    p = await api.post("/api/projects", {"name": "Search"})
    run = await api.run("batch", t["id"], ps["id"], project_id=p["id"], name="weather run")
    await api.post(
        "/api/findings", {"title": "Weather leak", "run_id": run["id"], "status": "false_positive"}
    )
    hits = (await api.get(f"/api/projects/{p['id']}/search", q="weather"))["hits"]
    run_hit = next(h for h in hits if h["kind"] == "run")
    finding_hit = next(h for h in hits if h["kind"] == "finding")
    assert run_hit["context"].startswith("Batch") and "Completed" in run_hit["context"]
    assert "batch" not in run_hit["context"].split(" · ")
    assert "False Positive" in finding_hit["context"] and "Medium" in finding_hit["context"]


async def test_a_stale_editor_does_not_overwrite_another_tabs_text(api: Api):
    """Two tabs open the same note or entry: the second save is refused, not silently applied."""
    p = await api.post("/api/projects", {"name": "P"})
    note = await api.post("/api/notes", {"title": "t", "body": "first", "project_id": p["id"]})
    entry = await api.post("/api/knowledge", {"project_id": p["id"], "values": ["first"]})
    for url, field, value, item in (
        (f"/api/notes/{note['id']}", "body", "second", note),
        (f"/api/knowledge/{entry['id']}", "notes", "second", entry),
    ):
        seen = item["updated_at"]
        await asyncio.sleep(0.02)
        r = await api.client.patch(url, json={field: value, "expected_updated_at": seen})
        assert r.status_code == 200, r.text
        r = await api.client.patch(url, json={field: "third", "expected_updated_at": seen})
        assert r.status_code == 409 and "changed elsewhere" in r.text
        assert (await api.get(url))[field] == value
