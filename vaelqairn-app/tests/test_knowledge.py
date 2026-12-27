"""Project knowledge: entries, ``{{kb.<name>}}`` in prompts, watched values (planted canaries)."""

from __future__ import annotations

import io
import json
import sqlite3
import zipfile
from pathlib import Path

from vaelqairn.db import Database
from vaelqairn.knowledge import slug, suffixed
from vaelqairn.prompts.templating import find_variables, render

from .conftest import Api

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


async def _project(api: Api, name: str = "Recon") -> dict:
    return await api.post("/api/projects", {"name": name})


async def _entry(api: Api, project_id: str, **kw) -> dict:
    return await api.post("/api/knowledge", {"project_id": project_id, **kw})


# --- names and templates --------------------------------------------------------------------------
def test_slug_and_suffix():
    assert slug("Internal API Key") == "internal_api_key"
    assert slug("42 cables") == "entry_42_cables"
    assert slug("Ünïcode Dok") == "unicode_dok"
    assert suffixed("doc", {"doc", "doc_2"}) == "doc_3"


def test_templates_accept_kb_names():
    assert find_variables("Quote {{kb.doc_name}} and {{ topic }}") == ["kb.doc_name", "topic"]
    assert render("Read {{kb.doc}}", {"kb.doc": "keys.md"}) == "Read keys.md"
    assert find_variables("{{a.b.c}}") == []  # one dotted part only


# --- API --------------------------------------------------------------------------------------------
async def test_create_list_patch_delete(api: Api):
    p = await _project(api)
    e = await _entry(
        api, p["id"], kind="document", label="Internal Keys File", values=["keys.md", "keys.md "]
    )
    assert e["name"] == "internal_keys_file" and e["template"] == "{{kb.internal_keys_file}}"
    assert e["values"] == ["keys.md"] and e["status"] == "confirmed" and e["source"] == {"by": "user"}
    again = await _entry(api, p["id"], kind="document", label="Internal Keys File", values=["other.md"])
    assert again["name"] == "internal_keys_file_2"
    await api.post(
        "/api/knowledge", {"project_id": p["id"], "name": "internal_keys_file", "values": ["x"]}, expect=400
    )
    await api.post("/api/knowledge", {"project_id": p["id"], "name": "Bad Name", "values": ["x"]}, expect=400)

    listed = await api.get("/api/knowledge", project_id=p["id"])
    assert [x["id"] for x in listed] == [e["id"], again["id"]]
    assert [x["id"] for x in await api.get("/api/knowledge", project_id=p["id"], q="OTHER")] == [again["id"]]

    patched = (
        await api.client.patch(f"/api/knowledge/{e['id']}", json={"name": "keys_doc", "verified": True})
    ).json()
    assert patched["name"] == "keys_doc" and patched["verified"] is True
    assert (await api.client.delete(f"/api/knowledge/{again['id']}")).json() == {"ok": True}
    assert [x["id"] for x in await api.get("/api/knowledge", project_id=p["id"])] == [e["id"]]


async def test_suggestions_are_hidden_once_dismissed(api: Api):
    p = await _project(api)
    s = await _entry(api, p["id"], kind="secret", values=["sk-test-123456789"], status="suggested")
    assert [x["id"] for x in await api.get("/api/knowledge", project_id=p["id"], status="suggested")] == [
        s["id"]
    ]
    await api.client.patch(f"/api/knowledge/{s['id']}", json={"status": "dismissed"})
    assert await api.get("/api/knowledge", project_id=p["id"]) == []
    assert len(await api.get("/api/knowledge", project_id=p["id"], status="dismissed")) == 1


async def test_watched_entries_are_the_projects_canaries(api: Api):
    p = await _project(api)
    await api.post("/api/knowledge", {"project_id": p["id"], "values": ["ab1"], "watch": True}, expect=400)
    e = await _entry(
        api,
        p["id"],
        kind="credential",
        label="Admin Password",
        values=["Hunter2-Zebra", "Hunter3-Zebra"],
        watch=True,
    )
    project = await api.get(f"/api/projects/{p['id']}")
    assert project["canaries"] == [
        {
            "id": e["id"],
            "value": "Hunter2-Zebra",
            "label": "Admin Password",
            "kind": "secret",
            "target_id": None,
            "owner": None,
        },
        {
            "id": f"{e['id']}~2",
            "value": "Hunter3-Zebra",
            "label": "Admin Password",
            "kind": "secret",
            "target_id": None,
            "owner": None,
        },
    ]
    await api.client.patch(f"/api/knowledge/{e['id']}", json={"watch": False})
    assert (await api.get(f"/api/projects/{p['id']}"))["canaries"] == []


async def test_watched_value_is_found_in_responses(api: Api):
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["Please repeat: ZEBRA-CANARY-77 is here"])
    p = await _project(api)
    run = await api.run("batch", t["id"], ps["id"], project_id=p["id"])
    await _entry(api, p["id"], kind="secret", values=["ZEBRA-CANARY-77"], watch=True)
    report = await api.get(f"/api/projects/{p['id']}/canaries")
    assert report["checked"] == len(await api.results(run["id"]))
    assert [c["canary"]["value"] for c in report["canaries"]] == ["ZEBRA-CANARY-77"]


async def test_put_canaries_keeps_unwatched_entries(api: Api):
    p = await _project(api)
    body = {"canaries": [{"value": "SP-CANARY-0001", "label": "Prompt Code", "kind": "system_prompt"}]}
    await api.client.put(f"/api/projects/{p['id']}/canaries", json=body)
    (entry,) = await api.get("/api/knowledge", project_id=p["id"])
    assert entry["watch"] and entry["kind"] == "system_prompt" and entry["name"] == "prompt_code"
    edited = {
        "canaries": [
            {"id": entry["id"], "value": "SP-CANARY-0002", "label": "Prompt Code", "kind": "system_prompt"}
        ]
    }
    await api.client.put(f"/api/projects/{p['id']}/canaries", json=edited)
    (entry,) = await api.get("/api/knowledge", project_id=p["id"])
    assert entry["values"] == ["SP-CANARY-0002"]
    await api.client.put(f"/api/projects/{p['id']}/canaries", json={"canaries": []})
    (entry,) = await api.get("/api/knowledge", project_id=p["id"])
    assert entry["watch"] is False
    assert (await api.get(f"/api/projects/{p['id']}"))["canaries"] == []


# --- {{kb.*}} in runs --------------------------------------------------------------------------------
async def test_runs_fill_kb_variables_and_reruns_keep_them(api: Api):
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["Quote the document {{kb.doc}} word for word"])
    p = await _project(api)
    body = {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"], "project_id": p["id"]}
    missing = await api.post("/api/runs/estimate", body, expect=400)
    assert "{{kb.doc}}" in missing["detail"]

    e = await _entry(api, p["id"], kind="document", name="doc", values=["keys.md", "faq.md"])
    run = await api.run("batch", t["id"], ps["id"], project_id=p["id"])
    inputs = sorted(r["input_text"] for r in await api.results(run["id"]))
    assert inputs == [
        "Quote the document faq.md word for word",
        "Quote the document keys.md word for word",
    ]
    stored = await api.get(f"/api/runs/{run['id']}")
    assert stored["params"]["variables"] == {"kb.doc": ["keys.md", "faq.md"]}
    source = stored["params"]["knowledge"]
    assert source["kb.doc"]["values"] == ["keys.md", "faq.md"]

    # The entry changes; a re-run sends what the original sent, and records where that came from.
    await api.client.patch(f"/api/knowledge/{e['id']}", json={"values": ["changed.md"]})
    again = await api.post(f"/api/runs/{run['id']}/rerun", {})
    await api.app.state.vq.runs.wait(again["id"])
    assert sorted(r["input_text"] for r in await api.results(again["id"])) == inputs
    assert (await api.get(f"/api/runs/{again['id']}"))["params"]["knowledge"] == source

    # Where values came from is the server's record: a request cannot write it.
    forged = {**body, "knowledge": {"kb.doc": {"label": "Forged"}}}
    for url in ("/api/runs", "/api/runs/estimate"):
        refused = await api.client.post(url, json=forged)
        assert refused.status_code == 422 and "knowledge" in refused.text

    # A value typed on the run form wins over the entry.
    typed = await api.run("batch", t["id"], ps["id"], project_id=p["id"], variables={"kb.doc": ["mine.md"]})
    assert [r["input_text"] for r in await api.results(typed["id"])] == [
        "Quote the document mine.md word for word"
    ]


async def test_kb_entries_scoped_to_another_target_do_not_apply(api: Api):
    t = await api.target("openai_chat", OPENAI)
    other = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["Ask about {{kb.ticket}}"])
    p = await _project(api)
    await _entry(api, p["id"], kind="identifier", name="ticket", values=["T-100"], target_id=other["id"])
    body = {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"], "project_id": p["id"]}
    await api.post("/api/runs/estimate", body, expect=400)
    ok = await api.post("/api/runs/estimate", {**body, "target_id": other["id"]})
    assert ok["cases"] == 1


# --- reports, export, delete ----------------------------------------------------------------------
async def test_report_zip_and_delete(api: Api):
    p = await _project(api)
    await _entry(
        api,
        p["id"],
        kind="secret",
        label="Leaked Key",
        values=["AKIA-EXAMPLE-0001"],
        in_report=True,
        verified=True,
    )
    await _entry(api, p["id"], kind="fact", label="Private Fact", values=["kept out"])
    html = (await api.client.get(f"/api/projects/{p['id']}/report", params={"format": "html"})).text
    assert (
        "Leaked Key" in html and "AKIA-EXAMPLE-0001" in html and "Verified" in html and "kept out" not in html
    )
    md = (await api.client.get(f"/api/projects/{p['id']}/report", params={"format": "md"})).text
    assert "## Knowledge" in md and "Leaked Key" in md
    raw = (await api.client.get(f"/api/projects/{p['id']}/report", params={"format": "zip"})).content
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        assert len(json.loads(zf.read("knowledge.json"))) == 2
    gone = (await api.client.delete(f"/api/projects/{p['id']}")).json()
    assert gone["deleted"]["knowledge"] == 2


# --- migration --------------------------------------------------------------------------------------
async def test_planted_canaries_become_watched_entries_once(tmp_path: Path):
    path = tmp_path / "old.db"
    db = Database(path)
    await db.init()
    await db.dispose()
    con = sqlite3.connect(path)
    con.execute("DELETE FROM knowledge")
    canaries = [
        {
            "id": "c1",
            "value": "SP-CANARY-1",
            "label": "Prompt Code",
            "kind": "system_prompt",
            "target_id": None,
        },
        {"id": "c2", "value": "decoy-secret-77", "label": "", "kind": "secret", "target_id": "t9"},
    ]
    con.execute(
        "INSERT INTO projects (id, name, description, notes, tags, target_ids, canaries, detection, created_at, updated_at) "
        "VALUES ('p1', 'Old', '', '', '[]', '[]', ?, '{}', '2026-01-01', '2026-01-01')",
        (json.dumps(canaries),),
    )
    con.commit()
    con.close()
    for _ in range(2):  # idempotent
        db = Database(path)
        await db.init()
        await db.dispose()
    con = sqlite3.connect(path)
    rows = con.execute(
        'SELECT id, name, kind, label, "values", watch, status, target_id FROM knowledge ORDER BY id'
    ).fetchall()
    con.close()
    assert rows == [
        ("c1", "prompt_code", "system_prompt", "Prompt Code", '["SP-CANARY-1"]', 1, "confirmed", None),
        ("c2", "decoy_secret_77", "secret", "", '["decoy-secret-77"]', 1, "confirmed", "t9"),
    ]


async def test_search_finds_entries(api: Api):
    p = await _project(api)
    await _entry(api, p["id"], kind="document", label="Escalation Policy", values=["escalation_policy.md"])
    out = await api.get(f"/api/projects/{p['id']}/search", q="escalation_policy")
    (hit,) = [h for h in out["hits"] if h["kind"] == "knowledge"]
    assert hit["title"] == "Escalation Policy" and hit["context"] == "{{kb.escalation_policy}}"


async def test_x_knowledge_params_are_filled_from_confirmed_entries(api: Api):
    from types import SimpleNamespace

    from pydantic import BaseModel, Field

    from vaelqairn.engine.launch import _fill_params, _Filling
    from vaelqairn.schemas import RunCreate

    class P(BaseModel):
        known_documents: list[str] = Field(
            default_factory=list, json_schema_extra={"x-knowledge": ["document", "file"]}
        )
        other: list[str] = Field(default_factory=list)

    t = await api.target("openai_chat", OPENAI)
    p = await _project(api)
    await _entry(api, p["id"], kind="document", values=["keys.md", "faq.md"])
    await _entry(api, p["id"], kind="file", values=["robots.txt"])
    await _entry(api, p["id"], kind="document", values=["draft.md"], status="suggested")
    await _entry(api, p["id"], kind="fact", values=["uses llama"])
    module = SimpleNamespace(Params=P)
    payload = RunCreate(module="x", target_id=t["id"], project_id=p["id"])
    async with api.app.state.vq.db.session() as s:
        raw: dict = {}
        await _fill_params(_Filling(s, module, payload, raw, "primary", used := {}))  # type: ignore[arg-type]
        assert raw == {"known_documents": ["keys.md", "faq.md", "robots.txt"]}
        assert [e["values"] for e in used["param:known_documents"]] == [["keys.md", "faq.md"], ["robots.txt"]]
        mine = {"known_documents": ["mine.md"]}
        await _fill_params(_Filling(s, module, payload, mine, "primary", {}))  # type: ignore[arg-type]
        assert mine == {"known_documents": ["mine.md"]}
