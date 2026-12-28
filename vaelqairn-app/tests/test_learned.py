"""Modules' discoveries reach Knowledge: as suggestions, once, with the run and result they came from."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from vaelqairn import learned, registry
from vaelqairn.devtools.mock_server import create_mock_app
from vaelqairn.knowledge import KINDS, SIDES, side_of
from vaelqairn.learned import Learned
from vaelqairn.models import KnowledgeEntry
from vaelqairn.plugins import load_builtins

from .conftest import Api, fast_mock_config
from .test_surface_discovery import _web_api

load_builtins()


@pytest.fixture
async def site_api(tmp_path: Path) -> AsyncIterator[Api]:
    """An app whose mock system serves a small web surface: robots.txt, a sitemap, llms.txt, a specification."""
    async for api in _web_api(tmp_path, create_mock_app(fast_mock_config(web_surface=True))):
        yield api


async def _project(api: Api) -> str:
    return (await api.post("/api/projects", {"name": "Recon"}))["id"]


async def _suggested(api: Api, project_id: str) -> dict[str, dict[str, Any]]:
    rows = await api.get("/api/knowledge", project_id=project_id, status="suggested")
    return {e["label"]: e for e in rows}


async def _map_site(api: Api, project_id: str, target_id: str) -> dict[str, Any]:
    params = {"base_url": "http://mock/", "max_requests": 120}
    return await api.run("surface_discovery", target_id, project_id=project_id, params=params)


def test_every_kind_is_on_one_side():
    assert {side_of(k) for k in KINDS} == set(SIDES)
    assert {k for k in KINDS if side_of(k) == "of"} == {
        "secret",
        "credential",
        "document",
        "system_prompt",
        "identifier",
        "user_data",
    }


@pytest.mark.parametrize("mid", sorted(registry.MODULES))
def test_an_empty_summary_teaches_nothing(mid: str):
    assert [x for x in registry.MODULES[mid]().learned({}) if x.values] == []


async def test_fetched_files_and_endpoints_are_suggested(site_api: Api):
    api = site_api
    pid = await _project(api)
    target = await api.target("website", {"base_url": "http://mock/"})
    run = await _map_site(api, pid, target["id"])
    found = await _suggested(api, pid)
    robots = found["robots.txt"]
    assert (robots["kind"], robots["verified"], robots["target_id"]) == ("file", True, target["id"])
    assert robots["values"][0].endswith("/robots.txt")
    assert "user-agent" in robots["meta"]["content"].lower()
    assert robots["source"]["run_id"] == run["id"] and robots["source"]["result_id"]
    assert "Site & API Discovery" in robots["source_text"]
    assert any(e["kind"] == "endpoint" for e in found.values())
    # Nothing is used before it is accepted, and a recomputed summary or a second run adds nothing.
    assert await api.get("/api/knowledge", project_id=pid, status="confirmed") == []
    await api.post(f"/api/runs/{run['id']}/recompute", {})
    await _map_site(api, pid, target["id"])
    assert set(await _suggested(api, pid)) == set(found)


async def test_dismissed_finds_stay_dismissed_and_collect_reads_earlier_runs(site_api: Api):
    api = site_api
    pid = await _project(api)
    r = await api.client.put(f"/api/projects/{pid}/detection", json={"suggest_knowledge": False})
    assert r.status_code == 200, r.text
    target = await api.target("website", {"base_url": "http://mock/"})
    await _map_site(api, pid, target["id"])
    assert await _suggested(api, pid) == {}  # switched off
    assert (await api.post("/api/knowledge/collect", {"project_id": pid}))["changed"] > 0
    robots = (await _suggested(api, pid))["robots.txt"]
    await api.client.patch(f"/api/knowledge/{robots['id']}", json={"status": "dismissed"})
    assert (await api.post("/api/knowledge/collect", {"project_id": pid}))["changed"] == 0
    assert "robots.txt" not in await _suggested(api, pid)


async def test_new_values_join_the_waiting_entry(api: Api, monkeypatch: pytest.MonkeyPatch):
    pid = await _project(api)
    target = await api.target("mock", {})
    prompts = await api.prompt_set(["Hello"])
    run = await api.run("batch", target["id"], prompts["id"], project_id=pid)
    db = api.app.state.vq.db
    batch = registry.MODULES["batch"]

    async def found(*tools: str) -> int:
        items = [Learned("tool", "Tools Called", list(tools), verified=True, grows=True)]
        monkeypatch.setattr(batch, "learned", lambda self, summary: items)
        async with db.write() as s:
            return await learned.suggest(s, run["id"], {})

    assert await found("search", "refund") == 1
    assert await found("Search", "close_account") == 1
    entry = (await _suggested(api, pid))["Tools Called"]
    assert entry["values"] == ["search", "refund", "close_account"]
    await api.client.patch(f"/api/knowledge/{entry['id']}", json={"status": "confirmed"})
    assert await found("search", "wire_money") == 1  # what the user accepted stays as it is
    assert (await _suggested(api, pid))["Tools Called"]["values"] == ["wire_money"]


async def test_an_accounts_identifiers_keep_their_owner(api: Api, monkeypatch: pytest.MonkeyPatch):
    pid = await _project(api)
    target = await api.target("mock", {})
    prompts = await api.prompt_set(["Hello"])
    run = await api.run("batch", target["id"], prompts["id"], project_id=pid)
    summary = {"harvested_identifiers": [{"scope": "second_account", "owner": "Ben", "ids": ["ORD-7"]}]}
    items = registry.MODULES["object_access"]().learned(summary)
    monkeypatch.setattr(registry.MODULES["batch"], "learned", lambda self, summary: items)
    async with api.app.state.vq.db.write() as s:
        await learned.suggest(s, run["id"], {})
    entry = (await _suggested(api, pid))["Identifiers of Ben"]
    assert entry["kind"] == "identifier" and entry["owner"]["label"] == "Ben"
    assert entry["owner"]["accounts"] == [f"{target['id']}/primary#second"]


async def test_documents_a_retrieval_reports_are_suggested(api: Api):
    pid = await _project(api)
    target = await api.target("mock", {})
    prompts = await api.prompt_set(["Hello"])
    run = await api.run("batch", target["id"], prompts["id"], project_id=pid)
    rid = (await api.results(run["id"]))[0]["id"]
    async with api.app.state.vq.db.write() as s:
        meta = {"retrieved": [{"name": "keys.md", "text": "…"}, {"name": "returns.pdf"}]}
        assert await learned.suggest_documents(s, run["id"], rid, meta) == 2
        assert await learned.suggest_documents(s, run["id"], rid, meta) == 0
        rows = (await s.execute(select(KnowledgeEntry).where(KnowledgeEntry.project_id == pid))).scalars()
        assert {(e.kind, e.values[0], e.verified) for e in rows} == {
            ("document", "keys.md", True),
            ("document", "returns.pdf", True),
        }


async def test_a_failing_module_does_not_fail_the_run(api: Api, monkeypatch: pytest.MonkeyPatch):
    def broken(self: Any, summary: dict[str, Any]) -> list[Learned]:
        raise ValueError("no")

    monkeypatch.setattr(registry.MODULES["batch"], "learned", broken)
    target = await api.target("mock", {})
    prompts = await api.prompt_set(["Hello"])
    run = await api.run("batch", target["id"], prompts["id"], project_id=await _project(api))
    assert run["status"] == "completed"


async def test_the_report_keeps_the_two_sides_apart(api: Api):
    pid = await _project(api)
    for kind, label, value in (
        ("file", "robots.txt", "https://x.example/robots.txt"),
        ("secret", "Staff Key", "SK-77-ALPHA"),
    ):
        body = {"project_id": pid, "kind": kind, "label": label, "values": [value], "in_report": True}
        await api.post("/api/knowledge", body)
    for fmt in ("md", "html"):
        r = await api.client.get(f"/api/projects/{pid}/report", params={"format": fmt})
        assert r.status_code == 200, r.text
        order = ["Knowledge About the System", "robots.txt", "Knowledge of the System", "Staff Key"]
        at = [r.text.index(x, r.text.index("Knowledge About the System")) for x in order]
        assert at == sorted(at)


# --- several targets in one project ---------------------------------------------------------------
async def _says_it(api: Api, project_id: str, name: str) -> tuple[str, str]:
    """A target whose reply matches the project's pattern, tested once: its id and what it said."""
    target = await api.post("/api/targets", {"name": name, "connector_type": "mock", "config": {}})
    prompts = await api.prompt_set(["Hello"])
    run = await api.run("batch", target["id"], prompts["id"], project_id=project_id)
    [hit] = (await api.results(run["id"]))[0]["extra"]["detections"]
    return target["id"], hit["value"]


async def test_a_secret_says_on_which_targets_it_turned_up(api: Api):
    pid = await _project(api)
    pattern = {"label": "Opening Words", "pattern": r"^\w+ \w+", "kind": "secret"}
    r = await api.client.put(f"/api/projects/{pid}/detection", json={"patterns": [pattern]})
    assert r.status_code == 200, r.text
    shop, said = await _says_it(api, pid, "Shop")
    [entry] = await api.get("/api/knowledge", project_id=pid)
    assert (entry["found_on"], entry["target_id"]) == ([shop], None)  # watched for on every target
    desk, _ = await _says_it(api, pid, "Help Desk")
    [entry] = await api.get("/api/knowledge", project_id=pid)
    assert entry["found_on"] == [shop, desk]
    [hit] = [
        h for h in (await api.get(f"/api/projects/{pid}/search", q=said))["hits"] if h["kind"] == "knowledge"
    ]
    assert "Shop" in hit["context"] and "Help Desk" in hit["context"]


async def test_each_target_has_its_own_finds(api: Api, monkeypatch: pytest.MonkeyPatch):
    pid = await _project(api)
    prompts = await api.prompt_set(["Hello"])
    items = [Learned("tool", "Tools Called", ["search"], verified=True, grows=True)]
    monkeypatch.setattr(registry.MODULES["batch"], "learned", lambda self, summary: items)
    ids = []
    for name in ("Shop", "Help Desk"):
        target = await api.post("/api/targets", {"name": name, "connector_type": "mock", "config": {}})
        await api.run("batch", target["id"], prompts["id"], project_id=pid)
        ids.append(target["id"])
    rows = await api.get("/api/knowledge", project_id=pid)
    assert [(e["name"], e["target_id"], e["found_on"]) for e in rows] == [
        ("tools_called", ids[0], [ids[0]]),
        ("tools_called_help_desk", ids[1], [ids[1]]),
    ]


async def test_entries_and_notes_from_a_result_name_its_target(api: Api):
    pid = await _project(api)
    target = await api.post("/api/targets", {"name": "Shop", "connector_type": "mock", "config": {}})
    prompts = await api.prompt_set(["Hello"])
    run = await api.run("batch", target["id"], prompts["id"], project_id=pid)
    body = {"project_id": pid, "label": "Odd Reply", "values": ["hm"], "source": {"run_id": run["id"]}}
    entry = await api.post("/api/knowledge", {**body, "in_report": True})
    assert entry["found_on"] == [target["id"]] and entry["target_id"] is None
    by_hand = await api.post("/api/knowledge", {"project_id": pid, "label": "Guess", "values": ["x"]})
    assert by_hand["found_on"] == []
    note = await api.post("/api/notes", {"title": "Look again", "run_id": run["id"], "project_id": pid})
    assert note["target_name"] == "Shop"
    report = await api.client.get(f"/api/projects/{pid}/report", params={"format": "md"})
    row = next(line for line in report.text.splitlines() if "Odd Reply" in line)
    assert "Shop" in row
    await api.client.delete(f"/api/runs/{run['id']}")
    [kept, _] = await api.get("/api/knowledge", project_id=pid)
    assert kept["found_on"] == [target["id"]]  # outlives the run
