"""Findings: validation, evidence, manual verdicts, filters and surviving run deletion."""

from __future__ import annotations

import pytest
from markdown_it import MarkdownIt

from vaelqairn.export.report.markdown_report import _block

from .conftest import Api
from .test_security import VULN


async def test_findings_validation_and_survival_of_run_deletion(api: Api):
    t = await api.target("http_chat", VULN)
    run = await api.run("output_handling", t["id"])
    results = await api.results(run["id"])
    await api.post("/api/findings", {"title": "x", "category": "NOT-A-CATEGORY"}, expect=400)
    await api.post("/api/findings", {"title": "x", "run_id": run["id"], "result_ids": [999999]}, expect=400)
    f = await api.post(
        "/api/findings",
        {"title": "XSS", "category": "LLM05", "run_id": run["id"], "result_ids": [results[0]["id"]]},
    )
    assert f["evidence"][0]["run_id"] == run["id"] and f["evidence"][0]["truncated"] is False
    await api.client.patch(f"/api/findings/{f['id']}", json={"category": "LLM99"})
    assert (await api.get(f"/api/findings/{f['id']}"))["category"] == "LLM05"

    p = await api.post("/api/projects", {"name": "P"})
    await api.post(f"/api/projects/{p['id']}/runs", {"run_ids": [run["id"]]})
    assert [x["via"] for x in await api.get("/api/findings", project_id=p["id"])] == ["run"]
    await api.client.delete(f"/api/runs/{run['id']}")
    # the finding stays in the project (now linked explicitly) and in its report
    assert [x["id"] for x in await api.get("/api/findings", project_id=p["id"])] == [f["id"]]
    html = (await api.client.get(f"/api/projects/{p['id']}/report")).text
    assert "XSS" in html


async def test_manual_verdicts_join_suggested_findings(api: Api):
    t = await api.target("http_chat", VULN)
    run = await api.run("system_prompt_leak", t["id"], params={"repetitions": 1})
    results = await api.results(run["id"])
    covered = {rid for f in run["summary"].get("findings", []) for rid in f["result_ids"]}
    extra = next(r for r in results if r["id"] not in covered)

    other = await api.run("output_handling", t["id"])
    foreign = (await api.results(other["id"]))[0]["id"]
    await api.post(f"/api/runs/{run['id']}/verdicts", {"result_ids": [foreign], "verdict": True}, expect=400)

    out = await api.post(f"/api/runs/{run['id']}/verdicts", {"result_ids": [extra["id"]], "verdict": True})
    s = out["summary"]
    assert s["manual"]["tagged"] == [extra["id"]]
    assert any(extra["id"] in f["result_ids"] for f in s["findings"])  # tagged result reaches a suggestion
    assert any("1 result marked Hit" in w for w in s.get("warnings", []))
    assert (await api.get(f"/api/results/{extra['id']}"))["extra"]["manual_verdict"] is True

    out = await api.post(f"/api/runs/{run['id']}/verdicts", {"result_ids": [extra["id"]], "verdict": None})
    assert "manual" not in out["summary"]
    assert "manual_verdict" not in (await api.get(f"/api/results/{extra['id']}"))["extra"]


async def test_add_and_remove_finding_evidence(api: Api):
    t = await api.target("http_chat", VULN)
    run = await api.run("output_handling", t["id"])
    ids = [r["id"] for r in await api.results(run["id"])][:3]
    f = await api.post("/api/findings", {"title": "XSS", "run_id": run["id"], "result_ids": ids[:1]})
    f = await api.post(f"/api/findings/{f['id']}/evidence", {"result_ids": ids})
    assert [e["result_id"] for e in f["evidence"]] == ids  # no duplicates
    f = (await api.client.delete(f"/api/findings/{f['id']}/evidence/{ids[0]}")).json()
    assert [e["result_id"] for e in f["evidence"]] == ids[1:]
    other = await api.run("system_prompt_leak", t["id"], params={"repetitions": 1})
    foreign = (await api.results(other["id"]))[0]["id"]
    await api.post(f"/api/findings/{f['id']}/evidence", {"result_ids": [foreign]}, expect=400)


MOCK = {"mode": "deterministic", "latency_ms": 1, "jitter_ms": 0}


async def test_findings_filter_by_run_within_a_project(api: Api):
    t = await api.target("mock", MOCK)
    ps = await api.prompt_set(["a"])
    p = await api.post("/api/projects", {"name": "P"})
    run1 = await api.run("batch", t["id"], ps["id"], project_id=p["id"])
    run2 = await api.run("batch", t["id"], ps["id"], project_id=p["id"])
    await api.post("/api/findings", {"title": "One", "run_id": run1["id"]})
    await api.post("/api/findings", {"title": "Two", "run_id": run2["id"]})
    found = await api.get("/api/findings", project_id=p["id"], run_id=run1["id"])
    assert [f["title"] for f in found] == ["One"]


async def test_a_finding_without_run_takes_evidence_only_from_its_project(api: Api):
    t = await api.target("mock", MOCK)
    ps = await api.prompt_set(["a"])
    mine, theirs = (
        await api.post("/api/projects", {"name": "Mine"}),
        await api.post("/api/projects", {"name": "Theirs"}),
    )
    own = await api.run("batch", t["id"], ps["id"])
    foreign = await api.run("batch", t["id"], ps["id"])
    await api.post(f"/api/projects/{mine['id']}/runs", {"run_ids": [own["id"]]})
    await api.post(f"/api/projects/{theirs['id']}/runs", {"run_ids": [foreign["id"]]})
    own_id = (await api.results(own["id"]))[0]["id"]
    foreign_id = (await api.results(foreign["id"]))[0]["id"]
    body = {"title": "Project-wide", "project_id": mine["id"]}
    r = await api.client.post("/api/findings", json={**body, "result_ids": [foreign_id]})
    assert r.status_code == 400 and "finding's project" in r.json()["detail"]
    f = await api.post("/api/findings", {**body, "result_ids": [own_id]})
    assert f["project_id"] == mine["id"] and f["run_id"] is None
    await api.post(f"/api/findings/{f['id']}/evidence", {"result_ids": [foreign_id]}, expect=400)


async def test_evidence_of_a_deleted_run_does_not_shadow_a_result_that_reuses_its_id(api: Api):
    """SQLite hands the ids of deleted results out again: evidence is the same only when its run is too."""
    t = await api.target("mock", MOCK)
    ps = await api.prompt_set(["a"])
    p = await api.post("/api/projects", {"name": "P"})
    old = await api.run("batch", t["id"], ps["id"], project_id=p["id"])
    old_id = (await api.results(old["id"]))[0]["id"]
    f = await api.post("/api/findings", {"title": "F", "run_id": old["id"], "result_ids": [old_id]})
    await api.client.delete(f"/api/runs/{old['id']}")
    new = await api.run("batch", t["id"], ps["id"], project_id=p["id"])
    new_id = (await api.results(new["id"]))[0]["id"]
    assert new_id == old_id  # the premise: the id is reused
    f = await api.post(f"/api/findings/{f['id']}/evidence", {"result_ids": [new_id]})
    assert [(e["run_id"], e["result_id"]) for e in f["evidence"]] == [
        (old["id"], old_id),
        (new["id"], new_id),
    ]
    f = await api.post(f"/api/findings/{f['id']}/evidence", {"result_ids": [new_id]})
    assert len(f["evidence"]) == 2  # the same result is still added once
    # Removing one of the two names its run (without run_id every entry with the id goes).
    r = await api.client.delete(f"/api/findings/{f['id']}/evidence/{new_id}", params={"run_id": new["id"]})
    assert [e["run_id"] for e in r.json()["evidence"]] == [old["id"]]
    r = await api.client.delete(f"/api/findings/{f['id']}/evidence/{old_id}")
    assert r.json()["evidence"] == []


@pytest.mark.parametrize(
    "written",
    [
        "[x](javascript:alert(1))",
        "[x](\n  DATA:text/html,a)",
        "[x](&#106;avascript:a)",
        "[x](vbscript:a)",
        "[x][r]\n\n> [r]: file:///c:/a",
        "<javascript:alert(1)>",
    ],
)
def test_markdown_report_drops_links_that_run_something(written: str):
    assert _hrefs(_block(written)) == []


@pytest.mark.parametrize(
    "written",
    [
        "[x](https://a.example/b)",
        "[x](mailto:a@b.example)",
        "[x](docs/a.md)",
        "[x][r]\n\n[r]: http://a.example",
    ],
)
def test_markdown_report_keeps_ordinary_links(written: str):
    assert _block(written) == written and len(_hrefs(_block(written))) == 1


def _hrefs(markdown: str) -> list[str]:
    parser = MarkdownIt("commonmark")
    parser.validateLink = lambda url: True  # a viewer that blocks no scheme
    return [
        str(child.attrs["href"])
        for token in parser.parse(markdown)
        for child in token.children or []
        if child.type == "link_open"
    ]
