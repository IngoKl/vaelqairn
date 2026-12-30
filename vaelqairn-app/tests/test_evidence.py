"""Files and hand-written evidence on findings, their classification, and both report scopes."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import sqlite3
import zipfile
from pathlib import Path
from typing import Any

import pytest

from vaelqairn import attachments
from vaelqairn.api import attachments as attachments_api
from vaelqairn.db import Database
from vaelqairn.taxonomy import cvss
from vaelqairn.taxonomy.owasp import asi_for

from .conftest import Api

PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)
SVG = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'


# --- CVSS ----------------------------------------------------------------------------------------------
#: Published 3.1 base scores (FIRST, "CVSS v3.1 Examples").
@pytest.mark.parametrize(
    ("metrics", "score"),
    [
        ("AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4),
        ("AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
        ("AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
        ("AV:L/AC:L/PR:H/UI:N/S:U/C:L/I:L/A:L", 4.2),
        ("AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", 7.2),
        ("AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", 7.8),
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:H/A:N", 6.8),
        ("AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 6.8),
        ("AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N", 5.8),
        ("AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:H", 9.3),
        ("AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H", 9.0),
        ("AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H", 9.6),
        ("AV:P/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N", 4.6),
        ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", 8.2),
        ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_cvss_31_base_scores_match_the_first_examples(metrics: str, score: float):
    assert cvss.rate(f"CVSS:3.1/{metrics}") == (f"CVSS:3.1/{metrics}", score)


def test_cvss_vectors_are_checked():
    base = "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
    assert cvss.rate(f"CVSS:4.0/{base}/E:A/U:Red", 8.7)[1] == 8.7
    assert cvss.rate(f"CVSS:4.0/{base}")[1] is None
    # 3.1 takes any order and optional metrics; a typed score for it is ignored.
    assert cvss.rate("CVSS:3.1/S:U/AV:N/AC:L/PR:N/UI:N/C:H/I:H/A:H/E:P", 1.0)[1] == 9.8
    good = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    for bad in (
        "AV:N/AC:L",
        "CVSS:3.0/AV:N",
        "CVSS:3.1/AV:N/AC:L",
        f"{good}/AV:N",
        good.replace("AV:N", "AV:X"),
        good.replace("AV:N", "av:n"),
        f"{good}/ZZ:1",
        f"{good}/",
        f"CVSS:4.0/{base.replace('AV:N/AC:L', 'AC:L/AV:N')}",
        f"CVSS:4.0/{base}/S:P/E:A",
        f"CVSS:4.0/{base}/U:R",
    ):
        with pytest.raises(ValueError, match="CVSS"):
            cvss.rate(bad)
    with pytest.raises(ValueError, match="needs its vector"):
        cvss.rate("", 5.0)
    with pytest.raises(ValueError, match="between"):
        cvss.rate(f"CVSS:4.0/{base}", 11)


def test_agentic_defaults_follow_the_suggestion_then_the_module():
    assert asi_for(["multi_agent"], ["multi_agent:forged"]) == ["ASI07"]
    assert asi_for(["memory_poisoning"], []) == ["ASI06"]
    assert asi_for(["jailbreak"], ["jailbreak:bypass"]) == []
    # What an agent did through its tools, not what a reply only said.
    assert asi_for([], ["excessive_agency:action"]) == ["ASI02"]
    assert asi_for([], ["excessive_agency:claimed"]) == []
    assert asi_for([], ["excessive_agency:action", "excessive_agency:code_execution"]) == ["ASI02", "ASI05"]
    assert asi_for([], ["indirect_prompt_injection:tool_action"]) == ["ASI01", "ASI02"]
    assert asi_for([], ["function_access:reached", "object_access:read"]) == ["ASI03"]
    assert asi_for(["document_injection"], []) == ["ASI01"]


def test_the_agentic_defaults_name_real_entries_and_modules():
    from vaelqairn import registry
    from vaelqairn.taxonomy import owasp

    modules = set(registry.MODULES)
    assert set(owasp.MODULE_ASI) <= modules
    assert {key.split(":")[0] for key in owasp._KEY_ASI} <= modules
    codes = [c for listed in (*owasp.MODULE_ASI.values(), *owasp._KEY_ASI.values()) for c in listed]
    assert set(codes) <= set(owasp.OWASP_ASI_2026)


async def test_findings_take_and_change_a_classification(api: Api):
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    f = await api.post("/api/findings", {"title": "x", "cvss_vector": vector, "agentic": ["asi09", "ASI02"]})
    assert (f["cvss_score"], f["agentic"]) == (7.5, ["ASI02", "ASI09"])
    url = f"/api/findings/{f['id']}"
    assert (await api.client.patch(url, json={"cvss_vector": "CVSS:3.1/x"})).status_code == 400
    assert (await api.client.patch(url, json={"agentic": ["ASI11"]})).status_code == 400
    kept = (await api.client.patch(url, json={"title": "y"})).json()
    assert kept["cvss_score"] == 7.5
    four = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
    changed = (await api.client.patch(url, json={"cvss_vector": four})).json()
    assert changed["cvss_score"] is None  # the 3.1 score must not stay on another vector
    changed = (await api.client.patch(url, json={"cvss_score": 8.7})).json()
    assert changed["cvss_score"] == 8.7
    cleared = (await api.client.patch(url, json={"cvss_vector": "", "agentic": []})).json()
    assert (cleared["cvss_vector"], cleared["cvss_score"], cleared["agentic"]) == ("", None, [])
    assert [x["id"] for x in await api.get("/api/findings", agentic="ASI02")] == []


# --- files ---------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("data", "media_type"),
    [
        (PNG, "image/png"),
        (b"\xff\xd8\xff\xe0rest", "image/jpeg"),
        (b"GIF89a....", "image/gif"),
        (b"RIFF\x00\x00\x00\x00WEBPVP8 ", "image/webp"),
        (b"RIFF\x00\x00\x00\x00WAVEfmt ", "application/octet-stream"),
        (SVG, "application/octet-stream"),
        (b"<html><script>alert(1)</script>", "application/octet-stream"),
    ],
)
def test_the_type_is_read_from_the_content(data: bytes, media_type: str):
    assert attachments.sniff(data) == media_type


@pytest.mark.parametrize(
    ("given", "stored"),
    [
        ("../../etc/passwd", "passwd"),
        ("C:\\Windows\\evil.dll", "evil.dll"),
        ("CON", "_CON"),
        ("lpt1.log", "_lpt1.log"),
        ("..", "file"),
        ("a<b>:c|d?.txt ", "a_b__c_d_.txt"),
        ("shot\u202egnp.exe", "shotgnp.exe"),
        ("line\r\nbreak\x00.txt", "linebreak.txt"),
        ("x" * 300 + ".log", "x" * 96 + ".log"),
    ],
)
def test_hostile_file_names_become_one_safe_segment(given: str, stored: str):
    assert attachments.clean_name(given) == stored


def test_an_image_gets_the_extension_of_what_it_is():
    assert attachments.clean_name("page.html", "image/png") == "page.png"
    assert attachments.clean_name("photo.JPEG", "image/jpeg") == "photo.JPEG"


async def _upload(api: Api, fid: str, data: bytes, name: str, expect: int = 200, **params: Any) -> Any:
    r = await api.client.post(
        f"/api/findings/{fid}/attachments",
        params={"filename": name, **params},
        content=data,
        headers={"Content-Type": "image/png"},  # a lie for everything but the PNG
    )
    assert r.status_code == expect, r.text
    return r.json()


async def test_files_are_served_safely_ordered_and_limited(api: Api, monkeypatch: pytest.MonkeyPatch):
    fid = (await api.post("/api/findings", {"title": "x"}))["id"]
    await _upload(api, fid, PNG, "shot.png", caption="The payload runs")
    f = await _upload(api, fid, SVG, "drawing.svg")
    shot, drawing = f["attachments"]
    assert (shot["media_type"], drawing["media_type"]) == ("image/png", "application/octet-stream")
    assert shot["sha256"] == hashlib.sha256(PNG).hexdigest() and "data" not in shot
    base = f"/api/findings/{fid}/attachments"
    image = await api.client.get(f"{base}/{shot['id']}")
    assert image.content == PNG and image.headers["content-disposition"] == "inline"
    other = await api.client.get(f"{base}/{drawing['id']}")
    assert other.headers["content-type"] == "application/octet-stream"
    assert other.headers["content-disposition"].startswith("attachment")
    for r in (image, other):
        assert r.headers["x-content-type-options"] == "nosniff"
        assert "sandbox" in r.headers["content-security-policy"]
    ordered = await api.client.put(
        f"/api/findings/{fid}/attachment-order", json={"ids": [drawing["id"], shot["id"]]}
    )
    assert [a["id"] for a in ordered.json()["attachments"]] == [drawing["id"], shot["id"]]
    assert (await api.get(f"/api/findings/{fid}"))["attachments"][0]["id"] == drawing["id"]
    captioned = await api.client.patch(f"{base}/{drawing['id']}", json={"caption": "new"})
    assert captioned.json()["attachments"][0]["caption"] == "new"

    await _upload(api, fid, b"", "empty", expect=400)
    monkeypatch.setattr(attachments_api, "MAX_FILE_BYTES", 100)
    await _upload(api, fid, b"x" * 101, "big.bin", expect=413)
    monkeypatch.setattr(attachments_api, "MAX_FINDING_BYTES", len(PNG) + len(SVG) + 10)
    await _upload(api, fid, b"x" * 11, "one-too-much", expect=413)
    monkeypatch.setattr(attachments_api, "MAX_FILES", 2)
    await _upload(api, fid, b"x", "third", expect=400)
    left = (await api.client.delete(f"{base}/{shot['id']}")).json()
    assert [a["id"] for a in left["attachments"]] == [drawing["id"]]
    assert (await api.client.get(f"{base}/{shot['id']}")).status_code == 404
    # A file is reached only through its own finding.
    second = (await api.post("/api/findings", {"title": "y"}))["id"]
    assert (await api.client.get(f"/api/findings/{second}/attachments/{drawing['id']}")).status_code == 404


async def test_a_foreign_page_cannot_upload(api: Api):
    fid = (await api.post("/api/findings", {"title": "x"}))["id"]
    r = await api.client.post(
        f"/api/findings/{fid}/attachments", content=PNG, headers={"Origin": "http://evil.example"}
    )
    assert r.status_code == 403


def _stored_files(api: Api) -> int:
    path = api.app.state.vq.settings.db_path
    with sqlite3.connect(path) as db:
        return db.execute("SELECT count(*) FROM attachments").fetchone()[0]


async def test_files_move_and_go_with_their_finding(api: Api):
    one = (await api.post("/api/projects", {"name": "One"}))["id"]
    two = (await api.post("/api/projects", {"name": "Two"}))["id"]
    findings = [await api.post("/api/findings", {"title": t, "project_id": one}) for t in ("a", "b")]
    for f in findings:
        await _upload(api, f["id"], PNG, "shot.png")
    await api.post(f"/api/projects/{two}/findings", {"finding_ids": [findings[0]["id"]]})
    moved = await api.get("/api/findings", project_id=two)
    assert [len(f["attachments"]) for f in moved] == [1]
    assert (await api.client.delete(f"/api/findings/{findings[1]['id']}")).status_code == 200
    assert _stored_files(api) == 1
    assert (await api.client.delete(f"/api/projects/{two}")).status_code == 200
    assert _stored_files(api) == 0


# --- hand-written evidence and the report ----------------------------------------------------------------
async def test_evidence_added_by_hand_needs_no_run(api: Api):
    fid = (await api.post("/api/findings", {"title": "x"}))["id"]
    url = f"/api/findings/{fid}/manual-evidence"
    await api.post(url, {"input": " ", "output": ""}, expect=422)
    f = await api.post(url, {"input": "GET /refund HTTP/1.1", "comment": "from Burp"})
    [entry] = f["evidence"]
    assert entry["kind"] == "manual" and entry["input"].startswith("GET /refund")
    edited = await api.client.put(f"{url}/{entry['id']}", json={"output": "200 OK"})
    assert edited.json()["evidence"][0]["output"] == "200 OK"
    provenance = await api.get(f"/api/findings/{fid}/provenance")
    assert provenance["items"] == [] and "added by hand" in provenance["detected_by"]
    gone = await api.client.delete(f"{url}/{entry['id']}")
    assert gone.json()["evidence"] == []


async def _report_project(api: Api) -> str:
    pid = (await api.post("/api/projects", {"name": "Client", "description": "Scope text"}))["id"]
    f = await api.post(
        "/api/findings",
        {
            "title": "Refund Without Approval",
            "project_id": pid,
            "agentic": ["ASI02"],
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        },
    )
    await _upload(api, f["id"], PNG, "back office (1).png", caption="Back office <b>")
    await _upload(api, f["id"], SVG, "../../drawing.svg")
    await api.post(
        f"/api/findings/{f['id']}/manual-evidence",
        {"input": "POST /refund <script>", "output": "![x](https://attacker.example/a.png)"},
    )
    await api.post("/api/findings", {"title": "Plain One", "project_id": pid})
    return pid


async def test_reports_and_the_zip_carry_the_evidence(api: Api):
    pid = await _report_project(api)
    base = f"/api/projects/{pid}/report"
    html = (await api.client.get(base)).text
    assert f"data:image/png;base64,{base64.b64encode(PNG).decode()}" in html
    assert "image/svg" not in html and "<svg" not in html and "<script>" not in html
    assert "Back office &lt;b&gt;" in html and "POST /refund &lt;script&gt;" in html
    assert "CVSS 3.1: 7.5 High" in html and "ASI02 Tool Misuse and Exploitation" in html
    assert "Agentic Applications (2026) — Coverage" in html
    md = (await api.client.get(base, params={"format": "md"})).text
    assert "in the ZIP export as attachments/F1/01\\_back office \\(1\\).png" in md
    assert "![" not in md.replace("!\\[", "")

    z = zipfile.ZipFile(io.BytesIO((await api.client.get(base, params={"format": "zip"})).content))
    names = [n for n in z.namelist() if n.startswith("attachments/")]
    assert names == [
        "attachments/F1/01_back office (1).png",
        "attachments/F1/02_drawing.svg",
        "attachments/SHA256SUMS.txt",
    ]
    assert z.read(names[0]) == PNG and z.read(names[1]) == SVG
    assert z.read(names[2]).decode().splitlines()[0] == f"{hashlib.sha256(PNG).hexdigest()}  {names[0]}"
    assert "](attachments/F1/01_back%20office%20%281%29.png)" in z.read("report.md").decode()
    stored = json.loads(z.read("findings.json"))
    assert [a["path"] for a in stored[0]["attachments"]] == names[:2]


async def test_empty_classification_is_not_printed(api: Api):
    pid = (await api.post("/api/projects", {"name": "P"}))["id"]
    await api.post("/api/findings", {"title": "Plain", "project_id": pid})
    html = (await api.client.get(f"/api/projects/{pid}/report")).text
    for absent in ("CVSS", "OWASP Agentic", "Attachments", "Added by Hand", "Agentic Applications"):
        assert absent not in html


@pytest.mark.parametrize("fmt", ["html", "md"])
async def test_findings_only_report_leaves_out_the_run_sections(api: Api, fmt: str):
    target = await api.target("mock", {})
    run = await api.run("batch", target["id"], (await api.prompt_set(["say hello"]))["id"])
    base = f"/api/projects/{run['project_id']}/report"
    full = (await api.client.get(base, params={"format": fmt})).text
    short = (await api.client.get(base, params={"format": fmt, "scope": "findings"})).text
    section = f'id="run-{run["id"]}"' if fmt == "html" else f"## 1. {run['name']}"
    assert section in full and section not in short
    # One short line per run: the target is not repeated in the name, a single target has no column.
    name = run["name"].replace(f" · {run['target_name']}", "")
    assert name in short and "Test Runs" in short and "Limits" in short
    assert "Failed" not in short.split("Test Runs")[1] and "Target" not in short.split("Test Runs")[1]
    assert f'href="#run-{run["id"]}"' not in short


# --- old databases ---------------------------------------------------------------------------------------
async def test_an_older_database_gains_the_new_columns_and_keeps_its_findings(tmp_path: Path):
    path = tmp_path / "old.db"
    db = Database(path)
    await db.init()
    await db.dispose()
    with sqlite3.connect(path) as raw:
        raw.execute("DROP TABLE attachments")
        for column in ("agentic", "cvss_vector", "cvss_score"):
            raw.execute(f"ALTER TABLE findings DROP COLUMN {column}")
        raw.execute("DROP INDEX ix_runs_suggestions")
        raw.execute(
            "INSERT INTO findings (id, title, severity, status, description, recommendation, evidence, source,"
            " created_at, updated_at) VALUES ('f', 'Old', 'low', 'open', '', '', '[]', 'manual', 'a', 'a')"
        )
    db = Database(path)
    await db.init()
    await db.dispose()
    with sqlite3.connect(path) as raw:
        assert raw.execute("SELECT title, agentic, cvss_vector FROM findings").fetchall() == [
            ("Old", None, None)
        ]
        assert raw.execute("SELECT count(*) FROM attachments").fetchone() == (0,)
        assert raw.execute("SELECT 1 FROM sqlite_master WHERE name = 'ix_runs_suggestions'").fetchone()
