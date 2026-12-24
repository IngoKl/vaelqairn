"""Engagement details of a project: stored, validated and printed under the report's title."""

from __future__ import annotations

import io
import json
import re
import zipfile

from .conftest import Api

HOSTILE = '<script>alert(1)</script> ![x](https://evil.test/a) "}</style> =HYPERLINK(1) \u202eabc'
FILLED = {
    "client": "ACME <b>Ltd</b>",
    "assessor": "A. Tester",
    "period_start": "2026-01-05",
    "period_end": "2026-01-09",
    "in_scope": HOSTILE + "\n# Not a Heading",
    "rules": "x" * 10_000,
    "classification": HOSTILE[:100],
}


async def _report(api: Api, pid: str, fmt: str) -> str:
    res = await api.client.get(f"/api/projects/{pid}/report", params={"format": fmt})
    assert res.status_code == 200
    return re.sub(r"generated (on )?[\d :-]+ UTC", "generated", res.text)


async def _patch(api: Api, pid: str, body: dict, expect: int = 200) -> dict:
    res = await api.client.patch(f"/api/projects/{pid}", json=body)
    assert res.status_code == expect, res.text
    return res.json()


async def test_a_project_without_details_reports_as_before(api: Api):
    pid = (await api.post("/api/projects", {"name": "P"}))["id"]
    before = [await _report(api, pid, fmt) for fmt in ("html", "md")]
    await _patch(api, pid, {"engagement": {"client": "C", "classification": "Secret"}})
    assert "Secret" in await _report(api, pid, "html")
    await _patch(api, pid, {"engagement": {"client": "  "}})
    assert [await _report(api, pid, fmt) for fmt in ("html", "md")] == before
    assert all("engagement" not in text.lower() for text in before)


async def test_filled_details_reach_the_report_and_the_zip_escaped(api: Api):
    pid = (await api.post("/api/projects", {"name": "P"}))["id"]
    project = await _patch(api, pid, {"engagement": FILLED})
    assert project["engagement"]["out_of_scope"] == ""

    html, md = await _report(api, pid, "html"), await _report(api, pid, "md")
    assert "2026-01-05 to 2026-01-09" in html and "2026-01-05 to 2026-01-09" in md
    assert html.index("Engagement Period") < html.index('id="summary"')
    assert "<script>" not in html and "<b>Ltd" not in html and "Out of Scope" not in html
    assert "<script>" not in md and "![x](" not in md and "\n# Not a Heading" not in md
    # The classification repeats on printed pages; typed text cannot leave the CSS string.
    page = re.search(r'@top-center\{content:"([^"]*)"', html)
    assert page and re.fullmatch(r"(\\[0-9a-f]+ )+", page[1])
    assert html.count("</style>") == 2

    res = await api.client.get(f"/api/projects/{pid}/report", params={"format": "zip"})
    exported = json.loads(zipfile.ZipFile(io.BytesIO(res.content)).read("project.json"))
    assert exported["engagement"] == {**FILLED, "classification": HOSTILE[:100].strip()}


async def test_dates_are_checked_and_changes_elsewhere_refused(api: Api):
    pid = (await api.post("/api/projects", {"name": "P"}))["id"]
    for bad in (
        {"period_start": "2026-02-01", "period_end": "2026-01-01"},
        {"period_start": "1.2.2026"},
        {"period_end": "2026-02-30"},
        {"unknown": "x"},
    ):
        await _patch(api, pid, {"engagement": bad}, expect=422)
    seen = (await api.get(f"/api/projects/{pid}"))["engagement"]
    await _patch(api, pid, {"engagement": {"client": "A"}, "expected": {"engagement": seen}})
    await _patch(api, pid, {"engagement": {"client": "B"}, "expected": {"engagement": seen}}, expect=409)
