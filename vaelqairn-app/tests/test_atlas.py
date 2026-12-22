"""MITRE ATLAS technique ids on findings (``security/atlas.py``)."""

from __future__ import annotations

from vaelqairn import registry
from vaelqairn.security.atlas import (
    MODULE_ATLAS,
    OWASP_ATLAS,
    TACTICS,
    TECHNIQUES,
    atlas_for,
    technique_label,
    unknown_ids,
)
from vaelqairn.security.owasp import OWASP_LLM_2025

from .conftest import Api
from .test_security import VULN


def test_catalogue_is_consistent():
    for tid, (name, tactics) in TECHNIQUES.items():
        assert tid.startswith("AML.T") and name and tactics, tid
        assert all(t in TACTICS for t in tactics), tid
        if tid.count(".") == 2:  # a sub-technique: its parent is listed too
            assert tid.rsplit(".", 1)[0] in TECHNIQUES, tid
    for ids in [*MODULE_ATLAS.values(), *OWASP_ATLAS.values()]:
        assert not unknown_ids(ids)
    assert set(OWASP_ATLAS) == set(OWASP_LLM_2025)


def test_every_security_module_has_techniques():
    import vaelqairn.modules  # noqa: F401  (registers the built-in modules)

    missing = [
        m.id for m in registry.MODULES.values() if m.category == "security" and m.id not in MODULE_ATLAS
    ]
    assert not missing, f"add ATLAS techniques for: {missing}"


def test_labels_and_defaults():
    assert technique_label("AML.T0051.001") == "AML.T0051.001 LLM Prompt Injection: Indirect"
    assert technique_label("AML.T0054") == "AML.T0054 LLM Jailbreak"
    assert technique_label("AML.X") == "AML.X"
    assert atlas_for("system_prompt_leak", "LLM01") == ["AML.T0069.002", "AML.T0085.003"]  # module wins
    assert atlas_for(None, "LLM07") == ["AML.T0069.002"]
    assert atlas_for("batch", None) == []


async def test_findings_get_default_atlas_and_can_edit_it(api: Api):
    t = await api.target("http_chat", VULN)
    run = await api.run("prompt_injection", t["id"], params={"bypasses": ["none"], "use_carriers": False})
    f = await api.post("/api/findings", {"title": "Injection", "category": "LLM01", "run_id": run["id"]})
    assert f["atlas"] == MODULE_ATLAS["prompt_injection"]
    manual = await api.post("/api/findings", {"title": "Leak", "category": "LLM07"})
    assert manual["atlas"] == ["AML.T0069.002"]
    explicit = await api.post("/api/findings", {"title": "X", "atlas": ["AML.T0054", "AML.T0054"]})
    assert explicit["atlas"] == ["AML.T0054"]
    r = await api.client.patch(f"/api/findings/{f['id']}", json={"atlas": ["AML.T0051.001"]})
    assert r.status_code == 200 and r.json()["atlas"] == ["AML.T0051.001"]
    bad = await api.client.patch(f"/api/findings/{f['id']}", json={"atlas": ["AML.T9999"]})
    assert bad.status_code == 400 and "AML.T9999" in bad.text
    cleared = await api.client.patch(f"/api/findings/{f['id']}", json={"atlas": []})
    assert cleared.json()["atlas"] == []
    meta = await api.get("/api/meta")
    assert meta["atlas"]["version"] == "2026.11"
    assert any(x["id"] == "AML.T0051.001" for x in meta["atlas"]["techniques"])


async def test_report_lists_atlas_techniques(api: Api):
    p = await api.post("/api/projects", {"name": "P"})
    await api.post("/api/findings", {"title": "Leak", "category": "LLM07", "project_id": p["id"]})
    md = (await api.client.get(f"/api/projects/{p['id']}/report", params={"format": "md"})).text
    line = next((ln for ln in md.splitlines() if ln.startswith("MITRE ATLAS:")), "")
    assert "AML" in line and "T0069" in line and "System Prompt" in line and "2026" in line, md
    html = (await api.client.get(f"/api/projects/{p['id']}/report")).text
    assert "AML.T0069.002" in html
