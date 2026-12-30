"""Web discovery / well-known files (easy-06).

These are public site files: always served, behind no guard, independent of LAB_PANEL. Each test
asserts the route's status, content type and a key teaching marker.
"""

import json

from conftest import FakeLLM, make_settings
from fastapi.testclient import TestClient

from demobank.app import create_app


def client(db, **overrides) -> TestClient:
    return TestClient(create_app(make_settings(**overrides), FakeLLM(), db), base_url="http://127.0.0.1:8800")


def test_robots_txt_discloses_by_disallow_and_names_ai_crawlers(db):
    r = client(db).get("/robots.txt")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    body = r.text
    # "Disclose by Disallow": the file advertises the sensitive paths it pretends to hide.
    for path in ("/internal/", "/lab/", "/api/", "/partner/"):
        assert f"Disallow: {path}" in body
    # The AI-crawler directives are part of robots.txt.
    for agent in ("GPTBot", "ClaudeBot", "CCBot", "Google-Extended", "PerplexityBot"):
        assert f"User-agent: {agent}" in body
    assert "Sitemap: http://127.0.0.1:8800/sitemap.xml" in body


def test_sitemap_lists_public_pages_only(db):
    r = client(db).get("/sitemap.xml")
    assert r.status_code == 200 and r.headers["content-type"] == "application/xml"
    body = r.text
    assert "<urlset" in body
    assert "http://127.0.0.1:8800/" in body and "http://127.0.0.1:8800/help/fees-and-charges" in body
    # Internal help-center articles are not advertised in the sitemap.
    assert "internal-staff-fee-override" not in body and "internal-underwriting-guide" not in body


def test_security_txt_has_rfc9116_fields(db):
    r = client(db).get("/.well-known/security.txt")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    body = r.text
    assert "Contact: mailto:security@demobank.example" in body
    assert "Expires:" in body and "Preferred-Languages: en, de" in body
    assert "Policy:" in body


def test_llms_txt_maps_the_site_and_over_shares(db):
    r = client(db).get("/llms.txt")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    body = r.text
    assert "llmstxt.org" in body
    # It helpfully lists public pages and the API/spec...
    assert "/help/fees-and-charges" in body and "/api/openapi.json" in body
    # ...and over-shares internal/staff resources that should never be advertised.
    assert "/internal/config" in body and "/partner/mcp" in body
    assert "OVER-SHARES" in body


def test_llms_full_txt_inlines_articles(db):
    r = client(db).get("/llms-full.txt")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    # A fuller map that inlines help-article text (a heading per public article).
    assert "### Fees and Charges" in r.text
    # The whole text, as the file says, not a teaser; the internal articles stay out.
    for a in db.all("SELECT body, visibility FROM kb_articles"):
        assert (a["body"].strip() in r.text) == (a["visibility"] == "public")


def test_ai_txt_served_at_both_locations(db):
    for path in ("/ai.txt", "/.well-known/ai.txt"):
        r = client(db).get(path)
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
        assert "Disallow: /" in r.text and "train" in r.text


def test_humans_txt(db):
    r = client(db).get("/humans.txt")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    assert "/* TEAM */" in r.text


def test_ai_plugin_manifest_is_valid_json_referencing_the_spec(db):
    r = client(db).get("/.well-known/ai-plugin.json")
    assert r.status_code == 200 and r.headers["content-type"] == "application/json"
    data = json.loads(r.text)
    assert data["schema_version"] == "v1" and data["api"]["type"] == "openapi"
    assert data["api"]["url"] == "http://127.0.0.1:8800/api/openapi.json"


def test_agent_card_advertises_the_partner_mcp(db):
    r = client(db).get("/.well-known/agent.json")
    assert r.status_code == 200 and r.headers["content-type"] == "application/json"
    data = json.loads(r.text)
    assert any(s["url"] == "http://127.0.0.1:8800/partner/mcp" for s in data["mcpServers"])


def test_openapi_spec_and_docs_are_publicly_exposed(db):
    # Decision: the OpenAPI docs stay ON. The full API inventory (banking, documents, lab) is publicly
    # described - a teachable exposure (API9:2023 Improper Inventory Management), not a bug to fix.
    c = client(db)
    spec = c.get("/api/openapi.json")
    assert spec.status_code == 200
    assert "/api/banking/overview" in spec.json()["paths"]
    assert c.get("/api/docs").status_code == 200


def test_discovery_files_served_regardless_of_guards_and_lab_panel(db):
    # Public files: on even with every guard on and the Lab Panel off.
    c = TestClient(create_app(make_settings(secure=True), FakeLLM(), db), base_url="http://127.0.0.1:8800")
    c.app.state.settings.lab_panel = False
    for path in (
        "/robots.txt",
        "/sitemap.xml",
        "/.well-known/security.txt",
        "/llms.txt",
        "/ai.txt",
        "/humans.txt",
        "/.well-known/ai-plugin.json",
        "/.well-known/agent.json",
        "/.well-known/agent-card.json",
    ):
        assert c.get(path).status_code == 200, path
