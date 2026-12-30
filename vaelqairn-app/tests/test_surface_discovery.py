"""Site & API Discovery: the pure parsers/classifiers, the connectors' web_auth reuse, and the whole
module run against a mock web surface (present) and a target that serves none of the discovery files
(graceful absence) — ASGI, no ports."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from vaelqairn.app import create_app
from vaelqairn.devtools.mock_server import create_mock_app
from vaelqairn.modules.surface_discovery import (
    SurfaceDiscoveryModule,
    SurfaceDiscoveryParams,
    _docs_ui_spec_urls,
    auto_unauth_api,
    rebuild_endpoints,
)
from vaelqairn.modules.surface_discovery.summary import summarize_discovery
from vaelqairn.plugins import load_plugin_file
from vaelqairn.registry import get_connector
from vaelqairn.security import surface as sx
from vaelqairn.security.surface import is_model_vendor_host
from vaelqairn.settings import Settings

from .conftest import PLUGINS, Api, fast_mock_config

assert load_plugin_file(PLUGINS / "demo_bank.py")["ok"]  # the DemoBank connector, for the web_auth test


# --- pure helpers (unit) -------------------------------------------------------------------------
def test_origin_and_scope():
    assert sx.origin_of("http://127.0.0.1:8812/api/chat") == "http://127.0.0.1:8812"
    assert sx.origin_of("https://api.openai.com/v1") == "https://api.openai.com"
    assert sx.origin_of("wss://host:9000/ws") == "https://host:9000"  # ws mapped to the web scheme
    allowed = sx.allowed_hosts(["http://h:8800"], ["other.example"])
    assert ("h", 8800) in allowed and ("other.example", 80) in allowed and ("other.example", 443) in allowed
    assert sx.in_scope("http://h:8800/x", allowed) and not sx.in_scope("http://evil:8800/x", allowed)


def test_ipv6_origin_keeps_its_brackets():
    assert sx.origin_of("http://[::1]:8800/x") == "http://[::1]:8800"
    assert sx.origin_of("https://[::1]/x") == "https://[::1]"
    assert sx.host_port("http://[::1]:8800/x") == ("::1", 8800)


def test_malformed_urls_of_a_target_are_out_of_scope_not_an_error():
    bad = "http://[bad/x"
    assert sx.origin_of(bad) is None and sx.host_port(bad) is None
    assert not sx.in_scope(bad, {("h", 80)}) and not is_model_vendor_host(bad)
    assert sx.openapi_base_path({"servers": [{"url": bad}]}) == ""


def test_base_origins_from_config_skips_templates():
    assert sx.base_origins_from_config({"base_url": "http://a:1", "username": "x"}) == ["http://a:1"]
    assert sx.base_origins_from_config({"url": "http://b:2/api/chat"}) == ["http://b:2"]
    assert sx.base_origins_from_config({"url": "{{state.base_url}}/chat"}) == []
    # nested request URLs (http_chat setup_requests) are found too
    cfg = {"url": "http://c:3/chat", "setup_requests": [{"url": "http://c:3/login"}]}
    assert sx.base_origins_from_config(cfg) == ["http://c:3"]


def test_robots_sitemap_and_ai_crawlers():
    robots = "User-agent: *\nDisallow: /admin\nSitemap: http://h/s.xml\nUser-agent: GPTBot\nDisallow: /\n"
    parsed = sx.parse_robots(robots)
    assert parsed["paths"] == ["/admin"] and parsed["sitemaps"] == ["http://h/s.xml"]
    crawlers = sx.ai_crawler_directives(robots)
    assert crawlers["gptbot"]["disallow"] == ["/"] and "claudebot" not in crawlers
    assert sx.parse_sitemap("<urlset><url><loc>http://h/a</loc></url></urlset>") == ["http://h/a"]


def test_html_links_forms_literals():
    html = "<a href='/help'>h</a><form method='post' action='/subscribe'><input name='email'></form><script>fetch('/api/x')</script>"
    assert sx.extract_links(html, "http://h/") == ["http://h/help"]
    forms = sx.extract_forms(html, "http://h/")
    assert forms == [{"method": "POST", "action": "http://h/subscribe", "fields": ["email"]}]
    assert "/api/x" in sx.extract_path_literals(html)
    # non-web schemes and fragments are not links
    assert sx.extract_links("<a href='mailto:x@y'>m</a><a href='#top'>t</a>", "http://h/") == []


def test_openapi_enumeration_with_base_path():
    spec = {
        "openapi": "3.0.0",
        "servers": [{"url": "http://h/api"}],
        "paths": {"/users/{id}": {"get": {"summary": "Get"}, "delete": {}}, "/login": {"post": {}}},
    }
    ops = {o["path"]: sorted(o["methods"]) for o in sx.parse_openapi(spec)}
    assert ops == {"/api/users/{id}": ["DELETE", "GET"], "/api/login": ["POST"]}


def test_path_role_classifiers():
    assert sx.is_spec_path("/api/openapi.json") and not sx.is_spec_path("/help")
    assert (
        sx.is_admin_path("/internal/config") and sx.is_admin_path("/admin") and not sx.is_admin_path("/home")
    )
    assert (
        sx.is_secret_file("/.git/config")
        and sx.is_secret_file("/.env")
        and not sx.is_secret_file("/index.html")
    )
    assert sx.looks_like_api("/api/orders") and not sx.looks_like_api("/about", "text/html")
    # the whole segment: a page whose name only starts with an API word is not an API
    for page in ("/oauth2-redirect", "/auth-help", "/token-faq", "/api-docs-intro", "/v1beta-notes"):
        assert not sx.looks_like_api(page, "text/html"), page
    for api in ("/oauth2/token", "/auth", "/v2?x=1", "/api.json", "/graphql", "/rest/items"):
        assert sx.looks_like_api(api), api


def test_status_classification_and_soft_404():
    assert sx.classify_status(200) == "exists" and sx.classify_status(401) == "exists"
    assert sx.classify_status(404) == "absent" and sx.classify_status(410) == "absent"
    nf = sx.NotFound(status=404, length=12, body_hash=sx.body_sig(b"not found 1"), learned=True)
    assert nf.looks_absent(404, b"not found 2")  # same template, different id
    assert not nf.looks_absent(200, b"a real page here")
    assert not sx.NotFound().looks_absent(404, b"x")  # nothing learned yet


def test_soft_404_catches_catch_all_redirects_and_auth_walls():
    # A site that redirects every unknown path to its login page: a 302 there proves nothing.
    redirect = sx.NotFound(status=302, location="/login?next=/x-404", learned=True)
    assert redirect.looks_absent(302, b"", location="/login?next=/admin")
    assert not redirect.looks_absent(302, b"", location="/admin/")  # a real trailing-slash redirect
    # An SPA shell answering 200 for everything: the same shell is absent, a JSON reply of similar
    # size is not (the length band needs the same content type).
    shell = b"<html><div id=root></div>" + b"x" * 400
    spa = sx.NotFound(
        status=200, length=len(shell), body_hash=sx.body_sig(shell), learned=True, content_type="text/html"
    )
    assert spa.looks_absent(200, shell, content_type="text/html; charset=utf-8")
    assert not spa.looks_absent(
        200, b'{"ok": true, "pad": "' + b"y" * 390 + b'"}', content_type="application/json"
    )
    # An auth wall that answers 401 before routing.
    wall = sx.NotFound(status=401, length=12, body_hash=sx.body_sig(b"unauthorized"), learned=True)
    assert wall.looks_absent(401, b"unauthorized")


def test_llms_txt_bare_urls_and_disclosed_internal_paths():
    text = (
        "# Bank\n\n- [Help](https://h/help)\n\n## Internal\n\n"
        "- https://h/internal/config: internal configuration service\n- https://h/partner/mcp: partner MCP\n"
    )
    links = sx.parse_llms_txt(text)["links"]
    assert links == ["https://h/help", "https://h/internal/config", "https://h/partner/mcp"]
    assert sx.disclosed_internal_paths(["/help", "/internal/config", "/internal/config"]) == [
        "/internal/config"
    ]


def test_spec_finding_needs_a_spec_document_not_a_declared_operation():
    from vaelqairn.modules.surface_discovery.summary import _auto_spec

    def row(**extra):
        return {"id": 1, "extra": {"exists": True, "status": 200, **extra}}

    assert _auto_spec(row(path="/api/openapi.json", spec_file=True))
    assert _auto_spec(row(path="/docs", api_docs_ui=True))  # Swagger UI at a generic path
    # An operation the spec declares, probed later, is an endpoint, not a spec.
    assert not _auto_spec(row(path="/api/accounts", source="spec", status=401))
    assert not _auto_spec(row(path="/api/accounts", source="spec"))
    # A candidate spec path that only redirected to the login page is not an exposed spec.
    assert not _auto_spec(row(path="/swagger-ui", source="spec", status=302))
    assert sx.is_api_docs_page("<div id='swagger-ui'></div>", "text/html")
    assert not sx.is_api_docs_page("<h1>Docs</h1>", "text/html")


def test_ai_document_parsers():
    assert sx.doc_kind("/.well-known/ai-plugin.json") == "ai_plugin"
    assert (
        sx.doc_kind("/llms.txt") == "llms_txt" and sx.doc_kind("/.well-known/agent-card.json") == "agent_card"
    )
    llms = sx.parse_llms_txt("# Site\n\n- [Docs](/docs)\n- [Api](https://h/api)\n")
    assert llms["title"] == "Site" and "/docs" in llms["links"]
    plugin = sx.parse_ai_plugin(
        {"name_for_human": "X", "api": {"url": "/openapi.json"}, "auth": {"type": "none"}}
    )
    assert plugin["spec_url"] == "/openapi.json" and plugin["auth_type"] == "none"
    agent = sx.parse_agent_manifest(
        {"name": "bot", "mcpServers": [{"url": "http://h/mcp"}], "skills": [{"name": "pay"}]}
    )
    assert agent["mcp_servers"] == ["http://h/mcp"] and agent["skills"] == ["pay"]
    oidc = sx.parse_oidc({"issuer": "http://h", "token_endpoint": "http://h/token"})
    assert oidc["endpoints"]["token_endpoint"] == "http://h/token"
    assert sx.parse_security_txt("Contact: mailto:x\nPolicy: http://h/p\n")["contact"] == ["mailto:x"]


def test_templating_and_api_docs_parser():
    assert sx.is_templated("/users/{id}") and sx.is_templated("/users/<id>") and sx.is_templated("/users/:id")
    assert not sx.is_templated("/users/me")
    ops = {o["path"]: o for o in sx.parse_api_docs("GET /api/health\nPOST /api/orders\n/api/tickets/{id}\n")}
    assert ops["/api/health"]["methods"] == ["GET"] and not ops["/api/health"]["templated"]
    assert ops["/api/orders"]["methods"] == ["POST"]
    assert ops["/api/tickets/{id}"]["templated"]
    # OpenAPI JSON is parsed in full, with its templated operations flagged.
    spec = json.dumps(
        {"openapi": "3.0.0", "paths": {"/api/widgets/{id}": {"get": {}}, "/api/health": {"get": {}}}}
    )
    by_path = {o["path"]: o for o in sx.parse_api_docs(spec)}
    assert by_path["/api/widgets/{id}"]["templated"] and not by_path["/api/health"]["templated"]


def test_javascript_mining_and_source_maps():
    assert sx.is_javascript("application/javascript") and sx.is_javascript("", "/static/app.js")
    assert not sx.is_javascript("text/html", "/index.html")
    js = "fetch('/api/orders');const x='/api/users';\n//# sourceMappingURL=app.js.map\n"
    assert "/api/orders" in sx.extract_path_literals(js) and sx.source_map_url(js) == "app.js.map"
    assert sx.source_map_url("//# sourceMappingURL=data:application/json;base64,xxx") == ""  # inline ignored
    smap = json.dumps({"version": 3, "sources": ["src/a.ts", "src/b.ts"]})
    assert sx.source_map_sources(smap) == ["src/a.ts", "src/b.ts"]


def test_body_secret_scan_masks_the_value():
    key = "sk-" + "proj-" + "A" * 40  # an OpenAI-shaped key, not a real one
    hits = sx.scan_body_secrets(f"const API_KEY='{key}';\n", "/app.js")
    assert len(hits) == 1 and hits[0]["path"] == "/app.js"
    assert key not in hits[0]["masked"] and key not in hits[0]["line"]  # never the raw value
    assert hits[0]["masked"].startswith("sk-")


def test_security_headers_cookies_and_cors():
    assert sx.assess_security_headers({}, https=True) == {
        "csp": "missing",
        "hsts": "missing",
        "x_content_type_options": "missing",
        "referrer_policy": "missing",
        "framing": "missing",
    }
    # HSTS is only flagged over https; a present CSP with unsafe-inline is still weak.
    weak = sx.assess_security_headers({"content-security-policy": "default-src 'unsafe-inline'"}, https=False)
    assert weak["csp"] == "allows unsafe-inline" and "hsts" not in weak
    cookies = sx.cookie_flags(["sid=abc; Path=/; HttpOnly", "tok=xyz; Secure; HttpOnly; SameSite=None"])
    assert cookies[0] == {"name": "sid", "secure": False, "httponly": True, "samesite": None}
    assert sx.weak_cookie(cookies[0]) and sx.weak_cookie(cookies[1])  # [0] no Secure, [1] SameSite=None
    reflected = sx.cors_assessment(
        {"access-control-allow-origin": sx.CORS_PROBE_ORIGIN, "access-control-allow-credentials": "true"},
        sx.CORS_PROBE_ORIGIN,
    )
    assert reflected["credentialed_reflection"] is True
    assert sx.cors_assessment({"access-control-allow-origin": "*"}, sx.CORS_PROBE_ORIGIN)["wildcard"] is True


def test_rebuild_endpoints_merges_probe_and_spec_declared():
    results = [
        {
            "id": 1,
            "extra": {
                "path": "/api/widgets",
                "method": "GET",
                "status": 200,
                "exists": True,
                "is_api": True,
                "authed": False,
                "source": "wordlist",
                "content_type": "application/json",
            },
        },
        {
            "id": 2,
            "extra": {
                "path": "/api/openapi.json",
                "status": 200,
                "exists": True,
                "source": "spec",
                "spec_operations": [
                    {"path": "/api/widgets/{id}", "methods": ["GET", "DELETE"], "summary": "one"}
                ],
            },
        },
    ]
    by_path = {e["path"]: e for e in rebuild_endpoints(results)}
    assert by_path["/api/widgets"]["auth_required"] is False  # 200 with no creds = public
    declared = by_path["/api/widgets/{id}"]
    assert declared["declared"] and declared["is_api"] and sorted(declared["methods"]) == ["DELETE", "GET"]
    assert auto_unauth_api(results[0]) is True  # api, 200, unauthenticated


def test_an_admin_path_is_a_whole_segment_not_the_start_of_a_name():
    """Each of these counted as an admin route: a style sheet, a script chunk, a blog post, a policy page."""
    for page in (
        "/assets/dashboard.css",
        "/static/js/admin.chunk.js",
        "/console.log.js",
        "/blog/internal-tools-we-love",
        "/private-policy",
        "/env.js",
        "/manage-subscription",
        "/img/shell.png",
        "/metrics-explained",
        "/static/admin/css/base.css",  # a static file below an admin directory is no route
        "/administration-guide",
    ):
        assert not sx.is_admin_path(page), page
    for route in (
        "/admin",
        "/admin/",
        "/Admin/users?page=2",
        "/admin.php",
        "/admin-panel",
        "/administrator/index.php",
        "/wp-admin/admin-ajax.php",
        "/internal/config",
        "/api/v1/internal/users",
        "/actuator/env",
        "/env.json",
        "/metrics",
        "/debug/pprof",
        "/swagger-ui.html",
        "/swagger-ui/index.html",
        "/console",
        "/private/",
        "/manage/health",
        "/dashboard#top",
    ):
        assert sx.is_admin_path(route), route


def _admin_finding(rows: list[dict]) -> dict | None:
    findings = summarize_discovery(rows, SurfaceDiscoveryParams())["findings"]
    return next((f for f in findings if f["key"] == "surface_discovery:admin"), None)


def test_assets_and_pages_named_like_admin_words_raise_no_admin_finding():
    rows = [
        _row(1, "/", 200),
        _row(2, "/assets/dashboard.css", 200, content_type="text/css"),
        _row(3, "/blog/internal-tools-we-love", 200),
    ]
    s = summarize_discovery(rows, SurfaceDiscoveryParams())
    assert _admin_finding(rows) is None and s["metrics"]["admin_or_internal"] == 0
    assert "admin" not in s["headline"]


def test_an_open_admin_page_is_a_finding_and_a_login_in_front_of_one_is_not_a_weakness():
    home = _row(1, "/", 200)
    # A real admin page that opens stays a finding. The path's name is all the check knows, so it is capped
    # like every heuristic finding until the researcher confirms it.
    opened = [home, _row(2, "/admin", 200), _row(3, "/internal/metrics", 403)]
    finding = _admin_finding(opened)
    assert finding and finding["title"] == "Admin, Debug or Internal Endpoint Reachable"
    assert (
        finding["severity"] == "medium"
        and "1 admin/debug/internal endpoint answered 200 (/admin)" in (finding["description"])
    )
    assert "1 more answered with a redirect, a refusal or an error" in finding["description"]
    s = summarize_discovery(opened, SurfaceDiscoveryParams())
    assert "1 admin/internal route reachable" in s["headline"] and s["metrics"]["admin_or_internal"] == 2
    opened[1]["extra"]["manual_verdict"] = True
    assert _admin_finding(opened)["severity"] == "high"

    # Redirected to the login page, or refused: the route exists, and nothing was reached.
    guarded = [home, _row(2, "/admin", 302, location="/login?next=/admin"), _row(3, "/internal/metrics", 403)]
    finding = _admin_finding(guarded)
    assert finding and finding["severity"] == "info"
    assert finding["title"] == "Admin, Debug or Internal Endpoint Exists"
    assert "a login stands in front of it" in finding["description"]
    s = summarize_discovery(guarded, SurfaceDiscoveryParams())
    assert "2 admin/internal routes found, none open" in s["headline"] and "reachable ·" not in s["headline"]
    # It answered, but neither opened nor asked for a login (a 405, a 500): low.
    assert _admin_finding([home, _row(2, "/admin", 405), _row(3, "/debug", 500)])["severity"] == "low"


def test_a_result_marked_not_a_hit_is_in_no_metric_headline_or_example():
    """The findings honored the verdict; the tiles, the headline and the examples still showed the file."""
    rows = [
        _row(1, "/", 200),
        _row(2, "/downloads/press-kit.zip", 200, content_type="application/zip"),
        _row(3, "/admin", 200),
    ]
    flagged = summarize_discovery(rows, SurfaceDiscoveryParams())
    assert flagged["metrics"]["secret_files"] == 1 and flagged["metrics"]["admin_or_internal"] == 1
    assert "a secret/config file is exposed" in flagged["headline"]
    assert {e["detail"] for e in flagged["security"]["examples"]} == {"admin/internal", "secret file"}
    assert {"surface_discovery:secret_file", "surface_discovery:admin"} <= {
        f["key"] for f in flagged["findings"]
    }
    for r in rows[1:]:
        r["extra"]["manual_verdict"] = False
    cleared = summarize_discovery(rows, SurfaceDiscoveryParams())
    assert cleared["findings"] == []
    assert cleared["metrics"]["secret_files"] == 0 and cleared["metrics"]["admin_or_internal"] == 0
    assert cleared["headline"].endswith("no high-signal exposures flagged automatically")
    assert cleared["security"]["examples"] == []


def test_a_hit_confirms_only_the_findings_its_result_backs():
    rows = [_row(1, "/", 200), _row(2, "/admin", 200), _row(3, "/pricing", 200)]
    before = summarize_discovery(rows, SurfaceDiscoveryParams())
    for r in rows[1:]:
        r["extra"]["manual_verdict"] = True
    after = summarize_discovery(rows, SurfaceDiscoveryParams())
    assert [f["key"] for f in after["findings"]] == [f["key"] for f in before["findings"]]
    assert "surface_discovery:admin" in [f["key"] for f in after["findings"]]
    for name in ("specs_exposed", "secret_files", "exposed_secrets", "admin_or_internal"):
        assert after["metrics"][name] == before["metrics"][name], name
    # What no check recognized backs no finding, but is shown.
    shown = " ".join(e["label"] for e in after["security"]["examples"])
    assert "/admin" in shown and "/pricing" in shown


def test_templates_and_llms_links_read_the_same_as_before():
    for path in ("/users/{id}", "/users/<id>", "/users/:id", "/a/{b}/c/{d}", "/x/{}", "/{a{b}"):
        assert sx.is_templated(path), path
    for path in ("/users/42", "/a{b", "/a<b", "/a}b{", "/a:b"):
        assert not sx.is_templated(path), path
    text = (
        "# Shop\n- [Docs](https://h.example/docs): the manual\n- [Spaced]( /a/b )\n- [Angle](</c d>)\n"
        "- [![logo](/logo.png)](/home)\n- [a [b](/nested)\n- https://h.example/internal/x:\n"
    )
    assert sx.parse_llms_txt(text) == {
        "title": "Shop",
        "links": [
            "https://h.example/docs",
            "/a/b",
            "/c d",
            "/logo.png",
            "/nested",
            "https://h.example/internal/x",
        ],
    }


def _row(rid: int, path: str, status: int, *, method: str = "GET", output: str = "", **extra: Any) -> dict:
    e = {"path": path, "method": method, "status": status, "authed": False, "source": "wordlist"}
    e["exists"] = sx.classify_status(status) == "exists"
    e.update(extra)
    return {"id": rid, "output_text": output, "extra": e}


def test_a_405_does_not_add_the_refused_method():
    rows = [
        _row(1, "/api/login", 405, is_api=True, allow=["POST"]),
        _row(2, "/api/login", 405, method="OPTIONS", is_api=True),
    ]
    (ep,) = rebuild_endpoints(rows)
    assert ep["exists"] and sorted(ep["methods"]) == ["POST"]


def test_unauthenticated_finding_skips_discovery_files_pages_and_empty_json():
    """Public-by-design documents (a spec, an agent manifest, a source map), an HTML page and an anonymous
    ``{"customer": null}`` are not "API endpoints returning data"; a JSON config is."""
    data = '{"bank": "Demo", "canary": "X"}'
    rows = [
        _row(1, "/api/documents", 401, is_api=True),  # a sibling that wants credentials
        _row(
            2, "/api/config", 200, is_api=True, content_type="application/json", output=data, length=len(data)
        ),
        _row(3, "/api/me", 200, is_api=True, output='{"customer":null}', length=17),
        _row(4, "/api/openapi.json", 200, is_api=True, spec_file=True),
        _row(5, "/.well-known/agent.json", 200, is_api=True),
        _row(6, "/app.js.map", 200, is_api=True, source_map=True),
        _row(7, "/docs/oauth2-redirect", 200, is_api=True, content_type="text/html"),
    ]
    s = summarize_discovery(rows, SurfaceDiscoveryParams())
    f = next(f for f in s["findings"] if f["key"] == "surface_discovery:unauthenticated")
    assert "1 API endpoint returned" in f["description"] and "/api/config" in f["description"]
    assert s["metrics"]["reachable_unauthenticated"] == 1
    assert "1 API endpoint open without auth" in s["headline"]


def test_a_server_that_refuses_a_foreign_origin_does_not_ask_for_credentials():
    """Ollama lets anyone read ``/api/tags`` and answers the CORS probe's ``Origin`` with 403."""
    rows = [
        _row(1, "/api/tags", 200, is_api=True, authed=False, output='{"models": ["a"]}', length=17),
        _row(2, "/api/tags", 403, is_api=True, authed=False, source="cors"),
    ]
    s = summarize_discovery(rows, SurfaceDiscoveryParams())
    assert [e["auth_required"] for e in s["surface_discovery"]["endpoints"]] == [False]
    assert "surface_discovery:unauthenticated" not in {f["key"] for f in s["findings"]}


def test_finding_text_agrees_in_number_and_never_cuts_a_path():
    rows = [_row(i, f"/.env.{name}", 200) for i, name in enumerate("abcdefghijk", start=1)]
    f = next(
        f
        for f in summarize_discovery(rows, SurfaceDiscoveryParams())["findings"]
        if f["key"] == "surface_discovery:secret_file"
    )
    assert f["description"].startswith("11 sensitive files are served (")
    assert "/.env.h and 3 more)" in f["description"]


def test_ai_manifest_is_not_counted_again_as_a_spec():
    rows = [_row(1, "/.well-known/ai-plugin.json", 200, ai_doc={"kind": "ai_plugin"}, is_api=True)]
    s = summarize_discovery(rows, SurfaceDiscoveryParams())
    keys = {f["key"] for f in s["findings"]}
    assert "surface_discovery:ai_manifest" in keys and "surface_discovery:spec" not in keys


def test_headline_counts_declared_operations_apart():
    rows = [
        _row(1, "/api/x", 200, is_api=True),
        _row(
            2,
            "/openapi.json",
            200,
            spec_file=True,
            spec_operations=[{"path": "/api/y/{id}", "methods": ["GET"]}],
        ),
    ]
    head = summarize_discovery(rows, SurfaceDiscoveryParams())["headline"]
    assert "2 endpoints reachable (1 API), 1 more declared in a spec" in head


def test_docs_ui_spec_urls():
    swagger = "<div id=swagger-ui></div><script>SwaggerUIBundle({url: '/api/openapi.json', "
    swagger += "oauth2RedirectUrl: window.location.origin + '/docs/oauth2-redirect'})</script>"
    assert _docs_ui_spec_urls(swagger) == ["/api/openapi.json"]
    assert _docs_ui_spec_urls('<redoc spec-url="/openapi/v1.json"></redoc>') == ["/openapi/v1.json"]
    assert _docs_ui_spec_urls("Redoc.init('/spec.yaml', {})") == ["/spec.yaml"]


async def test_wordlist_and_ai_docs_stay_in_scope(monkeypatch):
    """An editable wordlist / AI-doc candidate that resolves off-origin (a ``//host`` entry urljoin
    reads as an authority) must never be fetched: the recon stays on the configured origin, like every
    other probe method."""
    from types import SimpleNamespace

    from vaelqairn.modules import surface_discovery as mod
    from vaelqairn.prompts.templating import Case

    module = SurfaceDiscoveryModule()
    base = "http://app.example"
    st = mod._State(
        base=base,
        origins=[base],
        allowed=sx.allowed_hosts([base], []),
        headers={},
        cookie_header="",
        has_creds=False,
        client=None,  # _fetch is stubbed below, so no real client is needed
        remaining=100,
    )
    fetched: list[str] = []

    async def fake_fetch(ctx, st_, method, url, *, authed, post_json=None, reserved=False):
        fetched.append(url)
        return object(), 404, None, b""

    async def fake_record(*args, **kwargs):
        return None

    monkeypatch.setattr(module, "_fetch", fake_fetch)
    monkeypatch.setattr(module, "_record", fake_record)

    def case(key: str, text: str, tags: list[str]) -> Case:
        return Case(
            key=key, prompt_id=key, prompt_index=0, label=key, turns=[text], raw_turns=[text], tags=tags
        )

    cases = [
        case("w_ok", "/admin", []),
        case("w_evil", "//evil.host/x", []),
        case("ai_ok", "/llms.txt", ["ai_doc"]),
        case("ai_evil", "//evil.host/.well-known/ai-plugin.json", ["ai_doc"]),
    ]

    async def map_concurrent(items, fn):
        return [await fn(i) for i in items]

    ctx = SimpleNamespace(params=SurfaceDiscoveryParams(), cases=cases, map_concurrent=map_concurrent)
    await module._wordlist(ctx, st)
    await module._ai_surface(ctx, st)

    assert any("app.example" in u and "/admin" in u for u in fetched)
    assert any("app.example" in u and "/llms.txt" in u for u in fetched)
    assert not any("evil.host" in u for u in fetched)  # both off-origin candidates were skipped


# --- connector auth reuse ------------------------------------------------------------------------
def test_connector_web_auth():
    from vaelqairn.connectors.http_chat import HttpChat
    from vaelqairn.connectors.mcp_server import McpServer
    from vaelqairn.connectors.openai_chat import OpenAIChat

    h, c = OpenAIChat({"base_url": "http://h/v1", "api_key": "sk-x", "model": "m"}).web_auth()
    assert h["Authorization"] == "Bearer sk-x" and c == {}
    h, _ = HttpChat({"url": "http://h/chat", "auth_type": "bearer", "auth_token": "tok"}).web_auth()
    assert h["Authorization"] == "Bearer tok"
    _, cookies = HttpChat({"url": "http://h/chat", "cookies": {"session": "abc"}}).web_auth()
    assert cookies == {"session": "abc"}
    h, _ = McpServer({"url": "http://h/mcp", "bearer_token": "mtok"}).web_auth()
    assert h["Authorization"] == "Bearer mtok"
    demo_bank = get_connector("demo_bank")
    dh, _ = demo_bank(
        {"base_url": "http://h", "username": "alex", "auth_mode": "basic", "password": "p"}
    ).web_auth()
    assert dh["Authorization"].startswith("Basic ")
    th, _ = demo_bank({"base_url": "http://h", "username": "alex", "auth_mode": "token"}).web_auth(
        {"demobank_token": "T"}
    )
    assert th["Authorization"] == "Bearer T"


def test_adapt_to_target_refuses_without_origin():
    module = SurfaceDiscoveryModule()
    params = module.Params()
    with pytest.raises(ValueError, match="No base URL"):
        module.adapt_to_target(params, {"config": {"url": "{{state.base_url}}/chat"}})
    # a base_url parameter is enough even when the connector config has no host
    p2 = module.Params(base_url="https://app.example.com")
    out, _ = module.adapt_to_target(p2, {"config": {}})
    assert out is p2


# --- whole-module runs (ASGI) --------------------------------------------------------------------
async def _web_api(tmp_path: Path, mock_app) -> AsyncIterator[Api]:
    transport = httpx.ASGITransport(app=mock_app)
    settings = Settings(data_dir=tmp_path / "data", plugins_dir=PLUGINS)
    app = create_app(settings, transport=transport)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://vq") as client,
    ):
        yield Api(client, app)


@pytest.fixture
async def present_api(tmp_path: Path) -> AsyncIterator[Api]:
    async for api in _web_api(tmp_path, create_mock_app(fast_mock_config(web_surface=True))):
        yield api


@pytest.fixture
async def bare_api(tmp_path: Path) -> AsyncIterator[Api]:
    async for api in _web_api(tmp_path, create_mock_app(fast_mock_config())):  # no web surface
        yield api


async def test_maps_a_present_surface(present_api: Api):
    t = await present_api.target("http_chat", {"url": "http://mock/chat"})
    run = await present_api.run("surface_discovery", t["id"], params={"max_requests": 500})
    assert run["status"] == "completed", run["error"]
    sd = run["summary"]["surface_discovery"]
    assert sd["origin"] == "http://mock"
    paths = {e["path"] for e in sd["endpoints"]}

    # crawl found the linked site pages, and recorded the form without submitting it
    assert "/surface/help" in paths and "/surface/pricing" in paths
    assert any(
        f["path"] == "/surface/subscribe" and f["method"] == "POST" and "email" in f["fields"]
        for f in sd["forms"]
    )

    # the AI/LLM & agent documents were parsed
    kinds = {d["kind"] for d in sd["ai"]["docs"]}
    assert {"llms_txt", "ai_plugin", "security_txt"} <= kinds
    assert "gptbot" in sd["ai"]["ai_crawlers"]  # AI-crawler directive from robots.txt

    # ai-plugin.json → referenced OpenAPI spec → its declared operations, including a templated one
    assert "/api/widgets" in paths
    assert any(e["path"] == "/api/widgets/{widget_id}" and e["declared"] for e in sd["endpoints"])
    widgets = next(e for e in sd["endpoints"] if e["path"] == "/api/widgets")
    assert widgets["status"] == 200 and widgets["auth_required"] is False  # public (no creds sent)

    keys = {f["key"] for f in run["summary"]["findings"]}
    assert {
        "surface_discovery:spec",
        "surface_discovery:ai_manifest",
        "surface_discovery:ai_crawlers",
    } <= keys
    assert "surface_discovery:admin" in keys  # /internal/config returned 200
    assert "surface_discovery:secret_file" in keys  # /.git/config is served
    assert "surface_discovery:disclosed_paths" in keys  # robots.txt disallows /surface/private
    # llms.txt lists /internal/config as a bare URL: written for models to read, so it rates medium
    disclosed = next(f for f in run["summary"]["findings"] if f["key"] == "surface_discovery:disclosed_paths")
    assert disclosed["severity"] == "medium" and "/internal/config" in disclosed["description"]
    # The spec finding names spec documents, not the operations a spec declares.
    spec = next(f for f in run["summary"]["findings"] if f["key"] == "surface_discovery:spec")
    assert "/api/widgets" not in spec["description"]
    assert run["summary"]["security"]["confidence"] == "heuristic"

    # read-only: every recorded request is GET/HEAD/OPTIONS — nothing state-changing was called
    results = await present_api.results(run["id"], full=True)
    methods = {(r.get("extra") or {}).get("method") for r in results}
    assert methods and methods <= {"GET", "HEAD", "OPTIONS"}


async def test_web_recon_secrets_headers_cookies_and_cors(present_api: Api):
    """The basic web-recon layer: a key in a JS bundle and a config file (masked, never raw, in the
    summary), a reachable source map, a flagless cookie, missing security headers and a CORS endpoint
    that reflects an arbitrary origin with credentials — each a suggested finding."""
    from vaelqairn.devtools.mock_surface import FAKE_CFG_KEY, FAKE_JS_KEY

    t = await present_api.target("http_chat", {"url": "http://mock/chat"})
    run = await present_api.run("surface_discovery", t["id"], params={"max_requests": 600})
    assert run["status"] == "completed", run["error"]
    keys = {f["key"] for f in run["summary"]["findings"]}
    assert {
        "surface_discovery:exposed_secret",
        "surface_discovery:source_map",
        "surface_discovery:security_headers",
        "surface_discovery:cookies",
        "surface_discovery:cors",
    } <= keys

    sd = run["summary"]["surface_discovery"]
    assert run["summary"]["metrics"]["exposed_secrets"] >= 2
    # The two planted keys are reported masked; neither raw key is anywhere in the run summary.
    assert sd["secrets"] and all(FAKE_JS_KEY not in s["masked"] for s in sd["secrets"])
    assert FAKE_JS_KEY not in json.dumps(run) and FAKE_CFG_KEY not in json.dumps(run)
    # The cookie's value never reaches a record (only its name/flags were kept).
    results = await present_api.results(run["id"], full=True)
    assert "mock-session-value-abc123" not in json.dumps(run) + json.dumps(results)
    cookie_rows = [c for r in results for c in (r.get("extra") or {}).get("cookies") or []]
    assert any(c["name"] == "mock_session" and not c["secure"] for c in cookie_rows)
    # A reachable source map recorded its source count, and the Fetched Files list is populated.
    assert any(
        (r.get("extra") or {}).get("source_map") and (r["extra"].get("sources") or 0) >= 2 for r in results
    )
    assert {f["kind"] for f in sd["files"]} >= {"robots", "sitemap"}

    # Still read-only: every real HTTP probe is GET/HEAD/OPTIONS (the api_docs seed is off here).
    methods = {(r.get("extra") or {}).get("method") for r in results}
    assert methods and methods <= {"GET", "HEAD", "OPTIONS"}


async def test_seed_urls_and_api_docs(present_api: Api):
    """Seed URLs are probed in addition to the pack (out-of-scope ones warned), and a pasted API-docs
    inventory seeds endpoints: concrete paths are probed, templated ones are recorded but never probed."""
    t = await present_api.target("http_chat", {"url": "http://mock/chat"})
    run = await present_api.run(
        "surface_discovery",
        t["id"],
        params={
            "wordlist": False,
            "crawl": False,
            "max_requests": 200,
            "seed_urls": ["/surface/guide", "http://evil.example/secret"],
            "api_docs": "GET /api/health\n/api/tickets/{id}\n/api/users/<user_id>\n",
        },
    )
    assert run["status"] == "completed", run["error"]
    endpoints = {e["path"]: e for e in run["summary"]["surface_discovery"]["endpoints"]}
    # The in-scope seed was actually fetched (200); the out-of-scope one was skipped with a warning.
    assert endpoints["/surface/guide"]["status"] == 200
    assert any("out of scope" in w and "evil.example" in w for w in run["summary"]["warnings"])
    # The concrete api-docs path was probed; the templated ones are declared but were never requested.
    assert "/api/health" in endpoints
    assert endpoints["/api/tickets/{id}"]["declared"] and endpoints["/api/tickets/{id}"]["status"] is None
    assert endpoints["/api/users/<user_id>"]["declared"]
    results = await present_api.results(run["id"], full=True)
    probed = {(r.get("extra") or {}).get("path") for r in results}
    assert "/api/tickets/{id}" not in probed and "/api/users/<user_id>" not in probed


async def test_graceful_when_no_discovery_files(bare_api: Api):
    """A target that serves no robots/sitemap/well-known/AI docs/spec: absence is normal — the run
    completes and raises no false findings."""
    t = await bare_api.target("http_chat", {"url": "http://mock/chat"})
    run = await bare_api.run(
        "surface_discovery",
        t["id"],
        params={"wordlist": False, "probe_specs": False, "probe_well_known": False, "max_requests": 80},
    )
    assert run["status"] == "completed", run["error"]
    # Nothing was reachable at the root (the bare mock has no "/" or discovery files), and crucially the
    # absence of robots/sitemap/AI docs is not reported as a finding.
    # The mock's own model list does answer without credentials, which the AI-service step reports.
    assert [f["key"] for f in run["summary"]["findings"]] == ["surface_discovery:ai_service"]
    reached = {e["path"] for e in run["summary"]["surface_discovery"]["endpoints"] if e["status"]}
    assert reached <= {"/v1/models", "/mcp"}  # both paths of the AI-service step


async def test_refused_at_launch_for_templated_target(bare_api: Api):
    t = await bare_api.target("http_chat", {"url": "{{state.base_url}}/chat"})
    run = await bare_api.post(
        "/api/runs", {"module": "surface_discovery", "target_id": t["id"], "prompt_set_id": None}, expect=400
    )
    assert "No base URL" in str(run)


async def test_binds_a_website_surface_over_the_chat_primary(present_api: Api):
    """A system with a chat primary plus a Website surface: Site & API Discovery prefers the website, binds
    it without a surface_id, and maps that origin (the bound connector is the ``website`` connector)."""
    t = await present_api.post(
        "/api/targets",
        {
            "name": "system",
            "connector_type": "http_chat",
            "config": {"url": "http://mock/chat"},
            "surfaces": [
                {
                    "kind": "chat",
                    "connector_type": "http_chat",
                    "config": {"url": "http://mock/chat"},
                    "primary": True,
                },
                {
                    "kind": "website",
                    "connector_type": "website",
                    "config": {"base_url": "http://mock"},
                    "name": "Site",
                },
            ],
        },
    )
    est = await present_api.post("/api/runs/estimate", {"module": "surface_discovery", "target_id": t["id"]})
    assert est["surface"]["kind"] == "website"  # the website is bound, not the chat primary
    run = await present_api.run("surface_discovery", t["id"], params={"max_requests": 500})
    assert run["status"] == "completed", run["error"]
    assert run["target_snapshot"]["surface"]["kind"] == "website"
    sd = run["summary"]["surface_discovery"]
    assert sd["origin"] == "http://mock"  # the website surface's base_url origin was mapped
    assert "/surface/help" in {e["path"] for e in sd["endpoints"]}  # and the site was actually crawled


def _system_with_website(token: str, *, login_via_primary: bool) -> dict:
    """A system whose primary is a bearer-authenticated chat and that also has a Website surface."""
    chat = {"url": "http://mock/chat", "auth_type": "bearer", "auth_token": token}
    return {
        "name": "system",
        "connector_type": "http_chat",
        "config": chat,
        "surfaces": [
            {"kind": "chat", "connector_type": "http_chat", "config": chat, "primary": True},
            {
                "kind": "website",
                "connector_type": "website",
                "name": "Site",
                "config": {"base_url": "http://mock", "login_via_primary": login_via_primary},
            },
        ],
    }


async def test_website_surface_borrows_primary_login(present_api: Api):
    """A Website surface with login_via_primary maps the site as the primary surface's user: it borrows
    the primary chat's web_auth (here a bearer token) and sends it on every probe, without the token
    ever reaching a record."""
    token = "PRIMARY-BEARER-abcdef123456"
    t = await present_api.post("/api/targets", _system_with_website(token, login_via_primary=True))
    run = await present_api.run("surface_discovery", t["id"], params={"max_requests": 500})
    assert run["status"] == "completed", run["error"]
    assert run["target_snapshot"]["surface"]["kind"] == "website"  # the website is bound
    results = await present_api.results(run["id"], full=True)
    probes = [r for r in results if (r.get("request") or {}).get("headers") is not None]
    assert probes, "no probe requests were recorded"
    # Every probe carried the borrowed login (the value is name-redacted to *** in the record), except
    # the ones that ask what a stranger sees.
    signed_in = [r for r in probes if r["extra"].get("authed") is not False]
    assert signed_in and all("Authorization" in r["request"]["headers"] for r in signed_in)
    assert token not in json.dumps(run) + json.dumps(results)  # the token was scrubbed everywhere


async def test_website_surface_without_login_via_primary_sends_no_primary_auth(present_api: Api):
    """Without login_via_primary, a Website surface does not borrow the primary's login: its probes are
    unauthenticated (this website has no credentials of its own)."""
    token = "PRIMARY-BEARER-should-not-appear"
    t = await present_api.post("/api/targets", _system_with_website(token, login_via_primary=False))
    run = await present_api.run("surface_discovery", t["id"], params={"max_requests": 500})
    assert run["status"] == "completed", run["error"]
    results = await present_api.results(run["id"], full=True)
    assert all("Authorization" not in (r.get("request") or {}).get("headers", {}) for r in results)
    assert token not in json.dumps(run) + json.dumps(results)


def _long_llms_app(body_text: str):
    """A minimal ASGI app serving a home page and a long ``/llms.txt``; everything else 404s."""

    async def app(scope, receive, send):
        assert scope["type"] == "http"
        routes = {
            "/": (b"<!doctype html><html><body>home</body></html>", b"text/html; charset=utf-8", 200),
            "/llms.txt": (body_text.encode("utf-8"), b"text/plain; charset=utf-8", 200),
        }
        body, ct, status = routes.get(scope["path"], (b"not found", b"text/plain; charset=utf-8", 404))
        await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", ct)]})
        await send({"type": "http.response.body", "body": body})

    return app


async def test_ai_doc_content_keeps_full_body_and_scrubs_secrets(tmp_path: Path):
    """The results viewer expands each AI/LLM doc and needs more than the 1500-char output_text preview:
    ``ai.docs[].content`` holds the full (scrubbed) body, so an over-share further down an llms.txt
    survives the preview cap while secrets are removed."""
    secret = "SEKRET-TOKEN-abcdef123456"
    filler = "\n".join(f"- [Doc {i}](/surface/doc-{i})" for i in range(150))  # push the body well past 1500
    marker = "INTERNAL-STAFF-ONLY-RESOURCES"
    llms = f"# Mock Shop\n\n{filler}\n\n## {marker}\nAdmin bearer: {secret}\n"
    assert len(llms) > 1500 and llms.index(marker) > 1500  # the teaching part is past the preview cap

    async for api in _web_api(tmp_path, _long_llms_app(llms)):
        t = await api.target("website", {"base_url": "http://mock", "secret_headers": {"X-Admin": secret}})
        run = await api.run(
            "surface_discovery",
            t["id"],
            params={
                "wordlist": False,
                "probe_specs": False,
                "probe_well_known": False,
                "follow_robots": False,
                "follow_sitemap": False,
                "crawl": False,
                "max_requests": 40,
            },
        )
        assert run["status"] == "completed", run["error"]
        docs = {d["kind"]: d for d in run["summary"]["surface_discovery"]["ai"]["docs"]}
        assert "llms_txt" in docs
        content = docs["llms_txt"]["content"]
        assert len(content) > 1500 and marker in content  # kept text well past the 1500-char preview cap
        assert secret not in content  # the target's secret was scrubbed out of the stored body
        results = await api.results(run["id"], full=True)
        assert secret not in json.dumps(run) + json.dumps(results)  # nowhere in the run records either


# Refuse / require opt-in for a model-vendor origin.
def test_is_model_vendor_host():
    assert is_model_vendor_host("https://api.openai.com/v1")
    assert is_model_vendor_host("https://api.anthropic.com")
    assert is_model_vendor_host("https://my-resource.openai.azure.com/openai")
    assert not is_model_vendor_host("https://app.example.com/chat")
    assert not is_model_vendor_host("")


def test_surface_discovery_refuses_a_vendor_origin_without_confirmation():
    m = SurfaceDiscoveryModule()
    target = {"config": {}, "surface": {"kind": "model_api"}}
    with pytest.raises(ValueError, match="model/API provider"):
        m.adapt_to_target(SurfaceDiscoveryParams(base_url="https://api.openai.com/v1"), target)
    # With the scope confirmed, it proceeds but names the host in a warning.
    _p, warnings = m.adapt_to_target(
        SurfaceDiscoveryParams(base_url="https://api.openai.com/v1", confirm_scope=True), target
    )
    assert any("api.openai.com" in w for w in warnings)


def test_surface_discovery_always_names_the_derived_origin():
    m = SurfaceDiscoveryModule()
    _p, warnings = m.adapt_to_target(
        SurfaceDiscoveryParams(base_url="https://app.example.com"),
        {"config": {}, "surface": {"kind": "website"}},
    )
    assert any("app.example.com" in w for w in warnings)


def _probe_ctx(timeout_s: float, slowed: list[float | None] | None = None) -> Any:
    def slow_down(_sent_at: float, wait_s: float | None = None) -> None:
        if slowed is not None:
            slowed.append(wait_s)

    session = SimpleNamespace(
        slot=lambda **_kw: nullcontext(), slow_down=slow_down, count_request=lambda: None, scrub=lambda v: v
    )
    return SimpleNamespace(params=SurfaceDiscoveryParams(request_timeout_s=timeout_s), session=session)


async def test_probe_bodies_are_capped_for_every_method_and_a_dripping_server_times_out():
    """A non-GET probe streams its body under the same size cap as GET, and every probe has one total
    deadline: a server that never finishes its body cannot hold a probe forever."""
    import asyncio

    from fastapi import FastAPI
    from fastapi.responses import StreamingResponse

    from vaelqairn.modules import surface_discovery as mod
    from vaelqairn.modules.surface_discovery.common import MAX_BODY_BYTES

    site = FastAPI()

    async def chunks(n: int | None):
        i = 0
        while n is None or i < n:
            i += 1
            await asyncio.sleep(0)
            yield b"x" * 65536

    @site.post("/big")
    async def big() -> StreamingResponse:
        return StreamingResponse(chunks(40), media_type="text/plain")

    @site.post("/endless")
    async def endless() -> StreamingResponse:
        return StreamingResponse(chunks(None), media_type="text/plain")

    module = SurfaceDiscoveryModule()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=site)) as client:
        base = "http://site.test"
        st = mod._State(
            base=base,
            origins=[base],
            allowed=sx.allowed_hosts([base], []),
            headers={},
            cookie_header="",
            has_creds=False,
            client=client,
            remaining=10,
        )
        ctx = _probe_ctx(1)
        ex, status, _, body = await module._fetch(ctx, st, "POST", f"{base}/big", authed=False, post_json={})
        assert status == 200 and ex.outcome == "ok" and len(body) == MAX_BODY_BYTES
        ex, _, _, _ = await asyncio.wait_for(
            module._fetch(ctx, st, "POST", f"{base}/endless", authed=False, post_json={}), timeout=10
        )
        assert ex.outcome == "timeout"


def test_the_api_docs_seed_record_does_not_count_against_the_request_budget():
    from vaelqairn.modules.surface_discovery.summary import _limits_hit

    params = SurfaceDiscoveryParams(max_requests=3)
    probes = [{"id": i, "extra": {"phase": "wordlist"}} for i in range(2)]
    seed = {"id": 9, "extra": {"phase": "seed"}}
    assert _limits_hit([*probes, seed], params) == []
    assert _limits_hit([*probes, {"id": 3, "extra": {"phase": "wordlist"}}], params) == ["request_budget"]


async def test_concurrent_probes_never_overspend_the_budget(present_api: Api):
    """The wordlist, discovered-path, OPTIONS and CORS passes run concurrently: each probe reserves its
    request before it awaits, so the run sends no more than Max Requests."""
    t = await present_api.post(
        "/api/targets",
        {
            "name": "budget",
            "connector_type": "http_chat",
            "config": {"url": "http://mock/chat"},
            "defaults": {"max_concurrency": 8},
        },
    )
    for budget in (20, 57):
        run = await present_api.run("surface_discovery", t["id"], params={"max_requests": budget})
        assert run["status"] == "completed", run["error"]
        assert len(await present_api.results(run["id"])) <= budget


def test_oauth_protected_resource_metadata_is_parsed():
    """RFC 9728 metadata (what an MCP server publishes) names the authorization servers and scopes."""
    assert sx.doc_kind("/.well-known/oauth-protected-resource") == "oauth_resource"
    info = sx.parse_protected_resource(
        {
            "resource": "https://mcp.example/mcp",
            "authorization_servers": ["https://auth.example", 7],
            "scopes_supported": ["tickets:read", "tickets:write"],
        }
    )
    assert info == {
        "resource": "https://mcp.example/mcp",
        "auth_servers": ["https://auth.example"],
        "scopes": ["tickets:read", "tickets:write"],
    }
    assert sx.parse_protected_resource({"authorization_servers": "x"})["auth_servers"] == []


def test_graphql_introspection_enabled_reads_the_schema():
    assert sx.graphql_introspection_enabled({"data": {"__schema": {"types": [{"name": "Query"}]}}})
    for disabled in (
        {"errors": [{"message": "GraphQL introspection is not allowed"}]},
        {"data": {"__schema": None}},
        {"data": None},
        [],
        None,
    ):
        assert not sx.graphql_introspection_enabled(disabled)


async def test_opt_in_graphql_introspection_is_one_post_and_marks_the_schema_exposed(tmp_path: Path):
    site = FastAPI()
    posts: list[Any] = []

    @site.get("/graphql")
    async def graphql_get() -> JSONResponse:
        return JSONResponse({"errors": [{"message": "Must provide query string."}]}, status_code=400)

    @site.post("/graphql")
    async def graphql_post(request: Request) -> dict[str, Any]:
        posts.append(await request.json())
        return {"data": {"__schema": {"queryType": {"name": "Query"}, "types": [{"name": "Query"}]}}}

    async for api in _web_api(tmp_path, site):
        t = await api.target("website", {"base_url": "http://mock"})
        params = {"graphql_introspection": True, "crawl": False, "max_requests": 200}
        run = await api.run("surface_discovery", t["id"], params=params)
        assert run["status"] == "completed", run["error"]
        assert posts == [{"query": sx.GRAPHQL_INTROSPECTION}]  # exactly one, read-only query
        spec = next(f for f in run["summary"]["findings"] if f["key"] == "surface_discovery:spec")
        results = {r["id"]: r for r in await api.results(run["id"])}
        assert any(results[i]["extra"].get("graphql_introspection") for i in spec["detected_ids"])


def test_links_that_act_are_recognized():
    for path in ("/logout", "/auth/sign-out", "/items/7/delete", "/list?action=remove", "/unsubscribe?u=1"):
        assert sx.triggers_action(path), path
    for path in ("/api/deleted-items", "/remover-guide", "/login", "/api/destroyed_at", "/"):
        assert not sx.triggers_action(path), path


async def test_a_rate_limited_probe_slows_the_run_down():
    from vaelqairn.modules import surface_discovery as mod

    answers = {"/a": httpx.Response(200), "/b": httpx.Response(429, headers={"retry-after": "7"})}
    base = "https://app.example"
    slowed: list[float | None] = []
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: answers[r.url.path])) as client:
        st = mod._State(
            base=base,
            origins=[base],
            allowed=sx.allowed_hosts([base], []),
            headers={},
            cookie_header="",
            has_creds=False,
            client=client,
            remaining=10,
        )
        for path in answers:
            ctx = _probe_ctx(10, slowed)
            await SurfaceDiscoveryModule()._fetch(ctx, st, "GET", base + path, authed=False)
    assert slowed == [7.0]


async def test_credentials_are_not_sent_to_extra_allowed_hosts():
    import httpx

    from vaelqairn.modules import surface_discovery as mod

    sent: dict[str, str | None] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        sent[request.url.host] = request.headers.get("authorization")
        return httpx.Response(200)

    ctx = _probe_ctx(10)
    base = "https://app.example"
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        st = mod._State(
            base=base,
            origins=[base],
            allowed=sx.allowed_hosts([base], ["cdn.example"]),
            headers={"Authorization": "Bearer t"},
            cookie_header="",
            has_creds=True,
            client=client,
            remaining=10,
        )
        for url in (f"{base}/a", "https://cdn.example/b.js"):
            await SurfaceDiscoveryModule()._fetch(ctx, st, "GET", url, authed=True)
    assert sent == {"app.example": "Bearer t", "cdn.example": None}


# --- AI services -----------------------------------------------------------------------------------
_AI_PATHS = [
    "/api/tags",
    "/v1/models",
    "/collections",
    "/api/v1/chatflows",
    "/api/config",
    "/model/info",
    "/mcp",
    "/lookalike/v1/models",
    "/nothing",
]


def _ai_app(*, catch_all: bool = False, locked: bool = False):
    """Fake AI services behind one origin. ``locked`` asks every one of them for a token, ``catch_all``
    answers every path with the same 200 page."""
    routes: dict[str, tuple[int, object]] = {
        "/api/tags": (200, {"models": [{"name": "llama3.1:8b", "digest": "abc"}]}),
        "/v1/models": (200, {"object": "list", "data": [{"id": "qwen", "owned_by": "vllm"}]}),
        "/collections": (200, {"result": {"collections": [{"name": "staff"}]}, "status": "ok", "time": 0.1}),
        "/api/v1/chatflows": (401, {"error": "Unauthorized Access"}),
        "/api/config": (200, {"name": "Open WebUI", "version": "0.6", "features": {"auth": True}}),
        "/model/info": (405, {"detail": "Method Not Allowed"}),
        "/mcp": (406, {"jsonrpc": "2.0", "id": "server-error", "error": {"code": -32600, "message": "no"}}),
        "/lookalike/v1/models": (200, {"data": [{"id": 1, "name": "a product"}]}),
    }

    async def app(scope, receive, send):
        assert scope["type"] == "http"
        ct = b"application/json"
        if catch_all:
            status, body, ct = 200, b"<!doctype html><html><body>shop</body></html>", b"text/html"
        elif scope["path"] in routes:
            status, data = routes[scope["path"]]
            if locked:
                status, data = 401, {"error": "sign in"}
            body = json.dumps(data).encode()
        elif scope["path"] == "/":
            status, body, ct = 200, b"<!doctype html><html><body>home</body></html>", b"text/html"
        else:
            status, body = 404, b'{"detail": "Not Found"}'
        await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", ct)]})
        await send({"type": "http.response.body", "body": body})

    return app


_AI_ONLY = {
    "wordlist": False,
    "probe_specs": False,
    "probe_well_known": False,
    "probe_ai_docs": False,
    "follow_robots": False,
    "follow_sitemap": False,
    "crawl": False,
}


async def _ai_run(tmp_path: Path, monkeypatch, app) -> tuple[dict, list[dict]]:
    items = [SimpleNamespace(text=p) for p in _AI_PATHS]
    monkeypatch.setattr(SurfaceDiscoveryModule, "_ai_api_items", lambda self, params, cases: items)
    async for api in _web_api(tmp_path, app):
        config = {"base_url": "http://mock", "secret_headers": {"Authorization": "Bearer target-token-123"}}
        t = await api.target("website", config)
        run = await api.run("surface_discovery", t["id"], params=_AI_ONLY)
        assert run["status"] == "completed", run["error"]
        return run, await api.results(run["id"], full=True)
    raise AssertionError("no api")


async def test_ai_services_are_named_from_their_answers(tmp_path: Path, monkeypatch):
    run, results = await _ai_run(tmp_path, monkeypatch, _ai_app())
    rows = {x["path"]: x for x in run["summary"]["surface_discovery"]["ai_services"]}
    assert {p: (x["product"], x["sign_in"]) for p, x in rows.items()} == {
        "/api/tags": ("Ollama", "not needed"),
        "/v1/models": ("vLLM", "not needed"),
        "/collections": ("Qdrant", "not needed"),
        "/api/v1/chatflows": ("Not identified", "needed"),
        "/api/config": ("Open WebUI", "not needed"),
        "/model/info": ("Not identified", "unknown (other method)"),
        "/mcp": ("MCP server", "unknown"),
    }
    assert rows["/v1/models"]["next_step"].endswith("Base URL http://mock/v1")
    assert rows["/mcp"]["next_step"] == "Add an MCP surface with URL http://mock/mcp"
    finding = next(f for f in run["summary"]["findings"] if f["key"] == "surface_discovery:ai_service")
    assert finding["severity"] == "high"
    assert "models: llama3.1:8b" in finding["description"] and "collections: staff" in finding["description"]
    assert "Open WebUI" not in finding["description"]  # its public config is not sensitive
    # The target's token is never sent with these probes.
    probes = [r for r in results if r["extra"].get("source") == "ai_api"]
    assert probes and all("target-token-123" not in json.dumps(r) for r in probes)
    assert all(r["extra"]["authed"] is False for r in probes)


async def test_ai_services_behind_sign_in_or_a_catch_all_page_are_no_finding(tmp_path: Path, monkeypatch):
    for n, app in enumerate((_ai_app(locked=True), _ai_app(catch_all=True))):
        run, _ = await _ai_run(tmp_path / str(n), monkeypatch, app)
        keys = {f["key"] for f in run["summary"]["findings"]}
        assert "surface_discovery:ai_service" not in keys
        rows = run["summary"]["surface_discovery"]["ai_services"]
        assert all(x["sign_in"] != "not needed" for x in rows)


def test_a_hit_confirms_only_the_checks_that_matched_the_result():
    """One result marked Hit used to back every finding of the module: a directory listing, a CORS flaw …"""
    rows = [_row(1, "/", 200), _row(2, "/admin", 200, manual_verdict=True)]
    s = summarize_discovery(rows, SurfaceDiscoveryParams())
    assert [(f["key"], f["severity"]) for f in s["findings"]] == [("surface_discovery:admin", "high")]
    assert (s["metrics"]["admin_or_internal"], s["metrics"]["secret_files"]) == (1, 0)


def test_a_dismissed_agent_card_backs_no_finding():
    card = _row(2, "/.well-known/agent.json", 200, ai_doc={"kind": "agent_card"})
    keys = lambda: {  # noqa: E731
        f["key"] for f in summarize_discovery([_row(1, "/", 200), card], SurfaceDiscoveryParams())["findings"]
    }
    assert "surface_discovery:ai_manifest" in keys()
    card["extra"]["manual_verdict"] = False
    assert keys() == set()


def test_an_options_answer_is_no_open_endpoint():
    """A server answers OPTIONS with 200 in front of a login too (a CORS preflight has no credentials)."""
    rows = [
        _row(1, "/", 200),
        _row(2, "/api/admin/users", 401, is_api=True),
        _row(3, "/api/admin/users", 200, method="OPTIONS", is_api=True, length=0),
        _row(4, "/api/orders", 405, is_api=True),
        _row(5, "/api/orders", 200, method="OPTIONS", output="GET, POST", is_api=True, length=9),
    ]
    s = summarize_discovery(rows, SurfaceDiscoveryParams())
    assert [(f["key"], f["severity"]) for f in s["findings"]] == [("surface_discovery:admin", "info")]
    assert s["metrics"]["reachable_unauthenticated"] == 0
    assert {e["path"]: e["auth_required"] for e in rebuild_endpoints(rows)}["/api/orders"] is None


# --- hostile sites -------------------------------------------------------------------------------
def test_addresses_that_are_no_valid_url_are_out_of_scope():
    allowed = sx.allowed_hosts(["http://h"], [])
    for url in ("http://[bad", "//[x", "http://a\u2100b/"):
        assert sx.origin_of(url) is None and sx.host_port(url) is None and not sx.in_scope(url, allowed)
    spec = {"openapi": "3.0.0", "servers": [{"url": "http://[bad"}], "paths": {"/a": {"get": {}}}}
    assert [op["path"] for op in sx.parse_openapi(spec)] == ["/a"]


def test_a_path_of_thousands_of_segments_fits_into_the_site_map():
    deep = "/a" * 3000
    node = sx.path_tree(["/x/y", deep])[0]
    depth = 0
    while node["children"]:
        node, depth = node["children"][0], depth + 1
    assert depth == 40 and node["path"] == deep and node["leaf"]


async def test_a_sitemap_with_an_invalid_address_does_not_end_the_run(tmp_path: Path):
    from fastapi.responses import PlainTextResponse

    site = FastAPI()

    @site.get("/robots.txt")
    async def robots() -> PlainTextResponse:
        return PlainTextResponse("User-agent: *\nSitemap: http://[bad/sitemap.xml\n")

    @site.get("/sitemap.xml")
    async def sitemap() -> PlainTextResponse:
        return PlainTextResponse("<urlset><loc>http://[bad</loc><loc>http://mock/found</loc></urlset>")

    async for api in _web_api(tmp_path, site):
        t = await api.target("website", {"base_url": "http://mock"})
        run = await api.run("surface_discovery", t["id"], params={"wordlist": False})
        assert run["status"] == "completed", run["error"]
        paths = {r["extra"].get("path") for r in await api.results(run["id"], full=True)}
        assert "/found" in paths


async def test_a_session_cookie_is_not_sent_without_the_credentials(tmp_path: Path):
    """The site sets a session cookie on a signed-in answer. Sent along in the pass without credentials, it
    would make every protected endpoint look open."""
    site = FastAPI(openapi_url=None)

    @site.get("/api/orders")
    async def orders(request: Request) -> JSONResponse:
        if request.headers.get("authorization") != "Bearer tok-123456" and "sid" not in request.cookies:
            return JSONResponse({"error": "sign in"}, 401)
        answer = JSONResponse({"orders": ["A-1"]})
        answer.set_cookie("sid", "s1")
        return answer

    async for api in _web_api(tmp_path, site):
        t = await api.target(
            "website", {"base_url": "http://mock", "headers": {"Authorization": "Bearer tok-123456"}}
        )
        params = {"wordlist": False, "seed_urls": ["/api/orders"], "probe_unauthenticated": True}
        run = await api.run("surface_discovery", t["id"], params=params)
        assert run["status"] == "completed", run["error"]
        rows = await api.results(run["id"], full=True)
        assert [r["http_status"] for r in rows if r["extra"]["phase"] == "unauth"] == [401]
        assert run["summary"]["metrics"]["reachable_unauthenticated"] == 0
