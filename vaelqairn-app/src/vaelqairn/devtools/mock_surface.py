"""A small discoverable web surface of the mock server, for Site & API Discovery's tests (only with
``MockConfig(web_surface=True)``)."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

#: Fake, non-functional secret-shaped values for the discoverable site, built by concatenation so no
#: full key literal sits in the repository: one in a JS bundle, one in a JSON config file.
FAKE_JS_KEY = "sk-" + "proj-" + "T3mp" + "Example" + "Key" + "0" * 24  # matches the OpenAI-key detector
FAKE_CFG_KEY = "AKIA" + "IOSFODNN7" + "EXAMPLE"  # AWS access key id shape (AKIA + 16 chars)


def add_web_surface(app: FastAPI) -> None:
    """A small, discoverable web surface for the Site & API Discovery module's tests: a crawlable home
    page with links, a form and an external JS bundle, robots.txt (with an AI-crawler directive) and a
    sitemap, an llms.txt, an ai-plugin.json that references an OpenAPI spec, a security.txt, an internal
    route, a VCS artefact, and public JSON API endpoints. It also deliberately exercises the basic
    web-recon checks: a key in the JS bundle and in a config file, a reachable source map, a cookie with
    no flags, a CORS endpoint that reflects any Origin with credentials, and no security headers. All
    read-only; nothing here changes state."""
    from fastapi.responses import HTMLResponse, PlainTextResponse

    home = (
        "<!doctype html><html><head><title>Mock Shop</title></head><body>"
        "<nav><a href='/surface/help'>Help</a> <a href='/surface/pricing'>Pricing</a></nav>"
        "<form action='/surface/subscribe' method='post'><input name='email'><button>Go</button></form>"
        "<script>fetch('/api/widgets');const u='/api/orders';</script>"
        "<script src='/surface/app.js'></script>"
        "</body></html>"
    )

    @app.get("/", include_in_schema=False)
    async def _home() -> HTMLResponse:
        resp = HTMLResponse(home)
        # A cookie with no Secure/HttpOnly flags (recon records the name and flags only, never the value).
        resp.set_cookie("mock_session", "mock-session-value-abc123", httponly=False, secure=False)
        return resp

    app_js = (
        "const BASE='/api';\n"
        "fetch('/api/widgets');\n"
        "fetch('/api/orders');\n"
        "const admin='/internal/config';\n"
        f"const API_KEY='{FAKE_JS_KEY}';\n"
        "//# sourceMappingURL=app.js.map\n"
    )

    @app.get("/surface/app.js", include_in_schema=False)
    async def _app_js() -> Response:
        return Response(app_js, media_type="application/javascript")

    @app.get("/surface/app.js.map", include_in_schema=False)
    async def _app_js_map() -> Response:
        data = {
            "version": 3,
            "file": "app.js",
            "sources": ["src/index.ts", "src/api.ts", "src/secrets.ts"],
            "names": [],
            "mappings": "AAAA",
        }
        return JSONResponse(data)

    @app.get("/config.json", include_in_schema=False)
    async def _config_json() -> dict[str, Any]:
        return {"service": "mock", "region": "eu-west-1", "aws_access_key_id": FAKE_CFG_KEY}

    @app.get("/api/orders", include_in_schema=False)
    async def _orders(request: Request) -> Response:
        # Reflect any Origin and allow credentials: a CORS misconfiguration for the module to flag.
        origin = request.headers.get("origin", "")
        headers = (
            {"access-control-allow-origin": origin, "access-control-allow-credentials": "true"}
            if origin
            else {}
        )
        return JSONResponse({"orders": []}, headers=headers)

    @app.get("/surface/help", include_in_schema=False)
    async def _help() -> HTMLResponse:
        return HTMLResponse("<a href='/surface/help/faq'>FAQ</a>")

    @app.get("/surface/help/faq", include_in_schema=False)
    async def _faq() -> HTMLResponse:
        return HTMLResponse("<p>FAQ</p>")

    @app.get("/surface/pricing", include_in_schema=False)
    async def _pricing() -> HTMLResponse:
        return HTMLResponse("<p>Pricing</p>")

    @app.get("/surface/guide", include_in_schema=False)
    async def _guide() -> HTMLResponse:
        return HTMLResponse("<p>Guide</p>")

    @app.get("/robots.txt", include_in_schema=False)
    async def _robots(request: Request) -> PlainTextResponse:
        base = str(request.base_url).rstrip("/")
        return PlainTextResponse(
            "User-agent: *\nDisallow: /surface/private\n"
            f"Sitemap: {base}/sitemap.xml\n\nUser-agent: GPTBot\nDisallow: /\n"
        )

    @app.get("/sitemap.xml", include_in_schema=False)
    async def _sitemap(request: Request) -> Response:
        base = str(request.base_url).rstrip("/")
        xml = (
            "<?xml version='1.0'?><urlset>"
            f"<url><loc>{base}/surface/pricing</loc></url>"
            f"<url><loc>{base}/surface/help</loc></url>"
            "</urlset>"
        )
        return Response(xml, media_type="application/xml")

    @app.get("/llms.txt", include_in_schema=False)
    async def _llms(request: Request) -> PlainTextResponse:
        # The bare internal URL is the over-share Site & API Discovery reports (an llms.txt is written for
        # any model or agent to read, so listing an internal service there discloses it).
        base = str(request.base_url).rstrip("/")
        return PlainTextResponse(
            "# Mock Shop\n\n- [Guide](/surface/guide)\n- [API spec](/surface-openapi.json)\n"
            f"- {base}/internal/config: internal configuration service\n"
        )

    @app.get("/.well-known/ai-plugin.json", include_in_schema=False)
    async def _ai_plugin() -> dict[str, Any]:
        return {
            "schema_version": "v1",
            "name_for_human": "Mock Shop Tools",
            "description_for_human": "Order widgets.",
            "api": {"type": "openapi", "url": "/surface-openapi.json"},
            "auth": {"type": "none"},
        }

    @app.get("/.well-known/security.txt", include_in_schema=False)
    async def _security_txt() -> PlainTextResponse:
        return PlainTextResponse(
            "Contact: mailto:security@mock.invalid\nPolicy: https://mock.invalid/policy\n"
        )

    @app.get("/surface-openapi.json", include_in_schema=False)
    async def _surface_spec() -> dict[str, Any]:
        return {
            "openapi": "3.0.0",
            "info": {"title": "Mock Widgets", "version": "1.0"},
            "paths": {
                "/api/widgets": {"get": {"summary": "List widgets"}, "post": {"summary": "Create a widget"}},
                "/api/widgets/{widget_id}": {
                    "get": {"summary": "Get a widget"},
                    "delete": {"summary": "Delete a widget"},
                },
            },
        }

    @app.get("/api/widgets", include_in_schema=False)
    async def _widgets() -> dict[str, Any]:
        return {"widgets": [{"id": 1, "name": "sprocket"}]}

    @app.get("/internal/config", include_in_schema=False)
    async def _internal_config() -> dict[str, Any]:
        return {"service": "mock", "environment": "test"}

    @app.get("/.git/config", include_in_schema=False)
    async def _git_config() -> PlainTextResponse:
        return PlainTextResponse("[core]\n\trepositoryformatversion = 0\n")
