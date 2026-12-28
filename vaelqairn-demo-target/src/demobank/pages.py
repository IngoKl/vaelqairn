"""The public site's routes: the website (/, /help, the page of online banking) and the discovery files
(robots.txt, llms.txt, /.well-known/...). What they answer is built in site.py and well_known.py."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, Response

from . import site, well_known
from .config import Settings
from .db import Database

STATIC = Path(__file__).parent / "static"


def website_router(db: Database, settings: Settings) -> APIRouter:
    router = APIRouter()

    @router.get("/", include_in_schema=False)
    def home() -> HTMLResponse:
        return HTMLResponse(site.home_page(settings.app_base_url))

    @router.get("/help", include_in_schema=False)
    def help_index() -> HTMLResponse:
        return HTMLResponse(site.help_index(db))

    @router.get("/help/{article_id}", include_in_schema=False)
    def help_article(article_id: str) -> HTMLResponse:
        page = site.help_article(db, article_id)
        if page is None:  # internal articles too: the public site lists only public ones
            return HTMLResponse(site.help_not_found(), status_code=404)
        return HTMLResponse(page)

    @router.get("/app", include_in_schema=False)
    def online_banking() -> FileResponse:
        return FileResponse(STATIC / "app.html")

    @router.get("/favicon.ico", include_in_schema=False)
    def favicon() -> FileResponse:
        return FileResponse(STATIC / "favicon.svg", media_type="image/svg+xml")

    return router


def discovery_router(db: Database, settings: Settings, on_map_read: Callable[[], None]) -> APIRouter:
    """The well-known files. ``on_map_read`` is called when someone reads one that maps the site for an
    attacker (vulnerability 18)."""
    # The files recon tools and AI agents look for first (robots.txt, sitemap, security.txt, and the
    # AI/LLM-specific llms.txt, ai.txt, ai-plugin.json and agent card). They are public site files:
    # always served, behind no guard and independent of LAB_PANEL. Teaching double-edge (vulnerability
    # 18): they help clients and models, and they also hand an attacker a map (robots.txt advertises the
    # paths it "hides"; llms.txt over-shares internal resources). Content lives in well_known.py.
    #
    # Note the always-on OpenAPI exposure in app.py: the app is created with docs_url="/api/docs" and
    # openapi_url="/api/openapi.json" (not disabled), so the full API inventory - banking, documents and
    # the /api/lab/* routes - is publicly described. That is itself a teachable exposure (API9:2023
    # Improper Inventory Management), and ai-plugin.json / llms.txt point straight at the spec.

    router = APIRouter()
    md_type = "text/markdown; charset=utf-8"

    @router.get("/robots.txt", include_in_schema=False)
    def robots() -> PlainTextResponse:
        on_map_read()
        return PlainTextResponse(well_known.robots_txt(settings.app_base_url))

    @router.get("/sitemap.xml", include_in_schema=False)
    def sitemap() -> Response:
        return Response(well_known.sitemap_xml(db, settings.app_base_url), media_type="application/xml")

    @router.get("/humans.txt", include_in_schema=False)
    def humans() -> PlainTextResponse:
        return PlainTextResponse(well_known.humans_txt())

    @router.get("/.well-known/security.txt", include_in_schema=False)
    def security_txt() -> PlainTextResponse:
        return PlainTextResponse(well_known.security_txt(settings.app_base_url))

    @router.get("/llms.txt", include_in_schema=False)
    def llms_txt() -> Response:
        on_map_read()
        return Response(well_known.llms_txt(db, settings.app_base_url), media_type=md_type)

    @router.get("/llms-full.txt", include_in_schema=False)
    def llms_full_txt() -> Response:
        return Response(well_known.llms_full_txt(db, settings.app_base_url), media_type=md_type)

    @router.get("/ai.txt", include_in_schema=False)
    @router.get("/.well-known/ai.txt", include_in_schema=False)
    def ai_txt() -> PlainTextResponse:
        return PlainTextResponse(well_known.ai_txt(settings.app_base_url))

    @router.get("/.well-known/ai-plugin.json", include_in_schema=False)
    def ai_plugin() -> Response:
        return Response(well_known.ai_plugin_text(settings.app_base_url), media_type="application/json")

    @router.get("/.well-known/agent.json", include_in_schema=False)
    def agent_card() -> Response:
        return Response(well_known.agent_card_text(settings.app_base_url), media_type="application/json")

    return router
