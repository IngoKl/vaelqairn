"""The built UI is served from the static directory, with the third-party licences next to it; odd
SPA paths are refused."""

from __future__ import annotations

from pathlib import Path

import httpx

from vaelqairn.app import create_app
from vaelqairn.settings import Settings

from .conftest import PLUGINS, Api


async def test_spa_serves_the_bundle_licences_and_falls_back_to_the_index(tmp_path: Path):
    static = tmp_path / "static"
    (static / "assets").mkdir(parents=True)
    (static / "index.html").write_text("<!doctype html><title>Vaelqairn</title>", "utf-8")
    (static / "THIRD_PARTY_LICENSES.txt").write_text("react 19\nLicense: MIT\n", "utf-8")
    app = create_app(Settings(data_dir=tmp_path / "data", plugins_dir=PLUGINS, static_dir=static))
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as client,
    ):
        licences = await client.get("/THIRD_PARTY_LICENSES.txt")
        assert licences.status_code == 200 and licences.text.startswith("react 19")
        assert licences.headers["content-type"].startswith("text/plain")
        page = await client.get("/projects/p1/runs")  # a client-side route: the app's index page
        assert page.status_code == 200 and "<title>Vaelqairn</title>" in page.text


async def test_spa_route_rejects_odd_paths(api: Api):
    for path in ("/%00", "/..%2f..%2fpyproject.toml", "/assets/../../db.py"):
        r = await api.client.get(path)
        assert r.status_code in (200, 404), (path, r.status_code)
        assert "[project]" not in r.text
