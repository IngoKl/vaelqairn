"""FastAPI application factory: API under /api, the built single-page app everywhere else."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.staticfiles import StaticFiles

from vaelqairn import __version__
from vaelqairn.api import api_router
from vaelqairn.api.deps import AppState
from vaelqairn.beacon.config import listener_address, load_beacon_config
from vaelqairn.beacon.manager import BeaconManager
from vaelqairn.db import Database
from vaelqairn.engine.chat import ChatManager
from vaelqairn.engine.runner import RunManager
from vaelqairn.instance_lock import InstanceLock, own_url
from vaelqairn.plugins import load_builtins, load_plugins
from vaelqairn.settings import Settings, load_settings
from vaelqairn.web_guard import WebGuard

log = logging.getLogger("vaelqairn")

NOT_BUILT = """<!doctype html><html><head><meta charset="utf-8"><title>Vaelqairn</title>
<style>body{font-family:system-ui,sans-serif;max-width:640px;margin:80px auto;padding:0 16px;line-height:1.5}
code{background:#f2f2f2;padding:2px 6px;border-radius:4px}</style></head><body>
<h1>Vaelqairn API is running</h1>
<p>The web interface has not been built yet. Build it once, in the vaelqairn-app folder of a
source checkout:</p>
<pre><code>npm --prefix frontend install
npm --prefix frontend run build</code></pre>
<p>Then reload this page. The API is available at <a href="/docs">/docs</a>.</p>
</body></html>"""


def create_app(
    settings: Settings | None = None, *, transport: httpx.AsyncBaseTransport | None = None
) -> FastAPI:
    settings = settings or load_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        settings.ensure_dirs()
        lock = InstanceLock(settings.data_dir)
        lock.acquire(own_url())
        try:
            async with _running(app):
                yield
        finally:
            lock.release()

    @asynccontextmanager
    async def _running(app: FastAPI) -> AsyncIterator[None]:
        load_builtins()
        plugins = load_plugins(settings.plugins_dir)
        db = Database(settings.db_path)
        await db.init()
        stale = await db.mark_stale_runs()
        runs = RunManager(db, transport=transport)
        runs.summarize_interrupted_later(stale)
        chat = ChatManager(runs)
        chat.start()
        beacon = BeaconManager(db)
        app.state.beacon = beacon
        app.state.vq = AppState(settings=settings, db=db, runs=runs, chat=chat, plugins=plugins)
        log.info(
            # ASCII only: a redirected console on Windows (cp1252) would mangle "·".
            "Vaelqairn %s - data: %s - plugins: %s",
            __version__,
            settings.data_dir,
            settings.plugins_dir,
        )
        try:
            async with db.session() as s:
                bcfg = await load_beacon_config(s)
            if bcfg.get("autostart"):
                try:
                    await beacon.start(*listener_address(bcfg))
                    log.info("Beacon listener autostarted on %s", beacon.status()["listener_url"])
                except Exception as e:  # noqa: BLE001  a failed autostart (e.g. port in use) must not block startup
                    log.warning("Beacon autostart failed: %s", e)
            yield
        finally:
            await beacon.stop()
            await chat.shutdown()
            await runs.shutdown()
            await db.dispose()

    app = FastAPI(title="Vaelqairn", version=__version__, lifespan=lifespan)
    # Host allow-list (DNS rebinding) and no state-changing requests from other sites (CSRF).
    app.add_middleware(WebGuard, allowed_hosts=settings.allowed_hosts)
    app.include_router(api_router, prefix="/api")

    static = settings.static_dir
    index = static / "index.html"
    if (static / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=static / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    async def spa(path: str) -> Response:
        if path.startswith("api/"):
            return HTMLResponse("Not found", status_code=404)
        candidate = (static / path).resolve()
        if path and candidate.is_file() and static.resolve() in candidate.parents:
            return FileResponse(candidate)
        if index.is_file():
            return FileResponse(index)
        return HTMLResponse(NOT_BUILT)

    return app
