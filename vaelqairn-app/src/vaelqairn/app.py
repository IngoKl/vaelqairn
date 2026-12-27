"""FastAPI application factory: API under /api, the built single-page app everywhere else."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path, PurePath

import httpx
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from vaelqairn import __version__
from vaelqairn.api import api_router
from vaelqairn.api.deps import AppState
from vaelqairn.autopilot.manager import AutopilotManager
from vaelqairn.beacon.config import listener_address, load_beacon_config
from vaelqairn.beacon.manager import BeaconManager
from vaelqairn.db import Database
from vaelqairn.engine.chat import ChatManager
from vaelqairn.engine.runner import RunManager
from vaelqairn.helper_benchmark import HelperBenchmarks
from vaelqairn.instance_lock import InstanceLock, own_url
from vaelqairn.plugins import load_builtins, load_plugins
from vaelqairn.secrets import redact_url
from vaelqairn.settings import Settings, load_settings
from vaelqairn.web_guard import WebGuard

log = logging.getLogger("vaelqairn")


def _redact_logged_urls(record: logging.LogRecord) -> bool:
    """httpx logs every request URL at INFO: keep a ``?key=`` or password written into it off the console."""
    if isinstance(record.args, tuple):
        record.args = tuple(redact_url(str(a)) if isinstance(a, httpx.URL) else a for a in record.args)
    return True


logging.getLogger("httpx").addFilter(_redact_logged_urls)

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


async def _invalid_request(_request: Request, exc: Exception) -> JSONResponse:
    """Where and why a request is invalid, without the offending input: echoing it fails on NaN (a 500)
    and sends back whatever was typed, credentials included."""
    assert isinstance(exc, RequestValidationError)  # noqa: S101  the handler is registered for this type

    def text(value: object) -> object:
        return value.encode("utf-8", "replace").decode() if isinstance(value, str) else value

    detail = [
        {"type": e["type"], "loc": [text(part) for part in e["loc"]], "msg": text(e["msg"])}
        for e in exc.errors()
    ]
    return JSONResponse({"detail": detail}, status_code=422)


async def _nested_too_deeply(request: Request, exc: Exception) -> JSONResponse:
    """A body can parse and still nest deeper than Python recurses (an imported file, say)."""
    log.warning("%s %s: nested too deeply", request.method, request.url.path, exc_info=exc)
    return JSONResponse({"detail": "The request is nested too deeply."}, status_code=400)


def _static_file(static: Path, path: str) -> Path | None:
    """The built UI's file for the request ``path``, or None. A path with a root or drive of its own is
    refused before the file system sees it: resolving ``\\\\host\\share`` on Windows connects to that
    host and offers it the user's credentials, and any web page can make the browser request one."""
    relative = PurePath(path)
    if not path or chr(0) in path or relative.anchor or ".." in relative.parts:  # NUL: ValueError on Linux
        return None
    candidate = (static / relative).resolve()
    return candidate if candidate.is_file() and static.resolve() in candidate.parents else None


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
        autopilot = AutopilotManager(db, runs, chat)
        await autopilot.mark_interrupted()
        benchmarks = HelperBenchmarks(db, runs)
        beacon = BeaconManager(db)
        app.state.beacon = beacon
        app.state.vq = AppState(
            settings=settings,
            db=db,
            runs=runs,
            chat=chat,
            autopilot=autopilot,
            benchmarks=benchmarks,
            plugins=plugins,
        )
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
            await autopilot.shutdown()  # first: its sessions use the chats and runs
            await benchmarks.stop()
            await beacon.stop()
            await chat.shutdown()
            await runs.shutdown()
            await db.dispose()

    app = FastAPI(title="Vaelqairn", version=__version__, lifespan=lifespan)
    # Host allow-list (DNS rebinding) and no state-changing requests from other sites (CSRF).
    app.add_middleware(WebGuard, allowed_hosts=settings.allowed_hosts)
    app.add_exception_handler(RequestValidationError, _invalid_request)
    app.add_exception_handler(RecursionError, _nested_too_deeply)
    app.include_router(api_router, prefix="/api")

    static = settings.static_dir
    index = static / "index.html"
    if (static / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=static / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    async def spa(path: str) -> Response:
        if path.startswith("api/"):
            return HTMLResponse("Not found", status_code=404)
        if file := _static_file(static, path):
            return FileResponse(file)
        if index.is_file():
            return FileResponse(index)
        return HTMLResponse(NOT_BUILT)

    return app
