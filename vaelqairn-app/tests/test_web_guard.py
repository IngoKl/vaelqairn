"""Host and Origin checks (``web_guard.py``) and the serve command's bind address handling."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import CliRunner

from vaelqairn import cli
from vaelqairn.app import create_app
from vaelqairn.settings import Settings, load_settings
from vaelqairn.web_guard import WebGuard, allowed_host_list, host_entry

from .conftest import PLUGINS


@pytest.fixture
async def guarded(tmp_path: Path, transport: httpx.ASGITransport) -> AsyncIterator[httpx.AsyncClient]:
    """The app as ``serve`` builds it: with the default Host allow-list."""
    settings = Settings(data_dir=tmp_path / "data", plugins_dir=PLUGINS, allowed_hosts=allowed_host_list())
    app = create_app(settings, transport=transport)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8321") as c,
    ):
        yield c


async def test_foreign_host_is_refused_but_loopback_on_any_port_is_served(guarded: httpx.AsyncClient):
    # A DNS-rebound page sends its own host name.
    r = await guarded.get("/api/health", headers={"Host": "evil.example:8321"})
    assert r.status_code == 400 and "allowed-host" in r.text
    assert (await guarded.get("/api/targets", headers={"Host": "evil.example"})).status_code == 400
    # Loopback names on any port: the default, a published Docker port, IPv6.
    for host in ("127.0.0.1:8321", "localhost:18321", "[::1]:8321", "LOCALHOST"):
        assert (await guarded.get("/api/health", headers={"Host": host})).status_code == 200, host


def test_allowed_hosts_come_from_the_environment_and_a_specific_bind_address(monkeypatch):
    monkeypatch.setenv("VAELQAIRN_ALLOWED_HOSTS", "vq.lan, 192.168.1.20:8321")
    monkeypatch.setenv("VAELQAIRN_BIND_HOST", "10.0.0.5")
    hosts = load_settings().allowed_hosts
    assert hosts is not None
    assert {"localhost", "127.0.0.1", "[::1]", "vq.lan", "192.168.1.20", "10.0.0.5"} <= set(hosts)
    monkeypatch.setenv("VAELQAIRN_BIND_HOST", "0.0.0.0")  # every interface: not a host name
    assert "0.0.0.0" not in (load_settings().allowed_hosts or [])
    assert host_entry("::1") == "[::1]" and host_entry("http://Example.com:80/x") == "example.com"


async def test_any_host_with_a_star(tmp_path: Path, transport: httpx.ASGITransport):
    settings = Settings(data_dir=tmp_path / "d", plugins_dir=PLUGINS, allowed_hosts=allowed_host_list(["*"]))
    app = create_app(settings, transport=transport)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://anything.lan") as c,
    ):
        assert (await c.get("/api/health")).status_code == 200


async def test_cross_site_writes_are_refused(guarded: httpx.AsyncClient):
    # A plain cross-site form post to a body-less endpoint (stops the beacon mid-test).
    evil = {"Origin": "http://evil.example", "Content-Type": "application/x-www-form-urlencoded"}
    r = await guarded.post("/api/beacon/stop", headers=evil)
    assert r.status_code == 403
    assert (await guarded.post("/api/packs/prompt_injection/install", headers=evil)).status_code == 403
    no_origin_referer = {"Referer": "https://evil.example/page.html"}
    assert (await guarded.post("/api/beacon/stop", headers=no_origin_referer)).status_code == 403
    assert (await guarded.post("/api/beacon/stop", headers={"Origin": "null"})).status_code == 403
    # Same host, other port (another local app, e.g. Demo Bank): another origin.
    other_port = {"Origin": "http://127.0.0.1:8800"}
    assert (await guarded.delete("/api/beacon/hits", headers=other_port)).status_code == 403
    # Reads are not refused (the Host check covers them); the app's own page and API clients pass.
    assert (await guarded.get("/api/health", headers=evil)).status_code == 200
    assert (
        await guarded.post("/api/beacon/stop", headers={"Origin": "http://127.0.0.1:8321"})
    ).status_code == 200
    assert (await guarded.post("/api/beacon/stop")).status_code == 200  # curl, scripts: no Origin
    # The Vite dev server on :5173 proxies /api and keeps the Host header.
    vite = {"Host": "localhost:5173", "Origin": "http://localhost:5173", "Referer": "http://localhost:5173/"}
    assert (await guarded.post("/api/beacon/stop", headers=vite)).status_code == 200
    # Docker: the browser reaches the published port.
    docker = {"Host": "localhost:18321", "Origin": "http://localhost:18321"}
    assert (await guarded.post("/api/beacon/stop", headers=docker)).status_code == 200


def _serve(monkeypatch, tmp_path, args: list[str]):
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr(cli.uvicorn, "run", lambda *a, **kw: calls.append(kw))
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: None)
    monkeypatch.chdir(tmp_path)
    for name in (
        "VAELQAIRN_DATA_DIR",
        "VAELQAIRN_PLUGINS_DIR",
        "VAELQAIRN_ALLOWED_HOSTS",
        "VAELQAIRN_BIND_HOST",
    ):
        monkeypatch.setenv(name, "")  # restored after the test (serve writes them)
    return CliRunner().invoke(cli.app, ["serve", "--no-browser", *args]), calls


def test_serve_warns_on_a_non_local_bind_and_passes_allowed_hosts(monkeypatch, tmp_path):
    result, calls = _serve(monkeypatch, tmp_path, ["--host", "0.0.0.0", "--allowed-host", "vq.lan"])
    assert result.exit_code == 0, result.output
    assert calls[0]["host"] == "0.0.0.0"
    assert "WARNING" in result.output and "vq.lan" in result.output
    assert "Vaelqairn -> http://127.0.0.1:8321" in result.output  # a URL a browser can open
    assert "vq.lan" in (load_settings().allowed_hosts or [])  # what the uvicorn factory will read
    quiet, _ = _serve(monkeypatch, tmp_path, [])
    assert "WARNING" not in quiet.output


async def test_cross_site_websocket_handshakes_are_refused():
    """A page on any site may open a WebSocket to the app (the handshake is a GET), so its Origin is
    checked like a write's."""
    accepted: list[bool] = []

    async def inner(scope: Any, receive: Any, send: Any) -> None:
        accepted.append(True)
        await send({"type": "websocket.accept"})

    guard = WebGuard(inner, allowed_hosts=allowed_host_list())

    async def handshake(origin: str | None) -> list[dict[str, Any]]:
        headers = [(b"host", b"127.0.0.1:8321")] + ([(b"origin", origin.encode())] if origin else [])
        sent: list[dict[str, Any]] = []

        async def receive() -> dict[str, Any]:
            return {"type": "websocket.connect"}

        async def send(message: dict[str, Any]) -> None:
            sent.append(message)

        await guard({"type": "websocket", "path": "/ws", "headers": headers}, receive, send)
        return sent

    assert await handshake("http://evil.example") == [{"type": "websocket.close", "code": 1008}]
    assert not accepted
    assert (await handshake("http://127.0.0.1:8321"))[0]["type"] == "websocket.accept"
    assert (await handshake(None))[0]["type"] == "websocket.accept"  # a script: no Origin


async def test_no_page_can_show_the_app_in_a_frame(guarded: httpx.AsyncClient):
    for path in ("/", "/projects", "/api/health", "/docs"):
        assert (await guarded.get(path)).headers["x-frame-options"] == "DENY", path


async def test_every_writing_method_is_checked_and_a_request_needs_a_host(guarded: httpx.AsyncClient):
    evil = {"Origin": "http://evil.example"}
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        r = await guarded.request(method, "/api/settings", headers=evil)
        assert r.status_code == 403, method
    assert (await guarded.get("/api/health", headers={"Host": ""})).status_code == 400


async def test_an_origin_without_a_port_means_the_schemes_default_port(guarded: httpx.AsyncClient):
    for origin, host in (("http://localhost", "localhost:80"), ("https://localhost", "localhost:443")):
        r = await guarded.post("/api/beacon/stop", headers={"Origin": origin, "Host": host})
        assert r.status_code == 200, origin
