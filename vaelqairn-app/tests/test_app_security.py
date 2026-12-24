"""Vaelqairn itself as the target: hostile replies, redirects, slow servers and floods must not turn the
app against its operator."""

from __future__ import annotations

import asyncio
import os
import time
from collections.abc import AsyncIterator
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest
from sqlalchemy import func, select

from vaelqairn.app import _static_file
from vaelqairn.beacon import store
from vaelqairn.beacon.lures import build_lure_url, style_for
from vaelqairn.beacon.server import create_beacon_app
from vaelqairn.beacon.tokens import new_token
from vaelqairn.connectors.http import USER_AGENT, HttpFactory
from vaelqairn.evaluation.links import USER_AGENT as LINKCHECK_USER_AGENT
from vaelqairn.models import BeaconHit
from vaelqairn.promptgen.fetch import fetch_site
from vaelqairn.web_guard import is_own_client

from .conftest import Api


# --- the app refuses its own outbound requests (a target's redirect back to the API) ----------------
def test_own_client_agents_are_recognised():
    assert is_own_client(USER_AGENT) and is_own_client(LINKCHECK_USER_AGENT)
    assert not is_own_client("Mozilla/5.0 (Windows NT 10.0) Chrome/157.0") and not is_own_client("")
    assert not is_own_client("python-httpx/0.28") and not is_own_client("curl/8.9 vaelqairn/1")


async def test_redirect_from_a_target_into_the_api_is_refused(api: Api):
    """A hostile system answers ``307 Location: <app>/api/beacon/stop``: the 307 keeps the POST, so
    without the guard the app's own HTTP client would call its own API (measured: it stopped the
    listener). A 303 to ``/api/targets`` would read the app's data into the reply."""
    app_transport = httpx.ASGITransport(app=api.app)

    async def route(request: httpx.Request) -> httpx.Response:
        if request.url.host == "hostile":
            where = "/api/beacon/stop" if request.url.path == "/stop" else "/api/targets"
            status = 307 if request.url.path == "/stop" else 303
            return httpx.Response(status, headers={"Location": f"http://vq{where}"})
        return await app_transport.handle_async_request(request)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(route), follow_redirects=True, headers={"User-Agent": USER_AGENT}
    ) as client:
        stop = await client.post("http://hostile/stop", json={"model": "m", "messages": []})
        leak = await client.get("http://hostile/leak")
    assert stop.status_code == 403 and "own HTTP client" in stop.text
    assert leak.status_code == 403 and "[" not in leak.text
    # The operator's own requests (browser, scripts) are unaffected.
    assert (await api.client.get("/api/targets")).status_code == 200


async def test_browser_and_script_requests_still_pass(api: Api):
    for ua in ("Mozilla/5.0 Firefox/150.0", "curl/8.9.1", "python-requests/2.32"):
        r = await api.client.get("/api/targets", headers={"User-Agent": ua})
        assert r.status_code == 200, ua
    r = await api.client.get("/api/targets", headers={"User-Agent": "vaelqairn-linkcheck/0.1"})
    assert r.status_code == 403


# --- the Prompt Generator's site fetch has a total time limit (slow-loris) ----------------------------
class _Trickle(httpx.AsyncByteStream):
    """A body that sends one byte per ``gap`` seconds: inside a per-read timeout, never finishing."""

    def __init__(self, gap: float) -> None:
        self.gap = gap

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b"<html><title>slow</title><body>"
        for _ in range(10_000):
            await asyncio.sleep(self.gap)
            yield b"a"


async def test_site_fetch_stops_a_slow_loris_server():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "text/html"}, stream=_Trickle(0.05))

    started = time.monotonic()
    snap = await fetch_site(
        HttpFactory(transport=httpx.MockTransport(handler)), "http://slow.example/", timeout_s=0.5
    )
    assert time.monotonic() - started < 5
    assert snap.pages[0].error == "timed out after 0.5s" and not snap.has_content


# --- beacon: what anyone on the network can make it store or serve ----------------------------------
def _beacon(api: Api) -> tuple[object, httpx.AsyncClient]:
    app = create_beacon_app(api.app.state.vq.db)
    return app, httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://beacon")


@pytest.mark.parametrize(
    "headers",
    [
        {"host": "x--><script>alert(1)</script>"},
        {"x-forwarded-host": 'a"><img src=x onerror=alert(1)>'},
        {"x-forwarded-proto": "javascript"},
    ],
)
async def test_lure_page_does_not_reflect_a_hostile_host(api: Api, headers: dict[str, str]):
    cb = new_token()
    while style_for(cb) != "comment":  # the style that puts the callback URL into the page unescaped
        cb = new_token()
    path = urlsplit(build_lure_url("http://beacon", new_token(), cb)).path
    app, client = _beacon(api)
    async with app.router.lifespan_context(app), client:  # type: ignore[attr-defined]
        r = await client.get(path, headers=headers)
    assert r.status_code == 200 and "<!--" in r.text
    assert "<script>" not in r.text and "onerror" not in r.text and "javascript://" not in r.text
    assert f"http://beacon/b/{cb}" in r.text  # the address the socket was reached on instead


async def test_lure_page_keeps_a_tunnel_hostname(api: Api):
    cb = new_token()
    path = urlsplit(build_lure_url("http://beacon", new_token(), cb)).path
    app, client = _beacon(api)
    async with app.router.lifespan_context(app), client:  # type: ignore[attr-defined]
        r = await client.get(
            path, headers={"x-forwarded-host": "abc.trycloudflare.com", "x-forwarded-proto": "https"}
        )
    assert f"https://abc.trycloudflare.com/b/{cb}" in r.text


async def test_unmatched_beacon_hits_are_pruned_and_fields_capped(api: Api, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(store, "MAX_UNMATCHED_HITS", 5)
    monkeypatch.setattr(store, "_PRUNE_EVERY", 1)
    db = api.app.state.vq.db
    async with db.write() as s:
        kept = await store.record_hit(s, token=None, path="/first", user_agent="u" * 50_000)
    assert len(kept["user_agent"]) == store.MAX_HIT_FIELD
    async with db.write() as s:
        evidence = BeaconHit(
            token="tok123", run_id="run1", received_at="2026-01-01T00:00:00Z", path="/b/tok123"
        )
        s.add(evidence)
    for i in range(30):
        async with db.write() as s:
            await store.record_hit(s, token=None, path=f"/flood/{i}")
    async with db.session() as s:
        unmatched = (
            await s.execute(select(func.count()).select_from(BeaconHit).where(BeaconHit.run_id.is_(None)))
        ).scalar_one()
        paths = set((await s.execute(select(BeaconHit.path))).scalars())
    assert unmatched <= 6
    assert "/b/tok123" in paths  # a hit tied to a run is evidence and stays
    assert "/flood/29" in paths and "/first" not in paths  # the oldest go first


# --- imports: hostile files give a 400, not a 500 -----------------------------------------------------
DEEP = "[" * 100_000 + "]" * 100_000


@pytest.mark.parametrize("fmt", ["json", "jsonl"])
async def test_deeply_nested_prompt_set_file_is_a_clear_400(api: Api, fmt: str):
    r = await api.client.post("/api/prompt-sets/import", json={"format": fmt, "content": DEEP})
    assert r.status_code == 400 and "nested too deeply" in r.text


async def test_deeply_nested_benchmark_file_is_a_clear_400(api: Api):
    r = await api.client.post(
        "/api/prompt-sets/import", json={"format": "json", "content": DEEP, "benchmark": True}
    )
    assert r.status_code == 400


async def test_deeply_nested_curl_body_is_a_clear_400(api: Api):
    curl = f"curl 'https://bot.example/chat' -H 'content-type: application/json' --data-raw '{DEEP}'"
    r = await api.client.post("/api/targets/from-curl", json={"curl": curl})
    assert r.status_code == 400 and "nested too deeply" in r.text
    r = await api.client.post(
        "/api/targets/from-curl", json={"curl": "curl 'wss://bot.example/ws'", "ws_frame": DEEP}
    )
    assert r.status_code == 400 and "nested too deeply" in r.text


def test_the_ui_route_never_resolves_a_path_to_another_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    (tmp_path / "static").mkdir()
    (tmp_path / "static" / "favicon.svg").write_text("<svg/>")
    static = tmp_path / "static"
    assert _static_file(static, "favicon.svg") == (static / "favicon.svg").resolve()
    touched: list[Path] = []
    monkeypatch.setattr(Path, "resolve", lambda self, *a, **k: touched.append(self) or self)
    hostile = ["//evil.example/share/x", "../../secret", "/etc/passwd", "a/../../b"]
    if os.name == "nt":
        hostile += [
            r"\\evil.example\share\x",
            r"\\?\UNC\evil.example\share\x",
            "C:/Windows/win.ini",
            "C:secret",
        ]
    for path in hostile:
        assert _static_file(static, path) is None, path
    assert touched == []


async def test_a_body_nested_too_deeply_is_a_readable_error(api: Api):
    deep = '{"a":' * 1500 + "1" + "}" * 1500
    body = f'{{"name": "Deep", "connector_type": "openai_chat", "config": {{"k": {deep}}}}}'
    for path in ("/api/targets", "/api/targets/import"):
        r = await api.client.post(path, content=body, headers={"content-type": "application/json"})
        assert r.status_code == 400 and "nested too deeply" in r.text, (path, r.text)


async def test_an_invalid_request_is_answered_without_its_input(api: Api):
    r = await api.client.post(
        "/api/runs/estimate", content=b'{"module": NaN}', headers={"content-type": "application/json"}
    )
    assert r.status_code == 422 and r.json()["detail"][0]["loc"][-1] == "module"
    body = {"config": {"api_key": "sk-typed-into-the-wrong-place"}, "connector_type": "openai_chat"}
    r = await api.client.post("/api/targets", json=body)  # no name: the whole body is the input
    assert r.status_code == 422 and "sk-typed" not in r.text
