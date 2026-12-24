"""Guards in the shared HTTP layer against hostile targets: the decoded-size cap on streamed bodies and
the refusal of requests (and redirects) to this Vaelqairn app's own address."""

from __future__ import annotations

import gzip

import httpx
import pytest

from vaelqairn.connectors.http import TRUNCATED, HttpFactory, capped_text


async def test_a_gzip_bomb_cannot_pass_the_cap_through_its_small_wire_size():
    body = gzip.compress(b"A" * 5_000_000)  # a few KB on the wire, 5 MB unpacked

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=body, headers={"content-encoding": "gzip"})

    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client,
        client.stream("GET", "http://target/") as resp,
    ):
        text = "".join([piece async for piece in capped_text(resp, 100_000)])
    assert len(text) <= 100_000 + 65_536  # at most one decoded chunk past the cap
    assert resp.extensions[TRUNCATED] == 100_000


async def test_requests_to_the_apps_own_port_are_refused_also_after_a_redirect(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setenv("VAELQAIRN_PORT", "8321")
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.host == "target.example":
            return httpx.Response(307, headers={"location": "http://127.0.0.1:8321/api/beacon/stop"})
        return httpx.Response(200, text="should not be reached")

    factory = HttpFactory(transport=httpx.MockTransport(handler))
    client = factory.new_client()
    with pytest.raises(httpx.ConnectError, match="this Vaelqairn app itself"):
        await client.post("http://target.example/chat")
    with pytest.raises(httpx.ConnectError):
        await client.get("http://localhost:8321/api/targets")
    assert seen == ["http://target.example/chat"]  # the redirect hop never left Vaelqairn
    # Another local port (a mock server, Demo Bank) is fine.
    assert (await client.get("http://127.0.0.1:8765/v1/models")).status_code == 200
    await factory.aclose()


async def test_without_a_known_app_port_nothing_is_refused(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("VAELQAIRN_PORT", raising=False)
    factory = HttpFactory(transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    client = factory.new_client()
    assert (await client.get("http://127.0.0.1:8321/")).status_code == 200
    await factory.aclose()
