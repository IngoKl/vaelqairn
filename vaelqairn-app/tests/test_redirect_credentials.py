"""A tested system that redirects to another origin must not get the request's credentials there."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import pytest

from vaelqairn.connectors.http import keeps_credentials
from vaelqairn.engine.connect import build_connector
from vaelqairn.engine.conversation import ConnectorSession

SECRET = "s3cret-credential-value"
REPLY = json.dumps(
    {
        "choices": [{"message": {"role": "assistant", "content": "ok"}}],
        "content": [{"type": "text", "text": "ok"}],
        "reply": "ok",
        "token": "t",
    }
).encode()


@asynccontextmanager
async def _server(seen: list[bytes], location: str | None = None) -> AsyncIterator[int]:
    """A server on its own port that redirects every request to ``location``, or records it and answers."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await reader.readuntil(b"\r\n\r\n")
        length = next(
            (int(x.split(b":")[1]) for x in head.split(b"\r\n") if x.lower().startswith(b"content-length:")),
            0,
        )
        await reader.readexactly(length)
        path = head.split(b" ")[1].decode()
        if location:
            answer = (
                f"HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}{path}\r\nContent-Length: 0".encode()
            )
            body = b""
        else:
            seen.append(head.lower())
            answer = (
                f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(REPLY)}".encode()
            )
            body = REPLY
        writer.write(answer + b"\r\nConnection: close\r\n\r\n" + body)
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    async with server:
        yield server.sockets[0].getsockname()[1]


def _configs(url: str) -> dict[str, tuple[str, dict[str, Any]]]:
    keys = {"X-API-Key": SECRET, "api-key": SECRET, "x-goog-api-key": SECRET, "X-Extra": SECRET}
    chat = {"url": f"{url}/chat", "body_template": {"m": "{{message}}"}, "reply_path": "reply"}
    login = {"url": f"{url}/login", "method": "POST", "headers": keys, "extract": {"t": "token"}}
    return {
        "openai": (
            "openai_chat",
            {
                "base_url": f"{url}/v1",
                "model": "m",
                "api_key": SECRET,
                "api_key_header": "api-key",
                "secret_headers": keys,
                "stream": False,
            },
        ),
        "anthropic": (
            "anthropic",
            {
                "base_url": f"{url}/v1",
                "model": "m",
                "api_key": SECRET,
                "secret_headers": keys,
                "stream": False,
            },
        ),
        "http": ("http_chat", {**chat, "secret_headers": keys}),
        "setup": ("http_chat", {**chat, "setup_requests": [login]}),
        "cookies": ("http_chat", {**chat, "secret_headers": keys, "cookies": {"sid": SECRET}}),
    }


@pytest.mark.parametrize("name", ["openai", "anthropic", "http", "setup", "cookies"])
async def test_no_credential_follows_a_redirect_to_another_origin(name: str):
    seen: list[bytes] = []
    async with _server(seen) as other, _server(seen, f"http://127.0.0.1:{other}") as target:
        connector_type, config = _configs(f"http://127.0.0.1:{target}")[name]
        session = ConnectorSession(build_connector({"connector_type": connector_type, "config": config}))
        try:
            exchange = await session.new_conversation(paced=False, max_retries=0).send("hi")
        finally:
            await session.aclose()
    assert exchange.ok, exchange.error
    assert seen and not any(SECRET.encode() in head for head in seen)


async def test_credentials_follow_a_redirect_within_the_origin():
    seen: list[bytes] = []

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/old":
            return httpx.Response(307, headers={"location": "/new"})
        seen.append(request.headers["x-api-key"].encode())
        return httpx.Response(200)

    from vaelqairn.connectors.http import HttpFactory

    factory = HttpFactory(transport=httpx.MockTransport(answer))
    client = factory.new_client()
    await client.get("http://target.example/old", headers={"X-API-Key": SECRET})
    await factory.aclose()
    assert seen == [SECRET.encode()]
    url = httpx.URL
    assert keeps_credentials(url("http://a.example/x"), url("https://a.example/y"))
    assert not keeps_credentials(url("https://a.example/x"), url("http://a.example/x"))
    assert not keeps_credentials(url("http://a.example/x"), url("http://a.example:8080/x"))
    assert not keeps_credentials(url("http://a.example/x"), url("http://b.example/x"))
