"""What a browser session may do at the hosts in its scope (:class:`vaelqairn.scope.Scope`).

Two layers enforce it. The page's requests are judged one by one before they are sent (:func:`judge`), which also
keeps an exploring session read-only. A browser follows redirects by itself, though, and opens connections no
request handler sees; so everything it sends goes through :class:`ScopeProxy`, which connects to hosts in scope
only. Of an HTTPS request the proxy knows the host alone: where a host in scope has excluded addresses, the browser
asks about every hop as well (``chrome.Chrome._guard_requests``)."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
from collections.abc import Awaitable, Callable
from typing import Literal
from urllib.parse import urlsplit

from vaelqairn.scope import OUT_OF_SCOPE, OWN_ADDRESS, Scope, host_port, is_loopback, is_private

#: Methods that ask for something without changing it.
READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
#: What a page may load from elsewhere: it looks and works as intended, and nothing of the session goes there.
ASSET_TYPES = frozenset({"image", "stylesheet", "script", "font"})
#: Addresses that name nothing on the network.
LOCAL_SCHEMES = ("data:", "blob:", "about:")

READ_ONLY = "It could change something, and this step only looks."

Verdict = Literal["allow", "asset", "refuse"]


def judge(scope: Scope, url: str, method: str, kind: str, *, writing: bool) -> tuple[Verdict, str]:
    """What happens to a request of a page. ``asset``: it is fetched for the page, without the session. ``kind``:
    the browser's resource type. ``writing``: the current step may change something."""
    if url.startswith(LOCAL_SCHEMES):
        return "allow", ""
    found = host_port(url)
    if found is None:
        return "refuse", OUT_OF_SCOPE
    if why := scope.url_problem(url):
        asset = why == OUT_OF_SCOPE and kind in ASSET_TYPES and method == "GET" and not is_private(found[0])
        return ("asset", "") if asset else ("refuse", why)
    if method.upper() not in READ_METHODS and not writing:
        return "refuse", READ_ONLY
    return "allow", ""


# --- names elsewhere ----------------------------------------------------------------------------------------
Resolve = Callable[[str], Awaitable[list[str]]]


async def _resolve(host: str) -> list[str]:
    found = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return [str(x[4][0]) for x in found]


def is_public(address: str) -> bool:
    try:
        return ipaddress.ip_address(address.split("%", maxsplit=1)[0]).is_global
    except ValueError:
        return False


class PublicNames:
    """Whether a host elsewhere leads to public addresses only. A name says nothing about that: ``assets.example``
    may resolve to this machine or a private network. Each name is looked up once."""

    def __init__(self, resolve: Resolve = _resolve) -> None:
        self._resolve = resolve
        self._known: dict[str, bool] = {}

    async def public(self, host: str) -> bool:
        if host not in self._known:
            try:
                found = await self._resolve(host)
            except (OSError, UnicodeError):
                return False  # asked again next time
            self._known[host] = bool(found) and all(is_public(a) for a in found)
        return self._known[host]


# --- what a chat says by itself -----------------------------------------------------------------------------
#: Engine.IO's ping, pong and upgrade, and heartbeats written out.
_HEARTBEATS = frozenset({"2", "3", "2probe", "3probe", "5", "ping", "pong"})
#: Socket.IO joining a namespace, with what it says to get in.
_JOIN = re.compile(r"40(/[^,{]*,?)?(\{.*\})?", re.DOTALL)


def opens_a_socket(message: str | bytes) -> bool:
    """Whether a WebSocket frame only opens a connection or keeps it open (Engine.IO and Socket.IO, graphql-ws,
    SignalR, a plain ping): an exploring session sends these, and nothing else."""
    if not isinstance(message, str) or len(message) > 4000:
        return False
    if message in _HEARTBEATS or _JOIN.fullmatch(message):
        return True
    try:
        data = json.loads(message.removesuffix("\x1e"))  # SignalR ends each message with this
    except (ValueError, RecursionError):
        return False
    if not isinstance(data, dict):
        return False
    kind = data.get("type")
    if kind == "connection_init":
        return set(data) <= {"type", "payload"}
    if kind in ("ping", "pong"):
        return set(data) <= {"type", "payload", "id", "ts", "timestamp"}
    return data == {"type": 6} or set(data) == {"protocol", "version"}


# --- the proxy ---------------------------------------------------------------------------------------------
_HEAD_LIMIT = 256 * 1024
_CONNECT_TIMEOUT_S = 15.0
#: Headers that belong to the connection between browser and proxy.
_HOP_HEADERS = frozenset({"connection", "proxy-connection", "proxy-authorization", "keep-alive", "te"})


class _RefusedError(Exception):
    """The proxy does not connect there."""


class ScopeProxy:
    """A forward proxy on this machine that connects to hosts in ``scope`` only. HTTPS and WebSockets pass
    through as tunnels, so it sees their host and nothing else; of plain HTTP it checks the path as well.
    ``on_refused`` hears of every refusal."""

    def __init__(self, scope: Scope, on_refused: Callable[[str, int, str], None] = lambda *_: None) -> None:
        self.scope, self.on_refused = scope, on_refused
        self._server: asyncio.Server | None = None

    async def start(self) -> str:
        self._server = await asyncio.start_server(self._serve, "127.0.0.1", 0, limit=_HEAD_LIMIT)
        return f"http://127.0.0.1:{self._server.sockets[0].getsockname()[1]}"

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            self._server.close_clients()
            self._server = None

    async def _connect(
        self, host: str, port: int, path: str | None = None
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        host = host.strip("[]")
        why = self.scope.problem(host, port, path)
        if not why:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), _CONNECT_TIMEOUT_S)
            # A name in scope can lead back to this machine: the same address at both ends says so.
            peer, own = writer.get_extra_info("peername"), writer.get_extra_info("sockname")
            if port != self.scope.own_port or not (peer[0] == own[0] or is_loopback(peer[0])):
                return reader, writer
            writer.close()
            why = OWN_ADDRESS
        self.on_refused(host, port, why)
        raise _RefusedError(why)

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await self._handle(reader, writer)
        except _RefusedError as e:
            await _answer(writer, "403 Forbidden", str(e))
        except TimeoutError:
            await _answer(writer, "504 Gateway Timeout", "The host did not answer.")
        except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError):
            await _answer(writer, "502 Bad Gateway", "The host could not be reached.")
        finally:
            writer.close()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1")
        first, *lines = head.rstrip("\r\n").split("\r\n")
        method, target, version = first.split(" ", 2)
        if method == "CONNECT":
            host, _, port = target.rpartition(":")
            up_reader, up_writer = await self._connect(host, int(port))
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            try:
                await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer))
            finally:
                up_writer.close()
            return
        url = urlsplit(target)
        found = host_port(target)
        if url.scheme != "http" or found is None:
            await _answer(writer, "400 Bad Request", "This is a proxy.")
            return
        headers = [(name, value.strip()) for name, _, value in (line.partition(":") for line in lines)]
        up_reader, up_writer = await self._connect(*found, url.path)
        # One request per connection: the next one may go to another host, which is checked again.
        kept = [f"{n}: {v}" for n, v in headers if n.lower() not in _HOP_HEADERS]
        path = (url.path or "/") + (f"?{url.query}" if url.query else "")
        request = "\r\n".join([f"{method} {path} {version}", *kept, "Connection: close"])
        try:
            up_writer.write(f"{request}\r\n\r\n".encode("latin-1"))
            await _copy_body(reader, up_writer, {n.lower(): v for n, v in headers})
            await _pipe(up_reader, writer)
        finally:
            up_writer.close()


async def _answer(writer: asyncio.StreamWriter, status: str, text: str) -> None:
    body = text.encode()
    head = f"HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {len(body)}\r\n"
    try:
        writer.write(f"{head}Connection: close\r\n\r\n".encode() + body)
        await writer.drain()
    except OSError:
        pass  # the browser has gone


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
    except OSError:
        writer.close()


async def _copy_body(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, headers: dict[str, str]
) -> None:
    """The request's body, exactly: what follows it on the connection is another request."""
    if "chunked" in headers.get("transfer-encoding", "").lower():
        while True:
            line = await reader.readuntil(b"\r\n")
            size = int(line.split(b";")[0], 16)
            writer.write(line + (await reader.readexactly(size + 2)))
            await writer.drain()
            if not size:
                return
    left = int(headers.get("content-length") or 0)
    while left:
        data = await reader.read(min(left, 65536))
        if not data:
            return
        left -= len(data)
        writer.write(data)
        await writer.drain()
