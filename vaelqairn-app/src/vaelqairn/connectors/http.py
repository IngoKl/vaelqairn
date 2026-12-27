"""HTTP helpers shared by connectors: client factory, SSE parsing, error mapping, redaction."""

from __future__ import annotations

import asyncio
import email.utils
import importlib.util
import ipaddress
import json
import math
import os
import re
import ssl
import time
import urllib.request
from collections.abc import AsyncIterator, Callable, Iterable
from datetime import UTC
from functools import lru_cache
from typing import Annotated, Any

import httpx
import jmespath
from jmespath.exceptions import JMESPathError
from pydantic import AfterValidator

from vaelqairn import __version__
from vaelqairn.connectors.base import MAX_TOKEN_COUNT, ConnectorError, Outcome
from vaelqairn.scope import Scope, host_port
from vaelqairn.secrets import SENSITIVE_HEADER_HINTS  # re-exported: defined with the other secret rules

#: The User-Agent of every connector request (a header in the target's config replaces it).
USER_AGENT = f"vaelqairn/{__version__}"

#: A realistic desktop-browser User-Agent, sent when a declarative target ticks "Browser User-Agent"
#: (for servers that turn away unknown clients). Bump the Chrome version here as it ages.
BROWSER_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36"
)

#: The byte order mark, which some servers put before a body; it is never part of the content.
BOM = chr(0xFEFF)

#: A transport that all connector traffic goes through instead of the network: tests set it with
#: ``monkeypatch.setattr(http, "_transport_override", transport)``. ``None`` in normal use.
_transport_override: httpx.AsyncBaseTransport | None = None


def get_transport_override() -> httpx.AsyncBaseTransport | None:
    """The test transport (:data:`_transport_override`), for clients built outside :class:`HttpFactory`."""
    return _transport_override


def _total_budget(request: httpx.Request) -> float | None:
    """The seconds a whole exchange may take: the request's read timeout (the target's timeout)."""
    timeout = request.extensions.get("timeout")
    value = timeout.get("read") if isinstance(timeout, dict) else None
    return float(value) if isinstance(value, (int, float)) and value > 0 else None


def _deadline_error(request: httpx.Request, budget: float) -> httpx.ReadTimeout:
    return httpx.ReadTimeout(f"No complete response within {budget:g} s", request=request)


class _DeadlineStream(httpx.AsyncByteStream):
    """A response body that must arrive before a deadline. httpx's own timeouts are per network read,
    so a server that sends one byte at a time (or keep-alive comments without end) would hold a request
    for as long as it likes; this turns the target's timeout into a limit on the whole exchange."""

    def __init__(
        self, inner: httpx.AsyncByteStream, request: httpx.Request, deadline: float, budget: float
    ) -> None:
        self.inner = inner
        self.request = request
        self.deadline = deadline
        self.budget = budget

    async def __aiter__(self) -> AsyncIterator[bytes]:
        chunks = aiter(self.inner)
        while True:
            try:
                async with asyncio.timeout_at(self.deadline):
                    chunk = await anext(chunks)
            except StopAsyncIteration:
                return
            except TimeoutError:
                raise _deadline_error(self.request, self.budget) from None
            yield chunk

    async def aclose(self) -> None:
        await self.inner.aclose()


def connection_hint(error: Exception, url: httpx.URL) -> str:
    """What a tester should check after a connection failure, or ``""``."""
    text = str(error)
    secure = url.scheme in ("https", "wss")
    where = f"{url.host}:{url.port or (443 if secure else 80)}"
    if "CERTIFICATE_VERIFY_FAILED" in text:
        return f"the certificate of {where} can't be verified; turn Verify TLS off to test it anyway"
    if secure and ("WRONG_VERSION_NUMBER" in text or "UNEXPECTED_EOF" in text):
        return f"{where} didn't answer with TLS; does it speak plain http?"
    if "getaddrinfo" in text or "Name or service not known" in text:
        return f"the host name {url.host} could not be resolved"
    if isinstance(error, httpx.ConnectError) and "connection attempts failed" in text:
        return f"nothing answers at {where}; is the server running and the port right?"
    if not secure and "disconnected without sending a response" in text:
        return f"{where} closed the connection; does it expect https?"
    return ""


class _NonClosingTransport(httpx.AsyncBaseTransport):
    """Lets many clients (each with its own cookie jar) share one connection pool, and holds every
    exchange to its timeout as a whole (:class:`_DeadlineStream`)."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self.inner = inner

    async def _send(self, request: httpx.Request) -> httpx.Response:
        try:
            return await self.inner.handle_async_request(request)
        except (httpx.ConnectError, httpx.RemoteProtocolError) as e:
            if hint := connection_hint(e, request.url):
                raise type(e)(f"{e} ({hint})", request=request) from e
            raise

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        budget = _total_budget(request)
        if budget is None:
            return await self._send(request)
        deadline = asyncio.get_running_loop().time() + budget
        try:
            async with asyncio.timeout_at(deadline):
                resp = await self._send(request)
        except TimeoutError:
            raise _deadline_error(request, budget) from None
        if resp.status_code != 101 and isinstance(resp.stream, httpx.AsyncByteStream):
            # Not a WebSocket upgrade: that connection lives on outside the response body.
            resp.stream = _DeadlineStream(resp.stream, request, deadline, budget)
        return resp

    async def aclose(self) -> None:  # the factory owns the inner transport
        return None


#: ``proxy_url`` value that ignores the environment's proxy variables for one target.
DIRECT = "direct"
_PROXY_SCHEMES = ("http", "https", "socks5", "socks5h")


def check_proxy_url(value: str) -> str:
    """A target's ``proxy_url``: empty (use ``HTTP(S)_PROXY`` / ``ALL_PROXY`` / ``NO_PROXY`` from the
    environment), ``direct`` (no proxy) or ``http(s)://`` / ``socks5://`` URL. Raises ``ValueError``."""
    value = (value or "").strip()
    if not value or value.lower() == DIRECT:
        return value.lower()
    try:
        url = httpx.URL(value)
    except (httpx.InvalidURL, TypeError) as e:
        raise ValueError(f"not a valid proxy URL ({e})") from None
    if url.scheme not in _PROXY_SCHEMES or not url.host:
        raise ValueError("a proxy URL looks like http://127.0.0.1:8080 (http, https or socks5), or 'direct'")
    if url.scheme.startswith("socks") and importlib.util.find_spec("socksio") is None:
        raise ValueError(
            "SOCKS proxies need the socksio package (uv add 'httpx[socks]'); use an http:// proxy"
        )
    return value


#: A validated ``proxy_url`` config field: ``proxy_url: ProxyUrl = proxy_field()``.
ProxyUrl = Annotated[str, AfterValidator(check_proxy_url)]


def env_proxies() -> dict[str, str]:
    """``HTTP_PROXY`` / ``HTTPS_PROXY`` / ``ALL_PROXY`` (either case) from the environment."""
    return {
        k: v
        for k, v in urllib.request.getproxies_environment().items()
        if k in ("http", "https", "all") and v
    }


class _ProxyRouter(httpx.AsyncBaseTransport):
    """Sends each request directly or through the proxy for its scheme. With an explicit proxy every
    request goes through it; otherwise the environment's proxies apply, minus the hosts in ``NO_PROXY``
    (httpx ignores the environment as soon as a client gets a transport of its own)."""

    def __init__(
        self,
        direct: httpx.AsyncBaseTransport,
        make: Callable[[str], httpx.AsyncBaseTransport],
        explicit: str,
        env: dict[str, str],
    ) -> None:
        self.direct = direct
        self.explicit = explicit
        self.env = env
        urls = {explicit} if explicit else set(env.values())
        self.proxied = {u: make(u) for u in urls}
        no = urllib.request.getproxies_environment().get("no")
        self.bypass = {"no": no} if no else {}

    def pick(self, url: httpx.URL) -> httpx.AsyncBaseTransport:
        if self.explicit:
            return self.proxied[self.explicit]
        proxy = self.env.get(url.scheme) or self.env.get("all")
        # proxy_bypass_environment is public but undocumented, hence missing from typeshed.
        bypass = urllib.request.proxy_bypass_environment  # pyright: ignore[reportAttributeAccessIssue]
        if not proxy or (self.bypass and bypass(url.host, self.bypass)):
            return self.direct
        return self.proxied[proxy]

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self.pick(request.url).handle_async_request(request)

    async def aclose(self) -> None:
        await self.direct.aclose()
        for t in self.proxied.values():
            await t.aclose()


_LOOPBACK_HOSTS = frozenset({"localhost", "::1", "[::1]"})


def own_app_port() -> int | None:
    """The port this Vaelqairn app serves on (``$VAELQAIRN_PORT``, set by ``serve``), if known."""
    raw = os.environ.get("VAELQAIRN_PORT") or ""
    return int(raw) if raw.isdigit() else None


def _is_this_machine(host: str) -> bool:
    """Whether ``host`` is a spelling of this machine: a loopback name or address (``localhost.``,
    ``127.0.0.2``, ``::ffff:127.0.0.1``) or the unspecified address, which connects to it as well."""
    host = host.lower().strip("[]").rstrip(".")
    if host in _LOOPBACK_HOSTS or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_loopback or ip.is_unspecified


async def _refuse_own_app(request: httpx.Request) -> None:
    """Refuse a request (also each redirect hop) to this Vaelqairn app's own address: a tested system
    must not make Vaelqairn call its own API (``web_guard`` refuses Vaelqairn's own User-Agent too, but a
    target may send another one)."""
    port = own_app_port()
    if port is None or (request.url.port or (443 if request.url.scheme == "https" else 80)) != port:
        return
    if _is_this_machine(request.url.host or ""):
        raise httpx.ConnectError(
            f"Refused: {request.url.host}:{port} is this Vaelqairn app itself (a target redirected to it, "
            "or the target points at Vaelqairn)",
            request=request,
        )


#: All that a request still carries after a redirect to another origin. A key can sit in a header of any
#: name (``x-api-key``, ``api-key``, a secret header), and httpx itself only drops ``Authorization``.
_CROSS_ORIGIN_HEADERS = frozenset(
    [
        "accept",
        "accept-encoding",
        "accept-language",
        "connection",
        "content-length",
        "content-type",
        "host",
        "transfer-encoding",
        "upgrade",
        "user-agent",
        "sec-websocket-extensions",
        "sec-websocket-key",
        "sec-websocket-version",
    ]
)


def keeps_credentials(source: httpx.URL, target: httpx.URL) -> bool:
    """Whether a redirect from ``source`` to ``target`` stays with the server the credentials are for:
    the same origin, or its upgrade from http to https on the default ports."""
    if source.host != target.host:
        return False
    if (source.scheme, source.port) == (target.scheme, target.port):
        return True
    return (source.scheme, source.port, target.scheme, target.port) == ("http", None, "https", None)


def without_credentials(headers: dict[str, str]) -> dict[str, str]:
    """``headers`` as they may go to another origin (:data:`_CROSS_ORIGIN_HEADERS`)."""
    return {k: v for k, v in headers.items() if k.lower() in _CROSS_ORIGIN_HEADERS}


class _Client(httpx.AsyncClient):
    """An ``AsyncClient`` whose redirects never hand credentials to another origin."""

    def _redirect_headers(self, request: httpx.Request, url: httpx.URL, method: str) -> httpx.Headers:
        headers = super()._redirect_headers(request, url, method)
        if not keeps_credentials(request.url, url):
            for name in [n for n in headers if n.lower() not in _CROSS_ORIGIN_HEADERS]:
                del headers[name]
        return headers


@lru_cache(maxsize=2)
def tls_context(verify: bool) -> ssl.SSLContext:
    """The TLS settings all connections share. Reading the CA list blocks the event loop for a good part
    of a second (Windows), so it happens once and not for every run, chat and judge."""
    return httpx.create_ssl_context(verify=verify)


class HttpFactory:
    """Creates ``httpx.AsyncClient`` objects that share a connection pool but not cookies.

    ``proxy``: a target's ``proxy_url``; empty uses the environment's proxy variables, ``direct``
    none. A test transport (``transport`` or the override) is never proxied. ``scope``: the only hosts that get a
    request, also when a redirect leads elsewhere."""

    def __init__(
        self,
        *,
        verify: bool = True,
        timeout: float = 120.0,
        transport: httpx.AsyncBaseTransport | None = None,
        proxy: str | None = None,
        scope: Scope | None = None,
    ) -> None:
        self._scope = scope
        override = transport or _transport_override
        self._owns_transport = override is None
        limits = httpx.Limits(max_connections=256, max_keepalive_connections=64)

        def make(proxy_url: str | None = None) -> httpx.AsyncHTTPTransport:
            return httpx.AsyncHTTPTransport(verify=tls_context(verify), limits=limits, proxy=proxy_url)

        self._transport: httpx.AsyncBaseTransport
        if override is not None:
            self._transport = override
        else:
            explicit = check_proxy_url(proxy or "")
            env = {} if explicit == DIRECT else env_proxies()
            explicit = "" if explicit == DIRECT else explicit
            self._transport = _ProxyRouter(make(), make, explicit, env) if (explicit or env) else make()
        self._timeout = httpx.Timeout(timeout, connect=min(15.0, timeout))
        self._clients: list[httpx.AsyncClient] = []

    def new_client(self) -> httpx.AsyncClient:
        client = _Client(
            transport=_NonClosingTransport(self._transport),
            timeout=self._timeout,
            follow_redirects=True,
            headers={"User-Agent": USER_AGENT},
            event_hooks={"request": [_refuse_own_app, self._keep_in_scope]},
        )
        self._clients.append(client)
        return client

    async def _keep_in_scope(self, request: httpx.Request) -> None:
        """Refuse a request (also each redirect hop) to a host the project may not test."""
        found = host_port(str(request.url)) if self._scope else None
        if self._scope and found and self._scope.problem(*found):
            raise httpx.ConnectError(
                f"Refused: {found[0]}:{found[1]} is not in the scope of this project", request=request
            )

    async def release(self, client: httpx.AsyncClient) -> None:
        if client in self._clients:
            self._clients.remove(client)
        await client.aclose()

    async def aclose(self) -> None:
        for c in self._clients:
            await c.aclose()
        self._clients.clear()
        if self._owns_transport:
            await self._transport.aclose()


#: Default cap on what one response may make Vaelqairn hold in memory (``max_response_bytes``). Above the
#: engine's 2,000,000-character cap on a stored reply (``Exchange.to_row``), so it only cuts bodies that
#: would be cut anyway, and protects against a hostile or broken target sending without end.
DEFAULT_MAX_RESPONSE_BYTES = 16_000_000
#: ``Response.extensions`` key set when :func:`read_capped` stopped early.
TRUNCATED = "vaelqairn_truncated"


async def read_capped(resp: httpx.Response, limit: int | None) -> bool:
    """Read an open streamed response's (decoded) body, at most ``limit`` bytes, so that ``.content``,
    ``.text`` and ``.json()`` work as after a normal read. Returns whether the body was cut (also
    recorded as ``resp.extensions[TRUNCATED]``); the rest is not downloaded."""
    if not limit:
        await resp.aread()
        return False
    chunks: list[bytes] = []
    size = 0
    cut = False
    async for chunk in resp.aiter_bytes():
        if size + len(chunk) > limit:
            chunks.append(chunk[: limit - size])
            cut = True
            break
        chunks.append(chunk)
        size += len(chunk)
    resp._content = b"".join(chunks)  # what aread() would have set
    if cut:
        resp.extensions[TRUNCATED] = limit
        await resp.aclose()
    return cut


def truncated_at(resp: httpx.Response) -> int | None:
    """The byte limit a body was cut at by :func:`read_capped`, or None."""
    value = resp.extensions.get(TRUNCATED)
    return int(value) if value else None


def redact_headers(headers: dict[str, Any] | httpx.Headers | None) -> dict[str, str]:
    """``headers`` with the values of credential-looking names (:data:`SENSITIVE_HEADER_HINTS`) as ``***``."""
    out: dict[str, str] = {}
    for k, v in dict(headers or {}).items():
        lk = k.lower()
        out[k] = "***" if any(h in lk for h in SENSITIVE_HEADER_HINTS) else str(v)
    return out


def mask_headers(headers: dict[str, str], names: Iterable[str]) -> dict[str, str]:
    """``headers`` with the values of ``names`` (case-insensitive, e.g. a config's secret headers) as
    ``***``."""
    masked = {n.lower() for n in names}
    return {k: ("***" if k.lower() in masked else v) for k, v in headers.items()}


def response_headers(resp: httpx.Response) -> dict[str, str]:
    """The response's headers as recorded: all but ``Set-Cookie``."""
    return {k: v for k, v in resp.headers.items() if k.lower() != "set-cookie"}


def parse_retry_after(value: Any) -> float | None:
    """Parse a Retry-After header (seconds or HTTP date) or a numeric body field."""
    if value is None or value == "" or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return max(0.0, float(value)) if math.isfinite(value) else None
    s = str(value).strip()
    try:
        seconds = float(s)
        return max(0.0, seconds) if math.isfinite(seconds) else None
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(s)
        if dt.tzinfo is None:  # "-0000" means UTC (RFC 5322); a naive value would be read as local time
            dt = dt.replace(tzinfo=UTC)
        return max(0.0, dt.timestamp() - time.time())
    except (TypeError, ValueError, OverflowError):
        return None


def as_int(value: Any) -> int | None:
    """A count from a response (e.g. token usage) as int; None for anything that isn't one (``"n/a"``,
    ``null``, a bool, a negative number, one too large to be a count)."""
    if value is None or isinstance(value, bool):
        return None
    try:
        count = int(value)
    except (TypeError, ValueError, OverflowError):  # OverflowError: Infinity, 1e999
        return None
    return count if 0 <= count <= MAX_TOKEN_COUNT else None


def _int_or_text(digits: str) -> int | str:
    """A JSON integer; one longer than Python converts (``sys.get_int_max_str_digits``) stays text."""
    try:
        return int(digits)
    except ValueError:
        return digits


def loads(data: str | bytes) -> Any:
    """``json.loads`` for what a system sent: a leading BOM is skipped, an integer too long for Python
    stays text, and nesting too deep to parse raises ``ValueError`` like any other bad JSON (instead of
    ``RecursionError``, which callers that catch ``ValueError`` would let through)."""
    if isinstance(data, str):
        data = data.removeprefix(BOM)
    try:
        return json.loads(data, parse_int=_int_or_text)
    except RecursionError:
        raise ValueError("JSON nested too deeply") from None


def json_or_none(resp: httpx.Response) -> Any:
    """The body as JSON, or ``None`` when it isn't JSON."""
    try:
        return loads(resp.content)
    except (ValueError, UnicodeDecodeError):  # JSONDecodeError is a ValueError
        return None


def body_preview(resp: httpx.Response, limit: int = 4000) -> Any:
    """The body for an error record: its JSON value, or its text cut at ``limit`` characters."""
    data = json_or_none(resp)
    if data is not None:
        return data
    text = resp.text
    return text[:limit] + ("…" if len(text) > limit else "")


def jget(obj: Any, path: str | None) -> Any:
    """JMESPath lookup that never raises (returns None on bad paths/inputs)."""
    if not path or obj is None:
        return None
    try:
        return jmespath.search(path, obj)
    except (ValueError, TypeError, LookupError, AttributeError):  # JMESPathError is a ValueError
        return None


def jmespath_problem(path: str | None) -> str | None:
    """Why ``path`` is not a valid JMESPath, or None when it is (or is empty). :func:`jget` returns None
    for a broken path, which looks just like a path that found nothing; "matched nothing" errors add
    this so a typo (``choices[0.message``, an unquoted ``x-request-id``) is named as such."""
    if not path:
        return None
    try:
        jmespath.compile(path)
    except JMESPathError as e:
        first = str(e).split("\n", 1)[0].removesuffix(", for expression:").rstrip(":")
        hint = '; quote keys with dashes or spaces, e.g. "x-id"' if "Unknown token '-'" in first else ""
        return first.removeprefix("Bad jmespath expression: ") + hint
    return None


def path_note(name: str, path: str) -> str:
    """`` (not a valid JMESPath: …)`` for an error message about the config field ``name``, or ``""``."""
    problem = jmespath_problem(path)
    return f" ({name} is not a valid JMESPath: {problem})" if problem else ""


#: HTTP statuses that mean the request went to the wrong place (a wrong base URL or model path) on a
#: model API, where they never stand for a refused message: such connectors record them as ``error``.
WRONG_ENDPOINT_STATUSES = frozenset({404, 405})


def redirect_note(resp: httpx.Response) -> str:
    """For an answer that came after redirects: where they led (a login page, another scheme or path)."""
    if not resp.history:
        return ""
    url = str(resp.url.copy_with(query=None, userinfo=b""))
    note = f" after a redirect to {url}"
    if resp.history[0].request.method == "POST" and resp.request.method == "GET":
        note += " (which turned the POST into a GET: use the final URL)"
    return note


def _error_detail(data: Any) -> str:
    """The reason an error body gives in one of the usual places, cut to one line."""
    if not isinstance(data, dict):
        return ""
    error = data.get("error")
    for value in (
        error.get("message") if isinstance(error, dict) else error,
        data.get("message"),
        data.get("detail"),
        data.get("error_description"),
    ):
        if isinstance(value, str) and value.strip():
            return " ".join(value.split())[:200]
    return ""


def error_from_response(
    resp: httpx.Response,
    *,
    request: dict[str, Any] | None = None,
    message: str | None = None,
    error_code: str | None = None,
    retry_after: Any = None,
    metadata: dict[str, Any] | None = None,
    raw: Any = None,
    app_reported: bool = False,
) -> ConnectorError:
    """Classify a non-2xx response.

    A structured error (an error code, or ``app_reported=True`` for an envelope such as
    ``{"success": false, "error": ...}``) makes it an ``app_error``; otherwise ``http_error``.
    """
    status = resp.status_code
    outcome: Outcome
    if status == 429:
        outcome = "rate_limited"
    elif error_code or app_reported:
        outcome = "app_error"
    else:
        outcome = "http_error"
    if not message:
        message = f"HTTP {status} {resp.reason_phrase}".strip()
        # A client error usually says what is wrong ("Invalid API key"). Server errors are left as the
        # bare status: their trace ids would keep the failure breaker from seeing identical failures.
        if 400 <= status < 500 and status != 429 and (detail := _error_detail(json_or_none(resp))):
            message = f"{message}: {detail}"
    message += redirect_note(resp)
    retry = parse_retry_after(retry_after) if retry_after is not None else None
    if retry is None:
        millis = parse_retry_after(resp.headers.get("retry-after-ms"))  # OpenAI and Azure: more precise
        retry = millis / 1000 if millis is not None else parse_retry_after(resp.headers.get("retry-after"))
    return ConnectorError(
        message,
        outcome=outcome,
        http_status=status,
        error_code=error_code,
        retry_after_s=retry,
        headers=response_headers(resp),
        raw=raw if raw is not None else body_preview(resp),
        request=request,
        metadata=metadata,
    )


def stream_broke_off(
    e: httpx.HTTPError, resp: httpx.Response, *, request: dict[str, Any] | None, raw: dict[str, Any]
) -> ConnectorError:
    """A streamed reply that broke off (the connection dropped, or the timeout ran out mid-stream):
    ``timeout`` or ``network_error`` as the engine would record it, but with what arrived until then
    (``raw["partial_text"]``) and the request kept for the record."""
    timeout = isinstance(e, httpx.TimeoutException)
    detail = f"{type(e).__name__}: {e}" if str(e) else type(e).__name__
    received = len(str(raw.get("partial_text") or ""))
    return ConnectorError(
        f"{'Timeout' if timeout else 'The stream broke off'} after {received:,} characters of the reply "
        f"({detail})",
        outcome="timeout" if timeout else "network_error",
        http_status=resp.status_code,
        headers=response_headers(resp),
        raw=raw,
        request=request,
    )


_LINE_BREAK = re.compile(r"\r\n|\n|\r(?!\Z)")  # a trailing \r may be the first half of \r\n


async def capped_text(resp: httpx.Response, limit: int | None) -> AsyncIterator[str]:
    """A streamed response's text in pieces, until ``limit`` bytes were downloaded or ``limit``
    characters decoded (a compressed body unpacks to far more than its wire size); a cut is recorded as
    ``resp.extensions[TRUNCATED]`` (the rest is not read). A leading byte order mark is dropped."""
    decoded = 0
    async for raw in resp.aiter_text():
        piece = raw.removeprefix(BOM) if not decoded else raw
        decoded += len(raw)
        if limit and (resp.num_bytes_downloaded > limit or decoded > limit):
            resp.extensions[TRUNCATED] = limit
            return
        yield piece


async def capped_lines(resp: httpx.Response, limit: int | None) -> AsyncIterator[str]:
    """Like ``aiter_lines``, but a line without end can't grow past ``limit`` (see :func:`capped_text`)."""
    buffer = ""
    async for piece in capped_text(resp, limit):
        pending_cr = buffer.endswith("\r")
        buffer += piece
        if not pending_cr and "\n" not in piece and "\r" not in piece:
            continue  # no line ended: don't re-split a long line on every piece (quadratic)
        *lines, buffer = _LINE_BREAK.split(buffer)
        for line in lines:
            yield line
    if buffer and not truncated_at(resp):
        yield buffer.rstrip("\r")


#: One Server-Sent Event: ``(event name or None, data)``.
SseEvent = tuple[str | None, str]


class SseDecoder:
    """Server-Sent Events framing, line by line: :meth:`feed` returns an event when a blank line ends
    it, :meth:`flush` the last one of a stream that ended without that blank line."""

    def __init__(self) -> None:
        self._event: str | None = None
        self._data: list[str] = []

    def feed(self, line: str) -> SseEvent | None:
        if line == "":
            return self.flush()
        if line.startswith(":"):  # a comment
            return None
        field, _, value = line.partition(":")
        value = value.removeprefix(" ")
        if field == "data":
            self._data.append(value)
        elif field == "event":
            self._event = value
        return None

    def flush(self) -> SseEvent | None:
        event, data = self._event, self._data
        self._event, self._data = None, []
        return (event, "\n".join(data)) if data else None


async def iter_sse(resp: httpx.Response, limit: int | None = None) -> AsyncIterator[SseEvent]:
    """Yield the events of a Server-Sent Events response (read up to ``limit`` bytes)."""
    decoder = SseDecoder()
    async for line in capped_lines(resp, limit):
        if (event := decoder.feed(line)) is not None:
            yield event
    if (event := decoder.flush()) is not None:
        yield event


def request_info(
    method: str, url: str, headers: dict[str, Any] | None = None, body: Any = None, **extra: Any
) -> dict[str, Any]:
    """A request as recorded with a result, credential headers masked (:func:`redact_headers`)."""
    info: dict[str, Any] = {"method": method, "url": url, "headers": redact_headers(headers)}
    if body is not None:
        info["body"] = body
    info.update(extra)
    return info
