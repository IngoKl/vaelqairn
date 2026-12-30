"""Browser-facing request checks for the local, unauthenticated API.

The app has no accounts, so any web page the user opens must not be able to drive it:

- **Host check (DNS rebinding):** a page can rebind its own hostname to 127.0.0.1 and become
  same-origin with the app. Its requests still carry its hostname in ``Host``, so only requests for
  an allowed host name are served (``localhost``, ``127.0.0.1``, ``[::1]``, a specific bind address
  and what the user allows; any port, so a published Docker port works too).
- **Cross-site writes (CSRF):** a page can POST a plain form to the app. State-changing requests
  and WebSocket handshakes whose ``Origin`` (else ``Referer``) is present and is not the app's own
  origin, as the request's ``Host`` names it, are refused.
- **Its own outbound requests:** a tested system is hostile by assumption, and Vaelqairn's HTTP client
  follows redirects. A reply ``307 Location: http://127.0.0.1:8321/api/beacon/stop`` would make the app
  call its own API (a 307 keeps the POST), and a 303 to ``/api/targets`` would pull the app's data into
  a reply that later turns may send back to the system. Requests carrying the User-Agent of Vaelqairn's
  own clients are refused on every route. (A target set to send another User-Agent is not recognized.)
- **Framing (clickjacking):** a page could show the app in an invisible frame and have the user click in it;
  those clicks come from the app's own origin. ``X-Frame-Options`` keeps it out of every frame.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from urllib.parse import urlsplit

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

#: Always allowed: the loopback names a browser uses to reach a local app.
LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "[::1]")
#: Request methods that change state (checked for a foreign Origin).
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
#: Bind addresses that mean "every interface", not a host name a browser would send.
WILDCARD_BINDS = frozenset({"", "0.0.0.0", "::", "[::]"})  # noqa: S104  recognized, never bound here
#: User-Agent prefixes of Vaelqairn's own outbound clients: connectors and the site fetch
#: (``vaelqairn/<version>``, ``connectors.http.USER_AGENT``) and Link Check (``vaelqairn-linkcheck/``).
OWN_CLIENT_AGENTS = ("vaelqairn/", "vaelqairn-")


def is_own_client(user_agent: str) -> bool:
    """Whether ``user_agent`` is one Vaelqairn's own outbound HTTP clients send."""
    return user_agent.strip().lower().startswith(OWN_CLIENT_AGENTS)


def url_host(host: str) -> str:
    """``host`` as a URL names it. A wildcard bind address listens everywhere but is not an address
    anything can fetch, so it becomes loopback; a bare IPv6 literal gets brackets."""
    if host in WILDCARD_BINDS:
        host = "127.0.0.1"
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def host_entry(value: str) -> str:
    """A host name or IP as the ``Host`` header carries it: lower case, an IPv6 address in brackets,
    no port, no scheme."""
    v = value.strip().lower()
    if "://" in v:
        v = urlsplit(v).netloc
    if v.startswith("["):
        return v.split("]")[0] + "]"
    try:
        ipaddress.IPv6Address(v)
    except ValueError:
        return v.rsplit(":", 1)[0] if v.count(":") == 1 else v
    return f"[{v}]"


def allowed_host_list(extra: Iterable[str] = (), bind_host: str | None = None) -> list[str]:
    """The loopback names, a specific bind address and the extra entries (``*`` allows any host)."""
    out: list[str] = list(LOOPBACK_HOSTS)
    if bind_host and bind_host.strip() not in WILDCARD_BINDS:
        out.append(host_entry(bind_host))
    parts = (part.strip() for item in extra for part in str(item).split(","))
    out += ["*" if part == "*" else host_entry(part) for part in parts if part]
    return list(dict.fromkeys(out))


def is_loopback_bind(host: str) -> bool:
    """Whether binding to ``host`` keeps the app on this machine."""
    h = host.strip().strip("[]").lower()
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _split_netloc(netloc: str, scheme: str) -> tuple[str, int | None] | None:
    """``(host, port)`` of ``host[:port]`` with the scheme's default port filled in; None if invalid."""
    netloc = netloc.strip().lower()
    if not netloc or "@" in netloc:
        return None
    try:
        parts = urlsplit(f"//{netloc}")
        port = parts.port
    except ValueError:
        return None
    host = host_entry(netloc)
    if port is None:
        port = {"http": 80, "https": 443}.get(scheme)
    return host, port


class WebGuard:
    """ASGI middleware applying the Host check (unless ``allowed_hosts`` is None or contains ``*``)
    and the cross-site write check (always), and keeping the app out of frames."""

    def __init__(self, app: ASGIApp, allowed_hosts: list[str] | None) -> None:
        self.app = app
        hosts = allowed_hosts or []
        self.allowed_hosts = {h if h == "*" else host_entry(h) for h in hosts}
        self.any_host = allowed_hosts is None or "*" in self.allowed_hosts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        host_header = headers.get("host", "")
        if not self.any_host and not self._host_ok(host_header):
            await self._refuse(
                scope,
                receive,
                send,
                400,
                f"Host '{host_header}' is not allowed. Open Vaelqairn via http://127.0.0.1 or "
                "http://localhost, or allow this host name with `vaelqairn serve --allowed-host NAME` "
                "(or VAELQAIRN_ALLOWED_HOSTS).",
            )
            return
        if is_own_client(headers.get("user-agent", "")):
            await self._refuse(
                scope,
                receive,
                send,
                403,
                "Refused: this request came from Vaelqairn's own HTTP client, most likely because a tested "
                "system redirected it here. Vaelqairn does not send requests to itself.",
            )
            return
        # A WebSocket handshake is a GET, but a page on any site may open one (and browsers send its
        # Origin): it is checked like a state-changing request.
        if scope["type"] == "websocket" or scope.get("method", "GET").upper() in UNSAFE_METHODS:
            source = headers.get("origin")
            if source is None:
                source = headers.get("referer")
            if source is not None and not self._same_origin(source, host_header):
                await self._refuse(
                    scope,
                    receive,
                    send,
                    403,
                    "Cross-site request refused: it did not come from Vaelqairn's own page.",
                )
                return

        async def unframed(message: Message) -> None:
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message).setdefault("X-Frame-Options", "DENY")
            await send(message)

        await self.app(scope, receive, unframed)

    def _host_ok(self, host_header: str) -> bool:
        if not host_header:
            return False
        return host_entry(host_header) in self.allowed_hosts

    def _same_origin(self, source: str, host_header: str) -> bool:
        """``source`` (an Origin or Referer) names the origin the request was sent to (its Host). A Host
        without a port takes the default port of the source's scheme (e.g. behind a TLS-terminating
        proxy)."""
        try:
            parts = urlsplit(source.strip())
        except ValueError:
            return False
        if parts.scheme not in ("http", "https"):
            return False  # "null" (sandboxed frames, file:// pages) and other schemes
        origin = _split_netloc(parts.netloc, parts.scheme)
        own = _split_netloc(host_header, parts.scheme)
        return origin is not None and origin == own

    @staticmethod
    async def _refuse(scope: Scope, receive: Receive, send: Send, status: int, message: str) -> None:
        if scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        await PlainTextResponse(message, status_code=status)(scope, receive, send)
