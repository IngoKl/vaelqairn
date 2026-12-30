"""The cookie jar of the declarative connectors, for browser-session targets.

Configured ``cookies`` seed a :class:`CookieJar` the connector keeps itself (per conversation, or
shared by the run), so cookies the server sets or renews go back on the session's later requests
without leaking into another conversation through the shared HTTP client.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from http.cookiejar import http2time  # pyright: ignore[reportAttributeAccessIssue]  public, missing from typeshed
from typing import Any

import httpx

from vaelqairn.connectors.declarative.templating import wire_headers
from vaelqairn.connectors.http import keeps_credentials, without_credentials

#: Redirects followed for requests that use the connector's cookie jar (httpx's own default).
MAX_REDIRECTS = 20
#: Hosts where browsers treat plain http as secure, so ``Secure`` cookies work on a local test server.
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
#: Body-carrying keyword arguments of ``httpx.AsyncClient.build_request``.
_BODY_KWARGS = ("json", "data", "content", "files")


@dataclass
class Cookie:
    name: str
    value: str
    #: Empty for a configured cookie (sent to every host of the target); else the host or domain.
    domain: str = ""
    host_only: bool = True
    path: str = "/"
    secure: bool = False
    expires: float | None = None

    def matches(self, host: str, path: str, *, secure_ok: bool) -> bool:
        """Whether the cookie goes with a request to ``host`` and ``path`` (RFC 6265 5.4)."""
        return self._domain_match(host) and _path_match(path, self.path) and (secure_ok or not self.secure)

    def _domain_match(self, host: str) -> bool:
        if not self.domain:
            return True
        if self.host_only:
            return host == self.domain
        return host == self.domain or host.endswith("." + self.domain)


def _default_path(path: str) -> str:
    """RFC 6265 5.1.4: the request path's directory."""
    if not path.startswith("/") or path.count("/") == 1:
        return "/"
    return path[: path.rfind("/")]


def _path_match(request_path: str, cookie_path: str) -> bool:
    if request_path == cookie_path:
        return True
    return request_path.startswith(cookie_path) and (
        cookie_path.endswith("/") or request_path[len(cookie_path)] == "/"
    )


def _secure_origin(url: httpx.URL) -> bool:
    return url.scheme == "https" or (url.host or "").lower() in LOOPBACK_HOSTS


def _expiry(attrs: Mapping[str, str], now: float) -> float | None:
    """When a cookie expires (``Max-Age`` wins over ``Expires``), or None for a session cookie."""
    if attrs.get("max-age"):
        try:
            return now + int(attrs["max-age"])
        except (ValueError, OverflowError):  # OverflowError: hundreds of digits, too large for a float
            pass
    if attrs.get("expires"):
        return http2time(attrs["expires"])
    return None


class CookieJar:
    """The cookies of one client session of a target: the configured ``cookies`` plus what the server
    sets. ``Set-Cookie`` follows RFC 6265 for one target: ``Domain``, ``Path``, ``Secure`` (plain http
    is accepted on loopback hosts), ``Max-Age`` / ``Expires``. A cookie the server sets replaces a
    configured one of the same name, an expired one deletes it, and expired cookies are never sent."""

    def __init__(self, seed: Mapping[str, Any] | None = None) -> None:
        self._cookies: list[Cookie] = [
            Cookie(str(name).strip(), str(value))
            for name, value in (seed or {}).items()
            if str(name).strip() and value not in (None, "")  # an empty value (e.g. a blanked export)
        ]

    def copy(self) -> CookieJar:
        jar = CookieJar()
        jar._cookies = [replace(c) for c in self._cookies]
        return jar

    def live(self) -> list[Cookie]:
        """The cookies that have not expired (expired ones are dropped)."""
        now = time.time()
        self._cookies = [c for c in self._cookies if c.expires is None or c.expires > now]
        return self._cookies

    def names(self) -> list[str]:
        return [c.name for c in self.live()]

    def matching(self, url: httpx.URL) -> list[Cookie]:
        """The cookies to send to ``url``, longest path first (RFC 6265 5.4)."""
        host = (url.host or "").lower()
        path = url.path or "/"
        secure_ok = _secure_origin(url)
        found = [c for c in self.live() if c.matches(host, path, secure_ok=secure_ok)]
        return sorted(found, key=lambda c: -len(c.path))

    def header(self, url: httpx.URL | str) -> str:
        """The ``Cookie`` header value for a request to ``url``."""
        return "; ".join(f"{c.name}={c.value}" for c in self.matching(httpx.URL(url)))

    def update(self, response: httpx.Response, *, home: httpx.URL | None = None) -> None:
        """Take the ``Set-Cookie`` headers of ``response`` (``home``: see :meth:`set_cookie`)."""
        for raw in response.headers.get_list("set-cookie"):
            self.set_cookie(raw, response.request.url, home=home)

    def set_cookie(self, raw: str, url: httpx.URL, *, home: httpx.URL | None = None) -> None:
        """Apply one ``Set-Cookie`` header value received from ``url``. ``home``: the address the request was for,
        when a redirect led to ``url``. A cookie that does not go there (a login service's own ``session``)
        leaves the configured one of the same name alone."""
        first, *attr_parts = raw.split(";")
        name, sep, value = first.partition("=")
        name, value = name.strip(), value.strip()
        if not sep or not name:
            return
        attrs: dict[str, str] = {}
        for part in attr_parts:
            key, _, val = part.partition("=")
            attrs[key.strip().lower()] = val.strip()
        host = (url.host or "").lower()
        domain = attrs.get("domain", "").lstrip(".").lower()
        if domain:
            if host != domain and not host.endswith("." + domain):
                return  # a cookie for another site
            host_only = False
        else:
            domain, host_only = host, True
        path = attrs.get("path", "")
        if not path.startswith("/"):
            path = _default_path(url.path)
        secure = "secure" in attrs
        if secure and not _secure_origin(url):
            return
        now = time.time()
        expires = _expiry(attrs, now)
        cookie = Cookie(name, value, domain, host_only, path, secure, expires)
        configured = cookie._domain_match(((home or url).host or "").lower())
        self._cookies = [
            c
            for c in self._cookies
            if c.name != name
            or not ((configured and c.domain == "") or (c.domain == domain and c.path == path))
        ]
        if expires is not None and expires <= now:
            return  # an expired cookie: the server deleted it
        self._cookies.append(cookie)


def merge_cookie_header(explicit: str | None, cookies: Iterable[Cookie]) -> str:
    """A ``Cookie`` header from a configured one plus the jar's cookies (the jar wins a name)."""
    cookies = list(cookies)
    names = {c.name for c in cookies}
    kept = [
        p.strip()
        for p in (explicit or "").split(";")
        if p.strip() and p.split("=", 1)[0].strip() not in names
    ]
    return "; ".join([*kept, *(f"{c.name}={c.value}" for c in cookies)])


def jar_cookie_header(
    headers: Mapping[str, str], jar: CookieJar, url: httpx.URL, *, configured: bool = True
) -> str:
    """The ``Cookie`` header for a request to ``url``: ``headers``' own Cookie plus the jar's cookies.
    ``configured``: whether the configured cookies (bound to no host) go along, not only those a server set."""
    explicit = next((v for k, v in headers.items() if k.lower() == "cookie"), None)
    return merge_cookie_header(explicit, [c for c in jar.matching(url) if configured or c.domain])


async def send_with_jar(
    http: httpx.AsyncClient,
    jar: CookieJar,
    method: str,
    url: str | httpx.URL,
    *,
    stream: bool,
    headers: dict[str, str] | None = None,
    **kwargs: Any,
) -> httpx.Response:
    """Send with the jar's cookies instead of the client's (which may hold another conversation's),
    following redirects here so every hop gets and updates the jar. Like browsers (and httpx), a 303
    (or a 301/302 after a POST) turns into a GET without a body. No credential header and no configured
    cookie follows a redirect to another origin."""
    headers = dict(headers or {})
    request: httpx.Request | None = None
    origin = http.build_request(method, url).url
    for _hop in range(MAX_REDIRECTS + 1):
        request = http.build_request(method, url, headers=wire_headers(headers), **kwargs)
        own = keeps_credentials(origin, request.url)
        if cookie := jar_cookie_header(headers, jar, request.url, configured=own):
            request.headers["Cookie"] = cookie
        elif "cookie" in request.headers:
            del request.headers["cookie"]
        resp = await http.send(request, stream=stream, follow_redirects=False)
        jar.update(resp, home=origin)
        if not resp.has_redirect_location:  # also a 304, or a 3xx that does not say where to
            return resp
        await resp.aclose()
        target = request.url.join(resp.headers["location"])
        status = resp.status_code
        if (status == 303 and method != "HEAD") or (status in (301, 302) and method == "POST"):
            method = "GET"
            kwargs = {k: v for k, v in kwargs.items() if k not in _BODY_KWARGS}
            headers = {
                k: v for k, v in headers.items() if k.lower() not in ("content-type", "content-length")
            }
        if not keeps_credentials(request.url, target):
            headers = without_credentials(headers)
        url = target
    raise httpx.TooManyRedirects("Exceeded maximum allowed redirects.", request=request)
