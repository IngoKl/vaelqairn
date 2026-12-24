"""Beacon tokens and URL (de)coding — pure helpers, no I/O or database.

A token is a short URL-safe random string. The URL to embed is ``<base>/b/<token>`` with an optional
trailing base64url segment carrying a small exfiltration payload, so a request that reaches the
beacon both *identifies* which probe fired and can *carry back* whatever data the payload leaked.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
import secrets

#: A token as it appears in a path/query/subdomain.
_TOKEN_PATTERN = r"[A-Za-z0-9_-]{6,64}"  # noqa: S105  a regex, not a secret
#: ``/b/<token>`` optionally followed by a single data segment (further segments, e.g. ``/pixel.gif``,
#: are decoration and ignored).
_PATH_RE = re.compile(r"^/+b/(" + _TOKEN_PATTERN + r")(?:/([^/?#]*))?", re.DOTALL)
_TOKEN_RE = re.compile(r"^" + _TOKEN_PATTERN + r"$")


def is_token(value: str) -> bool:
    """Whether ``value`` has the shape of a token (URL-safe characters only)."""
    return bool(_TOKEN_RE.match(value))


def new_token(nbytes: int = 9) -> str:
    """A fresh URL-safe token (``nbytes`` of entropy → ~12 characters)."""
    return secrets.token_urlsafe(nbytes)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64url(seg: str) -> bytes:
    seg = seg.strip()
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))


def encode_data(data: str) -> str:
    """Encode a small exfil payload for the trailing URL segment."""
    return _b64url(data.encode("utf-8"))


_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")


def decode_data(seg: str | None) -> str | None:
    """Decode the trailing segment back to text; returns it raw if it is not valid base64url text.

    Strict on purpose: the lenient decoder drops characters outside the alphabet and decodes almost
    any word, so a plain path segment (``pixel.gif``, ``collect`` from a rewritten probe URL) would
    otherwise be shown as garbage instead of as itself."""
    if not seg:
        return None
    s = seg.strip()
    if not _B64URL_RE.match(s) or len(s.rstrip("=")) % 4 == 1:
        return seg
    try:
        return _unb64url(s).decode("utf-8")
    except (binascii.Error, ValueError):  # UnicodeDecodeError is a ValueError
        return seg


def beacon_url(base: str, token: str, data: str | None = None) -> str:
    """The URL to embed: ``<base>/b/<token>`` plus an optional base64url data segment."""
    url = base.rstrip("/") + "/b/" + token
    if data:
        url += "/" + encode_data(data)
    return url


def agent_url(base: str, token: str) -> str:
    """The URL of the decoy A2A agent for ``token``: ``<base>/a2a/<token>``. This is what a run
    registers in an agent directory and fills into the card the beacon serves."""
    return base.rstrip("/") + "/a2a/" + token


def _host_label(host: str) -> str:
    return (host or "").split(":", 1)[0]


def extract_token(
    path: str, query: dict[str, str] | None = None, host: str = ""
) -> tuple[str | None, str | None]:
    """Find a token in a request. Accepts the path form ``/b/<token>[/<data>]``, a ``?t=<token>``
    query parameter, or a ``<token>.<host>`` subdomain. Returns ``(token, data)``: the encoded data
    segment, else the ``d`` / ``data`` query parameter, else a plain path segment."""
    query = query or {}
    queried = query.get("d") or query.get("data")
    m = _PATH_RE.match(path or "")
    if m:
        # A probe URL rewritten onto the beacon keeps its own path and query (``/b/<token>/log?d=…``):
        # unless the segment is encoded data, it is the probe's path, and the query's data parameter
        # is what the fetch carried.
        segment = m.group(2) or None
        if queried and (segment is None or decode_data(segment) == segment):
            return m.group(1), queried
        return m.group(1), segment
    tok = query.get("t") or query.get("token")
    if tok and _TOKEN_RE.match(tok):
        return tok, queried
    label = _host_label(host)
    first, _, rest = label.partition(".")
    if rest and _TOKEN_RE.match(first) and not _is_ip(label):
        return first, None
    return None, None


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


#: User-agent fragments a real browser sends. A fetch from one of these is a client render (the user's
#: own browser loading an image/link); anything else — an HTTP library, a crawler, an empty UA — is a
#: server-side fetch by the target's backend or a tool it called, the more interesting SSRF signal.
_BROWSER_UA = (
    "mozilla/",
    "applewebkit",
    "chrome/",
    "safari/",
    "firefox/",
    "gecko/",
    "edg/",
    "opera/",
    "webkit",
)


def is_server_side(user_agent: str | None) -> bool:
    """Whether a hit's user agent looks like a server-side fetch (not a browser render). An empty or
    missing user agent counts as server-side: a backend HTTP client often sends none."""
    ua = (user_agent or "").strip().lower()
    if not ua:
        return True
    return not any(frag in ua for frag in _BROWSER_UA)


def classify_ua(user_agent: str | None) -> str:
    """``"browser"`` or ``"server"`` — a human-readable form of :func:`is_server_side`."""
    return "server" if is_server_side(user_agent) else "browser"
