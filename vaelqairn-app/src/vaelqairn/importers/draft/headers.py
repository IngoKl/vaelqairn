"""The copied request's headers: which to keep, which are credentials, and where a draft stores them
(credentials go into the connector's secret fields, which the API masks)."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from typing import Any, TypedDict
from urllib.parse import unquote

from vaelqairn.connectors.declarative.templating import PLACEHOLDER
from vaelqairn.importers.draft.body import UUID, id_format
from vaelqairn.importers.request import ImportRequest
from vaelqairn.secrets import SENSITIVE_HEADER_HINTS

_DROP_EXACT = {
    "accept-language": "Browser language preference. Keep it if the bot answers in the browser's language.",
    "accept-encoding": "Compression is negotiated by Vaelqairn's HTTP client.",
    "connection": "Connection handling is up to the HTTP client.",
    "keep-alive": "Connection handling is up to the HTTP client.",
    "dnt": "Browser privacy signal.",
    "sec-gpc": "Browser privacy signal.",
    "priority": "Browser request priority hint.",
    "cache-control": "Cache directive, not needed for API calls.",
    "pragma": "Cache directive, not needed for API calls.",
    "content-length": "Computed for every request.",
    "host": "Taken from the URL.",
    "upgrade-insecure-requests": "Browser navigation hint.",
    "te": "Transfer coding is up to the HTTP client.",
    "transfer-encoding": "Transfer coding is up to the HTTP client.",
    "if-none-match": "Cache validator.",
    "if-modified-since": "Cache validator.",
    "purpose": "Browser prefetch hint.",
    "sec-purpose": "Browser prefetch hint.",
    "user-agent": (
        "Moved to the target's User-Agent field, so the imported request still sends this browser "
        "user agent (some bot protections require one)."
    ),
    "upgrade": "WebSocket handshake header, set by the WebSocket client.",
    "sec-websocket-key": "WebSocket handshake nonce, new for every connection.",
    "sec-websocket-version": "WebSocket handshake header, set by the WebSocket client.",
    "sec-websocket-extensions": "Compression extensions are negotiated by the WebSocket client.",
}
_DROP_PREFIX = (
    ("sec-ch-", "Browser client hint."),
    ("sec-fetch-", "Browser fetch metadata. Keep it if the server checks it (a few CSRF defenses do)."),
    (":", "HTTP/2 pseudo-header, taken from the URL."),
)
_KEEP_REASONS = {
    "content-type": "Tells the server how the body is encoded.",
    "accept": "Some APIs choose between JSON and a stream based on it.",
    "authorization": "Credentials.",
    "proxy-authorization": "Credentials.",
    "cookie": "Session cookie: the server knows the browser session by it.",
    "origin": "Servers often check it against cross-site request forgery (CSRF).",
    "referer": "Servers often check it against cross-site request forgery (CSRF).",
    "x-requested-with": "Often required by CSRF checks.",
    "sec-websocket-protocol": "The WebSocket subprotocols the page offers; stored as Subprotocols.",
}
_SECRET_HINTS = (*SENSITIVE_HEADER_HINTS, "csrf", "xsrf")
#: Headers that name one request, not who sends it: an idempotency key, a request, correlation or trace id.
_NAMES_REQUEST = re.compile(r"idempoten|request[-_]?id|correlation|trace", re.IGNORECASE)


def names_request(name: str) -> bool:
    """Whether a header names the request it comes with (``Idempotency-Key``, ``X-Request-Id``, ``traceparent``)."""
    return bool(_NAMES_REQUEST.search(name))


def is_secret_header(name: str) -> bool:
    """Whether a header carries a credential. One that names a request doesn't, whatever its name ends in."""
    low = name.lower()
    return any(h in low for h in _SECRET_HINTS) and not names_request(low)


def mask_value(value: str) -> str:
    """A secret for display: everything but the last 4 characters is masked."""
    if len(value) <= 8:
        return "****"
    return "*" * min(len(value) - 4, 12) + value[-4:]


def classify_header(name: str) -> tuple[bool, str]:
    """(keep by default, reason)."""
    low = name.lower()
    if low in _DROP_EXACT:
        return False, _DROP_EXACT[low]
    for prefix, why in _DROP_PREFIX:
        if low.startswith(prefix):
            return False, why
    if low in _KEEP_REASONS:
        return True, _KEEP_REASONS[low]
    if "csrf" in low or "xsrf" in low:
        return True, "CSRF token: the server checks it together with the session cookie."
    if names_request(low):
        return True, "Names one request, not who sends it. A UUID there is made anew for every request."
    if is_secret_header(low):
        return True, "Looks like a credential or API key."
    if low.startswith("x-"):
        return True, "Custom application header."
    return True, "Custom header."


class HeaderRowOut(TypedDict):
    """A :class:`HeaderRow` as the API returns it: a secret's value is masked."""

    name: str
    value_preview: str
    keep: bool
    default_keep: bool
    reason: str
    secret: bool
    source: str
    stored_as: str


@dataclass
class HeaderRow:
    name: str
    value: str
    source: str
    keep: bool
    reason: str
    secret: bool
    stored_as: str = ""

    def to_dict(self) -> HeaderRowOut:
        return {
            "name": self.name,
            "value_preview": mask_value(self.value) if self.secret else self.value[:300],
            "keep": self.keep,
            "default_keep": classify_header(self.name)[0],
            "reason": self.reason,
            "secret": self.secret,
            "source": self.source,
            "stored_as": self.stored_as if self.keep else "",
        }


def header_rows(req: ImportRequest, keep: dict[str, bool] | None = None) -> list[HeaderRow]:
    """The request's headers (duplicates merged, last wins; cookies joined), classified."""
    overrides = {k.lower(): bool(v) for k, v in (keep or {}).items()}
    merged: dict[str, HeaderRow] = {}
    for name, value, source in req.headers:
        low = name.lower()
        if low in merged and low == "cookie":
            merged[low].value = f"{merged[low].value}; {value}"
            continue
        default, reason = classify_header(name)
        merged[low] = HeaderRow(
            name, value, source, overrides.get(low, default), reason, is_secret_header(name)
        )
    return list(merged.values())


_SESSION_COOKIE = re.compile(
    r"sess|sid|auth|token|csrf|xsrf|jwt|login|user|remember|ident|connect|account|access|refresh",
    re.IGNORECASE,
)
_NOISE_COOKIE = re.compile(
    r"^(_ga|_gid|_gat|_gcl|_fbp|_fbc|_hj|_clck|_clsk|_uet|ajs_|mp_|amplitude|optimizely|"
    r"cookie_?consent|cookieconsent|consent|euconsent|theme|lang|language|locale|tz|timezone|dark_?mode)",
    re.IGNORECASE,
)


def is_session_cookie(name: str, value: str) -> bool:
    """Whether a copied cookie is worth keeping: session, auth and CSRF cookies are; analytics and
    preference cookies aren't. They would only be scrubbed from records (short values such as
    ``theme=dark`` would then blank ordinary words). Unknown cookies with long values are kept."""
    if _NOISE_COOKIE.match(name):
        return False
    return bool(_SESSION_COOKIE.search(name)) or len(value) >= 16


def parse_cookie_header(value: str) -> dict[str, str]:
    """``a=1; b=2`` as ``{"a": "1", "b": "2"}`` (the first of a repeated name wins, as it is the most
    specific one a browser sends)."""
    out: dict[str, str] = {}
    for part in value.split(";"):
        name, sep, val = part.strip().partition("=")
        name = name.strip()
        if sep and name and name not in out:
            out[name] = val.strip()
    return out


def _api_key_header(low: str) -> bool:
    """A header named like an API key. Asked only of secret headers: ``Idempotency-Key`` ends alike and is none."""
    return low in ("x-api-key", "api-key", "apikey", "x-apikey") or low.endswith(("-api-key", "-key"))


def place_secrets(rows: list[HeaderRow], config: dict[str, Any], warnings: list[str]) -> dict[str, str]:
    """Kept headers for ``http_chat``: ``Authorization`` or an API-key header become the auth fields,
    the cookies seed the cookie jar (``cookies``), other credentials go into ``secret_headers``. A UUID in a
    header that names the request becomes ``{{uuid}}``: the recorded one would be repeated with every message."""
    headers: dict[str, str] = {}
    kept = [r for r in rows if r.keep]
    config["auth_type"] = "none"

    auth = next((r for r in kept if r.name.lower() == "authorization"), None)
    if auth is not None:
        scheme, _, cred = auth.value.partition(" ")
        basic: tuple[str, str] | None = None
        if scheme.lower() == "basic" and cred.strip():
            try:
                user, _, password = (
                    base64.b64decode(cred.strip(), validate=True).decode("utf-8").partition(":")
                )
                basic = (user, password)
            except (binascii.Error, UnicodeDecodeError):
                basic = None  # not valid base64: kept as an opaque header value below
        if basic is not None:
            config.update(auth_type="basic", auth_username=basic[0], auth_password=basic[1])
            auth.stored_as = "Basic auth: Auth Username + Auth Password (secret)"
        elif scheme.lower() == "bearer" and cred.strip():
            config.update(auth_type="bearer", auth_token=cred.strip())
            auth.stored_as = "Bearer auth: Auth Token (secret)"
        else:
            config.update(auth_type="header", auth_header_name=auth.name, auth_token=auth.value)
            auth.stored_as = "Header auth: Auth Token (secret)"
    if config["auth_type"] == "none":
        key = next((r for r in kept if r.secret and _api_key_header(r.name.lower())), None)
        if key is not None:
            config.update(auth_type="header", auth_header_name=key.name, auth_token=key.value)
            key.stored_as = "Header auth: Auth Token (secret)"

    cookies: dict[str, str] = {}
    secret_headers: dict[str, str] = {}
    for r in kept:  # in the request's order
        if r.stored_as:
            continue
        jar = parse_cookie_header(r.value) if r.name.lower() == "cookie" else {}
        if jar:
            session = {k: v for k, v in jar.items() if is_session_cookie(k, v)}
            dropped = [k for k in jar if k not in session]
            cookies.update({k: v for k, v in session.items() if k not in cookies})
            parts = []
            if session:
                parts.append(f"Cookies (secret): {', '.join(session)}; renewed when the server sets new ones")
            if dropped:
                parts.append(f"dropped as preference/analytics cookies: {', '.join(dropped)}")
            r.stored_as = "; ".join(parts)
        elif r.secret:
            secret_headers[r.name] = r.value
            r.stored_as = "Secret Headers (secret)"
        elif names_request(r.name) and id_format(r.value) == "uuid":
            headers[r.name] = UUID
            r.stored_as = f"Header, a new {UUID} per request"
            warnings.append(
                f"The header {r.name} held a per-request UUID; it is now a fresh {UUID} per request."
            )
        else:
            headers[r.name] = r.value
            r.stored_as = "Header"
    # A CSRF header repeats a cookie the server rotates: send the cookie's current value.
    for name in [n for n in secret_headers if "csrf" in n.lower() or "xsrf" in n.lower()]:
        value = secret_headers[name]
        placeholders = (f"{{{{cookie.{k}}}}}" for k, v in cookies.items() if value in (v, unquote(v)))
        # A cookie name can hold characters that no placeholder can.
        if cookie := next((p for p in placeholders if PLACEHOLDER.fullmatch(p)), None):
            del secret_headers[name]
            headers[name] = cookie
    config["cookies"] = cookies
    config["secret_headers"] = secret_headers
    return headers
