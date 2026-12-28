"""Assessing the requests of a paste: which one is the chat request (and why the others aren't)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from vaelqairn.connectors.json_paths import jmespath_of, norm_key
from vaelqairn.importers.draft.body import BodyInfo, body_info, take_message
from vaelqairn.importers.draft.headers import mask_value
from vaelqairn.importers.request import ImportRequest

_STATIC_EXT = {
    "font": (".woff", ".woff2", ".ttf", ".otf", ".eot"),
    "stylesheet": (".css",),
    "script": (".js", ".mjs", ".cjs", ".map", ".wasm"),
    "image": (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif", ".bmp"),
    "media": (".mp3", ".mp4", ".webm", ".wav", ".ogg", ".m4a"),
}
_FONT_HOSTS = ("fonts.googleapis.com", "fonts.gstatic.com", "use.typekit.net", "fonts.bunny.net")
_TELEMETRY_HOSTS = (
    "google-analytics.com",
    "analytics.google.com",
    "googletagmanager.com",
    "doubleclick.net",
    "sentry.io",
    "segment.io",
    "segment.com",
    "mixpanel.com",
    "amplitude.com",
    "hotjar.com",
    "clarity.ms",
    "plausible.io",
    "posthog.com",
    "datadoghq.com",
    "datadoghq.eu",
    "newrelic.com",
    "nr-data.net",
    "intercom.io",
    "cloudflareinsights.com",
)
_CHATTY_PATH = re.compile(
    r"chat|messag|conversation|completion|ask|prompt|generat|quer|assist|bot|agent|llm|reply", re.IGNORECASE
)
_TELEMETRY_PATH = re.compile(
    r"/(collect|track|telemetry|analytics|beacon|rum|metrics|events?|log)(/|$)", re.IGNORECASE
)


def _host_matches(host: str, domains: tuple[str, ...]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def _static_kind(url: str, req: ImportRequest) -> str | None:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if _host_matches(host, _FONT_HOSTS):
        return "font"
    path = parts.path.lower()
    for kind, exts in _STATIC_EXT.items():
        if path.endswith(exts):
            return kind
    accept = (req.header("Accept") or "").lower()
    if req.body is None and accept.startswith(("text/css", "image/", "font/", "audio/", "video/")):
        return accept.split("/", 1)[0].replace("text", "stylesheet")
    return None


@dataclass
class RequestSummary:
    index: int
    method: str
    url: str
    host: str
    path: str
    body_kind: str
    body_preview: str
    message_field: str | None
    message_value: str | None
    conversation_field: str | None
    chat_like: bool
    skip_reason: str | None
    score: int

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__.copy()


_SECRET_BODY_KEY = re.compile(
    r"(passw|pwd|token|secret|api_?key|credential|cookie|authorization)", re.IGNORECASE
)


def _redacted_preview(info: BodyInfo, body: str | None, limit: int = 400) -> str:
    if body is None and not (info.kind == "multipart" and info.parsed is not None):
        return ""
    if info.kind in ("json", "form", "multipart") and info.parsed is not None:

        def scrub(v: Any) -> Any:
            if isinstance(v, dict):
                return {
                    k: (mask_value(x) if isinstance(x, str) and _SECRET_BODY_KEY.search(str(k)) else scrub(x))
                    for k, x in v.items()
                }
            if isinstance(v, list):
                return [scrub(x) for x in v]
            return v

        text = json.dumps(scrub(info.parsed), ensure_ascii=False)
    else:
        text = body or ""
    return text[:limit] + ("…" if len(text) > limit else "")


def assess(req: ImportRequest, message: str | None = None) -> tuple[RequestSummary, BodyInfo]:
    """Whether a request looks like a chat request, and why not. ``message``: the text it is known to carry."""
    invalid: str | None = None
    try:
        parts = urlsplit(req.url) if req.url else None
        _ = parts.port if parts else None  # a port that is no number is refused only when it is read
    except ValueError as e:  # e.g. "http://[::1" (an unclosed IPv6 bracket), "http://localhost:PORT"
        parts, invalid = None, str(e)
    scheme = (parts.scheme.lower() if parts else "") or (
        req.url.split(":", 1)[0].lower() if ":" in req.url else ""
    )
    host = (parts.netloc if parts else "") or ""
    ws = ws_kind(req) if not invalid else None
    info = body_info(req) if scheme in ("http", "https") and not invalid and not ws else BodyInfo("none")
    if ws:
        info.kind = "websocket"
    elif message:
        take_message(info, req, message)
    reason: str | None = None
    if not req.url:
        reason = "no URL"
    elif invalid:
        reason = f"invalid URL ({invalid})"
    elif ws:
        if is_sio_polling(req) and not sio_polling_events(req.body):
            reason = "Socket.IO polling request without a message (copy the WebSocket request instead)"
    elif scheme not in ("http", "https"):
        reason = f"unsupported URL scheme '{scheme}:'"
    elif kind := _static_kind(req.url, req):
        reason = f"static asset ({kind})"
    elif _host_matches((parts.hostname or "").lower() if parts else "", _TELEMETRY_HOSTS):
        reason = "analytics or telemetry request"
    elif req.method in ("HEAD", "OPTIONS", "DELETE"):
        reason = f"{req.method} request"
    elif info.kind == "multipart" and info.parsed is None:
        reason = "multipart upload without text fields (a file upload, not a chat message)"
    elif info.kind == "none" and not info.query_message:
        reason = "no body"
    elif info.kind == "text":
        reason = "the body is neither JSON nor form data"
    elif info.message_path is None and info.history_path is None and not info.query_message:
        reason = "no message-like field in the body"
    score = 0
    if reason is None and ws:
        # Below a JSON chat request in the same paste, above static and telemetry requests.
        score = 8 + (4 if ws == "socketio" or (parts and _CHATTY_PATH.search(parts.path)) else 0)
    elif reason is None:
        score = 10
        score += 5 if info.kind == "json" else 0
        score += 3 if req.method == "POST" else 0
        score += 4 if parts and _CHATTY_PATH.search(parts.path) else 0
        score += 3 if info.conversation_path or info.query_conversation else 0
        score += (
            2 if info.message_path and norm_key(str(info.message_path[-1])) in ("message", "prompt") else 0
        )
        score -= 8 if parts and _TELEMETRY_PATH.search(parts.path) else 0
        score -= 6 if parts and re.search(r"login|signin|auth|token|logout", parts.path, re.IGNORECASE) else 0
    if info.message_path is not None:
        field_name = jmespath_of(info.message_path)
    elif info.history_path is not None:
        field_name = jmespath_of(info.history_path) + "[]"
    elif info.query_message:
        field_name = f"?{info.query_message}"
    elif ws:
        field_name = "message frame" if ws == "websocket" else "Socket.IO event"
    else:
        field_name = None
    conv = (
        jmespath_of(info.conversation_path)
        if info.conversation_path
        else (f"?{info.query_conversation}" if info.query_conversation else None)
    )
    summary = RequestSummary(
        index=req.index,
        method=req.method,
        url=req.url,
        host=host,
        path=parts.path if parts else "",
        body_kind=info.kind,
        body_preview=_redacted_preview(info, req.body),
        message_field=field_name,
        message_value=info.message_value,
        conversation_field=conv,
        chat_like=reason is None,
        skip_reason=reason,
        score=score,
    )
    return summary, info


def ws_kind(req: ImportRequest) -> str | None:
    """``websocket`` or ``socketio`` for a WebSocket handshake (a ws:// or wss:// URL, or an
    ``Upgrade: websocket`` header) or a Socket.IO request (``/socket.io/`` or ``EIO=`` in the URL,
    also HTTP long-polling); otherwise ``None``."""
    try:
        parts = urlsplit(req.url)
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    upgrade = (req.header("Upgrade") or "").strip().lower() == "websocket"
    sio = "/socket.io" in parts.path or any(k == "EIO" for k, _ in parse_qsl(parts.query))
    if scheme in ("ws", "wss") or (scheme in ("http", "https") and upgrade):
        return "socketio" if sio else "websocket"
    return "socketio" if scheme in ("http", "https") and sio else None


def is_sio_polling(req: ImportRequest) -> bool:
    return (
        urlsplit(req.url).scheme.lower() in ("http", "https")
        and (req.header("Upgrade") or "").lower() != "websocket"
    )


def sio_polling_events(body: str | None) -> list[str]:
    """The Socket.IO event packets in an Engine.IO v4 polling body (packets separated by ``\\x1e``),
    e.g. ``42["chat",{"text":"hi"}]``."""
    return [p for p in (body or "").split("\x1e") if re.match(r"^42(/[^,]*,)?\d*\[", p)]
