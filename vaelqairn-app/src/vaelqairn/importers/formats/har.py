"""A HAR file (HTTP Archive: what a browser's developer tools export of the Network tab) as recorded traffic.

HAR is JSON: ``log.entries`` holds every request with its answer, in order. Browsers add fields of their own that
start with an underscore; Chrome's ``_webSocketMessages`` holds a WebSocket's frames. No I/O."""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterator
from typing import Any, override
from urllib.parse import urldefrag, urlencode, urljoin

from vaelqairn.connectors.json_values import loads
from vaelqairn.importers.base import Entry, Importer, Recording, Source
from vaelqairn.importers.request import TargetImportError
from vaelqairn.traffic import Answer, SeenRequest, SeenSocket

#: Chrome's resource types that never carry a chat message.
_STATIC = frozenset({"image", "font", "stylesheet", "script", "media", "manifest", "texttrack", "preflight"})
_TEXT_FRAME = 1
_REDIRECTS = frozenset({301, 302, 303, 307, 308})
#: The boundary of a multipart form, in its ``Content-Type``.
_BOUNDARY = re.compile(r'boundary="?([^";,\s]+)', re.IGNORECASE)
_CHARSET = re.compile(r'charset="?([^";,\s]+)', re.IGNORECASE)
_ESCAPED = re.compile(r'[\r\n"\\]')


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _pairs(value: Any) -> Iterator[tuple[str, str]]:
    """The ``{"name", "value"}`` items of a HAR list."""
    for item in value if isinstance(value, list) else []:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            yield item["name"], str(item.get("value") or "")


def _body(request: dict[str, Any], content_type: str) -> str | None:
    post = _dict(request.get("postData"))
    if text := _text(post.get("text")):
        return text
    # A form may be there as its fields only.
    if "multipart" in f"{content_type} {_text(post.get('mimeType'))}".lower():
        return _form_parts(post.get("params"), content_type)
    fields = list(_pairs(post.get("params")))
    return urlencode(fields) if fields else None


def _form_parts(params: Any, content_type: str) -> str | None:
    """A multipart form that the file holds as its fields only, put together again with the boundary of its
    ``Content-Type``, so that the fields are read like those of a recorded body. What a file held is not in the
    recording: its part is empty."""
    boundary = _BOUNDARY.search(content_type)
    parts: list[str] = []
    for item in params if boundary and isinstance(params, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            continue
        head = f'Content-Disposition: form-data; name="{_quoted(item["name"])}"'
        if file := _text(item.get("fileName")):
            parts.append(f'{head}; filename="{_quoted(file)}"\r\n\r\n')
        else:
            parts.append(f"{head}\r\n\r\n{item.get('value') or ''}")
    if not boundary or not parts:
        return None
    mark = f"--{boundary[1]}"
    return "".join(f"{mark}\r\n{part}\r\n" for part in parts) + f"{mark}--\r\n"


def _quoted(text: str) -> str:
    """``text`` inside the quotes of a header parameter."""
    return _ESCAPED.sub(lambda m: " " if m[0] in "\r\n" else "\\" + m[0], text)


def _answer(response: dict[str, Any]) -> Answer | None:
    content, status = _dict(response.get("content")), response.get("status")
    text = _text(content.get("text"))
    if not text or not isinstance(status, int) or not 100 <= status <= 599:
        return None
    mime = _text(content.get("mimeType"))
    if content.get("encoding") == "base64":
        try:
            raw = base64.b64decode(text)
        except (binascii.Error, ValueError):
            return None
        charset = _CHARSET.search(mime)
        for encoding in ("utf-8", *([charset[1]] if charset else [])):
            try:
                return Answer(status, mime, raw.decode(encoding))
            except (LookupError, ValueError):
                continue
        return None  # an image, a compressed body
    return Answer(status, mime, text)


def _entry(index: int, raw: dict[str, Any]) -> Entry | None:
    request = _dict(raw.get("request"))
    url = _text(request.get("url"))
    if not url.lower().startswith(("http://", "https://", "ws://", "wss://")):
        return None  # data:, blob:, an extension's own pages
    kind = _text(raw.get("_resourceType")).lower()
    if kind in _STATIC:
        return None
    # HTTP/2 writes ":authority" and the like, which no client sends as a header.
    headers = [(n, v) for n, v in _pairs(request.get("headers")) if not n.startswith(":")]
    cookies = [f"{n}={v}" for n, v in _pairs(request.get("cookies"))]
    if cookies and not any(n.lower() == "cookie" for n, _ in headers):
        headers.append(("Cookie", "; ".join(cookies)))
    messages = raw.get("_webSocketMessages")
    if url.lower().startswith("ws") or kind == "websocket" or isinstance(messages, list):
        sock = SeenSocket(index, url, headers)
        for m in messages if isinstance(messages, list) else []:
            if isinstance(m, dict) and m.get("opcode", _TEXT_FRAME) == _TEXT_FRAME and _text(m.get("data")):
                sock.frames.append(("sent" if m.get("type") == "send" else "received", m["data"]))
        return Entry(socket=sock)
    response = _dict(raw.get("response"))
    status = response.get("status")
    content_type = next((v for n, v in reversed(headers) if n.lower() == "content-type"), "")
    seen = SeenRequest(
        index,
        (_text(request.get("method")) or "GET").upper(),
        url,
        kind,
        headers,
        _body(request, content_type),
        status=status if isinstance(status, int) and status > 0 else None,
        content_type=_text(_dict(response.get("content")).get("mimeType")),
        done=True,
    )
    return Entry(seen, answer=_answer(response), headers=dict(_pairs(response.get("headers"))))


def _follow_redirects(entries: list[Entry]) -> None:
    """Give a redirected request the answer that a client following the redirect gets. The file lists the request
    the redirect led to as a later entry."""
    later: dict[str, Entry] = {}
    for entry in reversed(entries):  # the last first, so a chain of redirects ends at its answer
        if (seen := entry.request) is None:
            continue
        place = next((v for n, v in entry.headers.items() if n.lower() == "location"), "")
        if seen.status in _REDIRECTS and place:
            try:
                led_to = later.get(urldefrag(urljoin(seen.url, place)).url)
            except ValueError:  # a malformed address
                led_to = None
            if led_to is not None and led_to.request is not None:
                entry.answer, entry.headers = led_to.answer, led_to.headers
                seen.content_type = led_to.request.content_type
        later[urldefrag(seen.url).url] = entry


def read_har(data: Any) -> Recording:
    """The requests of a parsed HAR file, in the order they were sent."""
    entries = _dict(_dict(data).get("log")).get("entries")
    if not isinstance(entries, list):
        raise TargetImportError(
            "This is no HAR file: it has no list of requests (log.entries). In DevTools, open the Network tab "
            "and use Export HAR."
        )
    out = Recording([])
    for raw in entries:
        if entry := _entry(len(out.entries), _dict(raw)):
            out.entries.append(entry)
        else:
            out.omitted += 1
    if not out.entries:
        raise TargetImportError(
            "The HAR file holds no requests to import. Open DevTools first, then send a chat message and export."
        )
    _follow_redirects(out.entries)
    return out


class HarImporter(Importer):
    id = "har"
    label = "HAR File"
    steps = (
        "Open the chat in Chrome or Edge, then its developer tools (F12) and their **Network** tab.",
        "Start a **new conversation** and send **two messages**. With both, the import sees how a conversation goes on.",
        "Click the download arrow, **Export HAR**. For a chat with a login: **with sensitive data**, allowed under DevTools → Settings → Preferences → Network.",
        "Drop the file here.",
    )
    note = (
        "With sensitive data, the file holds your login. Vaelqairn keeps only what the target needs; delete the file "
        "afterwards."
    )
    accept = (".har",)
    source = Source(
        "a HAR file",
        "the file",
        "record a fresh HAR file",
        recording=True,
        no_logins=(
            "No request in the file holds a cookie or an Authorization header: Chrome and Edge leave them out of a HAR "
            "file by default. If the chat needs a login, tick DevTools → Settings → Preferences → Network → Allow to "
            "generate HAR with sensitive data, then hold the Export HAR button down and choose the export with sensitive "
            "data. Or add the login in the target editor."
        ),
    )

    @override
    def recognizes(self, content: str) -> bool:
        head = content[:5000].lstrip("\ufeff \t\r\n")
        return head.startswith("{") and '"log"' in head

    @override
    def read(self, content: str) -> Recording:
        try:
            data = loads(content.removeprefix("\ufeff"))
        except ValueError:
            raise TargetImportError(
                "The file isn't complete JSON. Export the HAR file again; a copied text may be cut off."
            ) from None
        return read_har(data)
