"""A message written in a page that Vaelqairn has open, and the target it makes (Autopilot, Rendered Output).

The text of the message is known, so the request (or WebSocket frame) that carries it is found by the text and not by
its look; :func:`~.draft.build.analyze_requests` turns it into a target, as it does for an imported one. No I/O."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from vaelqairn.browser.driver import Traffic
from vaelqairn.connectors.declarative.socketio import SIO_CONNECT, decode_sio
from vaelqairn.importers.draft.build import analyze_requests
from vaelqairn.importers.draft.headers import header_rows, parse_cookie_header
from vaelqairn.importers.draft.websocket import sio_login
from vaelqairn.importers.ids import ids_in
from vaelqairn.importers.request import ImportRequest, import_request
from vaelqairn.traffic import Answer, SeenRequest, SeenSocket, carries

CONVERSATION_ID = "{{conversation_id}}"
#: Headers a setup or follow-up request does not take over: the connector adds the credentials itself.
OWN_HEADERS = frozenset({"cookie", "authorization"})


@dataclass
class Captured:
    """One message written in a page, and what the page sent for it."""

    request: SeenRequest | None = None
    socket: SeenSocket | None = None
    #: The WebSocket frame that carried the message.
    frame: str = ""
    #: What the page asked for before, with the answers: a conversation is often created first.
    earlier: list[tuple[SeenRequest, Answer]] = field(default_factory=list)

    @property
    def where(self) -> str:
        """The request, for people."""
        if self.request is not None:
            return f"{self.request.method} {urlsplit(self.request.url).path}"
        return f"WebSocket {urlsplit(self.socket.url).path}" if self.socket else ""


def find_message_request(traffic: Traffic, message: str) -> SeenRequest | None:
    """The request that took ``message`` to the assistant: of all that carry it (an analytics call can as well),
    the most chat-like one."""
    found = [
        r for r in traffic.requests if carries(r.body, message) or carries(urlsplit(r.url).query, message)
    ]
    if len(found) <= 1:
        return found[0] if found else None
    selected = analyze_requests([import_request(r, i) for i, r in enumerate(found)], message=message).selected
    return found[selected or 0]


def find_message_frame(traffic: Traffic, message: str) -> tuple[SeenSocket, str] | None:
    for sock in reversed(traffic.sockets):
        for way, text in reversed(sock.frames):
            if way == "sent" and carries(text, message):
                return sock, text
    return None


def frames_after(sock: SeenSocket, frame: str) -> list[str]:
    """What the server sent after ``frame``."""
    at = max((i for i, f in enumerate(sock.frames) if f == ("sent", frame)), default=len(sock.frames))
    return [text for way, text in sock.frames[at + 1 :] if way == "received"]


@dataclass
class Draft:
    """A target to try."""

    connector_type: str
    config: dict[str, Any]
    defaults: dict[str, Any] = field(default_factory=dict)


def drafts_of(captured: Captured, message: str) -> list[Draft]:
    """The targets to try for what was captured, the simplest first."""
    if captured.socket is not None:
        sock = captured.socket
        request = ImportRequest(0, sock.url, "GET", [(k, v, "-H") for k, v in sock.headers])
        plain = analyze_requests([request], 0, ws_frame=captured.frame, message=message).draft
        if plain is None:
            return []
        first = Draft(plain["connector_type"], plain["config"], plain["defaults"])
        opening = opening_frames(sock, captured.frame)
        login = sio_connect(sock, captured.frame, str(first.config.get("sio_namespace") or "/"))
        logged_in = copy.deepcopy(first.config)
        if login is not None:
            sio_login(login, logged_in, [])
        return [
            first,
            *([replace(first, config={**first.config, "init_frames": opening})] if opening else []),
            *([replace(first, config=logged_in)] if login is not None else []),
        ]
    if captured.request is None:
        return []
    request = import_request(captured.request)
    plain = analyze_requests([request], 0, message=message).draft
    if plain is None:
        return []
    first = Draft(plain["connector_type"], plain["config"], plain["defaults"])
    out = [first]
    if first.config.get("conversation_mode") == "client_id":
        # The message joined a conversation that was open already. Its id may be the page's own choice, but the
        # application may as well accept only ids it gave out itself.
        out.append(replace(first, config={**first.config, "conversation_mode": "server_id"}))
    if started := with_session_start(first, captured):
        # An id in the address exists before the first message; one in the body may be left out at first.
        out = [started] if _in_path(captured) else [*out, started]
    all_cookies = parse_cookie_header(request.header("cookie") or "")
    if all_cookies and all_cookies != first.config.get("cookies", all_cookies):
        # Cookies that look like a preference were left out; an application may insist on one.
        out += [replace(d, config={**d.config, "cookies": all_cookies}) for d in out]
    return out


def opening_frames(sock: SeenSocket, frame: str) -> list[Any]:
    """What the page sent before the message, e.g. to say who it is (not for Socket.IO, which has its own)."""
    if "/socket.io" in sock.url or "EIO=" in sock.url:
        return []
    out = []
    for way, text in sock.frames:
        if (way, text) == ("sent", frame):
            break
        if way == "sent":
            try:
                out.append(json.loads(text))
            except ValueError:
                out.append(text)
    return out[:10]


def sio_connect(sock: SeenSocket, frame: str, namespace: str) -> Any:
    """What the page sent with the packet that connected it to a Socket.IO namespace, before the message
    (``40{"token": …}``): Socket.IO's own way to say who it is. ``None`` when it sent nothing with it."""
    found: Any = None
    for way, text in sock.frames:
        if (way, text) == ("sent", frame):
            break
        if way == "sent" and text[:2] == f"4{SIO_CONNECT}":
            packet = decode_sio(text[1:])
            if packet is not None and packet["namespace"] == namespace:
                found = packet["data"]
    return found


def _in_path(captured: Captured) -> bool:
    if captured.request is None:
        return False
    segments = urlsplit(captured.request.url).path.split("/")
    return any(value in segments for _, answer in captured.earlier for value, _ in ids_in(answer))


def _replace_value(node: Any, value: str) -> Any:
    if isinstance(node, dict):
        return {k: _replace_value(v, value) for k, v in node.items()}
    if isinstance(node, list):
        return [_replace_value(v, value) for v in node]
    return CONVERSATION_ID if not isinstance(node, bool) and str(node) == value else node


def with_session_start(draft: Draft, captured: Captured, ids: frozenset[str] | None = None) -> Draft | None:
    """The draft with the request that created the conversation, when an earlier answer gave an id that the
    message's address or body holds (``ids``: only one of these)."""
    if captured.request is None or draft.connector_type != "http_chat":
        return None
    url = urlsplit(captured.request.url)
    segments, body = url.path.split("/"), captured.request.body or ""
    for seen, answer in reversed(captured.earlier):
        for value, path in ids_in(answer):
            in_url, in_body = value in segments, f'"{value}"' in body
            if not (in_url or in_body) or (ids is not None and value not in ids):
                continue
            config = copy.deepcopy(draft.config)
            if in_url:
                new_path = "/".join(CONVERSATION_ID if s == value else s for s in segments)
                config["url"] = urlunsplit((url.scheme, url.netloc, new_path, url.query, ""))
            if in_body:
                config["body_template"] = _replace_value(config.get("body_template"), value)
            request = import_request(seen)
            parsed: Any = None
            if request.body:
                try:
                    parsed = json.loads(request.body)
                except ValueError:
                    continue
            kept = {r.name: r.value for r in header_rows(request) if r.keep}
            config.update(
                conversation_mode="session_init",
                conversation_id_path="",
                session_init={
                    "name": "Start Conversation",
                    "method": seen.method,
                    "url": seen.url,
                    "headers": {k: v for k, v in kept.items() if k.lower() not in OWN_HEADERS},
                    "body": parsed,
                    "extract": {"conversation_id": path},
                },
            )
            return replace(draft, config=config)
    return None
