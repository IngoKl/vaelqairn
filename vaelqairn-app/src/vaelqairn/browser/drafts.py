"""From what a page sent when someone wrote to its assistant (:mod:`vaelqairn.browser.messages`) to a target.

The same logic as for a pasted cURL command (:func:`~vaelqairn.connectors.curl_import.analyze_requests`) builds the
draft. Used by Autopilot for the chats it finds, and by the HAR import. No I/O."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from vaelqairn.browser.driver import Answer, SeenSocket
from vaelqairn.browser.messages import Captured, curl_request
from vaelqairn.connectors.curl_import import (
    CurlRequest,
    analyze_requests,
    header_rows,
    id_format,
    parse_cookie_header,
)
from vaelqairn.connectors.json_paths import jmespath_of, walk
from vaelqairn.connectors.json_values import loads

CONVERSATION_ID = "{{conversation_id}}"
#: Headers a setup or follow-up request does not take over: the connector adds the credentials itself.
OWN_HEADERS = frozenset({"cookie", "authorization"})
_MIN_ID_LEN = 4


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
        request = CurlRequest(0, sock.url, "GET", [(k, v, "-H") for k, v in sock.headers])
        plain = analyze_requests([request], 0, ws_frame=captured.frame, message=message).draft
        if plain is None:
            return []
        first = Draft(plain["connector_type"], plain["config"], plain["defaults"])
        opening = opening_frames(sock, captured.frame)
        return [
            first,
            *([replace(first, config={**first.config, "init_frames": opening})] if opening else []),
        ]
    if captured.request is None:
        return []
    request = curl_request(captured.request)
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


def looks_like_id(text: str) -> bool:
    return id_format(text) is not None or (
        len(text) >= 6 and any(c.isdigit() for c in text) and " " not in text
    )


def ids_in(answer: Answer) -> list[tuple[str, str]]:
    """``(value, JMESPath)`` of what in a JSON answer could be an id, the paths that hold for every answer first: the
    first entry of a list may be another conversation next time. Left out: paths through a key that is an id
    itself (``messages."6f1c…".id``)."""
    try:
        data = loads(answer.body)
    except ValueError:
        return []
    found = [
        (path, str(value))
        for path, _, value in walk(data, max_depth=6, max_items=20)
        if isinstance(value, (str, int))
        and not isinstance(value, bool)
        and len(str(value)) >= _MIN_ID_LEN
        and not any(isinstance(key, str) and len(key) >= 16 and looks_like_id(key) for key in path)
    ]
    found.sort(key=lambda f: sum(isinstance(key, int) for key in f[0]))
    return [(value, jmespath_of(path)) for path, value in found]


def paths_by_value(answer: Answer) -> dict[str, str]:
    """:func:`ids_in` with one path, the best, for each value."""
    out: dict[str, str] = {}
    for value, path in ids_in(answer):
        out.setdefault(value, path)
    return out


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
            request = curl_request(seen)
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
