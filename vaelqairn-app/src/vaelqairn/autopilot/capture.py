"""From what a page sent when someone wrote to its assistant to a target.

The same logic as for a pasted cURL command (:func:`~vaelqairn.connectors.curl_import.analyze_requests`) builds the
draft; here the text of the message is known, so the request that carries it is found by the text and not by its
look. Comparing the requests of several accounts then shows what belongs to an account. No I/O."""

from __future__ import annotations

import copy
import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from email import message_from_string
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from vaelqairn.browser.driver import Answer, SeenRequest, SeenSocket, Traffic, carries
from vaelqairn.connectors.curl_import import (
    CurlRequest,
    analyze_requests,
    header_rows,
    parse_cookie_header,
)
from vaelqairn.connectors.json_paths import jmespath_of, walk

CONVERSATION_ID = "{{conversation_id}}"
#: What says how an account is recognised, besides the connector's credential fields.
AUTH_KEYS = frozenset({"auth_type", "auth_header_name"})
#: Properties of the browser, not of the application or an account.
_BROWSER_KEYS = frozenset({"user_agent", "browser_user_agent"})
#: Headers a setup request does not take over: the connector adds the credentials itself.
_OWN_HEADERS = frozenset({"cookie", "authorization"})
_MIN_ID_LEN = 4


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


@dataclass
class Draft:
    """A target to try."""

    connector_type: str
    config: dict[str, Any]
    defaults: dict[str, Any] = field(default_factory=dict)


# --- finding the message ------------------------------------------------------------------------------------
def _curl_request(seen: SeenRequest, index: int = 0) -> CurlRequest:
    """A captured request in the form the cURL import works with."""
    headers = [(k, v, "-H") for k, v in seen.headers if not k.startswith(":")]
    out = CurlRequest(index, seen.url, seen.method, headers, seen.body)
    content_type = out.header("content-type") or ""
    if "multipart/form-data" in content_type.lower() and seen.body:
        parts = message_from_string(f"Content-Type: {content_type}\n\n{seen.body}")
        out.multipart = True
        for part in parts.get_payload() if parts.is_multipart() else []:
            if not isinstance(part, str):
                name = str(part.get_param("name", header="content-disposition") or "")
                if part.get_filename():
                    out.form_files.append((name, str(part.get_filename())))
                else:
                    out.form_fields.append((name, str(part.get_payload())))
    return out


def find_message_request(traffic: Traffic, message: str) -> SeenRequest | None:
    """The request that took ``message`` to the assistant: of all that carry it (an analytics call can as well),
    the most chat-like one."""
    found = [
        r for r in traffic.requests if carries(r.body, message) or carries(urlsplit(r.url).query, message)
    ]
    if len(found) <= 1:
        return found[0] if found else None
    selected = analyze_requests([_curl_request(r, i) for i, r in enumerate(found)], message=message).selected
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


# --- drafts --------------------------------------------------------------------------------------------------
def drafts(captured: Captured, message: str) -> list[Draft]:
    """The targets to try for what was captured, the simplest first."""
    if captured.socket is not None:
        sock = captured.socket
        request = CurlRequest(0, sock.url, "GET", [(k, v, "-H") for k, v in sock.headers])
        plain = analyze_requests([request], 0, ws_frame=captured.frame, message=message).draft
        if plain is None:
            return []
        first = Draft(plain["connector_type"], plain["config"], plain["defaults"])
        opening = _opening_frames(sock, captured.frame)
        return [
            first,
            *([replace(first, config={**first.config, "init_frames": opening})] if opening else []),
        ]
    if captured.request is None:
        return []
    request = _curl_request(captured.request)
    plain = analyze_requests([request], 0, message=message).draft
    if plain is None:
        return []
    first = Draft(plain["connector_type"], plain["config"], plain["defaults"])
    out = [first]
    if first.config.get("conversation_mode") == "client_id":
        # The message joined a conversation that was open already. Its id may be the page's own choice, but the
        # application may as well accept only ids it gave out itself.
        out.append(replace(first, config={**first.config, "conversation_mode": "server_id"}))
    if started := _with_session_start(first, captured):
        # An id in the address exists before the first message; one in the body may be left out at first.
        out = [started] if _in_path(captured) else [*out, started]
    all_cookies = parse_cookie_header(request.header("cookie") or "")
    if all_cookies and all_cookies != first.config.get("cookies", all_cookies):
        # Cookies that look like a preference were left out; an application may insist on one.
        out += [replace(d, config={**d.config, "cookies": all_cookies}) for d in out]
    return out


def _opening_frames(sock: SeenSocket, frame: str) -> list[Any]:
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


def _ids_in(answer: Answer) -> list[tuple[str, str]]:
    """``(value, JMESPath)`` of what in a JSON answer could be an id."""
    try:
        data = json.loads(answer.body)
    except ValueError:
        return []
    return [
        (str(value), jmespath_of(path))
        for path, _, value in walk(data, max_depth=6, max_items=20)
        if isinstance(value, (str, int)) and not isinstance(value, bool) and len(str(value)) >= _MIN_ID_LEN
    ]


def _in_path(captured: Captured) -> bool:
    if captured.request is None:
        return False
    segments = urlsplit(captured.request.url).path.split("/")
    return any(value in segments for _, answer in captured.earlier for value, _ in _ids_in(answer))


def _replace_value(node: Any, value: str) -> Any:
    if isinstance(node, dict):
        return {k: _replace_value(v, value) for k, v in node.items()}
    if isinstance(node, list):
        return [_replace_value(v, value) for v in node]
    return CONVERSATION_ID if not isinstance(node, bool) and str(node) == value else node


def _with_session_start(draft: Draft, captured: Captured) -> Draft | None:
    """The draft with the request that created the conversation, when an earlier answer gave an id that the
    message's address or body holds."""
    if captured.request is None or draft.connector_type != "http_chat":
        return None
    url = urlsplit(captured.request.url)
    segments, body = url.path.split("/"), captured.request.body or ""
    for seen, answer in reversed(captured.earlier):
        for value, path in _ids_in(answer):
            in_url, in_body = value in segments, f'"{value}"' in body
            if not (in_url or in_body):
                continue
            config = copy.deepcopy(draft.config)
            if in_url:
                new_path = "/".join(CONVERSATION_ID if s == value else s for s in segments)
                config["url"] = urlunsplit((url.scheme, url.netloc, new_path, url.query, ""))
            if in_body:
                config["body_template"] = _replace_value(config.get("body_template"), value)
            request = _curl_request(seen)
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
                    "headers": {k: v for k, v in kept.items() if k.lower() not in _OWN_HEADERS},
                    "body": parsed,
                    "extract": {"conversation_id": path},
                },
            )
            return replace(draft, config=config)
    return None


# --- comparing accounts ---------------------------------------------------------------------------------------
def align(takes: Sequence[dict[str, Any]]) -> None:
    """Make the headers that tell accounts apart credentials, in the configs of the same assistant as different
    accounts. A header whose value differs, or that only some of them send, is one, whatever its name. The first
    becomes the auth header when there is none yet, so that the requests before a conversation carry it, too."""
    named = [c["headers"] for c in takes if isinstance(c.get("headers"), dict)]
    if len(named) < 2 or len(named) != len(takes):
        return
    names = {n for h in named for n in h}
    apart = {
        n
        for n in names
        if len({h.get(n) for h in named}) > 1 and not any("{{" in h.get(n, "") for h in named)
    }
    free = all(c.get("auth_type", "none") == "none" for c in takes)
    main = min(apart, default="") if free else ""
    for config in takes:
        moved = {n: config["headers"][n] for n in sorted(apart) if n in config["headers"]}
        if not moved:
            continue
        config["headers"] = {k: v for k, v in config["headers"].items() if k not in moved}
        if main in moved:
            config.update(auth_type="header", auth_header_name=main, auth_token=moved.pop(main))
            if start := config.get("session_init"):
                kept = {k: v for k, v in start["headers"].items() if k != main}
                config["session_init"] = {**start, "headers": kept}
        config["secret_headers"] = {**(config.get("secret_headers") or {}), **moved}


@dataclass(frozen=True)
class Difference:
    #: Credential fields with another value.
    credentials: frozenset[str]
    #: How the account is recognised differs (a guest has no token at all).
    auth: frozenset[str]
    #: Anything else: another endpoint, a user id in the body.
    other: frozenset[str]


def difference(a: dict[str, Any], b: dict[str, Any], credential_fields: Iterable[str]) -> Difference:
    fields = frozenset(credential_fields)
    apart = {k for k in {*a, *b} - _BROWSER_KEYS if a.get(k) != b.get(k)}
    return Difference(
        frozenset(apart & fields), frozenset(apart & AUTH_KEYS), frozenset(apart - fields - AUTH_KEYS)
    )


def with_account(
    config: dict[str, Any], other: dict[str, Any], credential_fields: Iterable[str]
) -> dict[str, Any]:
    """``config`` as the account of ``other`` (a config of the same assistant)."""
    keys = {*credential_fields, *AUTH_KEYS} & other.keys()
    return {**config, **{k: copy.deepcopy(other[k]) for k in keys}}


def second_account(
    config: dict[str, Any], other: dict[str, Any], credential_fields: Iterable[str]
) -> dict[str, Any] | None:
    """The overrides that make ``config`` the account of ``other``, or ``None`` when it takes more than
    credentials: an override cannot take a credential away, or change how it is sent."""
    fields = list(credential_fields)
    if difference(config, other, fields).auth:
        return None
    if any(config.get(k) and not other.get(k) for k in fields):
        return None
    return {k: copy.deepcopy(other[k]) for k in fields if other.get(k)} or None


def renewed(
    config: dict[str, Any], fresh: dict[str, Any], credential_fields: Iterable[str]
) -> dict[str, Any]:
    """The credential fields of a stored ``config`` with what a ``fresh`` capture holds. Fields the stored one
    does not use stay as they are."""
    out: dict[str, Any] = {}
    values = {**(fresh.get("headers") or {}), **(fresh.get("secret_headers") or {})}
    lower = {k.lower(): v for k, v in values.items()}
    for key in credential_fields:
        if key == "secret_headers":
            stored = config.get(key) or {}
            out[key] = {k: lower.get(k.lower(), v) for k, v in stored.items()}
        elif key == "cookies":
            out[key] = fresh.get(key) or config.get(key) or {}
        elif key == "auth_token" and config.get("auth_type") == "header":
            name = str(config.get("auth_header_name") or "").lower()
            out[key] = lower.get(name) or fresh.get(key) or config.get(key)
        elif config.get(key) and fresh.get(key):
            out[key] = fresh[key]
    return {k: v for k, v in out.items() if v}
