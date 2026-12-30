"""Draft targets for a WebSocket or Socket.IO request (``ws_chat``)."""

from __future__ import annotations

import copy
import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from vaelqairn.connectors.declarative.socketio import decode_sio, socketio_url
from vaelqairn.connectors.declarative.ws_config import WsChatConfig
from vaelqairn.connectors.json_paths import jmespath_of, set_path, walk
from vaelqairn.importers.draft.assess import is_sio_polling, sio_polling_events
from vaelqairn.importers.draft.body import (
    CONVERSATION_ID,
    MESSAGE,
    find_conversation,
    find_message,
    fresh_ids,
    id_format,
    message_field,
)
from vaelqairn.importers.draft.configs import DEFAULT_TIMEOUT_S, carry_user_agent
from vaelqairn.importers.draft.headers import HeaderRow, place_secrets
from vaelqairn.importers.request import ImportRequest
from vaelqairn.secrets import url_credential_param

#: A string that may be an access token (20+ characters of a token alphabet).
_TOKENISH = re.compile(r"^[A-Za-z0-9_\-.~+/=]{20,}$")
#: Registered or common subprotocol names, never tokens (graphql-transport-ws, actioncable-v1-json …).
_KNOWN_SUBPROTOCOL = re.compile(
    r"^(graphql|actioncable|wamp|stomp|v\d+\.stomp|mqtt|soap|xmpp|msgpack|ocpp|sip)(\W|_|$)", re.IGNORECASE
)
#: A query value shorter than this is not taken for a credential (``?key=1``).
_MIN_QUERY_SECRET_LEN = 8


def query_credential(name: str, value: str) -> bool:
    """Whether the URL parameter ``name=value`` carries a credential (by the rule that redacts stored URLs)."""
    return url_credential_param(name) and len(value) >= _MIN_QUERY_SECRET_LEN and not value.startswith("${")


def _token_subprotocol(value: str) -> bool:
    """A subprotocol that is really an access token: a JWT, or a long string with the digit density of a
    key. Protocol names are words (``graphql-transport-ws``) and stay as they are."""
    if not _TOKENISH.match(value) or _KNOWN_SUBPROTOCOL.match(value):
        return False
    return value.startswith("eyJ") or sum(ch.isdigit() for ch in value) >= 4


def _ws_url(url: str) -> str:
    low = url.lower()
    if low.startswith("https://"):
        return "wss://" + url[8:]
    if low.startswith("http://"):
        return "ws://" + url[7:]
    return url


def _frame_template(
    frame: str,
    protocol: str,
    config: dict[str, Any],
    analysis: dict[str, Any],
    warnings: list[str],
    message: str | None = None,
) -> None:
    """Fill ``send_template`` (and the Socket.IO event, the conversation id) from a frame the page sent."""
    text = frame.strip()
    payload: Any = text
    if protocol == "socketio":
        packet = None
        if text[:1] == "4" and text[1:2].isdigit():
            packet = decode_sio(text[1:])
        elif text[:1].isdigit():
            packet = decode_sio(text)
        args: Any = packet["data"] if packet else None
        if packet is None:
            try:
                args = json.loads(text)
            except ValueError:
                args = None
        if not (isinstance(args, list) and args and isinstance(args[0], str)):
            warnings.append(
                'The example frame is not a Socket.IO event such as 42["message",{"text":"Hi"}]; the draft sends '
                "the message as the event's payload."
            )
            config["send_template"] = MESSAGE
            return
        config["sio_send_event"] = args[0]
        if packet and packet["namespace"] != "/":
            config["sio_namespace"] = packet["namespace"]
        if packet and packet["id"] is not None:
            config["sio_ack"] = True
            warnings.append(
                "The page asks for an acknowledgment of each message; the draft takes the acknowledgment as "
                "the reply (Socket.IO Ack). Untick it if the reply comes as separate events."
            )
        payload = args[1] if len(args) > 1 else ""
        analysis["message_field"] = f"event '{args[0]}'"
    else:
        try:
            payload = json.loads(text)
        except ValueError:
            payload = text
    if isinstance(payload, str):
        config["send_format"] = "text" if protocol == "websocket" else "json"
        config["send_template"] = MESSAGE
        analysis["message_value"] = payload or None
        return
    template = copy.deepcopy(payload)
    mpath, mval, _ = find_message(template)
    if (
        message
        and (mval or "").strip() != message.strip()
        and (known := message_field(template, message.strip()))
    ):
        mpath, mval = known, message
    if mpath is None:
        warnings.append(
            "Couldn't find the message in the example frame. Replace the message text with {{message}} in the "
            "Send Template."
        )
    else:
        set_path(template, mpath, MESSAGE)
        field_name = jmespath_of(mpath)
        analysis["message_field"] = (
            f"{analysis['message_field']} · {field_name}" if analysis.get("message_field") else field_name
        )
        analysis["message_value"] = mval
    cpath, cval = find_conversation(template)
    if cpath is not None:
        set_path(template, cpath, CONVERSATION_ID)
        analysis["conversation_field"] = jmespath_of(cpath)
        analysis["conversation_value"] = cval
        empty = cval in (None, "", "null")
        config["conversation_mode"] = "server_id" if empty else "client_id"
        if not empty and (fmt := id_format(cval)):
            config["client_id_format"] = fmt
        prefix = "data." if protocol == "socketio" else ""
        config["conversation_id_path"] = prefix + jmespath_of((str(cpath[-1]),))
    fresh_ids(template, warnings)
    config["send_format"] = "json"
    config["send_template"] = template


def sio_login(payload: Any, config: dict[str, Any], warnings: list[str]) -> None:
    """Take over what a page sent when it connected to its Socket.IO namespace (``40{"token": …}``), which is how
    such a page says who it is: the payload becomes ``sio_auth``, and the first credential in it the secret Auth
    Token, sent as ``{{auth_token}}``."""
    auth = copy.deepcopy(payload)
    moved: str | None = None
    for path, key, value in list(walk(auth, max_depth=3, max_items=10)):
        if not isinstance(value, str) or not (query_credential(key, value) or _token_subprotocol(value)):
            continue
        if moved is None and not config.get("auth_token"):
            config["auth_token"], moved = value, jmespath_of(path)
            set_path(auth, path, "{{auth_token}}")
        else:
            warnings.append(
                f"'{jmespath_of(path)}' in the Socket.IO connect packet looks like a second credential and stays in "
                "Socket.IO Auth, outside the secret fields: replace it with ${ENV:NAME}."
            )
    config["sio_auth"] = auth
    warnings.append(
        "The page sent data when it connected to Socket.IO, which is how such a page logs in: the target sends the "
        "same on every connection (Socket.IO Auth)"
        + (f", with the credential in '{moved}' as the secret Auth Token." if moved else ".")
    )


def read_frame(frame: str, protocol: str) -> dict[str, Any]:
    """Where a frame the page sent holds the message and the conversation id (``message_field``,
    ``message_value``, ``conversation_field``, ``conversation_value``); keys are missing when it doesn't."""
    analysis: dict[str, Any] = {}
    _frame_template(frame, protocol, {}, analysis, [])
    return analysis


def ws_chat_draft(
    req: ImportRequest,
    rows: list[HeaderRow],
    warnings: list[str],
    kind: str,
    frame: str | None,
    message: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """(config, analysis) for the WebSocket chat connector."""
    url = _ws_url(req.url)
    if kind == "socketio":
        eio = dict(parse_qsl(urlsplit(url).query)).get("EIO")
        if eio and eio != "4":
            warnings.append(
                f"The page speaks Engine.IO v{eio}; Vaelqairn speaks v4 (Socket.IO 3 and 4 servers). Older "
                "servers (Socket.IO 2) may refuse the connection."
            )
        url = socketio_url(url)
    config: dict[str, Any] = {
        "protocol": kind,
        "connect_scope": "conversation",
        "send_format": "json",
        "send_template": {"message": MESSAGE},
        "end_mode": "idle",
        "timeout_s": DEFAULT_TIMEOUT_S,
        "verify_tls": not req.insecure,
        "session_scope": "run",
        "conversation_mode": "stateless",
        **({"proxy_url": req.proxy} if req.proxy else {}),
    }
    analysis: dict[str, Any] = {
        "message_field": None,
        "message_value": None,
        "conversation_field": None,
        "conversation_value": None,
        "conversation_mode": "stateless",
        "protocol": kind,
        "frame_given": False,
    }
    proto = next((r for r in rows if r.keep and r.name.lower() == "sec-websocket-protocol"), None)
    subprotocols: list[str] = []
    if proto is not None:
        subprotocols = [p.strip() for p in proto.value.split(",") if p.strip()]
        proto.stored_as = "Subprotocols"
    carry_user_agent(rows, config)
    config["headers"] = place_secrets(rows, config, warnings)
    for i, p in enumerate(subprotocols):  # some servers take the access token as a subprotocol
        if _token_subprotocol(p) and not config.get("auth_token"):
            config["auth_token"] = p
            subprotocols[i] = "{{auth_token}}"
            if proto is not None:  # masked in the header table too
                proto.secret = True
                proto.stored_as = "Subprotocols; the token as Auth Token (secret)"
            warnings.append("A subprotocol looked like an access token: it is now the secret Auth Token.")
    config["subprotocols"] = subprotocols

    # Browsers can't set headers on a WebSocket, so pages often put the token in the URL.
    parts = urlsplit(url)
    kept: list[tuple[str, str]] = []
    query: dict[str, str] = {}
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        credential = query_credential(k, v)
        if credential and not config.get("auth_token"):
            config["auth_token"] = v
            query[k] = "{{auth_token}}"
            warnings.append(f"The URL carried a credential in '?{k}=': it is now the secret Auth Token.")
        else:
            if credential:
                warnings.append(
                    f"'?{k}=' in the URL looks like a second credential and stays in the URL, outside the "
                    "secret fields: replace it with ${ENV:NAME}."
                )
            kept.append((k, v))
    config["url"] = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(kept), ""))
    config["query"] = query

    if not frame and kind == "socketio" and is_sio_polling(req):
        frame = next(iter(sio_polling_events(req.body)), None)
    analysis["frame_given"] = bool(frame)
    if frame:
        _frame_template(frame, kind, config, analysis, warnings, message)
    else:
        warnings.append(
            "A WebSocket request has no body: paste a frame the page sent for a message (DevTools → Network → "
            "the WebSocket request → Messages) as the Example Frame, so messages are sent the same way. Until "
            'then the draft sends {"message": "{{message}}"}'
            + (' as the event "message"' if kind == "socketio" else "")
            + "."
        )
    analysis["conversation_mode"] = config["conversation_mode"]
    if kind == "socketio":
        config["text_path"] = "data"
    validated = WsChatConfig.model_validate(config).model_dump(mode="json")
    return validated, analysis
