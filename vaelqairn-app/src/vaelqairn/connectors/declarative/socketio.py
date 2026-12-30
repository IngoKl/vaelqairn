"""Socket.IO v5 packets inside Engine.IO v4 messages, and the URL forms of a WebSocket connection.

Engine.IO frames a WebSocket text message with a one-digit packet type (``0`` open, ``1`` close,
``2``/``3`` ping/pong, ``4`` message); a ``4`` message carries a Socket.IO packet: ``0`` namespace
connect, ``1`` disconnect, ``2`` event, ``3`` ack, ``4`` connect error (``5``/``6`` the binary forms),
then an optional namespace, an optional ack id and a JSON payload, e.g. ``42/admin,13["chat",{}]``.
"""

from __future__ import annotations

import json
from typing import Any, Final, TypedDict
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from vaelqairn.connectors.json_values import loads

#: ``data`` of :func:`encode_sio` for a packet without a payload.
NO_DATA: Final = object()

SIO_CONNECT, SIO_DISCONNECT, SIO_EVENT, SIO_ACK, SIO_CONNECT_ERROR, SIO_BINARY_EVENT, SIO_BINARY_ACK = range(
    7
)


class SioPacket(TypedDict):
    """A decoded Socket.IO packet."""

    type: int
    namespace: str
    id: int | None
    data: Any


def encode_sio(ptype: int, namespace: str = "/", data: Any = NO_DATA, ack_id: int | None = None) -> str:
    """A Socket.IO v5 packet inside an Engine.IO v4 message packet, e.g. ``42["chat",{"text":"hi"}]``,
    ``40/admin,{"token":"x"}`` or ``431[]``."""
    out = f"4{ptype}"
    if namespace and namespace != "/":
        out += namespace + ","
    if ack_id is not None:
        out += str(ack_id)
    if data is not NO_DATA:
        out += json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return out


def decode_sio(packet: str) -> SioPacket | None:
    """A Socket.IO v5 packet (the payload of an Engine.IO ``4`` message), e.g. ``2/admin,13["x",1]``
    → ``{"type": 2, "namespace": "/admin", "id": 13, "data": ["x", 1]}``; ``None`` if malformed."""
    if not packet or not packet[0].isdigit():
        return None
    ptype, i, n = int(packet[0]), 1, len(packet)
    if ptype in (SIO_BINARY_EVENT, SIO_BINARY_ACK):  # "<attachments>-" before the namespace
        dash = packet.find("-", i)
        if dash > i and packet[i:dash].isdigit():
            i = dash + 1
    namespace = "/"
    if i < n and packet[i] == "/":
        comma = packet.find(",", i)
        namespace, i = (packet[i:], n) if comma == -1 else (packet[i:comma], comma + 1)
    j = i
    while j < n and packet[j].isdecimal():
        j += 1
    # An absurdly long id (Python refuses to convert over 4,300 digits) is no id to answer.
    ack_id = int(packet[i:j]) if 0 < j - i <= 30 else None
    rest = packet[j:]
    try:
        data: Any = loads(rest) if rest else None
    except ValueError:
        data = rest
    return {"type": ptype, "namespace": namespace, "id": ack_id, "data": data}


def sio_frame(packet: SioPacket) -> dict[str, Any] | None:
    """What the paths see of an event or ack: ``{"event", "data", "args", "namespace"}`` (an ack has
    ``"ack": <id>`` instead of ``"event"``). ``None`` for other packet types."""
    args = packet["data"] if isinstance(packet["data"], list) else []
    if packet["type"] in (SIO_EVENT, SIO_BINARY_EVENT) and args:
        return {
            "event": args[0],
            "data": args[1] if len(args) > 1 else None,
            "args": args[1:],
            "namespace": packet["namespace"],
        }
    if packet["type"] in (SIO_ACK, SIO_BINARY_ACK):
        return {
            "ack": packet["id"],
            "data": args[0] if args else None,
            "args": args,
            "namespace": packet["namespace"],
        }
    return None


def socketio_url(url: str) -> str:
    """``url`` with ``EIO=4`` and ``transport=websocket`` (a ``sid`` from a polling session dropped);
    a bare origin (``ws://host:3000`` or ``ws://host:3000/``) gets Socket.IO's default ``/socket.io/``."""
    parts = urlsplit(url)
    dropped = ("EIO", "transport", "sid", "t")
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k not in dropped]
    query += [("EIO", "4"), ("transport", "websocket")]
    path = parts.path if parts.path not in ("", "/") else "/socket.io/"
    return urlunsplit((parts.scheme, parts.netloc, path, urlencode(query), ""))


def http_url(url: str) -> str:
    """The handshake URL for httpx: ``ws`` → ``http``, ``wss`` → ``https``."""
    low = url[:6].lower()
    if low.startswith("wss://"):
        return "https://" + url[6:]
    if low.startswith("ws://"):
        return "http://" + url[5:]
    return url
