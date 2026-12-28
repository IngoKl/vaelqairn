"""Which request or WebSocket frame of a recording carried a chat message. No I/O."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from vaelqairn.importers.base import Entry
from vaelqairn.importers.draft.assess import RequestSummary
from vaelqairn.importers.draft.websocket import read_frame
from vaelqairn.traffic import SeenSocket, carries

#: Sent frames of a WebSocket that are looked at to find the one with the message.
MAX_FRAMES = 500
#: What a frame that only keeps the connection open says.
CONTROL = re.compile(r"\W*(ping|pong|heartbeat|keep-?alive|\d*)\W*", re.IGNORECASE)
_CHATTY_EVENT = re.compile(r"message|msg|chat|prompt|ask|question|query|say|send", re.IGNORECASE)
#: How much a WebSocket with a chat message among its frames counts more than one of unknown use.
_FRAME_BONUS = 10


def frame_rank(frame: str, protocol: str) -> int:
    """How much a sent frame looks like a chat message; 0 for a ping, a login, a subscription."""
    found = read_frame(frame, protocol)
    value, where = str(found.get("message_value") or ""), str(found.get("message_field") or "")
    if not value.strip() or CONTROL.fullmatch(value):
        return 0
    in_field = " · " in where if protocol == "socketio" else bool(where)
    rank = 3 if in_field else 1
    if protocol == "socketio" and _CHATTY_EVENT.search(where.split("'")[1] if "'" in where else ""):
        rank += 2
    return rank + (1 if found.get("conversation_field") else 0)


def message_frame(sock: SeenSocket, protocol: str, message: str | None) -> str | None:
    """The frame that carried a chat message: the one with ``message``, else the most message-like one."""
    sent = [text for way, text in sock.frames if way == "sent"]
    if message and (known := next((t for t in sent if carries(t, message)), None)):
        return known
    ranked = [(frame_rank(t, protocol), t) for t in list(dict.fromkeys(sent))[:MAX_FRAMES]]
    rank, frame = max(ranked, key=lambda r: r[0], default=(0, ""))  # ties: the first one
    return frame if rank else None


def usable(i: int, entries: list[Entry], frames: dict[int, str | None]) -> bool:
    """A WebSocket with a message, or without recorded frames (then nobody knows)."""
    sock = entries[i].socket
    return bool(frames.get(i)) or sock is None or not sock.frames


def entry_carries(entry: Entry, message: str) -> bool:
    if entry.socket:
        return any(way == "sent" and carries(text, message) for way, text in entry.socket.frames)
    request = entry.request
    return request is not None and (
        carries(request.body, message) or carries(urlsplit(request.url).query, message)
    )


def worth(entry: Entry, summary: RequestSummary, frame: str | None) -> tuple[int, bool]:
    """How sure it is that this is the chat, then whether its answer can be read."""
    if entry.socket:
        return summary.score + (_FRAME_BONUS if frame else 0), len(entry.socket.frames) > 1
    streamed = "event-stream" in (entry.request.content_type if entry.request else "")
    answered = entry.answer is not None and entry.answer.status < 400
    # Telemetry gets no answer worth reading; a stream is how assistants answer.
    return summary.score + (3 if streamed else 0 if answered else -4), answered
