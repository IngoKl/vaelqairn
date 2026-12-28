"""Which request or WebSocket frame of a recording carried a chat message. No I/O."""

from __future__ import annotations

import re

from vaelqairn.importers.base import Entry
from vaelqairn.importers.draft.assess import RequestSummary
from vaelqairn.importers.draft.websocket import read_frame
from vaelqairn.importers.request import url_parts
from vaelqairn.importers.trace.reply import find_reply, has_reply
from vaelqairn.traffic import SeenSocket, carries

#: Sent frames of a WebSocket that are looked at to find the one with the message.
MAX_FRAMES = 500
#: What a frame that only keeps the connection open says. A frame comes from an untrusted system and can be long: the
#: punctuation around the word is taken at once (``*+``), never given back and tried again.
CONTROL = re.compile(r"\W*+(ping|pong|heartbeat|keep-?alive|\d*+)\W*+", re.IGNORECASE)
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
        carries(request.body, message) or carries(url_parts(request.url).query, message)
    )


def _said(summary: RequestSummary) -> str:
    return (summary.message_value or "").strip()


def _got_reply(entries: list[Entry], summaries: list[RequestSummary], i: int, text: str) -> bool:
    """Whether the request at ``i`` got a reply to ``text``: in its own answer, or with a request that used an id from
    that answer before the next message."""
    if has_reply(entries[i], text):
        return True
    later = range(i + 1, len(entries))
    end = next((j for j in later if summaries[j].chat_like and _said(summaries[j]) != text), len(entries))
    return find_reply(entries, i, end, text, frozenset()) is not None


def replied_to(pool: list[int], entries: list[Entry], summaries: list[RequestSummary]) -> list[int]:
    """``pool`` without the requests that only repeat a message which another request got the reply to. A page also
    sends the message to get a title for the chat, questions to ask next or a verdict on it; such a request can look
    more like a chat than the chat itself, but no reply came back for it. A request that is alone with its message
    stays, whatever came back."""
    said: dict[str, list[int]] = {}
    for i in pool:
        if text := _said(summaries[i]):
            said.setdefault(text, []).append(i)
    about: set[int] = set()
    for text, same in said.items():
        if len(same) > 1:
            got = {i for i in same if _got_reply(entries, summaries, i, text)}
            about.update(set(same) - got if got else ())
    return [i for i in pool if i not in about]


def worth(entry: Entry, summary: RequestSummary, frame: str | None) -> tuple[int, bool]:
    """How sure it is that this is the chat, then whether its answer can be read."""
    if entry.socket:
        return summary.score + (_FRAME_BONUS if frame else 0), len(entry.socket.frames) > 1
    streamed = "event-stream" in (entry.request.content_type if entry.request else "")
    answered = entry.answer is not None and entry.answer.status < 400
    # Telemetry gets no answer worth reading; a stream is how assistants answer.
    return summary.score + (3 if streamed else 0 if answered else -4), answered
