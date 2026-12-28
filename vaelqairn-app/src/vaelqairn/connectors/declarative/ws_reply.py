"""Reply assembly of ``ws_chat``: which received frames make up the reply, its text, and where it
ends. Also used offline by Import from cURL, to show what a config makes of recorded frames."""

from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any, Literal

from vaelqairn.connectors.declarative.mapping import StreamEvents, StreamText
from vaelqairn.connectors.declarative.ws_config import WsChatConfig
from vaelqairn.connectors.json_paths import jget

#: Why a reply ended (``raw.ended_by``).
EndReason = Literal["end_frame", "first_frame", "idle", "ack", "error", "closed", "max_response_bytes"]


def truthy(frame: Any, path: str) -> bool:
    """Whether the JMESPath ``path`` is truthy on a JSON frame (False for text frames or no path)."""
    return bool(path) and isinstance(frame, (dict, list)) and bool(jget(frame, path))


class ReplyAssembler:
    """Turns the frames received after a message into the reply, one frame at a time.

    ``frame`` is what the paths see: the parsed JSON (or the text) of a WebSocket frame, or the
    ``{"event", "data", …}`` / ``{"ack", …}`` dict of a Socket.IO packet. :meth:`feed` returns the
    new text to stream (``""`` if none) and sets :attr:`ended` / :attr:`error`."""

    def __init__(self, config: WsChatConfig, ack_id: int | None = None) -> None:
        self.c = config
        self.ack_id = ack_id
        self.text = StreamText(config.stream_mode)
        self.reply_frames = 0
        #: Frames that answer without text: a tool call at ``tool_calls_path`` or a ``blocked``
        #: metadata flag. Like reply frames, they start the idle timer and end a reply on close.
        self.signal_frames = 0
        self.ended: EndReason | None = None
        #: ``(message, error code)`` of an error frame.
        self.error: tuple[str, str | None] | None = None
        self._frames = StreamEvents(config)

    @property
    def json_frames(self) -> list[Any]:
        """The JSON frames kept for metadata, usage and tool-call paths (:class:`StreamEvents`)."""
        return self._frames.all()

    def _event_ok(self, frame: Any) -> bool:
        if self.c.protocol != "socketio":
            return True
        if not isinstance(frame, dict) or "event" not in frame:
            return False
        if frame.get("namespace", "/") != (self.c.sio_namespace or "/"):
            return False
        return not self.c.sio_reply_events or frame["event"] in self.c.sio_reply_events

    def _text_of(self, frame: Any) -> str | None:
        if isinstance(frame, (dict, list)):
            value = jget(frame, self.c.text_path) if self.c.text_path else frame
            if value is None or value == "":
                return None
            return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        return frame if isinstance(frame, str) and frame else None

    @property
    def answered(self) -> int:
        """Frames that belong to the answer: reply frames with text and :attr:`signal_frames`."""
        return self.reply_frames + self.signal_frames

    def _signals(self, frame: Any) -> bool:
        """Whether a JSON frame answers without text: it carries a tool call or a ``blocked`` flag."""
        c = self.c
        if c.tool_calls_path and jget(frame, c.tool_calls_path) not in (None, "", [], {}):
            return True
        blocked = c.metadata_paths.get("blocked")
        return bool(blocked) and truthy(frame, blocked)

    def feed(self, frame: Any) -> str:
        before = self.reply_frames
        new = self._read(frame)
        if isinstance(frame, (dict, list)):
            self._frames.add(frame, text=self.reply_frames > before)
        return new

    def _read(self, frame: Any) -> str:
        c = self.c
        structured = isinstance(frame, (dict, list))
        if structured and self._signals(frame):
            self.signal_frames += 1
        if c.error_path and structured and (message := jget(frame, c.error_path)):
            code = jget(frame, c.error_code_path) if c.error_code_path else None
            self.error = (str(message), str(code) if code else None)
            self.ended = "error"
            return ""
        if c.protocol == "socketio":
            if isinstance(frame, dict) and "ack" in frame:
                if c.sio_ack and (self.ack_id is None or frame["ack"] == self.ack_id):
                    self.ended = "ack"
                    return self._add(self._text_of(frame))
                return ""
            if c.sio_ack:  # the ack is the whole reply: events before it don't count
                return ""
        is_end = truthy(frame, c.end_match) or (
            bool(c.done_marker) and isinstance(frame, str) and frame.strip() == c.done_marker
        )
        new = ""
        is_reply = self._event_ok(frame) and (not c.frame_filter or truthy(frame, c.frame_filter))
        if is_reply and not (isinstance(frame, str) and is_end):
            new = self._add(self._text_of(frame))
            if c.end_mode == "first_frame" and self.reply_frames:
                self.ended = "first_frame"
        if is_end:
            self.ended = "end_frame"
        return new

    def _add(self, chunk: str | None) -> str:
        if not chunk:
            return ""
        self.reply_frames += 1
        return self.text.feed(chunk)


def assemble(config: WsChatConfig, frames: Iterable[Any]) -> ReplyAssembler:
    """Feed recorded frames to a fresh assembler (what a run with ``config`` would make of them)."""
    asm = ReplyAssembler(config)
    for frame in frames:
        asm.feed(frame)
        if asm.ended:
            break
    if not asm.ended and asm.answered:
        asm.ended = "idle"
    return asm
