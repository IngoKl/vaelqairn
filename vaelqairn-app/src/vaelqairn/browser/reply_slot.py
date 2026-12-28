"""Put another reply into a captured answer of a chat API, and keep everything around it.

Rendered Output shows an application's own page a reply that the model never gave: the page must get an answer of
exactly the shape it knows. Where the reply is, :mod:`vaelqairn.importers.learning.response` finds. No I/O."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from vaelqairn.connectors.json_paths import jmespath_of, set_path, walk
from vaelqairn.connectors.json_values import loads
from vaelqairn.importers.learning.response import (
    ResponseFormat,
    detect_format,
    reply_candidates,
    stream_objects,
    stream_reply,
)

DONE_MARKER = "[DONE]"
#: A shorter reply is not looked for elsewhere in the answer: it would be found in unrelated fields.
_MIN_COPY = 12
_BLANK_LINE = re.compile(r"\r?\n\r?\n")


@dataclass(frozen=True)
class ReplySlot:
    """A captured answer and where in it the reply is."""

    format: ResponseFormat
    body: str
    #: The reply it holds.
    text: str
    #: Where each event of a stream has its part of it (``""``: the event is the text itself).
    chunk_path: str = ""
    cumulative: bool = False

    def with_reply(self, reply: str) -> str:
        """The answer with ``reply`` in place of its own."""
        if self.format == "json":
            return json.dumps(_replaced(loads(self.body), self.text, reply), ensure_ascii=False)
        if self.format == "sse":
            chunk = self._chunks(reply)
            return "\n\n".join(_event(block, chunk) for block in _BLANK_LINE.split(self.body))
        if self.format == "ndjson":
            chunk = self._chunks(reply)
            return "\n".join(chunk(line) if line.strip() else line for line in self.body.splitlines()) + "\n"
        return reply

    def _chunks(self, reply: str) -> Callable[[str], str]:
        """What replaces the data of each event, in order: the first one carries the whole reply, the others none
        of it (each one all of it, where every event repeats the text so far)."""
        given = False

        def replace(data: str) -> str:
            nonlocal given
            if data.strip() == DONE_MARKER:
                return data
            try:
                value = loads(data)
            except ValueError:
                value = data
            if isinstance(value, (dict, list)):
                for path, _, old in list(walk(value, max_depth=8, max_items=200)):
                    if isinstance(old, str) and jmespath_of(path) == self.chunk_path:
                        set_path(value, path, reply if self.cumulative or not given else "")
                        given = True
                        return json.dumps(value, ensure_ascii=False)
                # The last event of some streams holds the whole text once more.
                return json.dumps(_replaced(value, self.text, reply), ensure_ascii=False)
            if self.chunk_path:
                return data
            first, given = not given, True
            return reply if first else ""

        return replace


def _replaced(value: Any, old: str, new: str) -> Any:
    """``value`` with the reply replaced wherever it is, also inside a longer text (the same reply as HTML)."""
    if isinstance(value, dict):
        return {k: _replaced(v, old, new) for k, v in value.items()}
    if isinstance(value, list):
        return [_replaced(v, old, new) for v in value]
    if not isinstance(value, str) or not old:
        return value
    if value == old:
        return new
    return value.replace(old, new) if len(old) >= _MIN_COPY else value


def _event(block: str, chunk: Callable[[str], str]) -> str:
    """One Server-Sent Event with its data replaced; its other lines stay."""
    lines = block.splitlines()
    data = [ln[5:].removeprefix(" ") for ln in lines if ln.startswith("data:")]
    if not data:
        return block
    kept = [ln for ln in lines if not ln.startswith("data:")]
    return "\n".join([*kept, *(f"data: {ln}" for ln in chunk("\n".join(data)).split("\n"))])


def find_reply(body: str, content_type: str, sent_message: str) -> ReplySlot | None:
    """Where the reply is in a captured answer; ``None`` when there is none to be found."""
    fmt = detect_format(body, content_type)
    if fmt == "json":
        best = next(iter(reply_candidates(loads(body), sent_message)), None)
        return ReplySlot(fmt, body, best.text) if best and best.score > 0 and best.text else None
    if fmt in ("sse", "ndjson"):
        found = stream_reply(stream_objects(body, fmt, DONE_MARKER)[0])
        return ReplySlot(fmt, body, found.text, found.chunk_path, found.cumulative) if found.text else None
    if fmt == "text" and not re.search(r"<(!doctype html|html|head|body)\b", body[:2000], re.IGNORECASE):
        return ReplySlot(fmt, body, body)
    return None
