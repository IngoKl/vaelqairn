"""Response mapping shared by the declarative connectors: from a response (or stream events, or
WebSocket frames) to the reply text, metadata, usage, tool calls and the conversation id, driven by the
config's JMESPaths."""

from __future__ import annotations

import html
import logging
import re
from collections import deque
from collections.abc import Callable, Iterable, Mapping, MutableMapping, Sequence
from html.parser import HTMLParser
from typing import Any, override

import httpx

from vaelqairn.connectors.base import ConnectorError, ToolCall, Usage
from vaelqairn.connectors.declarative.config import DeclarativeConfig, StreamMode
from vaelqairn.connectors.http import redirect_note
from vaelqairn.connectors.json_paths import jget
from vaelqairn.connectors.json_values import as_int
from vaelqairn.connectors.tool_calls import normalize_tool_calls, stream_tool_calls
from vaelqairn.connectors.tool_results import merge_retrieved, merge_tool_results

log = logging.getLogger(__name__)

#: Reads one config path (a JMESPath) from a response, e.g. ``lambda path: jget(data, path)``.
PathReader = Callable[[str], Any]


class StreamText:
    """Joins the text of stream events into the reply.

    * ``delta``: every event carries new text, which is appended.
    * ``cumulative``: every event repeats the whole text so far; the newest one is the reply.
    * ``auto``: an event that extends everything received so far counts as a repetition (and so does
      every later event that starts the same way); otherwise its text is appended.

    :meth:`feed` returns the new part of an event, which is what gets streamed to the UI."""

    def __init__(self, mode: StreamMode | str = "delta") -> None:
        self.mode = mode
        # The reply is kept as its joined start plus the pieces appended since: adding each event to one
        # string would copy the whole reply per event, which takes minutes for a megabyte in small events.
        self._joined = ""
        self._pieces: list[str] = []
        self._len = 0
        self._repeating = False

    @property
    def text(self) -> str:
        if self._pieces:
            self._joined = "".join((self._joined, *self._pieces))
            self._pieces.clear()
        return self._joined

    @property
    def has_text(self) -> bool:
        """Whether any text arrived, without joining it (asked once per event: joining would copy it)."""
        return self._len > 0

    @text.setter
    def text(self, value: str) -> None:
        self._joined = value
        self._pieces.clear()
        self._len = len(value)

    def _append(self, chunk: str) -> None:
        self._pieces.append(chunk)
        self._len += len(chunk)

    def _start(self, n: int) -> str:
        """The first ``n`` characters of the text, without joining it when its start is known already."""
        return self._joined[:n] if len(self._joined) >= n else self.text[:n]

    def feed(self, chunk: str) -> str:
        if self.mode == "delta":
            self._append(chunk)
            return chunk
        size = self._len
        if size and len(chunk) > size and chunk.startswith(self.text):
            self._repeating = True
            self.text = chunk
            return chunk[size:]
        if self.mode == "cumulative" or self._repeating:
            if not size:
                self.text = chunk
                return chunk
            start = self._start(len(chunk))
            if start == chunk:
                return ""  # nothing new: a repeat, or an older snapshot
            common = next(
                (i for i, (a, b) in enumerate(zip(start, chunk, strict=False)) if a != b), len(start)
            )
            if self.mode == "cumulative" or common * 2 >= size:
                self.text = chunk  # a revised snapshot: shown in full once the reply is stored
                return ""
        self._append(chunk)
        return chunk


class _TextOfHtml(HTMLParser):
    _SKIP = frozenset({"script", "style", "noscript", "template", "head"})
    _BLOCK = frozenset(
        {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "section", "article"}
    )

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    @override
    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "body":
            self._skip = 0  # HTML lets a page leave out </head>
        elif tag in self._SKIP:
            self._skip += 1
        elif tag in self._BLOCK:
            self.parts.append("\n")

    @override
    def handle_endtag(self, tag: str) -> None:
        if tag in self._SKIP:
            self._skip = max(0, self._skip - 1)
        elif tag in self._BLOCK:
            self.parts.append("\n")

    @override
    def handle_data(self, data: str) -> None:
        if not self._skip:
            self.parts.append(data)


def html_to_text(text: str) -> str:
    """The visible text of an HTML fragment or page (scripts and styles dropped, blocks on own lines)."""
    parser = _TextOfHtml()
    try:
        parser.feed(text)
        parser.close()
    except (AssertionError, ValueError, IndexError) as e:  # HTMLParser's internal checks on broken markup
        log.debug("HTML parsing failed (%s); stripping tags instead", e)
        return html.unescape(re.sub(r"<[^>]+>", " ", text)).strip()
    lines = (re.sub(r"[ \t\r\f\v]+", " ", line).strip() for line in "".join(parser.parts).split("\n"))
    return "\n".join(line for line in lines if line)


def regex_value(pattern: str, text: str) -> str | None:
    """The first matching group of ``pattern`` in ``text`` (else the whole match), or None."""
    try:
        m = re.search(pattern, text, re.DOTALL)
    except re.error as e:
        raise ConnectorError(
            f"Invalid regex {pattern!r}: {e}", outcome="error", error_code="CONFIG"
        ) from None
    if m is None:
        return None
    return next((g for g in m.groups() if g is not None), m.group(0))


def header_name(path: str) -> str | None:
    """The header name of a ``header:NAME`` path, else None."""
    kind, sep, name = path.strip().partition(":")
    return name.strip() if sep and kind.lower() == "header" and name.strip() else None


def content_type(resp: httpx.Response) -> str:
    """The response's media type without parameters, for error messages."""
    return resp.headers.get("content-type", "no content type").split(";")[0]


def response_shape(data: Any, resp: httpx.Response) -> str:
    """What a response holds, for "matched nothing" errors: its top-level keys or content type."""
    if redirected := redirect_note(resp):
        return content_type(resp) + redirected
    if isinstance(data, dict):
        return "keys: " + (", ".join(list(map(str, data))[:15]) or "none")
    if isinstance(data, list):
        return f"a JSON list of {len(data)}"
    return content_type(resp) + ", not JSON"


#: Stream events (or JSON frames) kept for the metadata, usage, tool-call and ``remember`` paths: this
#: many from the start of a reply, and as many of the later ones (:class:`StreamEvents`).
MAX_EVENTS = 2000


class StreamEvents:
    """The events of one stream (or the frames of one WebSocket reply) that the config's paths are read from
    once the reply is complete. Memory stays bounded however long the reply is: the first ``MAX_EVENTS``
    are kept whatever they hold, and of the later ones the latest ``MAX_EVENTS`` that hold more than a
    piece of the reply text. So the usage, the finish reason, a ``blocked`` flag or a tool call that
    comes after (or in the middle of) a long answer is still read."""

    def __init__(self, config: DeclarativeConfig, also: Iterable[str] = ()) -> None:
        #: The first events, structured or not (the record shows the start of these).
        self.first: list[Any] = []
        self._later: deque[Any] = deque(maxlen=MAX_EVENTS)
        paths = [
            config.tool_calls_path,
            config.tool_results_path,
            config.retrieved_context_path,
            config.usage_prompt_tokens_path,
            config.usage_completion_tokens_path,
            *config.metadata_paths.values(),
            *also,
        ]
        self._paths = [path for path in paths if path and not header_name(path)]

    def add(self, event: Any, *, text: bool) -> None:
        """Take the next event; ``text``: it carried a piece of the reply text."""
        if len(self.first) < MAX_EVENTS:
            self.first.append(event)
        elif isinstance(event, (dict, list)) and not (text and self._only_text(event)):
            self._later.append(event)

    def _only_text(self, event: Any) -> bool:
        # False is what a comparison yields for every event (see latest_value): not worth keeping one for.
        return all(jget(event, path) in (None, False) for path in self._paths)

    def all(self) -> list[Any]:
        """The kept events, in the order they arrived."""
        return [*self.first, *self._later]


def latest_value(events: Sequence[Any], path: str) -> Any:
    """The value at ``path`` in the latest stream event (or frame) that has one. A ``False`` counts only
    when no event has another value: a flag such as ``blocked`` set by one event stays set, although a
    comparison yields false for every other event."""
    found = None
    for e in reversed(events):
        if isinstance(e, (dict, list)) and (value := jget(e, path)) is not None:
            if value is not False:
                return value
            found = False
    return found


def read_metadata(
    config: DeclarativeConfig, read: PathReader, resp: httpx.Response | None = None
) -> dict[str, Any]:
    """``metadata_paths``: each a ``header:NAME`` of ``resp`` or a path read with ``read``."""
    return {
        name: (resp.headers.get(header) if resp is not None else None)
        if (header := header_name(path))
        else read(path)
        for name, path in config.metadata_paths.items()
    }


def read_usage(config: DeclarativeConfig, read: PathReader) -> Usage | None:
    """Token usage at the configured paths, or None when none is configured."""
    if not (config.usage_prompt_tokens_path or config.usage_completion_tokens_path):
        return None
    return Usage(
        prompt_tokens=as_int(read(config.usage_prompt_tokens_path)),
        completion_tokens=as_int(read(config.usage_completion_tokens_path)),
    )


def read_tool_calls(config: DeclarativeConfig, data: Any) -> list[ToolCall]:
    """Tool calls at ``tool_calls_path`` in a whole JSON response."""
    path = config.tool_calls_path
    return normalize_tool_calls(jget(data, path)) if path and isinstance(data, (dict, list)) else []


def read_stream_tool_calls(config: DeclarativeConfig, events: Sequence[Any]) -> list[ToolCall]:
    """Tool calls at ``tool_calls_path`` in stream events or WebSocket frames: Anthropic ``tool_use``
    blocks and OpenAI ``delta.tool_calls`` fragments are assembled (:func:`stream_tool_calls`)."""
    return stream_tool_calls(events, config.tool_calls_path)


def read_evidence(
    config: DeclarativeConfig, events: Sequence[Any], calls: Sequence[ToolCall]
) -> dict[str, Any]:
    """``meta`` for what the system reported beside its reply, in one response (``[data]``), stream
    events or frames: ``tool_results`` at ``tool_results_path`` and ``retrieved`` at
    ``retrieved_context_path``. ``calls`` name the results that only carry a call id."""

    def values(path: str) -> list[Any]:
        return [jget(e, path) for e in events if isinstance(e, (dict, list))] if path else []

    results = merge_tool_results(values(config.tool_results_path), calls)
    retrieved = merge_retrieved(values(config.retrieved_context_path))
    return {
        **({"tool_results": results} if results else {}),
        **({"retrieved": retrieved} if retrieved else {}),
    }


def adopt_conversation_id(
    config: DeclarativeConfig, state: MutableMapping[str, Any], data: Any, resp: httpx.Response | None = None
) -> None:
    """Server ID / Session Init modes: take the conversation id a response (or frame) carries."""
    path = config.conversation_id_path
    if config.conversation_mode not in ("server_id", "session_init") or not path:
        return
    if header := header_name(path):
        cid = resp.headers.get(header) if resp is not None else None
    else:
        cid = jget(data, path)
    if cid not in (None, ""):
        state["conversation_id"] = str(cid)


#: The conversation state's key for what ``remember`` read.
REMEMBERED = "remembered"


def remember_values(
    paths: Mapping[str, str], state: MutableMapping[str, Any], read: PathReader, resp: httpx.Response
) -> None:
    """``remember``: keep what this answer holds for the next message. A path that finds nothing here keeps the
    value of an earlier answer."""
    if not paths:
        return
    found = {
        name: resp.headers.get(header) if (header := header_name(path)) else read(path)
        for name, path in paths.items()
    }
    kept = {name: value for name, value in found.items() if value not in (None, "")}
    state[REMEMBERED] = {**(state.get(REMEMBERED) or {}), **kept}


def is_empty_reply(
    config: DeclarativeConfig, text: str, calls: Sequence[ToolCall], meta: dict[str, Any]
) -> bool:
    """A 2xx answer without text or tool call that counts as ``EMPTY_REPLY``: not when the config allows
    it, or when a guard marked the exchange as blocked (``meta.blocked``)."""
    return not text.strip() and not calls and not config.allow_empty_reply and not meta.get("blocked")
