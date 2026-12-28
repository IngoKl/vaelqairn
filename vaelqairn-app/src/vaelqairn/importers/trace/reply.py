"""The reply that comes with another request than the message, in a recording.

Some chats take a message with one request, which answers with ids or repeats the message, and fetch or start the
reply with the next. :func:`find_reply` finds that request, :func:`followup_of` turns it into the *Follow-Up
Request* of an ``http_chat`` target: the ids it needs are read from the answer to the message. No I/O."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

from vaelqairn.connectors.json_values import loads
from vaelqairn.importers.base import Entry
from vaelqairn.importers.captured import OWN_HEADERS
from vaelqairn.importers.draft.headers import header_rows
from vaelqairn.importers.ids import looks_like_id, paths_by_value
from vaelqairn.importers.learning.response import Candidate, detect_format, reply_candidates, stream_objects
from vaelqairn.importers.learning.response import stream_reply as read_stream
from vaelqairn.importers.request import ImportRequest, import_request
from vaelqairn.traffic import Answer, carries

#: A field scores this much when its name or its role says that it is a reply (``learning.response``).
_SURE = 50
#: How much more a later answer must look like a reply than the answer to the message, which may only confirm it
#: ("message": "Received"). Less than that could be a list of suggested questions after the real reply.
_MARGIN = 10
#: Texts that come with a reply: questions to ask next, sources.
_NO_REPLY = re.compile(r"suggest|follow_?up|related|recommend|citation|source", re.IGNORECASE)
#: Ids at least this long are also found inside a longer text (``,id1,id2,``).
_INSIDE_LEN = 8


@dataclass
class ReplyRequest:
    """The request whose answer is the reply."""

    index: int
    #: Where the reply is in its answer; ``None`` for a stream without recorded text.
    reply_path: str | None
    #: The page asked more than once until the reply was there.
    polled: bool = False


def _best(answer: Answer | None, message: str) -> Candidate | None:
    if answer is None or answer.status >= 400:
        return None
    fmt = detect_format(answer.body, answer.content_type)
    if fmt == "json":
        found = reply_candidates(loads(answer.body), message)
        return next((c for c in found if not _NO_REPLY.search(c.path)), None)
    if fmt in ("sse", "ndjson"):
        found = read_stream(stream_objects(answer.body, fmt)[0])
        return Candidate(found.chunk_path, found.text, 100.0) if found.text.strip() else None
    return None


def has_reply(entry: Entry, message: str) -> bool:
    """Whether the answer to a request reads like a reply to ``message``: a stream (also one whose text the recording
    left out), or a field that could hold one. A title, a list of suggestions or a flag does not."""
    if entry.answer is None:
        return _streams(entry)
    found = _best(entry.answer, message)
    return found is not None and found.score > 0


def paths_of(entry: Entry) -> dict[str, str]:
    """What could be an id in the answer to a request: value → the path that reads it."""
    return paths_by_value(entry.answer) if entry.answer else {}


def _streams(entry: Entry) -> bool:
    return entry.request is not None and "event-stream" in entry.request.content_type


def sent_text(entry: Entry) -> str:
    """The address and body of a request, to look values up in."""
    return f"{unquote(entry.url)}\n{entry.request.body or ''}" if entry.request else ""


def find_reply(
    entries: list[Entry], index: int, end: int, message: str, known: frozenset[str]
) -> ReplyRequest | None:
    """The request between the message (``index``) and the next one (``end``) that got the reply, when the answer to
    the message holds none. It must use an id from that answer or one of ``known`` (the conversation's)."""
    entry = entries[index]
    if entry.request is None or _streams(entry):
        return None
    own = _best(entry.answer, message)
    # A page that the message led to has other texts (a banner), so it doesn't compete with a later answer.
    led_to_page = entry.request.status is not None and 300 <= entry.request.status < 400
    enough = max(_SURE, own.score + _MARGIN) if own is not None and not led_to_page else _SURE
    ids = known | {v for v in paths_of(entry) if looks_like_id(v) or v.isdigit()}
    best: tuple[float, int, str | None] | None = None
    for i in range(index + 1, end):
        later = entries[i]
        if later.request is None or later.method not in ("GET", "POST"):
            continue
        sent = sent_text(later)
        parts = set(re.split(r"[^\w-]+", sent))
        if not any(v in parts or (len(v) >= _INSIDE_LEN and v in sent) for v in ids):
            continue
        found = _best(later.answer, message)
        if found is None:
            score, path = (_SURE, None) if later.answer is None and _streams(later) else (0.0, None)
        else:
            score, path = found.score, found.path
            if own is not None and own.score > 0 and score >= _SURE and _repeats(later, own.text, found.text):
                if led_to_page:
                    continue  # the same page, with the same banner
                return None  # the page read the conversation again: the first answer had the reply
        if score >= enough and (best is None or score > best[0]):
            best = score, i, path
    if best is None:
        return None
    _, at, path = best
    same = [e for e in entries[index + 1 : at] if (e.method, e.url) == (entries[at].method, entries[at].url)]
    return ReplyRequest(at, path, polled=bool(same) and path is not None)


def _repeats(later: Entry, own: str, reply: str) -> bool:
    own = own.strip()
    if own == reply.strip():
        return True
    return " " in own and later.answer is not None and carries(later.answer.body, own)


def _value_name(path: str, taken: dict[str, str]) -> str:
    """A name for a value after the key it is read from: ``conversation.id`` → ``conversation_id``."""
    keys = re.findall(r"\w+", path) or ["value"]
    name = "_".join(keys[-2:] if keys[-1].lower() == "id" and len(keys) > 1 else keys[-1:])
    base, n = name, 2
    while name in taken and taken[name] != path:
        name, n = f"{base}_{n}", n + 1
    return name


@dataclass
class Values:
    """Recorded values that a template can name, with where the target reads each: ``{{job.NAME}}`` from the answer to
    the message, ``{{remembered.NAME}}`` from the answers before it."""

    prefix: str
    #: value → path.
    paths: dict[str, str]
    #: name → path of the values that were used.
    used: dict[str, str] = field(default_factory=dict)

    def placeholder(self, value: str) -> str:
        name = _value_name(self.paths[value], self.used)
        self.used[name] = self.paths[value]
        return f"{{{{{self.prefix}.{name}}}}}"


Filler = Callable[[Any], Any]


def filler(sources: list[Values], conversation: str, message: str) -> Filler:
    """A function that puts placeholders into a JSON-like value: for the message, the conversation id and the values
    of ``sources`` (the first that has one)."""
    inside = sorted(
        ((v, s) for s in sources for v in s.paths if len(v) >= _INSIDE_LEN and looks_like_id(v)),
        key=lambda x: len(x[0]),
        reverse=True,
    )

    def fill(node: Any) -> Any:
        if isinstance(node, dict):
            return {k: fill(v) for k, v in node.items()}
        if isinstance(node, list):
            return [fill(v) for v in node]
        if isinstance(node, bool) or not isinstance(node, (str, int)) or node == "":
            return node
        text = str(node)
        if message and text == message:
            return "{{message}}"
        if conversation and text == conversation:
            return "{{conversation_id}}"
        if source := next((s for s in sources if text in s.paths), None):
            return source.placeholder(text)
        if isinstance(node, str):
            if conversation and len(conversation) >= _INSIDE_LEN:
                node = node.replace(conversation, "{{conversation_id}}")
            for value, source in inside:
                if value in node:
                    node = node.replace(value, source.placeholder(value))
        return node

    return fill


def fill_url(url: str, fill: Filler) -> str:
    """An address with the placeholders of ``fill`` in its path segments and query values."""
    parts = urlsplit(url)
    path = "/".join(quote(str(fill(unquote(s))), safe="{}@:$&+,;=!*'()") for s in parts.path.split("/"))
    query = urlencode([(k, str(fill(v))) for k, v in parse_qsl(parts.query, keep_blank_values=True)])
    query = re.sub(r"%7B%7B([\w.]+)%7D%7D", r"{{\1}}", query)
    return urlunsplit((parts.scheme, parts.netloc, path, query, ""))


def added_headers(request: ImportRequest, config: dict[str, Any], fill: Filler) -> dict[str, str]:
    """What another request changes in the headers of the target with ``config``; an empty value leaves one out."""
    own = {k.lower(): v for k, v in {**config.get("headers", {}), **config.get("secret_headers", {})}.items()}
    sent = {name.lower() for name, _, _ in request.headers}
    left_out = {
        k: "" for k in config.get("headers", {}) if k.lower() not in sent and k.lower() != "content-type"
    }
    return left_out | {
        r.name: "/".join(str(fill(part)) for part in r.value.split("/"))  # a Referer names the conversation
        for r in header_rows(request)
        if r.keep
        and r.name.lower() not in (*OWN_HEADERS, "user-agent")
        and own.get(r.name.lower()) != r.value
    }


def followup_of(
    entry: Entry,
    reply: Entry,
    found: ReplyRequest,
    config: dict[str, Any],
    message: str,
    conversation: str,
    remembered: Values | None = None,
    fixed: str | None = None,
) -> dict[str, Any] | None:
    """The ``followup`` of the target with ``config``. ``conversation``: the recorded conversation id, when the target
    has one of its own; ``remembered``: what the answers before this message held; ``fixed``: text whose values are
    the same in every conversation. ``None`` for a body that cannot be written as a template."""
    if entry.request is None or reply.request is None:
        return None
    # What the message's request already held is no result of it (the model's id, the page's settings).
    fixed = sent_text(entry) if fixed is None else fixed
    job = Values("job", {v: p for v, p in paths_of(entry).items() if v not in fixed})
    fill = filler([job, *([remembered] if remembered else [])], conversation, message)
    request = import_request(reply.request)
    out: dict[str, Any] = {"method": reply.method, "url": fill_url(reply.url, fill)}
    if reply.method == "POST" and request.body:
        kind = (request.header("content-type") or "").lower()
        if "multipart" in kind:
            return None
        try:
            out["body"] = fill(loads(request.body))
        except ValueError:
            form = "urlencoded" in kind
            out["body_format"] = "form" if form else "text"
            out["body"] = (
                {k: fill(v) for k, v in parse_qsl(request.body, keep_blank_values=True)}
                if form
                else fill(request.body)
            )
    if headers := added_headers(request, config, fill):
        out["headers"] = headers
    out["extract"] = job.used
    if found.polled and found.reply_path:
        out["poll_until"] = found.reply_path
    return out
