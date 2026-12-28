"""The reply that comes with another request than the message, in a recording.

Some chats take a message with one request, which answers with ids or repeats the message, and fetch or start the
reply with the next. :func:`find_reply` finds that request, :func:`followup_of` turns it into the *Follow-Up
Request* of an ``http_chat`` target: the ids it needs are read from the answer to the message. No I/O."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

from vaelqairn.browser.drafts import OWN_HEADERS, looks_like_id, paths_by_value
from vaelqairn.browser.driver import Answer, carries
from vaelqairn.browser.har import Entry
from vaelqairn.browser.messages import curl_request
from vaelqairn.connectors.curl_import import header_rows
from vaelqairn.connectors.json_values import loads
from vaelqairn.connectors.response_learn import Candidate, detect_format, reply_candidates, stream_objects
from vaelqairn.connectors.response_learn import stream_reply as read_stream

#: A field scores this much when its name or its role says that it is a reply (``response_learn``).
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


def _streams(entry: Entry) -> bool:
    return entry.request is not None and "event-stream" in entry.request.content_type


def _sent(entry: Entry) -> str:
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
    ids = known | {
        v for v in (paths_by_value(entry.answer) if entry.answer else {}) if looks_like_id(v) or v.isdigit()
    }
    best: tuple[float, int, str | None] | None = None
    for i in range(index + 1, end):
        later = entries[i]
        if later.request is None or later.method not in ("GET", "POST"):
            continue
        parts = set(re.split(r"[^\w-]+", _sent(later)))
        if not any(v in parts or (len(v) >= _INSIDE_LEN and v in _sent(later)) for v in ids):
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


def _job_name(path: str, taken: dict[str, str]) -> str:
    """A name for ``{{job.NAME}}`` after the key it is read from: ``conversation.id`` → ``conversation_id``."""
    keys = re.findall(r"\w+", path) or ["value"]
    name = "_".join(keys[-2:] if keys[-1].lower() == "id" and len(keys) > 1 else keys[-1:])
    base, n = name, 2
    while name in taken and taken[name] != path:
        name, n = f"{base}_{n}", n + 1
    return name


def _filler(
    values: dict[str, str], conversation: str, message: str, extract: dict[str, str]
) -> Callable[[Any], Any]:
    """A function that puts placeholders into a JSON-like value: for the message, the conversation id and what the
    answer to the message holds (``values``: value → path). Notes in ``extract`` what it used."""
    by_length = sorted(
        (v for v in values if len(v) >= _INSIDE_LEN and looks_like_id(v)), key=len, reverse=True
    )

    def job(value: str) -> str:
        name = _job_name(values[value], extract)
        extract[name] = values[value]
        return f"{{{{job.{name}}}}}"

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
        if text in values:
            return job(text)
        if isinstance(node, str):
            if conversation and len(conversation) >= _INSIDE_LEN:
                node = node.replace(conversation, "{{conversation_id}}")
            for value in by_length:
                if value in node:
                    node = node.replace(value, job(value))
        return node

    return fill


def _placeholders_kept(text: str) -> str:
    return re.sub(r"%7B%7B([\w.]+)%7D%7D", r"{{\1}}", text)


def followup_of(
    entry: Entry, reply: Entry, found: ReplyRequest, config: dict[str, Any], message: str, conversation: str
) -> dict[str, Any] | None:
    """The ``followup`` of the target with ``config``. ``conversation``: the recorded conversation id, when the target
    has one of its own. ``None`` for a body that cannot be written as a template."""
    if entry.request is None or reply.request is None:
        return None
    # What the message's request already held is no result of it (the model's id, the page's settings).
    sent = _sent(entry)
    values = {
        v: p for v, p in (paths_by_value(entry.answer) if entry.answer else {}).items() if v not in sent
    }
    extract: dict[str, str] = {}
    fill = _filler(values, conversation, message, extract)

    request = curl_request(reply.request)
    url = urlsplit(reply.url)
    path = "/".join(quote(str(fill(unquote(s))), safe="{}@:$&+,;=!*'()") for s in url.path.split("/"))
    query = urlencode([(k, str(fill(v))) for k, v in parse_qsl(url.query, keep_blank_values=True)])
    out: dict[str, Any] = {
        "method": reply.method,
        "url": urlunsplit((url.scheme, url.netloc, path, _placeholders_kept(query), "")),
    }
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
    # The target's own headers go along; only what differs is added.
    own = {k.lower(): v for k, v in {**config.get("headers", {}), **config.get("secret_headers", {})}.items()}
    headers = {
        r.name: r.value
        for r in header_rows(request)
        if r.keep and r.name.lower() not in OWN_HEADERS and own.get(r.name.lower()) != r.value
    }
    headers = {k: fill_header(v, fill) for k, v in headers.items() if k.lower() != "user-agent"}
    if headers:
        out["headers"] = headers
    out["extract"] = extract
    if found.polled and found.reply_path:
        out["poll_until"] = found.reply_path
    return out


def fill_header(value: str, fill: Callable[[Any], Any]) -> str:
    """A header with the placeholders of ``fill``: a ``Referer`` names the conversation in its path."""
    return "/".join(str(fill(part)) for part in value.split("/"))
