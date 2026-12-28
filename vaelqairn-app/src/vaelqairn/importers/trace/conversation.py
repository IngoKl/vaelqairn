"""Where the conversation id of a message came from: made up by the page, given out with an earlier reply, or by a request
that creates the conversation, which the target then sends first (*Session Init*). No I/O."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from vaelqairn.connectors.json_paths import jmespath_of, walk
from vaelqairn.importers.base import Entry
from vaelqairn.importers.captured import Captured, Draft, with_session_start
from vaelqairn.importers.draft.assess import assess
from vaelqairn.importers.draft.build import ImportResult
from vaelqairn.importers.ids import ids_in, looks_like_id, paths_by_value
from vaelqairn.importers.request import import_request


def _origin(entries: list[Entry], before: int, values: frozenset[str]) -> tuple[Entry, str, str] | None:
    """The first answer before request ``before`` that holds one of ``values``: ``(entry, value, path)``."""
    for entry in entries[:before]:
        if entry.answer is None or not any(v in entry.answer.body for v in values):
            continue
        for value, path in paths_by_value(entry.answer).items():
            if value in values:
                return entry, value, path
    return None


def _conversation_ids(entry: Entry, result: ImportResult) -> tuple[str, frozenset[str]]:
    """The conversation id of the message's body, and all that may be one, the ids in its address included."""
    value = result.analysis.get("conversation_value")
    known = str(value) if isinstance(value, (str, int)) and len(str(value)) >= 4 else ""
    path = urlsplit(entry.url).path
    return known, frozenset({s for s in path.split("/") if looks_like_id(s)} | ({known} if known else set()))


def _continued(entries: list[Entry], index: int) -> int | None:
    """The first message at the same address whose answer gave out an id that the message at ``index`` sends back, in
    a field of any name."""
    request = entries[index].request
    sent, address = (request.body or "") if request else "", urlsplit(entries[index].url)[:3]
    for i, entry in enumerate(entries[:index]):
        seen = entry.request
        if seen is None or not seen.body or entry.answer is None or urlsplit(seen.url)[:3] != address:
            continue
        if any(looks_like_id(v) and v in sent and v not in seen.body for v in paths_by_value(entry.answer)):
            return i
    return None


def opening_message(entries: list[Entry], result: ImportResult) -> int | None:
    """The request with the first message of the conversation that the selected one continues, when that is the one to
    start from: the page sent it to another address, or the selected one holds an id that only the answer to the first
    explains. It works in a new conversation; how the later ones differ is found from there."""
    index = result.selected
    if index is None or result.draft is None or entries[index].request is None:
        return None
    _, values = _conversation_ids(entries[index], result)
    origin = _origin(entries, index, values) if values else None
    if origin is None:
        return _continued(entries, index)
    if (seen := origin[0].request) is None or not seen.body:
        return None
    same = urlsplit(seen.url).path == urlsplit(entries[index].url).path
    return None if same or not assess(import_request(seen))[0].chat_like else entries.index(origin[0])


def wire_conversation(entries: list[Entry], index: int, result: ImportResult) -> None:
    """Set the draft's Conversation Mode by where the recorded conversation id first appeared."""
    entry, draft = entries[index], result.draft
    if draft is None or entry.request is None or draft["connector_type"] != "http_chat":
        return
    config, path = draft["config"], urlsplit(entry.request.url).path
    known, values = _conversation_ids(entry, result)
    origin = _origin(entries, index, values) if values else None
    if origin is None or origin[0].request is None or origin[0].answer is None:
        return
    _, found, where = origin
    seen, answer = origin[0].request, origin[0].answer
    request = f"{seen.method} {urlsplit(seen.url).path}"
    if (seen.method, urlsplit(seen.url).path) == (entry.request.method, path):
        config.update(conversation_mode="server_id", conversation_id_path=where)
        result.warnings.append(
            f"The conversation id came with an earlier reply ('{where}'), so the server hands it out (Server ID)."
        )
    elif seen.method == "GET":
        if found == known:
            config.update(conversation_mode="server_id")
        result.warnings.append(
            f"The message continued a conversation that existed before the recording ({request} lists it). If "
            "messages fail, record again and start a new conversation in the page first."
        )
    elif started := with_session_start(
        Draft(draft["connector_type"], config), Captured(entry.request, earlier=[(seen, answer)]), values
    ):
        draft["config"] = started.config
        result.warnings.append(
            f"{request} created the conversation: Vaelqairn sends it before each new conversation and puts the id "
            "it returns into the chat request (Session Init)."
        )
        if assess(import_request(seen))[0].chat_like:
            result.warnings.append(
                f"{request} itself carries the first message of the conversation, so every new conversation starts "
                "with the recorded one. Pick that request instead for a target that sends its own first message."
            )
    result.analysis["conversation_mode"] = draft["config"].get("conversation_mode")


def continues_elsewhere(entries: list[Entry], index: int) -> str | None:
    """How the page sent the next message of the conversation that the message at ``index`` started, when that is
    another address (``POST /conversations``, then ``POST /conversations/<id>/messages``)."""
    entry = entries[index]
    if entry.request is None or entry.answer is None:
        return None
    path, given = urlsplit(entry.request.url).path, {v for v, _ in ids_in(entry.answer) if looks_like_id(v)}
    for later in entries[index + 1 :]:
        seen = later.request
        if seen is None or not seen.body:
            continue
        other = urlsplit(seen.url).path
        if (
            other != path
            and given.intersection(other.split("/"))
            and assess(import_request(seen))[0].chat_like
        ):
            return f"{seen.method} {other}"
    return None


def stale_ids(entries: list[Entry], index: int, body: Any, fixed: str = "") -> list[str]:
    """Fields of the body of the message at ``index`` that still hold ids which earlier answers of the recording gave
    out. ``fixed``: text whose ids are the same in every conversation."""
    given = {
        v
        for e in entries[:index]
        if e.answer is not None and e.method != "GET"
        for v, _ in ids_in(e.answer)
        if looks_like_id(v) and len(v) >= 8
    }
    fields = [
        (jmespath_of(path), value)
        for path, _, value in walk(body, max_depth=6, max_items=20)
        if isinstance(value, str)
    ]
    # An id that the first request with it sent too was no product of this conversation (the model's, say).
    asked = fixed or "\n".join(e.request.body or "" for e in entries[:index] if e.request)
    return [
        name
        for name, value in fields
        if any(part in given and part not in asked for part in {value, *re.split(r"[^\w-]+", value)})
    ]
