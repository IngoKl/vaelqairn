"""Where the conversation id of a message came from: made up by the page, given out with an earlier reply, or by a request
that creates the conversation, which the target then sends first (*Session Init*). No I/O."""

from __future__ import annotations

import re
from typing import Any

from vaelqairn.connectors.json_paths import KeyPath, jmespath_of, walk
from vaelqairn.connectors.json_values import loads
from vaelqairn.importers.base import Entry
from vaelqairn.importers.captured import Captured, Draft, with_session_start
from vaelqairn.importers.draft.assess import assess
from vaelqairn.importers.draft.body import CONVERSATION_ID, UUID, id_format
from vaelqairn.importers.draft.build import ImportResult
from vaelqairn.importers.draft.configs import CARRIED_ID
from vaelqairn.importers.ids import ids_in, looks_like_id, paths_by_value
from vaelqairn.importers.request import import_request, url_parts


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
    path = url_parts(entry.url).path
    return known, frozenset({s for s in path.split("/") if looks_like_id(s)} | ({known} if known else set()))


def _continued(entries: list[Entry], index: int) -> int | None:
    """The first message at the same address whose answer gave out an id that the message at ``index`` sends back, in
    a field of any name."""
    request = entries[index].request
    sent, address = (request.body or "") if request else "", url_parts(entries[index].url)[:3]
    for i, entry in enumerate(entries[:index]):
        seen = entry.request
        if seen is None or not seen.body or entry.answer is None or url_parts(seen.url)[:3] != address:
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
    same = url_parts(seen.url).path == url_parts(entries[index].url).path
    return None if same or not assess(import_request(seen))[0].chat_like else entries.index(origin[0])


def wire_conversation(entries: list[Entry], index: int, result: ImportResult) -> None:
    """Set the draft's Conversation Mode by where the recorded conversation id first appeared."""
    entry, draft = entries[index], result.draft
    if draft is None or entry.request is None or draft["connector_type"] != "http_chat":
        return
    config, path = draft["config"], url_parts(entry.request.url).path
    known, values = _conversation_ids(entry, result)
    origin = _origin(entries, index, values) if values else None
    if origin is None or origin[0].request is None or origin[0].answer is None:
        return
    _, found, where = origin
    seen, answer = origin[0].request, origin[0].answer
    request = f"{seen.method} {url_parts(seen.url).path}"
    if (seen.method, url_parts(seen.url).path) == (entry.request.method, path):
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
    mode = draft["config"].get("conversation_mode")
    if mode != "client_id":  # the note written for one request alone no longer describes the draft
        result.warnings[:] = [w for w in result.warnings if not w.startswith(CARRIED_ID)]
    result.analysis["conversation_mode"] = mode


#: How many later messages are compared with the first, and how many ids of its body.
_MAX_LATER, _MAX_IDS = 5, 20


def _json_body(entry: Entry) -> Any:
    """The parsed JSON body of a request (None for any other body)."""
    body = entry.request.body if entry.request else None
    if not body or body.lstrip()[:1] not in ("{", "["):
        return None
    try:
        return loads(body)
    except ValueError:
        return None


def _at(body: Any, path: KeyPath) -> Any:
    for key in path:
        try:
            body = body[key]
        except (KeyError, IndexError, TypeError):
            return None
    return body


def _holds(node: Any, values: frozenset[str]) -> bool:
    if isinstance(node, dict):
        return any(_holds(v, values) for v in node.values())
    if isinstance(node, list):
        return any(_holds(v, values) for v in node)
    return isinstance(node, str) and node in values


def _swap(node: Any, values: frozenset[str], new: str) -> Any:
    if isinstance(node, dict):
        return {k: _swap(v, values, new) for k, v in node.items()}
    if isinstance(node, list):
        return [_swap(v, values, new) for v in node]
    return new if isinstance(node, str) and node in values else node


def _later_messages(entries: list[Entry], index: int) -> list[tuple[int, Any]]:
    """``(index, JSON body)`` of the next messages that went where the one at ``index`` did."""
    first, found = entries[index], []
    for i in range(index + 1, len(entries)):
        seen = entries[i].request
        if seen is None or seen.method != first.method or url_parts(seen.url)[:3] != url_parts(first.url)[:3]:
            continue
        body = _json_body(entries[i])
        if body is not None and assess(import_request(seen))[0].chat_like:
            found.append((i, body))
            if len(found) == _MAX_LATER:
                break
    return found


def _known_before(entries: list[Entry], before: int, value: str, *, answers_only: bool = False) -> bool:
    """Whether the recording holds ``value`` before request ``before``: in an answer, or in a request."""
    for entry in entries[:before]:
        if entry.answer is not None and value in entry.answer.body:
            return True
        seen = entry.request
        if not answers_only and seen is not None and (value in seen.url or value in (seen.body or "")):
            return True
    return False


def wire_page_ids(entries: list[Entry], index: int, result: ImportResult) -> None:
    """Ids that the page made up itself, told by what the later messages of the recording did with them.

    A UUID (or 32 hex digits) of the first message that nothing before it held, no answer and no request, is the
    page's own. When every later message to the same address repeats it, it names the conversation: the target makes
    one per conversation (*Client ID*). When every later message has another UUID in its place, none of them given
    out by an answer, it names the message: ``{{uuid}}``. The name of the field plays no part."""
    entry, draft = entries[index], result.draft
    if draft is None or entry.request is None or draft["connector_type"] != "http_chat":
        return
    config, first = draft["config"], _json_body(entry)
    later = _later_messages(entries, index) if first is not None else []
    templates = [config.get("body_template"), (config.get("next_message") or {}).get("body")]
    if not later or not isinstance(templates[0], (dict, list)):
        return
    made = [
        (path, value)
        for path, _, value in walk(first, max_depth=6, max_items=20)
        if isinstance(value, str) and id_format(value) and _holds(templates, frozenset({value}))
    ][:_MAX_IDS]
    kept: list[tuple[KeyPath, str]] = []
    fresh: list[tuple[KeyPath, frozenset[str]]] = []
    for path, value in made:
        if value in entry.request.url or _known_before(entries, index, value):
            continue
        then = [(i, _at(body, path)) for i, body in later]
        if all(v == value for _, v in then):
            kept.append((path, value))
        elif (
            id_format(value) == "uuid"
            and all(isinstance(v, str) and id_format(v) == "uuid" for _, v in then)
            and len({value, *(v for _, v in then)}) == len(then) + 1
            and not any(_known_before(entries, i, v, answers_only=True) for i, v in then)
        ):
            fresh.append((path, frozenset({value, *(v for _, v in then)})))

    def swap(values: frozenset[str], new: str) -> None:
        config["body_template"] = _swap(config["body_template"], values, new)
        if isinstance(config.get("next_message"), dict):
            config["next_message"]["body"] = _swap(config["next_message"]["body"], values, new)

    for path, values in fresh:
        swap(values, UUID)
        result.warnings.append(
            f"'{jmespath_of(path)}' held an id that the page made up and that was another one in every recorded "
            f"message; it is now a fresh {UUID} per message."
        )
    names = ", ".join(f"'{jmespath_of(path)}'" for path, _ in kept)
    free = config.get("conversation_mode") == "stateless" and not _holds(
        templates, frozenset({CONVERSATION_ID})
    )
    if len(kept) == 1 and free:
        path, value = kept[0]
        fmt = id_format(value)
        swap(frozenset({value}), CONVERSATION_ID)
        config.update(conversation_mode="client_id", client_id_format=fmt)
        result.analysis.update(
            conversation_field=jmespath_of(path), conversation_value=value, conversation_mode="client_id"
        )
        result.warnings.append(
            f"{names} held an id that no answer gave out and that every recorded message repeated: the page made it "
            "up for the conversation. The draft lets Vaelqairn generate a new one per conversation (Conversation "
            f"Mode Client ID, as a {'UUID' if fmt == 'uuid' else '32-digit hex id'} like the recorded one). If it "
            "is a fixed id of the application instead (an assistant, a workspace), put the recorded value back and "
            "set the Conversation Mode to Stateless."
        )
    elif len(kept) > 1 and free:
        result.warnings.append(
            f"{names} held ids that no answer gave out and that every recorded message repeated. If one of them "
            f"names the conversation, replace it with {CONVERSATION_ID} in the Body Template and set the "
            "Conversation Mode to Client ID; as it is, every message of every conversation sends the recorded ones."
        )


def continues_elsewhere(entries: list[Entry], index: int) -> str | None:
    """How the page sent the next message of the conversation that the message at ``index`` started, when that is
    another address (``POST /conversations``, then ``POST /conversations/<id>/messages``)."""
    entry = entries[index]
    if entry.request is None or entry.answer is None:
        return None
    path, given = url_parts(entry.request.url).path, {v for v, _ in ids_in(entry.answer) if looks_like_id(v)}
    for later in entries[index + 1 :]:
        seen = later.request
        if seen is None or not seen.body:
            continue
        other = url_parts(seen.url).path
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
