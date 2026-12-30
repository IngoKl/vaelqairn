"""How a conversation goes on, in a recording.

The first message of a conversation and the next ones are often not the same request: the first creates the
conversation, the next go to its address, or name the message they answer. :func:`wire_next` compares the two and gives
the target what the difference needs: *Remember* for the ids that each answer gives out, and a *Next Message Request*
when one template cannot express both. A new conversation then starts with the first request again. No I/O."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any
from urllib.parse import unquote

from vaelqairn.connectors.declarative import PLACEHOLDER, render_template
from vaelqairn.connectors.declarative.http_config import NextMessageRequest
from vaelqairn.connectors.json_paths import jget
from vaelqairn.connectors.json_values import loads
from vaelqairn.importers.base import Entry, Source
from vaelqairn.importers.draft.assess import assess
from vaelqairn.importers.draft.build import analyze_requests
from vaelqairn.importers.ids import looks_like_id
from vaelqairn.importers.request import TargetImportError, import_request, url_parts
from vaelqairn.importers.trace.reply import (
    Values,
    added_headers,
    fill_url,
    filler,
    find_reply,
    followup_of,
    paths_of,
    sent_text,
)

_CID = "{{conversation_id}}"
#: What a next message may differ in from the first without needing a request of its own.
_EMPTY: dict[str, Any] = {"conversation_id": None, "remembered": {}}


def is_message(entry: Entry) -> bool:
    """Whether a request looks like one that carries a chat message."""
    return (
        entry.request is not None
        and bool(entry.request.body)
        and assess(import_request(entry.request))[0].chat_like
    )


def next_message_at(entries: list[Entry], index: int) -> int:
    """The index of the next request with a chat message (the end of the recording when there is none)."""
    return next((i for i in range(index + 1, len(entries)) if is_message(entries[i])), len(entries))


def _given_out(entries: list[Entry], index: int, replied: int) -> tuple[dict[str, str], dict[str, str]]:
    """What the answers to the first message gave out (value → path): all of it, and what only the answer to the
    message itself has. Left out is what the first request sent already, as that is the same in every conversation."""
    fixed = sent_text(entries[index])
    first = {v: p for v, p in paths_of(entries[index]).items() if v not in fixed}
    if replied == index:
        return first, first
    last = {v: p for v, p in paths_of(entries[replied]).items() if v not in fixed}
    # The follow-up's answer is read last, so a path that both have gives its value.
    answer = entries[replied].answer
    try:
        data = loads(answer.body) if answer else None
    except ValueError:  # a stream: its paths are its own
        data = None
    readable = {v: p for v, p in first.items() if p not in last.values() and jget(data, p) is None}
    return {**readable, **last}, first


def _continues_at(entries: list[Entry], index: int, given: dict[str, str]) -> int | None:
    """The first later message that sends back an id which the answers to the first one gave out."""
    host = url_parts(entries[index].url).netloc
    ids = [v for v in given if looks_like_id(v)]
    for i in range(index + 1, len(entries)):
        if url_parts(entries[i].url).netloc == host and is_message(entries[i]):
            sent = sent_text(entries[i])
            if any(v in sent for v in ids):
                return i
    return None


def _conversation_id(entry: Entry, analysis: dict[str, Any], given: dict[str, str]) -> str:
    """The recorded id of the conversation in a later message: in its address, else in the field named so, else the
    one id that its answer gives out again (the id of a message is another one each time)."""
    in_path = (unquote(s) for s in url_parts(entry.url).path.split("/"))
    if value := next((s for s in in_path if s in given and looks_like_id(s)), ""):
        return value
    value = analysis.get("conversation_value")
    if isinstance(value, (str, int)) and str(value) in given:
        return str(value)
    sent, again = sent_text(entry), paths_of(entry)
    repeated = [v for v, p in given.items() if looks_like_id(v) and v in sent and again.get(v) == p]
    return repeated[0] if len(repeated) == 1 else ""


def _replace(node: Any, old: str, new: str) -> Any:
    if isinstance(node, dict):
        return {k: _replace(v, old, new) for k, v in node.items()}
    if isinstance(node, list):
        return [_replace(v, old, new) for v in node]
    return node.replace(old, new) if isinstance(node, str) else node


def _same_request(config: dict[str, Any], later: dict[str, Any], *, omit_null: bool) -> bool:
    """Whether the later message's template, sent without the ids that a new conversation doesn't have yet (as null, or
    left out with ``omit_null``), is the first message: then it serves for both."""

    def first_turn(body: Any) -> Any:
        # Every placeholder but the ids stays as it is.
        text = json.dumps(body)
        names = {m.group(1) for m in PLACEHOLDER.finditer(text)}
        kept = {n: f"<{n}>" for n in names if n != "conversation_id" and not n.startswith("remembered.")}
        return render_template(body, {**kept, **_EMPTY}, omit_null=omit_null)

    url_ids = "{{remembered." in later["url"] or (_CID in later["url"] and _CID not in config["url"])
    return (
        not url_ids
        and not config.get("followup")
        and not later.get("followup")
        and (config["method"], config["url"], config.get("query") or {}, config["body_format"])
        == (later["method"], later["url"], later["query"], later["body_format"])
        and first_turn(config["body_template"]) == first_turn(later["body"])
    )


def wire_next(
    entries: list[Entry],
    index: int,
    replied: int,
    config: dict[str, Any],
    source: Source,
    stale: Callable[[int, Any, str], list[str]],
) -> tuple[bool, list[str]]:
    """Complete ``config`` (whose first message is at ``index``, its reply in the answer at ``replied``) with how the
    page went on. ``(whether the recording shows it and the target can do it, warnings)``. ``stale(i, body, fixed)``
    names the fields of a body that hold other recorded ids."""
    given, first = _given_out(entries, index, replied)
    at = _continues_at(entries, index, given) if given else None
    if at is None:
        return False, []
    entry = entries[at]
    requests = [import_request(e.request, i) if e.request else None for i, e in enumerate(entries[: at + 1])]
    try:
        result = analyze_requests([r for r in requests[at:] if r], 0, source=source)
    except TargetImportError:
        return False, []
    draft = result.draft
    if draft is None or draft["connector_type"] != "http_chat" or entry.request is None:
        return False, []
    then, fixed = draft["config"], sent_text(entries[index])

    has_id = config.get("conversation_mode") in ("client_id", "session_init")
    conversation = _conversation_id(entry, result.analysis, given)
    if has_id:
        conversation = ""  # the target has its id before the first message, and the templates hold it
    elif conversation in first:
        config.update(conversation_mode="server_id", conversation_id_path=first[conversation])
    remembered = Values("remembered", {v: p for v, p in given.items() if v != conversation})
    message = str(result.analysis.get("message_value") or "")
    if (
        conversation and conversation not in first
    ):  # the reply has it, not the answer the connector takes ids from
        remembered.paths[conversation] = given[conversation]
        value, conversation = conversation, ""
        then["body_template"] = _replace(then["body_template"], _CID, value)
    fill = filler([remembered], conversation, "")
    known_id = _known_id(config, entries, index) if has_id else ""
    if known_id:
        fill = filler([remembered], known_id, "")

    later: dict[str, Any] = {
        "method": then["method"],
        "url": fill_url(then["url"], fill),
        "query": {k: fill(v) for k, v in (then.get("query") or {}).items()},
        "body_format": then["body_format"],
        "body": fill(then["body_template"]),
    }
    if headers := added_headers(import_request(entry.request), config, fill):
        later["headers"] = headers
    end = next_message_at(entries, at)
    reply = find_reply(entries, at, end, message, frozenset({conversation or known_id} - {""}))
    if reply is not None:
        later["followup"] = followup_of(
            entry, entries[reply.index], reply, config, message, conversation or known_id, remembered, fixed
        )
        if later["followup"] is None:
            return False, []

    warnings: list[str] = []
    if remembered.used:
        config["remember"] = dict(remembered.used)
    omit_null = next((o for o in (False, True) if _same_request(config, later, omit_null=o)), None)
    if omit_null is not None:
        config.update(body_template=later["body"], omit_null_fields=omit_null)
        if remembered.used:
            warnings.append(
                f"Each message names what it answers: {', '.join(remembered.used)} "
                f"{'is' if len(remembered.used) == 1 else 'are'} read from the reply before (Remember)."
            )
    else:
        config["next_message"] = NextMessageRequest.model_validate(later).model_dump(mode="json")
        warnings.append(
            f"The page sends the later messages of a conversation with another request, {entry.method} "
            f"{url_parts(entry.url).path}, and so does the target (Next Message Request). A new conversation starts "
            "with the first request again."
            + (
                f" Each message names what it answers: {', '.join(remembered.used)} "
                f"{'is' if len(remembered.used) == 1 else 'are'} read from the answers before (Remember)."
                if remembered.used
                else ""
            )
        )
    if left := stale(at, later["body"], fixed):
        warnings.append(
            f"A later message still holds ids of the recorded conversation ({', '.join(left)}). If the second test "
            "message fails, look for them in the Next Message Request."
        )
    return True, warnings


def _known_id(config: dict[str, Any], entries: list[Entry], index: int) -> str:
    """The recorded id that the target's ``{{conversation_id}}`` stands for in the first message."""
    template = url_parts(config["url"]).path.split("/")
    recorded = url_parts(entries[index].url).path.split("/")
    if _CID in template and len(template) == len(recorded):
        return unquote(recorded[template.index(_CID)])
    request = entries[index].request
    if request is None:
        return ""
    value = analyze_requests([import_request(request)], 0).analysis.get("conversation_value")
    return str(value) if isinstance(value, (str, int)) else ""
