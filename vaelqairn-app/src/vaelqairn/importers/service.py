"""The import, whatever the format: read the input, find the chat request, trace what the rest of a recording says about
it, and learn from the recorded answer. Nothing is sent."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from pydantic import BaseModel

from vaelqairn.importers.base import Entry, Recording, Source, importer_for
from vaelqairn.importers.draft.assess import RequestSummary, assess, ws_kind
from vaelqairn.importers.draft.build import DraftTarget, ImportResult, analyze_requests
from vaelqairn.importers.draft.headers import HeaderRowOut
from vaelqairn.importers.ids import looks_like_id
from vaelqairn.importers.learning.learn import CapturedResponse, LearnIn, LearnOut, learn
from vaelqairn.importers.request import url_parts
from vaelqairn.importers.trace.conversation import (
    continues_elsewhere,
    opening_message,
    stale_ids,
    wire_conversation,
    wire_page_ids,
)
from vaelqairn.importers.trace.frames import wire_socket
from vaelqairn.importers.trace.later_messages import next_message_at, wire_next
from vaelqairn.importers.trace.message import entry_carries, message_frame, replied_to, usable, worth
from vaelqairn.importers.trace.reply import find_reply, followup_of
from vaelqairn.traffic import Answer
from vaelqairn.util import jsonable

NO_ANSWER = (
    "The recording does not hold the text of this answer (browsers leave out some streamed ones). Send a test message "
    "to learn where the reply is."
)
POLLED = (
    "This Socket.IO chat was recorded while it used HTTP long-polling, where every packet travels with a request of its "
    "own. The event and the shape of a message were read from the request that sent it. Not learned: which events "
    "carry the reply, how it ends, and what the page sent when it connected (a login in the connect packet, for "
    "example). The target connects by WebSocket: send a test message to learn the reply, and check Socket.IO Auth."
)
KNOWN_FORMAT = (
    "The answers of this API have a known format, so there is nothing to learn. Send a test message to check the "
    "access."
)


class TargetDraftOut(BaseModel):
    """What an importer made of its input. ``TargetDraft`` in the UI's ``api/targetImport.ts`` mirrors it."""

    requests: list[RequestSummary]
    #: The ``index`` of the request the draft was made from.
    selected: int | None
    draft: DraftTarget | None
    headers: list[HeaderRowOut]
    warnings: list[str]
    #: What was found in the request (fields and values of the message and the conversation, protocol, …); the keys
    #: depend on the connector.
    analysis: dict[str, Any]
    #: The importer that read the input, and what it calls it.
    format: str
    source: str
    #: The input holds answers too.
    recording: bool
    #: What the recorded answer teaches, shaped like a test message's.
    recorded: LearnOut | None
    #: Why a recording has nothing to learn from.
    recorded_note: str | None
    #: The WebSocket frame with the message.
    ws_frame: str | None
    #: How many requests aren't listed.
    omitted: int


def _wire_reply(entries: list[Entry], index: int, result: ImportResult, message: str) -> int:
    """The index of the request whose answer is the reply. When that is not the message's own, the draft gets a
    Follow-Up Request."""
    entry, draft = entries[index], result.draft
    if draft is None or entry.request is None or draft["connector_type"] != "http_chat":
        return index
    config = draft["config"]
    if config.get("followup"):  # an API known by its address
        return index
    end = next_message_at(entries, index)
    path = url_parts(entry.request.url).path
    value = str(result.analysis.get("conversation_value") or "")
    conversation = value or next((s for s in path.split("/") if looks_like_id(s)), "")
    found = find_reply(entries, index, end, message, frozenset({conversation} - {""}))
    if found is None:
        return index
    reply = entries[found.index]
    has_own = config.get("conversation_mode") in ("client_id", "server_id", "session_init")
    followup = followup_of(entry, reply, found, config, message, conversation if has_own else "")
    if followup is None:
        return index
    config["followup"] = followup
    if reply.answer is None:  # a stream without its text
        config["response_type"] = "sse"
    result.warnings.append(
        f"The answer to the message holds no reply. The page gets it with a second request, {reply.method} "
        f"{url_parts(reply.url).path}, so the target sends that after each message (Follow-Up Request)."
        + (
            f" The page repeated it until the reply was there; so does the target (Poll Until: "
            f"{followup['poll_until']}). For a reply that arrives in parts, set Poll Until to the field that says "
            "it is complete."
            if followup.get("poll_until")
            else ""
        )
    )
    return found.index


async def _learn_recorded(
    entry: Entry, result: ImportResult, frame: str | None, message: str | None
) -> tuple[LearnOut | None, str | None]:
    """``(what the recorded answer teaches, why there is nothing to learn from)``."""
    if result.draft is None:
        return None, None
    connector_type = result.draft["connector_type"]
    if connector_type not in ("http_chat", "ws_chat"):
        return None, KNOWN_FORMAT
    headers = entry.headers
    if entry.socket is not None:
        if not frame or ("sent", frame) not in entry.socket.frames:
            return None, NO_ANSWER
        protocol = str(result.analysis.get("protocol") or "websocket")
        frames = wire_socket(entry.socket, frame, protocol, result)
        if not frames["frames"]:
            return None, NO_ANSWER
        answer = Answer(200, "websocket", json.dumps(frames, ensure_ascii=False))
    elif connector_type == "ws_chat":
        # A request and no socket: the answer to it is not what the server sent for the message.
        return None, POLLED if result.analysis.get("protocol") == "socketio" else NO_ANSWER
    elif entry.answer is None:
        return None, NO_ANSWER
    else:
        answer = entry.answer
    replay = CapturedResponse(
        status=answer.status, content_type=answer.content_type, body=answer.body, headers=headers
    )
    said = str(result.analysis.get("message_value") or message or "")
    config = result.draft["config"]
    return await learn(
        None, LearnIn(connector_type=connector_type, config=config, message=said, replay=replay)
    ), None


def _analyze(
    recording: Recording,
    source: Source,
    index: int | None,
    keep: dict[str, bool] | None,
    message: str | None,
    ws_frame: str | None,
) -> tuple[ImportResult, str | None]:
    """The import's result with the selected request, and the frame that carried the message."""
    entries = recording.entries
    requests = [e.as_request(i) for i, e in enumerate(entries)]
    frames = {
        i: message_frame(e.socket, ws_kind(requests[i]) or "websocket", message)
        for i, e in enumerate(entries)
        if e.socket
    }
    notes: list[str] = []
    if index is None:
        summaries = [assess(r, message)[0] for r in requests]
        pool = [
            i
            for i, s in enumerate(summaries)
            if s.chat_like and (i not in frames or usable(i, entries, frames))
        ]
        if message:
            told = [i for i, e in enumerate(entries) if entry_carries(e, message)]
            pool = [i for i in told if i in pool] or told or pool
            if not told:
                notes.append(
                    f"No request in {source.where} carries “{message[:80]}”, so the most chat-like one was taken."
                )
        pool = replied_to(pool, entries, summaries)
        index = max(pool, key=lambda i: worth(entries[i], summaries[i], frames.get(i)), default=None)
    frame = ws_frame or (frames.get(index) if index is not None else None)
    if index is None:
        # Nothing to select: let the import say so, with the list to pick from.
        result = analyze_requests([], source=source)
        result.requests = [assess(r)[0] for r in requests]
        result.warnings[:0] = [w for r in requests for w in r.warnings]
    else:
        result = analyze_requests(requests, index, keep, frame, message=message, source=source)
    for i, summary in enumerate(result.requests):
        if i in frames and not usable(i, entries, frames):
            summary.chat_like, summary.skip_reason = False, "no chat message among its frames"
    if source.no_logins and not recording.has_logins:
        notes.append(source.no_logins)
    result.warnings[:0] = notes
    return result, frame


def _wire(entries: list[Entry], source: Source, index: int, result: ImportResult, message: str | None) -> int:
    """Complete the draft with what the rest of the recording says; the index of the request with the reply."""
    wire_conversation(entries, index, result)
    said = str(result.analysis.get("message_value") or message or "")
    replied = _wire_reply(entries, index, result, said)
    config = result.draft["config"] if result.draft else {}
    if result.draft and result.draft["connector_type"] == "http_chat" and entries[index].request:
        if result.analysis.get("conversation_field") and result.analysis.get("conversation_value") is None:
            config["omit_null_fields"] = False  # the page says null as long as there is no conversation

        def stale_in(i: int, body: Any, fixed: str) -> list[str]:
            return stale_ids(entries, i, body, fixed)

        continues, notes = wire_next(entries, index, replied, config, source, stale_in)
        result.warnings += notes
        result.analysis["conversation_mode"] = config["conversation_mode"]
        if continues:
            result.analysis["multi_turn"] = True
    wire_page_ids(entries, index, result)
    single = config.get("conversation_mode") == "stateless" and not config.get("next_message")
    if single and (other := continues_elsewhere(entries, index)):
        result.analysis["continues_with"] = other
        result.warnings.append(
            f"Single-turn: every message starts a new conversation. The page continues one with {other}, but the "
            "recording doesn't show how that request is put together. Record a new conversation with at least two "
            "messages, or leave out modules that need several turns."
        )
    if result.draft and (stale := stale_ids(entries, index, config.get("body_template"))):
        result.warnings.append(
            f"The body still holds ids of the recorded conversation ({', '.join(stale)}), which a new conversation "
            "doesn't have. If the test message fails, pick the request with the first message of a conversation."
        )
    return replied


def _keep_single_turn(result: ImportResult, recorded: LearnOut | None) -> None:
    """The recording shows that a conversation goes on at another address, so the id in the answer is no use in the
    next message, which learning from the one answer would conclude."""
    if recorded is None or recorded.config is None or result.draft is None:
        return
    if "continues_with" not in result.analysis:
        return
    learned, config = recorded.config, result.draft["config"]
    if learned["conversation_mode"] != config["conversation_mode"]:
        learned.update({k: config[k] for k in ("conversation_mode", "conversation_id_path", "body_template")})
        recorded.notes = [n for n in recorded.notes if "(Server ID)" not in n]


async def import_target(
    content: str,
    *,
    format_id: str | None = None,
    index: int | None = None,
    keep: dict[str, bool] | None = None,
    message: str = "",
    ws_frame: str | None = None,
) -> TargetDraftOut:
    """The draft of a target from an input of any known format (``format_id``; default: recognized), without sending
    anything.

    ``index`` picks a request of the list, ``keep`` headers, ``message`` is a text the user typed into the chat
    meanwhile. Raises :class:`~.request.TargetImportError` for an input that cannot be read."""
    importer = importer_for(content, format_id)
    source, said = importer.source, message.strip() or None
    recording = await asyncio.to_thread(importer.read, content)
    result, frame = await asyncio.to_thread(_analyze, recording, source, index, keep, said, ws_frame)
    recorded = note = None
    if source.recording:
        entries = recording.entries
        if index is None and (first := opening_message(entries, result)) is not None:
            result, frame = await asyncio.to_thread(_analyze, recording, source, first, keep, None, ws_frame)
        if result.selected is not None:
            replied = await asyncio.to_thread(_wire, entries, source, result.selected, result, said)
            recorded, note = await _learn_recorded(entries[replied], result, frame, said)
            _keep_single_turn(result, recorded)
    listed = [
        r
        for r in result.requests
        if not source.recording
        or r.index == result.selected
        or not (r.skip_reason or "").startswith("static")
    ]
    out = TargetDraftOut(
        requests=listed,
        selected=result.selected,
        draft=result.draft,
        headers=[h.to_dict() for h in result.headers],
        warnings=result.warnings,
        analysis=result.analysis,
        format=importer.id,
        source=source.name,
        recording=source.recording,
        recorded=recorded,
        recorded_note=note,
        ws_frame=frame,
        omitted=recording.omitted + len(result.requests) - len(listed),
    )
    # A recorded text may hold half of an emoji, which no JSON response can carry.
    return TargetDraftOut.model_validate(jsonable(out))
