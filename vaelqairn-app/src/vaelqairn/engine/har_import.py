"""Learn a target from a HAR file (DevTools → Network → Export HAR), without sending anything.

A copied cURL command is one request. A recording also holds what came before and after it, so this finds:

* the request (or WebSocket frame) that carried a chat message, among everything the page sent;
* where its conversation id came from: made up by the page, given out with an earlier reply, or by a request that
  creates the conversation, which the target then sends first (*Session Init*);
* whether the reply came with a second request (:mod:`vaelqairn.engine.har_reply`);
* where the reply is, by reading the recorded answer the way the answer to a test message is read
  (:func:`vaelqairn.engine.learn.learn`)."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any
from urllib.parse import urlsplit

from vaelqairn.browser.drafts import Draft, ids_in, looks_like_id, opening_frames, with_session_start
from vaelqairn.browser.driver import Answer, SeenSocket, carries
from vaelqairn.browser.har import Entry, Recording, read_har
from vaelqairn.browser.messages import Captured, curl_request
from vaelqairn.connectors.curl_import import (
    CurlRequest,
    ImportResult,
    RequestSummary,
    Source,
    analyze_requests,
    assess,
    ws_kind,
)
from vaelqairn.connectors.curl_import.ws_draft import read_frame
from vaelqairn.connectors.declarative.socketio import decode_sio, sio_frame
from vaelqairn.connectors.json_paths import jmespath_of, walk
from vaelqairn.connectors.json_values import loads
from vaelqairn.engine.har_reply import find_reply, followup_of
from vaelqairn.engine.learn import CapturedResponse, LearnIn, learn

HAR = Source("a HAR file", "the file", "record a fresh HAR file")
#: Sent frames of a WebSocket that are looked at to find the one with the message.
MAX_FRAMES = 500
_CONTROL = re.compile(r"\W*(ping|pong|heartbeat|keep-?alive|\d*)\W*", re.IGNORECASE)
_CHATTY_EVENT = re.compile(r"message|msg|chat|prompt|ask|question|query|say|send", re.IGNORECASE)
#: How much a WebSocket with a chat message among its frames counts more than one of unknown use.
_FRAME_BONUS = 10

NO_LOGINS = (
    "No request in the file holds a cookie or an Authorization header: Chrome and Edge leave them out of a HAR "
    "file by default. If the chat needs a login, tick DevTools → Settings → Preferences → Network → Allow to "
    "generate HAR with sensitive data, then hold the Export HAR button down and choose the export with sensitive "
    "data. Or add the login in the target editor."
)
NO_ANSWER = (
    "The file does not hold the text of this answer (browsers leave out some streamed ones). Send a test message to "
    "learn where the reply is."
)
KNOWN_FORMAT = (
    "The answers of this API have a known format, so there is nothing to learn. Send a test message to check the "
    "access."
)


# --- which request ---------------------------------------------------------------------------------------------
def _frame_rank(frame: str, protocol: str) -> int:
    """How much a sent frame looks like a chat message; 0 for a ping, a login, a subscription."""
    found = read_frame(frame, protocol)
    value, where = str(found.get("message_value") or ""), str(found.get("message_field") or "")
    if not value.strip() or _CONTROL.fullmatch(value):
        return 0
    in_field = " · " in where if protocol == "socketio" else bool(where)
    rank = 3 if in_field else 1
    if protocol == "socketio" and _CHATTY_EVENT.search(where.split("'")[1] if "'" in where else ""):
        rank += 2
    return rank + (1 if found.get("conversation_field") else 0)


def _message_frame(sock: SeenSocket, protocol: str, message: str | None) -> str | None:
    """The frame that carried a chat message: the one with ``message``, else the most message-like one."""
    sent = [text for way, text in sock.frames if way == "sent"]
    if message and (known := next((t for t in sent if carries(t, message)), None)):
        return known
    ranked = [(_frame_rank(t, protocol), t) for t in list(dict.fromkeys(sent))[:MAX_FRAMES]]
    rank, frame = max(ranked, key=lambda r: r[0], default=(0, ""))  # ties: the first one
    return frame if rank else None


def _carries(entry: Entry, message: str) -> bool:
    if entry.socket:
        return any(way == "sent" and carries(text, message) for way, text in entry.socket.frames)
    request = entry.request
    return request is not None and (
        carries(request.body, message) or carries(urlsplit(request.url).query, message)
    )


def _worth(entry: Entry, summary: RequestSummary, frame: str | None) -> tuple[int, bool]:
    """How sure it is that this is the chat, then whether its answer can be read."""
    if entry.socket:
        return summary.score + (_FRAME_BONUS if frame else 0), len(entry.socket.frames) > 1
    streamed = "event-stream" in (entry.request.content_type if entry.request else "")
    answered = entry.answer is not None and entry.answer.status < 400
    # Telemetry gets no answer worth reading; a stream is how assistants answer.
    return summary.score + (3 if streamed else 0 if answered else -4), answered


# --- where the conversation id comes from ------------------------------------------------------------------------
def _origin(entries: list[Entry], before: int, values: frozenset[str]) -> tuple[Entry, str, str] | None:
    """The first answer before request ``before`` that holds one of ``values``: ``(entry, value, path)``."""
    for entry in entries[:before]:
        if entry.answer is None or not any(v in entry.answer.body for v in values):
            continue
        for value, path in ids_in(entry.answer):
            if value in values:
                return entry, value, path
    return None


def _conversation_ids(entry: Entry, result: ImportResult) -> tuple[str, frozenset[str]]:
    """The conversation id of the message's body, and all that may be one, the ids in its address included."""
    value = result.analysis.get("conversation_value")
    known = str(value) if isinstance(value, (str, int)) and len(str(value)) >= 4 else ""
    path = urlsplit(entry.url).path
    return known, frozenset({s for s in path.split("/") if looks_like_id(s)} | ({known} if known else set()))


def _opening_message(entries: list[Entry], result: ImportResult) -> int | None:
    """The request with the first message of the conversation that the selected one continues, when the page sent it
    to another address: the one that works in a new conversation."""
    index = result.selected
    if index is None or result.draft is None or entries[index].request is None:
        return None
    _, values = _conversation_ids(entries[index], result)
    origin = _origin(entries, index, values) if values else None
    if origin is None or (seen := origin[0].request) is None or not seen.body:
        return None
    same = urlsplit(seen.url).path == urlsplit(entries[index].url).path
    return None if same or not assess(curl_request(seen))[0].chat_like else entries.index(origin[0])


def _wire_conversation(entries: list[Entry], index: int, result: ImportResult) -> None:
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
        if assess(curl_request(seen))[0].chat_like:
            result.warnings.append(
                f"{request} itself carries the first message of the conversation, so every new conversation starts "
                "with the recorded one. Pick that request instead for a target that sends its own first message."
            )
    result.analysis["conversation_mode"] = draft["config"].get("conversation_mode")


# --- the reply with a second request, and what cannot be repeated ------------------------------------------------
def _wire_reply(entries: list[Entry], index: int, result: ImportResult, message: str) -> int:
    """The index of the request whose answer is the reply. When that is not the message's own, the draft gets a
    Follow-Up Request."""
    entry, draft = entries[index], result.draft
    if draft is None or entry.request is None or draft["connector_type"] != "http_chat":
        return index
    config = draft["config"]
    if config.get("followup"):  # an API known by its address
        return index
    end = next(
        (
            i
            for i in range(index + 1, len(entries))
            if (seen := entries[i].request) and seen.body and assess(curl_request(seen))[0].chat_like
        ),
        len(entries),
    )
    path = urlsplit(entry.request.url).path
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
        f"{urlsplit(reply.url).path}, so the target sends that after each message (Follow-Up Request)."
        + (
            f" The page repeated it until the reply was there; so does the target (Poll Until: "
            f"{followup['poll_until']}). For a reply that arrives in parts, set Poll Until to the field that says "
            "it is complete."
            if followup.get("poll_until")
            else ""
        )
    )
    return found.index


def _continues_elsewhere(entries: list[Entry], index: int) -> str | None:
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
        if other != path and given.intersection(other.split("/")) and assess(curl_request(seen))[0].chat_like:
            return f"{seen.method} {other}"
    return None


def _stale_ids(entries: list[Entry], index: int, config: dict[str, Any]) -> list[str]:
    """Body fields that still hold ids which earlier answers of the recording gave out."""
    given = {
        v
        for e in entries[:index]
        if e.answer is not None and e.method != "GET"
        for v, _ in ids_in(e.answer)
        if looks_like_id(v) and len(v) >= 8
    }
    fields = [
        (jmespath_of(path), value)
        for path, _, value in walk(config.get("body_template"), max_depth=6, max_items=20)
        if isinstance(value, str) and "{{" not in value
    ]
    # An id that the first request with it sent too was no product of this conversation (the model's, say).
    asked = "\n".join(e.request.body or "" for e in entries[:index] if e.request)
    return [
        name
        for name, value in fields
        if any(part in given and part not in asked for part in {value, *re.split(r"[^\w-]+", value)})
    ]


# --- what the recorded answer says ---------------------------------------------------------------------------------
def _as_seen(text: str, protocol: str) -> Any:
    """A received frame as the paths see it; ``None`` for a Socket.IO control packet."""
    if protocol == "socketio":
        packet = decode_sio(text[1:]) if text[:1] == "4" else None
        return sio_frame(packet) if packet else None
    try:
        return loads(text)
    except ValueError:
        return text


def _wire_socket(sock: SeenSocket, frame: str, protocol: str, result: ImportResult) -> dict[str, list[Any]]:
    """The frames around the message, as learning reads them (``greeting``, ``frames``); what the page sent on
    connecting goes into the draft, and the conversation mode follows an id the server sent."""
    at = sock.frames.index(("sent", frame))
    before, after = sock.frames[:at], sock.frames[at + 1 :]
    # The next message ends the answer to this one.
    end = next(
        (i for i, (way, t) in enumerate(after) if way == "sent" and _frame_rank(t, protocol)), len(after)
    )
    said = any(way == "sent" and _frame_rank(t, protocol) for way, t in before)
    seen = [
        [f for way, t in part if way == "received" and (f := _as_seen(t, protocol)) is not None]
        for part in (before, after[:end])
    ]
    config = result.draft["config"] if result.draft else {}
    opening = [f for f in opening_frames(sock, frame) if not _CONTROL.fullmatch(_kind(f))]
    if opening and not said:
        config["init_frames"] = opening
        result.warnings.append(
            f"The page sent {len(opening)} frame{'s' if len(opening) != 1 else ''} before the message, for example to "
            "log in: they are sent on every connection (Init Frames). Remove the ones that aren't needed."
        )
    if value := str(result.analysis.get("conversation_value") or ""):
        for f in seen[0]:
            found = dict(ids_in(Answer(200, "application/json", json.dumps(f))))
            if value in found:
                config.update(conversation_mode="server_id", conversation_id_path=found[value])
                result.analysis["conversation_mode"] = "server_id"
                break
    return {"greeting": [] if said else seen[0], "frames": seen[1]}


def _kind(frame: Any) -> str:
    return str(frame.get("type") or frame.get("event") or "-") if isinstance(frame, dict) else str(frame)


async def _learn_recorded(
    entry: Entry, result: ImportResult, frame: str | None, message: str | None
) -> tuple[dict[str, Any] | None, str | None]:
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
        frames = _wire_socket(entry.socket, frame, protocol, result)
        if not frames["frames"]:
            return None, NO_ANSWER
        answer = Answer(200, "websocket", json.dumps(frames, ensure_ascii=False))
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


# --- all of it -------------------------------------------------------------------------------------------------
def _analyze(
    recording: Recording,
    index: int | None,
    keep: dict[str, bool] | None,
    message: str | None,
    ws_frame: str | None,
) -> tuple[ImportResult, str | None]:
    """The import's result with the selected request, and the frame that carried the message."""
    entries = recording.entries
    requests = [
        curl_request(e.request, i)
        if e.request
        else CurlRequest(i, e.url, "GET", [(n, v, "-H") for n, v in e.sent_headers])
        for i, e in enumerate(entries)
    ]
    frames = {
        i: _message_frame(e.socket, ws_kind(requests[i]) or "websocket", message)
        for i, e in enumerate(entries)
        if e.socket
    }
    notes: list[str] = []
    if index is None:
        summaries = [assess(r, message)[0] for r in requests]
        pool = [
            i
            for i, s in enumerate(summaries)
            if s.chat_like and (i not in frames or _usable(i, entries, frames))
        ]
        if message:
            told = [i for i, e in enumerate(entries) if _carries(e, message)]
            pool = [i for i in told if i in pool] or told or pool
            if not told:
                notes.append(
                    f"No request in the file carries “{message[:80]}”, so the most chat-like one was taken."
                )
        index = max(pool, key=lambda i: _worth(entries[i], summaries[i], frames.get(i)), default=None)
    frame = ws_frame or (frames.get(index) if index is not None else None)
    if index is None:
        # Nothing to select: let the import say so, with the list to pick from.
        result = analyze_requests([], source=HAR)
        result.requests = [assess(r)[0] for r in requests]
    else:
        result = analyze_requests(requests, index, keep, frame, message=message, source=HAR)
    for i, summary in enumerate(result.requests):
        if i in frames and not _usable(i, entries, frames):
            summary.chat_like, summary.skip_reason = False, "no chat message among its frames"
    if not recording.has_logins:
        notes.append(NO_LOGINS)
    result.warnings[:0] = notes
    return result, frame


def _wire(entries: list[Entry], index: int, result: ImportResult, message: str | None) -> int:
    """Complete the draft with what the rest of the recording says; the index of the request with the reply."""
    _wire_conversation(entries, index, result)
    said = str(result.analysis.get("message_value") or message or "")
    replied = _wire_reply(entries, index, result, said)
    config = result.draft["config"] if result.draft else {}
    if config.get("conversation_mode") == "stateless" and (other := _continues_elsewhere(entries, index)):
        result.analysis["continues_with"] = other
        result.warnings.append(
            f"Single-turn: every message starts a new conversation. The page continues one with {other}, which a "
            "target cannot switch to after the first message, so leave out modules that need several turns."
        )
    if result.draft and (stale := _stale_ids(entries, index, config)):
        result.warnings.append(
            f"The body still holds ids of the recorded conversation ({', '.join(stale)}), which a new conversation "
            "doesn't have. If the test message fails, pick the request with the first message of a conversation."
        )
    return replied


def _keep_single_turn(result: ImportResult, recorded: dict[str, Any] | None) -> None:
    """The recording shows that a conversation goes on at another address, so the id in the answer is no use in the
    next message, which learning from the one answer would conclude."""
    if recorded is None or result.draft is None or "continues_with" not in result.analysis:
        return
    learned, config = recorded["config"], result.draft["config"]
    if learned["conversation_mode"] != config["conversation_mode"]:
        learned.update({k: config[k] for k in ("conversation_mode", "conversation_id_path", "body_template")})
        recorded["notes"] = [n for n in recorded["notes"] if "(Server ID)" not in n]


def _usable(i: int, entries: list[Entry], frames: dict[int, str | None]) -> bool:
    """A WebSocket with a message, or without recorded frames (then nobody knows)."""
    sock = entries[i].socket
    return bool(frames.get(i)) or sock is None or not sock.frames


async def import_har(
    data: Any,
    *,
    index: int | None = None,
    keep: dict[str, bool] | None = None,
    message: str | None = None,
    ws_frame: str | None = None,
) -> dict[str, Any]:
    """The answer of the cURL import (:meth:`ImportResult.to_dict`) for a parsed HAR file, plus ``recorded`` (what
    the recorded answer teaches, shaped like a test message's), ``recorded_note`` (why there is none),
    ``ws_frame`` (the frame with the message) and ``omitted`` (requests that aren't listed).

    ``index`` picks a request of the list, ``message`` is a text the user typed while recording. Raises
    :class:`~vaelqairn.browser.har.HarError` for another file."""
    recording = await asyncio.to_thread(read_har, data)
    message = (message or "").strip() or None
    result, frame = await asyncio.to_thread(_analyze, recording, index, keep, message, ws_frame)
    if (
        index is None
        and message is None
        and (first := _opening_message(recording.entries, result)) is not None
    ):
        result, frame = await asyncio.to_thread(_analyze, recording, first, keep, None, ws_frame)
    recorded = note = None
    if result.selected is not None:
        replied = await asyncio.to_thread(_wire, recording.entries, result.selected, result, message)
        recorded, note = await _learn_recorded(recording.entries[replied], result, frame, message)
        _keep_single_turn(result, recorded)
    listed = [
        r
        for r in result.requests
        if r.index == result.selected or not (r.skip_reason or "").startswith("static")
    ]
    out = result.to_dict()
    out.update(
        requests=[r.to_dict() for r in listed],
        recorded=recorded,
        recorded_note=note,
        ws_frame=frame,
        omitted=recording.omitted + len(result.requests) - len(listed),
    )
    return out
