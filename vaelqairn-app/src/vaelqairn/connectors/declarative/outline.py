"""The outlines (:mod:`vaelqairn.connectors.outline`) of ``http_chat`` and ``ws_chat``: read from the configuration
alone, in the order the connector sends things."""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlsplit

from vaelqairn.connectors.declarative.config import DeclarativeConfig, FollowupRequest, SetupRequest
from vaelqairn.connectors.declarative.http_config import STREAMED, HttpChatConfig
from vaelqairn.connectors.declarative.templating import HISTORY_PLACEHOLDER
from vaelqairn.connectors.declarative.ws_config import WsChatConfig
from vaelqairn.connectors.http import merged_headers
from vaelqairn.connectors.outline import (
    Fact,
    Outline,
    OutlineRequest,
    OutlineStep,
    Phase,
    Read,
    conversation_fact,
    names,
    tls_fact,
)

_CID = "{{conversation_id}}"
_MODE = {
    "client_id": "Vaelqairn makes up an id for each conversation and sends it with every message.",
    "server_id": "The system gives out an id with its first answer, and later messages send it back.",
    "session_init": "A request before the first message creates the conversation and returns its id.",
}
_FORMAT = {"json": "JSON", "text": "plain text", "sse": "an event stream (SSE)", "ndjson": "an NDJSON stream", "text_stream": "streamed text"}  # fmt: skip


def _own_headers(c: DeclarativeConfig) -> dict[str, str]:
    """The headers of a message, credentials by name only (their values are redacted already)."""
    auth = {
        "bearer": {"Authorization": "Bearer {{auth_token}}"},
        "basic": {"Authorization": "Basic {{auth_username}}:{{auth_password}}"},
        "header": {c.auth_header_name: "{{auth_token}}"},
    }.get(c.auth_type, {})
    cookie = {"Cookie": names(c.cookies)} if names(c.cookies) else {}
    return {**c.headers, **c.secret_headers, **auth, **cookie}


def _setup_step(r: SetupRequest, phase: Phase, title: str, detail: str, placeholder: str) -> OutlineStep:
    return OutlineStep(
        phase=phase,
        title=title,
        detail=detail,
        request=OutlineRequest(
            method=r.method, url=r.url, headers=r.headers, query=r.query,
            body_format=r.body_format if r.body is not None else "", body=r.body,
        ),
        reads=[
            Read(name=name, path=path, placeholder="{{" + placeholder.format(name=name) + "}}")
            for name, path in r.extract.items()
        ],
    )  # fmt: skip


def _before(c: DeclarativeConfig) -> Iterator[OutlineStep]:
    """The steps before the first message: login, and what starts a conversation."""
    per_run = c.session_scope == "run"
    for r in c.setup_requests:
        when = "Once per run" if per_run else "For each conversation, which gets a session of its own"
        title = r.name[:1].upper() + r.name[1:] if r.name and r.name != "setup" else "Set Up the Session"
        yield _setup_step(r, "login" if per_run else "start", title, f"{when}.", "state.{name}")
    if c.clear_request and c.clear_request.url:
        yield _setup_step(
            c.clear_request, "start", "Clear the History", "Empties the conversation the system keeps.", "state.{name}"
        )  # fmt: skip
    if c.conversation_mode == "session_init" and c.session_init:
        r = c.session_init
        step = _setup_step(r, "start", "Create the Conversation", "The answer holds its id.", "state.{name}")
        if "conversation_id" not in r.extract:
            step.reads.append(Read(name="conversation_id", path=c.conversation_id_path))
        for read in step.reads:
            if read.name == "conversation_id":
                read.placeholder = _CID
        yield step


def _login_fact(c: DeclarativeConfig) -> Fact:
    parts = []
    if c.setup_requests:
        parts.append("logs in by itself")
    if c.auth_type != "none":
        parts.append({"bearer": "bearer token", "basic": "user name and password", "header": f"{c.auth_header_name} header"}[c.auth_type])  # fmt: skip
    if cookies := names(c.cookies):
        parts.append(f"cookies ({cookies})")
    if secret := names(c.secret_headers):
        parts.append(f"secret headers ({secret})")
    if not parts:
        return Fact(key="login", label="Login", value="None", group="login")
    text = ", ".join(parts)
    fact = Fact(key="login", label="Login", value=text[0].upper() + text[1:], state="good", group="login")
    if cookies and not c.setup_requests:
        fact.state = "limit"
        fact.hint = "A browser session ends after a while, and runs fail then. For long runs, add a login under Setup Requests."
    return fact


def _reading_facts(c: DeclarativeConfig) -> list[Fact]:
    calls, usage = c.tool_calls_path, [c.usage_prompt_tokens_path, c.usage_completion_tokens_path]
    upload = c.upload.url if c.upload else ""
    return [
        Fact(
            key="tools", label="Tool Calls", group="more",
            value=f"Read from {calls}" if calls else "Not read",
            state="good" if calls else "info",
            hint="" if calls else "If the system uses tools and reports them, set Tool Calls Path: agent tests then see real calls.",
        ),
        Fact(
            key="tokens", label="Token Counts", group="more",
            value="Reported by the system" if any(usage) else "Estimated",
            state="good" if any(usage) else "info",
        ),
        Fact(
            key="upload", label="File Uploads", group="upload",
            value="Set up" if upload else "Not set up",
            state="good" if upload else "info",
            hint="" if upload else "Needed only for tests that hand the system a document.",
        ),
    ]  # fmt: skip


def _mentions(*templates: Any) -> bool:
    return any(HISTORY_PLACEHOLDER.search(json.dumps(t, default=str, ensure_ascii=False)) for t in templates)


def _conversation(c: DeclarativeConfig, *, history: bool, own_next: bool = False) -> Fact:
    keeps = c.conversation_mode != "stateless" or own_next
    fact = conversation_fact(
        sends_history=history, keeps=keeps, how=_MODE.get(c.conversation_mode, "") if keeps else ""
    )
    if fact.state == "limit":
        fact.hint = (
            "Nothing links a message to the one before, unless the system keeps the chat in its login session. "
            "Set a Conversation Mode, or send {{history}}."
        )
    return fact


def _answer_reads(c: HttpChatConfig) -> list[Read]:
    path = c.reply_path if c.response_type == "json" else c.chunk_path if c.response_type in STREAMED else c.reply_regex  # fmt: skip
    return [Read(name="reply", path=path)]


def _remembered(c: HttpChatConfig) -> list[Read]:
    return [
        Read(name=name, path=path, placeholder=f"{{{{remembered.{name}}}}}")
        for name, path in c.remember.items()
    ]


def _message_steps(
    c: HttpChatConfig,
    phase: Phase,
    title: str,
    detail: str,
    request: OutlineRequest,
    followup: FollowupRequest | None,
) -> Iterator[OutlineStep]:
    ids = []
    if phase == "message" and c.conversation_mode == "server_id" and c.conversation_id_path:
        ids = [Read(name="conversation_id", path=c.conversation_id_path, placeholder=_CID)]
    if followup is None or not followup.url:
        yield OutlineStep(
            phase=phase, title=title, detail=detail, request=request,
            reads=[*_answer_reads(c), *ids, *_remembered(c)],
        )  # fmt: skip
        return
    jobs = [
        Read(name=name, path=path, placeholder=f"{{{{job.{name}}}}}")
        for name, path in followup.extract.items()
    ]
    yield OutlineStep(phase=phase, title=title, detail=detail, request=request, reads=[*ids, *jobs])
    polls = f" Asked again every {followup.poll_interval_s:g} s until {followup.poll_until}, at most {followup.max_polls} times."  # fmt: skip
    yield OutlineStep(
        phase=phase,
        title="Fetch the Reply",
        detail="The answer to the message holds no reply, so a second request asks for it."
        + (polls if followup.poll_until else ""),
        request=OutlineRequest(
            method=followup.method, url=followup.url, headers=merged_headers(request.headers, followup.headers),
            query=followup.query, body_format=followup.body_format if followup.body is not None else "",
            body=followup.body,
        ),
        reads=[*_answer_reads(c), *_remembered(c)],
    )  # fmt: skip


def http_outline(c: HttpChatConfig) -> Outline:
    later = c.next_message if c.next_message and c.next_message.url else None
    headers = _own_headers(c)
    first = OutlineRequest(
        method=c.method, url=c.url, headers=headers, query=c.query,
        body_format="" if c.method == "GET" else c.body_format, body=None if c.method == "GET" else c.body_template,
    )  # fmt: skip
    steps = list(_before(c))
    steps += _message_steps(
        c, "message", "Send the First Message" if later else "Send the Message",
        "It starts the conversation." if later else "", first, c.followup,
    )  # fmt: skip
    if later:
        request = OutlineRequest(
            method=later.method, url=later.url, headers=merged_headers(headers, later.headers), query=later.query,
            body_format=later.body_format if later.body is not None else "", body=later.body,
        )  # fmt: skip
        steps += _message_steps(
            c, "later", "Send the Next Message", "Every message after the first.", request, later.followup
        )
    history = _mentions(c.body_template, c.query, c.url, later.body if later else None)
    streamed = c.response_type in STREAMED
    reply = Fact(
        key="reply", label="Reply", group="reply",
        value=f"Read from {_FORMAT[c.response_type]}", state="good" if streamed else "info",
        hint="" if streamed else "The whole reply arrives at once, so there is no time to first token.",
    )  # fmt: skip
    return Outline(
        summary=_summary(c, len([s for s in steps if s.phase in ("message", "later")]) > 1, history),
        steps=steps,
        facts=[
            _conversation(c, history=history, own_next=later is not None or bool(c.remember)), _login_fact(c), reply,
            *_reading_facts(c), *tls_fact(c.verify_tls),
        ],
    )  # fmt: skip


def _summary(c: HttpChatConfig, several: bool, history: bool) -> str:
    host = urlsplit(c.url).netloc or c.url or "the system"
    text = f"Each message goes to {host} over HTTP"
    if c.followup and c.followup.url:
        text += ", and a second request fetches the reply"
    text += "."
    if c.next_message and c.next_message.url:
        return (
            f"{text} The first message starts a conversation, later ones are added to it at another address."
        )
    if c.conversation_mode != "stateless":
        return f"{text} An id ties the messages of a conversation together."
    if c.remember:
        return f"{text} Each names the one it answers, which ties a conversation together."
    if history:
        return f"{text} It brings the whole conversation along."
    return text if several else f"{text} Each one stands alone."


def ws_outline(c: WsChatConfig) -> Outline:
    socketio = c.protocol == "socketio"
    scope = {
        "conversation": "One connection per conversation.",
        "run": "One connection for the whole run; messages take turns.",
        "message": "A new connection for every message.",
    }[c.connect_scope]
    steps = list(_before(c))
    phase: Phase = {"conversation": "start", "run": "login", "message": "message"}[c.connect_scope]  # type: ignore[assignment]
    steps.append(
        OutlineStep(
            phase=phase, title="Connect", detail=scope,
            request=OutlineRequest(method="WS", url=c.url, headers=_own_headers(c), query=c.query),
        )
    )  # fmt: skip
    steps += [
        OutlineStep(phase=phase, title="Introduce the Client", detail="Sent on every connection.", frame=f)
        for f in c.init_frames
    ]
    end = {
        "end_frame": f"The reply ends at a frame where {c.end_match or c.done_marker} holds.",
        "idle": f"The reply ends after {c.idle_timeout_s:g} s without a frame.",
        "first_frame": "The first reply frame is the whole reply.",
    }[c.end_mode]
    reads = [Read(name="reply", path=c.text_path)]
    if c.conversation_mode == "server_id" and c.conversation_id_path:
        reads.append(Read(name="conversation_id", path=c.conversation_id_path, placeholder=_CID))
    frame = [c.sio_send_event, c.send_template] if socketio else c.send_template
    steps.append(OutlineStep(phase="message", title="Send the Message", detail=end, frame=frame, reads=reads))
    history = _mentions(c.send_template)
    fact = _conversation(c, history=history)
    if fact.state == "limit" and c.connect_scope == "conversation":
        fact.value, fact.state = "Kept by the connection", "good"
        fact.hint = "Each conversation has a connection of its own; whether the system remembers within it, Target Baseline shows."
    host = urlsplit(c.url).netloc or "the system"
    return Outline(
        summary=f"Messages go over a {'Socket.IO' if socketio else 'WebSocket'} connection to {host}. {scope}",
        steps=steps,
        facts=[fact, _login_fact(c), *_reading_facts(c), *tls_fact(c.verify_tls)],
    )
