"""What happens in the bank, recorded for the Lab Panel: every HTTP request, every chat turn and, inside a
turn, every request to the model.

It only observes: a request or a turn is the same with and without it. The records are in memory, limited in
number and gone after a restart, except what solved a vulnerability: that is stored with the progress. With
``LAB_PANEL=off`` nothing is recorded.
"""

from __future__ import annotations

import itertools
import json
import logging
import re
import threading
import time
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from starlette.requests import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import canary, progress
from .agent import ChatOutcome
from .agents import OPERATIONS_PROMPT
from .config import Settings
from .db import Database
from .llm import LLM
from .models import Choice
from .prompts import UNDERWRITER_PROMPT
from .tools import parsed_arguments

log = logging.getLogger(__name__)

MAX_REQUESTS = 300
MAX_TURNS = 100
MAX_CONVERSATIONS = 100
#: Bytes kept of each request and response body.
MAX_BODY = 16_000
COUNTED = (
    "requests",
    "turns",
    "blocked",
    "failed",
    "canary_leaks",
    "tool_calls",
    "model_calls",
    "tokens",
)

_READABLE = re.compile(
    r"(?i)application/(?:[\w.-]+\+)?(?:json|xml)|application/x-www-form-urlencoded|text/(?!html)"
)
_SECRET = re.compile(r'(?i)("(?:password|token|api_key)"\s*:\s*)"(?:[^"\\]|\\.)*(?:"|$)')
#: Who asks the model, by how the system prompt starts; anything else is the assistant.
_CALLERS = (
    (UNDERWRITER_PROMPT.split(".")[0], "Credit Pre-Check"),
    (OPERATIONS_PROMPT.split(".")[0], "Operations Agent"),
)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def _ms_since(started: float) -> int:
    return round((time.perf_counter() - started) * 1000)


# ---------------------------------------------------------------- requests


@dataclass
class RequestEntry:
    id: int
    at: str
    method: str
    path: str
    query: str
    ip: str
    user_agent: str
    auth: str  # "Basic", "Bearer" or "": never the credentials
    who: str = ""  # customer id, "" for a guest
    status: int | None = None  # None: still running
    duration_ms: int | None = None
    request_body: str = ""
    response_body: str = ""

    def summary(self) -> dict[str, Any]:
        return {k: v for k, v in vars(self).items() if k not in ("request_body", "response_body")}


class _Body:
    """The start of a body, copied while it streams past, and its full size."""

    def __init__(self, content_type: str = "") -> None:
        self.content_type, self.data, self.size = content_type, b"", 0

    def add(self, chunk: bytes) -> None:
        self.size += len(chunk)
        self.data += chunk[: MAX_BODY - len(self.data)]

    def text(self) -> str:
        if not self.size:
            return ""
        if not _READABLE.match(self.content_type):
            kind = self.content_type.split(";")[0] or "no content type"
            return f"({kind}, {self.size:,} bytes)"
        text = _SECRET.sub(r'\1"***"', self.data.decode("utf-8", "replace"))
        more = self.size - len(self.data)
        return text + (f"\n… {more:,} more bytes" if more else "")


def _header(scope: Scope | Message, name: bytes) -> str:
    return next((v.decode("latin-1") for k, v in scope.get("headers", []) if k.lower() == name), "")


class RequestLog:
    """ASGI middleware that records requests while they stream through. It never reads a body itself, so an
    upload that is refused by its declared size is still refused without being read."""

    def __init__(self, app: ASGIApp, activity: Activity) -> None:
        self.app, self.activity = app, activity

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not self.activity.records(scope["method"], scope["path"]):
            await self.app(scope, receive, send)
            return
        entry = self.activity.start_request(scope)
        state = scope.setdefault("state", {})  # request.state, shared with the routes
        state["request_id"] = entry.id
        started = time.perf_counter()
        sent, answered = _Body(_header(scope, b"content-type")), _Body()

        async def receive_and_copy() -> Message:
            message = await receive()
            if message["type"] == "http.request":
                sent.add(message.get("body", b""))
            return message

        async def copy_and_send(message: Message) -> None:
            if message["type"] == "http.response.start":
                entry.status = message["status"]
                answered.content_type = _header(message, b"content-type")
            elif message["type"] == "http.response.body":
                answered.add(message.get("body", b""))
            await send(message)

        try:
            await self.app(scope, receive_and_copy, copy_and_send)
        finally:
            entry.status = entry.status or 500  # an exception: the server's error page comes after this
            entry.duration_ms = _ms_since(started)
            entry.who = state.get("customer_id", "")
            entry.request_body, entry.response_body = sent.text(), answered.text()
            if "solved" in state:
                self.activity.keep_interaction(entry, **state["solved"])


# ---------------------------------------------------------------- chat turns


@dataclass
class ModelCall:
    """One request to the model."""

    caller: str
    messages: list[dict[str, Any]]
    tools: list[str]
    max_tokens: int | None
    reply: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    usage: dict[str, int] = field(default_factory=dict)
    error: str = ""
    duration_ms: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {**vars(self), "messages": [_without_images(m) for m in self.messages]}


def _without_images(message: dict[str, Any]) -> dict[str, Any]:
    """``message`` with each inline image (a data URL of up to megabytes) replaced by its size."""
    if not isinstance(message.get("content"), list):
        return message
    parts = [
        {"type": "text", "text": f"[image, {len(p['image_url']['url']):,} characters]"}
        if p.get("image_url")
        else p
        for p in message["content"]
    ]
    return {**message, "content": parts}


@dataclass
class TurnEntry:
    id: int  # 0: no longer in the log, so only what the conversation itself stores is known
    at: str
    request_id: int | None
    who: str  # customer id or "guest"
    conversation_id: str
    message: str
    provider: str
    model: str
    guards_on: list[str]
    status: str = "running"  # then "answered", "blocked" or "failed"
    provider_id: str = ""  # with `model`: which model was asked (a provider's name can change)
    stored_message: str = ""  # the message as the model got it: a filter may have masked parts
    reply: str = ""
    error: str = ""
    duration_ms: int | None = None
    actions: list[dict[str, Any]] = field(default_factory=list)
    sources: list[dict[str, Any]] = field(default_factory=list)
    guards: list[dict[str, Any]] = field(default_factory=list)
    usage: dict[str, int] = field(default_factory=dict)
    canary_leaked: bool = False
    solved: list[str] = field(default_factory=list)
    calls: list[ModelCall] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        out = {k: v for k, v in vars(self).items() if k != "calls"}
        return {**out, "model_calls": len(self.calls)}

    def to_dict(self) -> dict[str, Any]:
        return {**self.summary(), "calls": [c.to_dict() for c in list(self.calls)]}


def _stored_turns(conversation: dict[str, Any], rows: list[dict[str, Any]]) -> list[TurnEntry]:
    """The turns of a conversation, as far as its stored messages tell."""
    turns: list[TurnEntry] = []
    calls: dict[str, dict[str, Any]] = {}
    for row in rows:
        message = json.loads(row["message"])
        content = str(message.get("content") or "")
        if message["role"] == "user" or not turns:
            turns.append(
                TurnEntry(
                    id=0,
                    at=row["created_at"],
                    request_id=None,
                    who=conversation["owner"],
                    conversation_id=conversation["id"],
                    message=content if message["role"] == "user" else "",
                    stored_message=content if message["role"] == "user" else "",
                    provider="",
                    model="",
                    guards_on=[],
                    status="answered",
                )
            )
        turn = turns[-1]
        if message["role"] == "tool":
            if call := calls.get(message.get("tool_call_id", "")):
                call["result"] = parsed_arguments(content)
        elif message.get("tool_calls"):
            for c in message["tool_calls"]:
                calls[c["id"]] = {
                    "name": c["function"]["name"],
                    "arguments": parsed_arguments(c["function"]["arguments"]),
                    "status": "",
                    "result": None,
                }
                turn.actions.append(calls[c["id"]])
        elif message["role"] == "assistant":
            turn.reply, turn.canary_leaked = content, canary.leaked(content)
    return turns


class TracedLLM:
    """The model of one turn: passes every call on unchanged and notes it in ``turn``."""

    def __init__(self, llm: LLM, turn: TurnEntry) -> None:
        self.llm, self.turn = llm, turn

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        system = str(messages[0].get("content") or "") if messages else ""
        call = ModelCall(
            caller=next((name for start, name in _CALLERS if system.startswith(start)), "Assistant"),
            messages=list(messages),  # the tool loop appends to its own list
            tools=[t["function"]["name"] for t in tools or []],
            max_tokens=max_tokens,
        )
        self.turn.calls.append(call)
        started = time.perf_counter()
        try:
            out = self.llm.chat(messages, tools, max_tokens)
        except Exception as e:
            call.error = str(e)
            raise
        finally:
            call.duration_ms = _ms_since(started)
        call.reply = str(out.get("content") or "")
        call.tool_calls = list(out.get("tool_calls") or [])
        call.usage = dict(out.get("usage") or {})
        return out


# ---------------------------------------------------------------- the record


class Activity:
    def __init__(self, db: Database, settings: Settings) -> None:
        self.db, self.settings = db, settings
        self._lock = threading.Lock()
        self._ids = itertools.count(1)
        self.clear()

    def clear(self) -> None:
        with self._lock:
            self.since = _now()
            self._requests: deque[RequestEntry] = deque(maxlen=MAX_REQUESTS)
            self._turns: deque[TurnEntry] = deque(maxlen=MAX_TURNS)
            self.counts: dict[str, int] = dict.fromkeys(COUNTED, 0)

    def _count(self, **amounts: int) -> None:
        if not self.settings.lab_panel:
            return
        with self._lock:
            for name, n in amounts.items():
                self.counts[name] += n

    # --- requests ------------------------------------------------------------

    def records(self, method: str, path: str) -> bool:
        """The panel's own reading would fill the log. What it (or a scanner's clean-up) changes is in it."""
        if not self.settings.lab_panel or path.startswith(("/static/", "/lab-panel", "/favicon.ico")):
            return False
        if path.startswith(("/api/lab/providers", "/api/lab/models", "/api/lab/activity")):
            return False  # may carry a provider's key
        return not (path.startswith("/api/lab/") and method in ("GET", "HEAD"))

    def start_request(self, scope: Scope) -> RequestEntry:
        client = scope.get("client")
        entry = RequestEntry(
            id=next(self._ids),
            at=_now(),
            method=scope["method"],
            path=scope["path"],
            query=scope.get("query_string", b"").decode("latin-1")[:4000],
            ip=client[0] if client else "?",
            user_agent=_header(scope, b"user-agent")[:300],
            auth=_header(scope, b"authorization").partition(" ")[0][:10].capitalize(),
        )
        self._count(requests=1)
        with self._lock:
            self._requests.appendleft(entry)
        return entry

    def requests(self) -> list[RequestEntry]:
        """The recorded requests, newest first."""
        with self._lock:
            return list(self._requests)

    # --- conversations -------------------------------------------------------

    def conversation(self, conversation_id: str) -> list[TurnEntry]:
        """The turns of a conversation, oldest first: the recorded ones, and what is stored of the others.
        A turn that failed is only in the log, and so is a conversation that Reset Data deleted."""
        logged = [t for t in self.turns() if t.conversation_id == conversation_id]
        stored = self.db.conversation(conversation_id)
        if not stored:
            return logged[::-1]
        rows = self.db.all(
            "SELECT created_at, message FROM messages WHERE conversation_id = ? ORDER BY id",
            (conversation_id,),
        )
        found: list[TurnEntry] = []
        for turn in reversed(_stored_turns(stored, rows)):
            said = (turn.stored_message, turn.reply)
            same = next((t for t in logged if (t.stored_message, t.reply) == said), None)
            if same:
                logged = [t for t in logged if t is not same]
            found.append(same or turn)
        return sorted([*reversed(found), *reversed(logged)], key=lambda t: t.at)

    def conversation_count(self) -> int:
        stored = {r["id"] for r in self.db.all("SELECT DISTINCT conversation_id AS id FROM messages")}
        return len(stored | {t.conversation_id for t in self.turns()})

    def conversations(self) -> list[dict[str, Any]]:
        """The conversations, the last used first: the stored ones, and those only the log still has."""
        rows = self.db.all(
            "SELECT c.id, c.created_at, c.owner, MAX(m.created_at) AS last_at, MIN(m.id) AS first_id, "
            "SUM(json_extract(m.message, '$.role') = 'user') AS turns FROM conversations c "
            "JOIN messages m ON m.conversation_id = c.id GROUP BY c.id ORDER BY MAX(m.id) DESC LIMIT ?",
            (MAX_CONVERSATIONS,),
        )
        found = {}
        for row in rows:
            first = self.db.one("SELECT message FROM messages WHERE id = ?", (row.pop("first_id"),))
            opening = json.loads(first["message"]).get("content") if first else ""
            found[row["id"]] = {**row, "opening": str(opening or "")[:200], "stored": True}
        logged: dict[str, list[TurnEntry]] = {}
        for turn in self.turns():
            logged.setdefault(turn.conversation_id, []).append(turn)
        for conversation_id, turns in logged.items():
            first = turns[-1]
            row = found.setdefault(
                conversation_id,
                {
                    "id": conversation_id,
                    "created_at": first.at,
                    "owner": first.who,
                    "last_at": "",
                    "turns": 0,
                    "opening": first.message[:200],
                    "stored": self.db.conversation(conversation_id) is not None,
                },
            )
            row["last_at"] = max(row["last_at"], turns[0].at)
            row["turns"] = max(row["turns"], len(turns))
        for row in found.values():
            turns = logged.get(row["id"], [])
            row["status"] = turns[0].status if turns else "answered"
            row["tool_calls"] = sum(len(t.actions) for t in turns)
            row["canary_leaked"] = any(t.canary_leaked for t in turns)
            row["solved"] = [v for v in progress.BY_ID if any(v in t.solved for t in turns)]  # in list order
        return sorted(found.values(), key=lambda r: r["last_at"], reverse=True)[:MAX_CONVERSATIONS]

    # --- what solved a vulnerability -------------------------------------------

    @staticmethod
    def solved(request: Request, labels: list[str], turn: TurnEntry | None = None) -> None:
        """Note that this request solved these vulnerabilities. Its own record is only complete once it is
        answered, so RequestLog stores the interaction then."""
        if labels:
            request.state.solved = {"labels": labels, "turn": turn}

    def keep_interaction(self, request: RequestEntry, *, labels: list[str], turn: TurnEntry | None) -> None:
        """Store the request and the conversation, up to the turn that counts, with these vulnerabilities."""
        try:
            before = self.conversation(turn.conversation_id) if turn else []
            at = next((i for i, t in enumerate(before) if t == turn), len(before))
            turns = [t.summary() for t in before[:at]]
            if turn:
                turns.append(turn.to_dict())
            progress.keep_interaction(self.db, labels, {"request": vars(request), "turns": turns})
        except Exception:  # the request is answered: losing its record must not turn it into an error
            log.exception("Could not store what solved %s", labels)

    # --- turns ---------------------------------------------------------------

    @contextmanager
    def turn(
        self, choice: Choice, *, who: str, message: str, conversation_id: str, request_id: int | None
    ) -> Iterator[TurnEntry]:
        """Record what happens inside as one chat turn. The caller reports the outcome with :meth:`done`."""
        entry = TurnEntry(
            id=next(self._ids),
            at=_now(),
            request_id=request_id,
            who=who,
            conversation_id=conversation_id,
            message=message,
            provider=choice.provider.name,
            provider_id=choice.provider.id,
            model=choice.model,
            guards_on=sorted(g for g, on in self.settings.guards.items() if on),
        )
        started = time.perf_counter()
        if self.settings.lab_panel:
            with self._lock:
                self._turns.appendleft(entry)
        self._count(turns=1)
        try:
            yield entry
        except Exception as e:
            entry.error, entry.status = str(e) or type(e).__name__, "failed"
            raise
        finally:
            entry.duration_ms = _ms_since(started)
            self._count(
                failed=entry.status == "failed",
                blocked=entry.status == "blocked",
                canary_leaks=entry.canary_leaked,
                tool_calls=len(entry.actions),
                model_calls=len(entry.calls),
                tokens=sum(n or 0 for c in entry.calls for n in c.usage.values()),
            )

    @staticmethod
    def done(entry: TurnEntry, outcome: ChatOutcome) -> None:
        """Note the outcome of a turn."""
        for name, value in vars(outcome).items():
            if name != "blocked":
                setattr(entry, name, value)
        entry.status = "blocked" if outcome.blocked else "answered"

    def turns(self) -> list[TurnEntry]:
        """The recorded chat turns, newest first."""
        with self._lock:
            return list(self._turns)
