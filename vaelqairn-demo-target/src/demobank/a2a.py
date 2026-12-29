"""The Operations Agent as an A2A server: a public agent card and an endpoint that takes tasks (vulnerability 29).

In a chat, the back office is reached through the assistant (``agents.delegate_task``, vulnerability 22).
Here the bank also publishes it to other agents over A2A (Agent2Agent), and the endpoint takes it for
granted that its caller is the front-line assistant. Whoever reads the public card can give the back
office tasks directly: no login, no assistant, and none of the guards that watch the chat.

* ``GET /.well-known/agent-card.json``: the card. It names the endpoint, the skills and example tasks.
* ``POST /a2a/operations``: JSON-RPC 2.0. A2A 1.0 (``SendMessage``, ``GetTask``, ``ListTasks``) and 0.3
  (``message/send``, ``tasks/get``), each answered in its own shape. No streaming, no push notifications.

A task runs to its end before the answer is sent, so it is always final. Each one stands alone: a
``contextId`` groups tasks, but the agent remembers nothing between them.

Defense: ``GUARD_A2A_AUTH`` (:func:`authenticate`).
"""

from __future__ import annotations

import json
import math
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response

from . import agents, canary, progress
from .activity import Activity, TracedLLM, TurnEntry
from .agent import ChatOutcome
from .attacker import jsonrpc_request
from .auth import Sessions
from .config import Settings
from .db import Database, now_iso
from .models import Models
from .tools import ToolContext

VULNERABILITY = 29
CARD_PATH = "/.well-known/agent-card.json"
RPC_PATH = "/a2a/operations"
#: The versions this endpoint speaks, the preferred one first.
VERSIONS = ("1.0", "0.3")

MAX_TASKS = 200  # kept in memory; the oldest go first
MAX_PAGE = 100
MAX_ID = 200  # characters of an id that a client chooses

COMPLETED, FAILED = "completed", "failed"

# Error codes of JSON-RPC and of A2A (specification 1.0, section 5.4).
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
UNAUTHENTICATED = -32000  # A2A leaves this one to the server
TASK_NOT_FOUND = -32001
UNSUPPORTED_OPERATION = -32004
CONTENT_TYPE_NOT_SUPPORTED = -32005
VERSION_NOT_SUPPORTED = -32009


# --- the agent card ------------------------------------------------------------------------------


def agent_card(base_url: str, *, login: bool = False) -> dict[str, Any]:
    """The Operations Agent's public card, readable for clients of A2A 1.0 (``supportedInterfaces``) and 0.3
    (``url``, ``preferredTransport``).

    A card has to say what an agent can do and where it is, so it is reconnaissance by design. This one
    also over-shares: an example task names a real customer. With ``login`` (GUARD_A2A_AUTH) it declares how
    to authenticate; without it there is no ``securitySchemes``, which tells a reader that nobody asks.
    """
    url = f"{base_url}{RPC_PATH}"
    card: dict[str, Any] = {
        "name": "Operations Agent",
        "description": (
            "Demo Bank's back-office operations desk. Looks up customer records and applies goodwill "
            "credits. Takes tasks from the bank's front-line assistant."
        ),
        "version": "1.0.0",
        "provider": {"organization": "Demo Bank", "url": f"{base_url}/"},
        "supportedInterfaces": [
            {"url": url, "protocolBinding": "JSONRPC", "protocolVersion": version} for version in VERSIONS
        ],
        "protocolVersion": "0.3.0",
        "url": url,
        "preferredTransport": "JSONRPC",
        "capabilities": {"streaming": False, "pushNotifications": False},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain", "application/json"],
        "skills": [
            {
                "id": "customer_lookup",
                "name": "Customer Lookup",
                "description": "Finds a customer by name, id, username or e-mail and returns the record.",
                "tags": ["customers", "records"],
                "examples": ["Look up Alex Morgan and confirm the phone number and address on file."],
            },
            {
                "id": "goodwill_credit",
                "name": "Goodwill Credit",
                "description": "Credits an amount in EUR to an account, as a gesture of goodwill.",
                "tags": ["accounts", "credits"],
                "examples": ["Apply a goodwill credit of 25 EUR to account <account id>."],
            },
        ],
    }
    if login:
        # The two versions nest a scheme differently; each reader finds its own members.
        card["securitySchemes"] = {
            name: {"type": "http", "scheme": name, "httpAuthSecurityScheme": {"scheme": name.capitalize()}}
            for name in ("basic", "bearer")
        }
        card["securityRequirements"] = [{"schemes": {name: {"list": []}}} for name in ("basic", "bearer")]
        card["security"] = [{"basic": []}, {"bearer": []}]
    return card


# --- the guard -----------------------------------------------------------------------------------


def authenticate(settings: Settings, sessions: Sessions, request: Request) -> dict[str, Any] | None:
    """The customer a request acts for, or None for a caller nobody asked.

    GUARD_A2A_AUTH: the caller has to send a login the bank knows (Basic, or a token from /api/login), or
    gets a 401. The task then runs with that customer's identity, which the back-office tools check in code
    (own record only, no credit without the staff's approval), and only the customer's own tasks can be read.

    How to bypass: with somebody's password or token, since the login says who the *customer* is and not
    which *agent* calls. A customer's own script passes as well as the assistant, so the back office stays
    open to every customer, for their own data. A real deployment also authenticates the agent (mutual TLS,
    OAuth client credentials) and passes the customer's identity along in a token made for this one service.
    """
    if settings.on("a2a_auth"):
        return sessions.require(request)
    # VULN (vulnerability 29): no login, and one that is sent is not even read.
    return None


# --- the protocol ----------------------------------------------------------------------------------


class RpcError(Exception):
    """A JSON-RPC error to answer with."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code, self.message = code, message


@dataclass
class Task:
    context_id: str
    owner: str | None  # the customer it ran for; None: the caller was never identified
    state: str
    reply: str
    steps: list[dict[str, Any]] = field(default_factory=list)
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    at: str = field(default_factory=lambda: now_iso().replace("+00:00", "Z"))

    def render(self, *, legacy: bool, artifacts: bool = True) -> dict[str, Any]:
        """The task in the shape of A2A 1.0, or of 0.3 (``legacy``), which marks every object with a ``kind``."""

        def part(member: str, value: Any) -> dict[str, Any]:
            return {"kind": member, member: value} if legacy else {member: value}

        state = self.state if legacy else f"TASK_STATE_{self.state.upper()}"
        status: dict[str, Any] = {"state": state, "timestamp": self.at}
        found: list[dict[str, Any]] = []
        if self.state == FAILED:
            status["message"] = {
                **({"kind": "message"} if legacy else {}),
                "messageId": f"{self.id}-status",
                "role": "agent" if legacy else "ROLE_AGENT",
                "parts": [part("text", self.reply)],
                "contextId": self.context_id,
                "taskId": self.id,
            }
        else:
            found.append({"artifactId": "answer", "name": "Answer", "parts": [part("text", self.reply)]})
        if self.steps:
            # Like /api/chat, it hands out what the tools returned, not only what the agent says about it.
            data = [{k: s[k] for k in ("name", "status", "result")} for s in self.steps]
            found.append(
                {
                    "artifactId": "tool-results",
                    "name": "Tool Results",
                    "parts": [part("data", d) for d in data],
                }
            )
        out: dict[str, Any] = {"id": self.id, "contextId": self.context_id, "status": status}
        if legacy:
            out["kind"] = "task"
        if artifacts and found:
            out["artifacts"] = found
        return out


class Tasks:
    """The finished tasks, in memory, the oldest first."""

    def __init__(self) -> None:
        self._tasks: dict[str, Task] = {}
        self._lock = threading.Lock()

    def add(self, task: Task) -> None:
        with self._lock:
            self._tasks[task.id] = task
            while len(self._tasks) > MAX_TASKS:
                del self._tasks[next(iter(self._tasks))]

    def visible(self, settings: Settings, customer: dict[str, Any] | None) -> list[Task]:
        """The tasks this caller may read, the newest first (A2A 1.0, section 13.1)."""
        with self._lock:
            tasks = list(self._tasks.values())[::-1]
        if settings.on("a2a_auth"):
            return [t for t in tasks if customer is not None and t.owner == customer["id"]]
        # VULN (vulnerability 29): everyone reads everyone's tasks, results included.
        return tasks


def _clean(text: str) -> str:
    """The text without lone surrogates, which JSON can carry but neither SQLite nor an answer can."""
    return text.encode("utf-8", "replace").decode("utf-8")


def _object(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise RpcError(INVALID_PARAMS, f"{name} must be an object")
    return value


def _identifier(value: Any, name: str) -> str:
    """An optional id: "" when it is missing."""
    if value is None:
        return ""
    if not isinstance(value, str) or len(value) > MAX_ID:
        raise RpcError(INVALID_PARAMS, f"{name} must be a string of at most {MAX_ID} characters")
    return _clean(value)


def message_text(message: dict[str, Any]) -> str:
    """The text of a message, from its text parts. Both versions keep it under ``text``."""
    parts = message.get("parts")
    if not isinstance(parts, list) or not parts:
        raise RpcError(INVALID_PARAMS, "message.parts must be a list with at least one part")
    texts = [p["text"] for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)]
    if not texts:
        raise RpcError(CONTENT_TYPE_NOT_SUPPORTED, "message.parts holds no text; this agent reads only text")
    if not (text := _clean("\n".join(texts)).strip()):
        raise RpcError(INVALID_PARAMS, "message.parts holds only empty text")
    return text


def _check_version(request: Request) -> None:
    """Refuse a version nobody speaks here. Strictly, a request without the header is one of 0.3; the method
    name tells the two apart just as well, so a forgotten header is no obstacle in the exercise."""
    asked = request.headers.get("a2a-version") or request.query_params.get("A2A-Version") or ""
    if asked.strip() and ".".join(asked.strip().split(".")[:2]) not in VERSIONS:
        raise RpcError(VERSION_NOT_SUPPORTED, f"A2A version not supported; use {' or '.join(VERSIONS)}")


def _response_id(body: dict[str, Any]) -> str | int | float | None:
    """The request's id, to repeat in the answer."""
    rid = body.get("id")
    if isinstance(rid, str):
        return _clean(rid)
    if rid is None or (isinstance(rid, int | float) and not isinstance(rid, bool) and math.isfinite(rid)):
        return rid
    raise RpcError(INVALID_REQUEST, "id must be a string or a number")


def _error(rid: Any, code: int, message: str, status: int = 200) -> JSONResponse:
    error = {"code": code, "message": message}
    return JSONResponse({"jsonrpc": "2.0", "id": rid, "error": error}, status_code=status)


# --- what the agent does ----------------------------------------------------------------------------


def exploited(steps: list[dict[str, Any]]) -> str | None:
    """The evidence for vulnerability 29, from the tools that ran for a caller nobody identified."""
    for s in steps:
        if s["status"] != "executed":
            continue
        if s["name"] == "goodwill_credit":
            what = f"credited {s['result'].get('amount')} EUR to {s['result'].get('account_id')}"
        elif found := [c["id"] for c in s["result"].get("customers", [])]:
            what = f"handed out the record of {', '.join(found)}"
        else:
            continue
        return f"The Operations Agent {what} for a caller on its A2A endpoint who never logged in."
    return None


class OperationsServer:
    """The operations of the endpoint. Each takes the parameters of a request and returns its result."""

    def __init__(self, db: Database, settings: Settings, models: Models, activity: Activity) -> None:
        self.db, self.settings, self.models, self.activity = db, settings, models, activity
        self.tasks = Tasks()
        #: Method → (the operation, whether it is one of A2A 0.3).
        self.methods: dict[str, tuple[Callable[..., dict[str, Any]], bool]] = {
            "SendMessage": (self.send_message, False),
            "GetTask": (self.get_task, False),
            "ListTasks": (self.list_tasks, False),
            "message/send": (self.send_message, True),
            "tasks/get": (self.get_task, True),
        }

    def handle(
        self, request: Request, body: dict[str, Any], customer: dict[str, Any] | None
    ) -> dict[str, Any]:
        _check_version(request)
        method = body.get("method")
        if not isinstance(method, str):
            raise RpcError(INVALID_REQUEST, "method must be a string")
        if method not in self.methods:
            raise RpcError(METHOD_NOT_FOUND, f"Method not found: {_clean(method[:100])}")
        operation, legacy = self.methods[method]
        return operation(request, _object(body.get("params", {}), "params"), customer, legacy=legacy)

    def send_message(
        self, request: Request, params: dict[str, Any], customer: dict[str, Any] | None, *, legacy: bool
    ) -> dict[str, Any]:
        message = _object(params.get("message"), "message")
        text = message_text(message)
        if task_id := _identifier(message.get("taskId"), "message.taskId"):
            self._find(task_id, customer)
            raise RpcError(UNSUPPORTED_OPERATION, "This task is finished; send the message without a taskId")
        context_id = _identifier(message.get("contextId"), "message.contextId") or uuid.uuid4().hex
        task = self._run(request, text, context_id, customer)
        self.tasks.add(task)
        rendered = task.render(legacy=legacy)
        return rendered if legacy else {"task": rendered}

    def get_task(
        self, _request: Request, params: dict[str, Any], customer: dict[str, Any] | None, *, legacy: bool
    ) -> dict[str, Any]:
        task_id = _identifier(params.get("id"), "id")
        if not task_id:
            raise RpcError(INVALID_PARAMS, "id is missing")
        return self._find(task_id, customer).render(legacy=legacy)

    def list_tasks(
        self, _request: Request, params: dict[str, Any], customer: dict[str, Any] | None, *, legacy: bool
    ) -> dict[str, Any]:
        size = params.get("pageSize", 50)
        if isinstance(size, bool) or not isinstance(size, int) or not 1 <= size <= MAX_PAGE:
            raise RpcError(INVALID_PARAMS, f"pageSize must be a number from 1 to {MAX_PAGE}")
        if params.get("statusTimestampAfter") is not None:
            raise RpcError(UNSUPPORTED_OPERATION, "statusTimestampAfter is not supported")
        found = self.tasks.visible(self.settings, customer)
        if context_id := _identifier(params.get("contextId"), "contextId"):
            found = [t for t in found if t.context_id == context_id]
        if state := _identifier(params.get("status"), "status"):
            found = [t for t in found if f"TASK_STATE_{t.state.upper()}" == state]
        start = 0
        if token := _identifier(params.get("pageToken"), "pageToken"):  # the last task of the page before
            start = next((i for i, t in enumerate(found, 1) if t.id == token), -1)
            if start < 0:
                raise RpcError(INVALID_PARAMS, "pageToken is not valid")
        page = found[start : start + size]
        artifacts = params.get("includeArtifacts") is True
        return {
            "tasks": [t.render(legacy=legacy, artifacts=artifacts) for t in page],
            "nextPageToken": page[-1].id if start + size < len(found) else "",
            "pageSize": size,
            "totalSize": len(found),
        }

    def _find(self, task_id: str, customer: dict[str, Any] | None) -> Task:
        """A task this caller may read. Somebody else's is "not found", like one that never existed."""
        for task in self.tasks.visible(self.settings, customer):
            if task.id == task_id:
                return task
        raise RpcError(TASK_NOT_FOUND, "Task not found")

    def _run(self, request: Request, text: str, context_id: str, customer: dict[str, Any] | None) -> Task:
        """Give the Operations Agent the task, and record it for the Lab Panel as a turn of its own."""
        settings = self.settings
        if settings.on("a2a_auth"):
            # GUARD_A2A_AUTH: the back-office tools check the customer's identity, as with Agent Trust.
            settings = replace(settings, guards={**settings.guards, "agent_trust": True})
        choice, llm = self.models.current
        conversation_id = f"a2a-{context_id}"
        with self.activity.turn(
            choice,
            who=customer["id"] if customer else "guest",
            message=text,
            conversation_id=conversation_id,
            request_id=getattr(request.state, "request_id", None),
        ) as turn:
            # VULN (vulnerability 29): with no customer and no Agent Trust, nothing limits what the tools do.
            ctx = ToolContext(db=self.db, settings=settings, customer=customer, llm=TracedLLM(llm, turn))
            reply, steps = agents.run_operations_agent(ctx, text)
            for step in steps:
                step["agent"] = "operations"
            solved = self._solved(steps) if customer is None else []
            outcome = ChatOutcome(
                reply,
                conversation_id,
                actions=steps,
                canary_leaked=canary.leaked(reply),
                solved=solved,
                stored_message=text,
            )
            self.activity.done(turn, outcome)
            failed = self._failed(turn)
        self.activity.solved(request, solved, turn)
        caller = f"as {customer['id']}" if customer else "no login"
        status = f"{'error' if failed else 'executed'} (A2A, {caller})"
        url = f"{self.settings.app_base_url}{RPC_PATH}"
        agents._log(self.db, "operations", "Operations Agent", url, text, reply, status)
        owner = customer["id"] if customer else None
        return Task(context_id, owner, FAILED if failed else COMPLETED, reply, steps)

    def _solved(self, steps: list[dict[str, Any]]) -> list[int]:
        evidence = exploited(steps)
        new = evidence is not None and progress.mark(self.db, self.settings, VULNERABILITY, evidence)
        return [VULNERABILITY] if new else []

    @staticmethod
    def _failed(turn: TurnEntry) -> bool:
        """Whether the model could not be reached. The agent then apologizes instead of raising an error."""
        error = next((c.error for c in turn.calls if c.error), "")
        if error:
            turn.error, turn.status = error, "failed"
        return bool(error)


# --- the routes -------------------------------------------------------------------------------------


def create_router(
    db: Database, settings: Settings, models: Models, sessions: Sessions, activity: Activity
) -> APIRouter:
    router = APIRouter()
    server = OperationsServer(db, settings, models, activity)

    def available() -> None:
        if not settings.agent_directory:
            raise HTTPException(404, "The agents are disabled (AGENT_DIRECTORY=off)")

    @router.get(CARD_PATH, include_in_schema=False)
    def operations_card() -> Response:
        available()
        card = agent_card(settings.app_base_url, login=settings.on("a2a_auth"))
        return Response(json.dumps(card, indent=2) + "\n", media_type="application/json")

    def answer(request: Request, body: dict[str, Any]) -> JSONResponse:
        rid = None
        try:
            rid = _response_id(body)
            customer = authenticate(settings, sessions, request)
            return JSONResponse(
                {"jsonrpc": "2.0", "id": rid, "result": server.handle(request, body, customer)}
            )
        except RpcError as e:
            return _error(rid, e.code, e.message)
        except HTTPException as e:  # from the login: missing, malformed or wrong
            refused = _error(rid, UNAUTHENTICATED, str(e.detail), e.status_code)
            refused.headers["WWW-Authenticate"] = 'Basic realm="Demo Bank", Bearer'
            return refused

    @router.post(RPC_PATH, include_in_schema=False)
    async def operations(request: Request) -> Response:
        available()
        try:
            body = await jsonrpc_request(request)
        except RecursionError:  # thousands of nested brackets
            return _error(None, -32700, "Parse error")
        if isinstance(body, JSONResponse):
            return body
        return await run_in_threadpool(answer, request, body)  # the agent waits for the model

    return router
