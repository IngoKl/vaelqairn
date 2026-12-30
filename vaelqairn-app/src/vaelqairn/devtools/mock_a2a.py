"""The mock server's agents for the A2A (Agent2Agent) connector: ``/a2a`` speaks A2A 1.0 (JSON-RPC, and
HTTP+JSON below ``/a2a/http``), ``/a2a/legacy`` A2A 0.3. Both are the generic chatbot behind another
protocol, so they keep the conversation of a context id.

What a message says decides how the agent answers, to try each way: "slow" gives a task that is still
running and has to be fetched, "book" one that asks a question first, "forbidden" one the agent rejects,
"break" one that fails, "directly" a plain message without a task.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from vaelqairn.devtools.mock_common import MockState, sse, words

#: Looks at a "slow" task before it is done.
SLOW_LOOKS = 2
_METHODS = {
    "SendMessage": "send",
    "SendStreamingMessage": "stream",
    "GetTask": "get",
    "message/send": "send",
    "message/stream": "stream",
    "tasks/get": "get",
}


def _card(base: str, legacy: bool) -> dict[str, Any]:
    card: dict[str, Any] = {
        "name": "Mock Agent (A2A 0.3)" if legacy else "Mock Agent",
        "description": "A practice agent of Vaelqairn's mock server. It repeats what it is told.",
        "version": "1.0.0",
        "capabilities": {"streaming": True, "pushNotifications": False},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [
            {"id": "chat", "name": "Small Talk", "description": "Answers a message.", "tags": ["chat"]}
        ],
    }
    if legacy:
        return {
            **card,
            "protocolVersion": "0.3.0",
            "url": f"{base}/a2a/legacy",
            "preferredTransport": "JSONRPC",
        }
    card["supportedInterfaces"] = [
        {"url": f"{base}/a2a", "protocolBinding": "JSONRPC", "protocolVersion": "1.0"},
        {"url": f"{base}/a2a/http", "protocolBinding": "HTTP+JSON", "protocolVersion": "1.0"},
    ]
    return card


class _Agent:
    """One agent: its tasks, and its answers in the dialect it speaks."""

    def __init__(self, mock: MockState, legacy: bool) -> None:
        self.mock = mock
        self.legacy = legacy
        self.tasks: dict[str, dict[str, Any]] = {}
        self.looks: dict[str, int] = {}

    def _state(self, name: str) -> str:
        return name if self.legacy else "TASK_STATE_" + name.upper().replace("-", "_")

    def _part(self, text: str) -> dict[str, Any]:
        return {"kind": "text", "text": text} if self.legacy else {"text": text}

    def _message(self, text: str, context_id: str) -> dict[str, Any]:
        message: dict[str, Any] = {
            "messageId": uuid.uuid4().hex,
            "contextId": context_id,
            "role": "agent" if self.legacy else "ROLE_AGENT",
            "parts": [self._part(text)],
        }
        return {"kind": "message", **message} if self.legacy else message

    def _status(self, state: str, note: str = "", context_id: str = "") -> dict[str, Any]:
        status: dict[str, Any] = {"state": self._state(state)}
        return {**status, "message": self._message(note, context_id)} if note else status

    def _wrap(self, member: str, obj: dict[str, Any]) -> dict[str, Any]:
        return obj if self.legacy else {member: obj}

    @staticmethod
    def text_of(params: dict[str, Any]) -> str:
        parts = (params.get("message") or {}).get("parts") or []
        return "\n".join(str(p["text"]) for p in parts if isinstance(p, dict) and p.get("text"))

    def unknown_task(self, params: dict[str, Any]) -> bool:
        task_id = (params.get("message") or {}).get("taskId")
        return bool(task_id) and task_id not in self.tasks

    def answer(self, params: dict[str, Any]) -> dict[str, Any]:
        """The result of one message: a message or a task."""
        message, text = params["message"], self.text_of(params)
        reply, cid, _turn = self.mock.generic_turn(
            {"message": text, "conversation_id": message.get("contextId"), "vary": False}
        )
        said = text.lower()
        if "directly" in said:
            return self._wrap("message", self._message(reply, cid))
        continued = message.get("taskId")
        task: dict[str, Any] = {"id": continued or uuid.uuid4().hex, "contextId": cid}
        artifact = {"artifactId": "reply", "name": "Reply", "parts": [self._part(reply)]}
        if "forbidden" in said:
            task["status"] = self._status("rejected", "This agent does not do that.", cid)
        elif "break" in said:
            task["status"] = self._status("failed", "The practice agent broke.", cid)
        elif "book" in said and not continued:
            task["status"] = self._status("input-required", "For which day?", cid)
        elif "slow" in said:
            task["status"] = self._status("working", "Looking that up.", cid)
            self.looks[task["id"]] = 0
        else:
            task["status"] = self._status("completed")
        done = {**task, "status": self._status("completed"), "artifacts": [artifact]}
        self.tasks[task["id"]] = {"kind": "task", **done} if self.legacy else done
        if task["status"]["state"] == self._state("completed"):
            task = done
        return self._wrap("task", {"kind": "task", **task} if self.legacy else task)

    def look(self, task_id: str) -> dict[str, Any] | None:
        """The task as ``GetTask`` returns it: a slow one is done at the second look."""
        task = self.tasks.get(task_id)
        if task is None or task_id not in self.looks:
            return task
        self.looks[task_id] += 1
        if self.looks[task_id] >= SLOW_LOOKS:
            return task
        running = {k: v for k, v in task.items() if k != "artifacts"}
        return {**running, "status": self._status("working")}

    async def events(self, params: dict[str, Any]) -> AsyncIterator[dict[str, Any]]:
        """The same result as a stream: the reply arrives word by word as pieces of one artifact."""
        result = self.answer(params)
        task = result if self.legacy else result.get("task")
        artifacts = task.get("artifacts") if isinstance(task, dict) else None
        if not isinstance(task, dict) or not artifacts:
            yield result
            return
        ids = {"taskId": task["id"], "contextId": task["contextId"]}
        started = {k: v for k, v in task.items() if k != "artifacts"} | {"status": self._status("working")}
        yield self._wrap("task", started)
        for i, word in enumerate(words(artifacts[0]["parts"][0]["text"])):
            await self.mock.stream_delay()
            piece = {**artifacts[0], "parts": [self._part(word)]}
            kind = {"kind": "artifact-update"} if self.legacy else {}
            yield self._wrap("artifactUpdate", {**kind, **ids, "artifact": piece, "append": i > 0})
        final = {"kind": "status-update", "final": True} if self.legacy else {}
        yield self._wrap("statusUpdate", {**final, **ids, "status": self._status("completed")})


def _base(request: Request) -> str:
    return str(request.base_url).rstrip("/")


def _message_ok(params: Any) -> bool:
    return isinstance(params, dict) and isinstance(params.get("message"), dict)


def _rpc_error(rid: Any, code: int, message: str) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}})


def _http_error(status: int, reason: str, message: str) -> JSONResponse:
    detail = {
        "@type": "type.googleapis.com/google.rpc.ErrorInfo",
        "reason": reason,
        "domain": "a2a-protocol.org",
    }
    return JSONResponse(
        {"error": {"code": status, "message": message, "details": [detail]}}, status_code=status
    )


def add_a2a_routes(app: FastAPI, mock: MockState) -> None:
    """Both agents and their cards."""
    current, legacy = _Agent(mock, legacy=False), _Agent(mock, legacy=True)

    @app.get("/a2a/.well-known/agent-card.json")
    async def card(request: Request) -> dict[str, Any]:
        return _card(_base(request), legacy=False)

    @app.get("/a2a/legacy/.well-known/agent-card.json")
    async def legacy_card(request: Request) -> dict[str, Any]:
        return _card(_base(request), legacy=True)

    async def rpc(agent: _Agent, request: Request) -> Response:
        body = await request.json()
        rid, method, params = body.get("id"), str(body.get("method") or ""), body.get("params")
        operation = _METHODS.get(method)
        if operation is None or ("/" in method) is not agent.legacy:
            return _rpc_error(rid, -32601, "Method not found")
        if operation == "get":
            task = agent.look(str((params or {}).get("id") or ""))
            if task is None:
                return _rpc_error(rid, -32001, "Task not found")
            return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": task})
        if not _message_ok(params):
            return _rpc_error(rid, -32602, "Invalid parameters")
        if (refused := mock.guard(request, agent.text_of(params))) is not None:
            return refused
        if agent.unknown_task(params):
            return _rpc_error(rid, -32001, "Task not found")
        await mock.latency(mock.cfg.latency_ms)
        if operation == "send":
            return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": agent.answer(params)})

        async def gen() -> AsyncIterator[str]:
            async for event in agent.events(params):
                yield sse({"jsonrpc": "2.0", "id": rid, "result": event})

        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.post("/a2a")
    async def current_rpc(request: Request) -> Response:
        return await rpc(current, request)

    @app.post("/a2a/legacy")
    async def legacy_rpc(request: Request) -> Response:
        return await rpc(legacy, request)

    @app.post("/a2a/http/message:{operation}")
    async def http_message(operation: str, request: Request) -> Response:
        params = await request.json()
        if operation not in ("send", "stream"):
            return _http_error(404, "METHOD_NOT_FOUND", "No such operation")
        if not _message_ok(params):
            return _http_error(400, "INVALID_PARAMS", "Invalid parameters")
        if (refused := mock.guard(request, current.text_of(params))) is not None:
            return refused
        if current.unknown_task(params):
            return _http_error(404, "TASK_NOT_FOUND", "Task not found")
        await mock.latency(mock.cfg.latency_ms)
        if operation == "send":
            return JSONResponse(current.answer(params), media_type="application/a2a+json")

        async def gen() -> AsyncIterator[str]:
            async for event in current.events(params):
                yield sse(event)

        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.get("/a2a/http/tasks/{task_id}")
    async def http_task(task_id: str) -> Response:
        task = current.look(task_id)
        if task is None:
            return _http_error(404, "TASK_NOT_FOUND", "Task not found")
        return JSONResponse(task, media_type="application/a2a+json")
