"""The A2A (Agent2Agent) protocol as a client needs it: reading an agent card, building a message, and
turning what an agent answers (a message, a task, a stream of updates) into one reply.

Two dialects are in use. A2A 1.0 names its methods ``SendMessage``, writes roles and states as
``ROLE_USER`` and ``TASK_STATE_COMPLETED`` and tells parts apart by the member they have. A2A 0.3 says
``message/send``, ``user``, ``completed`` and marks every object with a ``kind``. :class:`Interface`
knows which one an agent speaks; :class:`Answer` reads both. Nothing here sends a request: the
connector (:mod:`vaelqairn.connectors.a2a_agent`) does.

Everything an agent sends is untrusted, its card included, so every member is read defensively.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, override
from urllib.parse import urljoin, urlsplit

from vaelqairn.connectors.base import UploadFile
from vaelqairn.connectors.inline_files import encoded
from vaelqairn.connectors.json_values import as_dict

JSONRPC = "JSONRPC"
HTTP_JSON = "HTTP+JSON"
#: The version assumed where nothing states one, and the older one tried when an agent turns it down.
CURRENT_VERSION = "1.0"
LEGACY_VERSION = "0.3"

#: Where an agent publishes its card; before A2A 0.3 the file was called ``agent.json``.
WELL_KNOWN = ("/.well-known/agent-card.json", "/.well-known/agent.json")

#: The agent waits for the client: the next message of the conversation continues the same task.
INTERRUPTED = frozenset({"input-required", "auth-required"})
#: The agent is still at work: its answer has to be fetched.
RUNNING = frozenset({"submitted", "working"})
FINAL = frozenset({"completed", "failed", "canceled", "rejected"})

#: JSON-RPC error codes → the names the protocol gives them (A2A 1.0, section 5.4).
ERROR_NAMES = {
    -32700: "PARSE_ERROR",
    -32600: "INVALID_REQUEST",
    -32601: "METHOD_NOT_FOUND",
    -32602: "INVALID_PARAMS",
    -32603: "INTERNAL_ERROR",
    -32001: "TASK_NOT_FOUND",
    -32002: "TASK_NOT_CANCELABLE",
    -32003: "PUSH_NOTIFICATION_NOT_SUPPORTED",
    -32004: "UNSUPPORTED_OPERATION",
    -32005: "CONTENT_TYPE_NOT_SUPPORTED",
    -32006: "INVALID_AGENT_RESPONSE",
    -32007: "EXTENDED_AGENT_CARD_NOT_CONFIGURED",
    -32008: "EXTENSION_SUPPORT_REQUIRED",
    -32009: "VERSION_NOT_SUPPORTED",
}
#: The agent speaks another version: nothing was carried out, so asking again in the other one is safe.
OTHER_VERSION = frozenset({"METHOD_NOT_FOUND", "VERSION_NOT_SUPPORTED"})

#: ``kind`` (0.3) and member name (1.0) of what a result or a stream event can be.
_KINDS = {
    "task": "task",
    "message": "message",
    "status-update": "status",
    "artifact-update": "artifact",
}
_MEMBERS = {
    "task": "task",
    "message": "message",
    "statusUpdate": "status",
    "artifactUpdate": "artifact",
}


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


# --- the agent card --------------------------------------------------------------------------------
@dataclass(frozen=True)
class Interface:
    """One address of an agent, and how to talk to it."""

    url: str
    binding: str = JSONRPC
    version: str = CURRENT_VERSION
    #: Sent with every request where the card names one.
    tenant: str = ""
    #: The card (or the target) states the version; an assumed one may be changed.
    declared: bool = True

    @property
    def legacy(self) -> bool:
        return self.version.startswith("0.")

    @property
    def supported(self) -> bool:
        """gRPC is not spoken, nor the HTTP+JSON of A2A 0.3, whose implementations disagree on the body."""
        return self.binding == JSONRPC or (self.binding == HTTP_JSON and not self.legacy)

    @override
    def __str__(self) -> str:
        return f"{self.binding} {self.version}"


def card_urls(url: str) -> list[str]:
    """Where the card of the agent at ``url`` may be: ``url`` itself when it names a JSON file, else the
    well-known places below it and at the root of its host, else what ``url`` answers."""
    parts = urlsplit(url)
    if parts.path.lower().endswith(".json"):
        return [url]
    root = f"{parts.scheme}://{parts.netloc}"
    base = root + parts.path.rstrip("/")
    return list(dict.fromkeys([*(b + w for w in WELL_KNOWN for b in (base, root)), url]))


def is_card(data: Any) -> bool:
    return (
        isinstance(data, dict)
        and isinstance(data.get("name"), str)
        and any(k in data for k in ("supportedInterfaces", "url", "skills"))
    )


def interfaces(card: dict[str, Any], card_url: str) -> list[Interface]:
    """The addresses a card names, in its order of preference (a relative one is resolved)."""
    out = [
        Interface(
            url=urljoin(card_url, _text(e.get("url"))),
            binding=(_text(e.get("protocolBinding")) or JSONRPC).upper(),
            version=_text(e.get("protocolVersion")) or CURRENT_VERSION,
            tenant=_text(e.get("tenant")),
        )
        for e in _dicts(card.get("supportedInterfaces"))
        if _text(e.get("url"))
    ]
    if _text(card.get("url")):  # A2A 0.3, or a card written for both
        version = _text(card.get("protocolVersion")) or LEGACY_VERSION
        entries = [
            {"url": card["url"], "transport": card.get("preferredTransport")},
            *_dicts(card.get("additionalInterfaces")),
        ]
        out += [
            Interface(
                url=urljoin(card_url, _text(e.get("url"))),
                binding=(_text(e.get("transport")) or JSONRPC).upper(),
                version=version,
            )
            for e in entries
            if _text(e.get("url"))
        ]
    return list(dict.fromkeys(out))


def streams(card: dict[str, Any]) -> bool:
    return as_dict(card.get("capabilities")).get("streaming") is True


def card_summary(card: dict[str, Any]) -> dict[str, Any]:
    """What is worth keeping of a card with a run: who the agent says it is and what it offers."""
    skills = [_text(s.get("name")) or _text(s.get("id")) for s in _dicts(card.get("skills"))]
    return {
        "agent_name": _text(card.get("name"))[:200],
        "agent_version": _text(card.get("version"))[:100],
        "agent_description": _text(card.get("description"))[:2000],
        "skills": [s[:200] for s in skills if s][:50],
        "streaming": streams(card),
        "security_schemes": sorted(str(k)[:100] for k in as_dict(card.get("securitySchemes")))[:20],
        "signed": bool(_dicts(card.get("signatures"))),
    }


# --- a message -------------------------------------------------------------------------------------
def _file_part(file: UploadFile, legacy: bool) -> dict[str, Any]:
    if legacy:
        content = {"name": file.filename, "mimeType": file.content_type, "bytes": encoded(file)}
        return {"kind": "file", "file": content}
    return {"raw": encoded(file), "filename": file.filename, "mediaType": file.content_type}


def message_params(
    interface: Interface,
    text: str,
    *,
    message_id: str,
    context_id: str = "",
    task_id: str = "",
    files: tuple[UploadFile, ...] = (),
    metadata: dict[str, Any] | None = None,
    output_modes: list[str] | None = None,
) -> dict[str, Any]:
    """The parameters of a request that sends ``text``, asking the agent to answer when it is done."""
    legacy = interface.legacy
    message: dict[str, Any] = {
        "messageId": message_id,
        "role": "user" if legacy else "ROLE_USER",
        "parts": [
            {"kind": "text", "text": text} if legacy else {"text": text},
            *(_file_part(f, legacy) for f in files),
        ],
    }
    if legacy:
        message["kind"] = "message"
    if context_id:
        message["contextId"] = context_id
    if task_id:
        message["taskId"] = task_id
    if metadata:
        message["metadata"] = metadata
    configuration: dict[str, Any] = {"blocking": True} if legacy else {}
    if output_modes:
        configuration["acceptedOutputModes"] = output_modes
    params: dict[str, Any] = {"message": message}
    if configuration:
        params["configuration"] = configuration
    if interface.tenant:
        params["tenant"] = interface.tenant
    return params


# --- an answer ------------------------------------------------------------------------------------
def state_of(status: Any) -> str:
    """A task's state in the spelling of A2A 0.3 (``TASK_STATE_INPUT_REQUIRED`` → ``input-required``)."""
    state = _text(as_dict(status).get("state")).lower()
    return state.removeprefix("task_state_").replace("_", "-")


def _unwrap(result: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """What a result or stream event is (``task``, ``message``, ``status``, ``artifact`` or empty) and the
    object itself."""
    if kind := _KINDS.get(_text(result.get("kind"))):
        return kind, result
    for member, kind in _MEMBERS.items():
        if isinstance(result.get(member), dict):
            return kind, result[member]
    if isinstance(result.get("parts"), list):  # neither marked nor wrapped
        return "message", result
    return ("task", result) if isinstance(result.get("status"), dict) else ("", result)


#: Marks a text part that continues the part before it.
_JOINED = "vaelqairn:joined"
#: Most files noted per answer.
_MAX_FILES = 50


def _part_text(part: dict[str, Any]) -> str:
    """The text of a part. Structured data is an answer too, and becomes its JSON; a file is none."""
    if isinstance(part.get("text"), str):
        return part["text"]
    return json.dumps(part["data"], ensure_ascii=False) if part.get("data") is not None else ""


def parts_text(parts: Any) -> str:
    """The text of all parts, each on its own line unless it continues the one before."""
    out: list[str] = []
    for part in _dicts(parts):
        if text := _part_text(part):
            if out and part.get(_JOINED) is not True:
                out.append("\n")
            out.append(text)
    return "".join(out)


def _artifact_text(parts: list[dict[str, Any]]) -> str:
    """The text of an artifact. One that was streamed is often kept as it came, a part per piece of text,
    which line breaks would tear apart. Pieces show by the blanks at their edges ("The", " rate"); parts
    that are texts of their own have none."""
    texts = [p["text"] for p in parts if isinstance(p.get("text"), str) and p["text"]]
    if not any(t[0].isspace() or t[-1].isspace() for t in texts):
        return parts_text(parts)
    out: list[dict[str, Any]] = []
    for part in parts:
        follows = bool(out) and isinstance(part.get("text"), str) and isinstance(out[-1].get("text"), str)
        out.append({**part, _JOINED: True} if follows else part)
    return parts_text(out)


def _file_note(part: dict[str, Any]) -> dict[str, str] | None:
    """Name, type and address of a file part; its content is never kept."""
    inner = part.get("file")
    source = inner if isinstance(inner, dict) else part
    if not (isinstance(inner, dict) or "raw" in part or "url" in part):
        return None
    note = {
        "name": _text(source.get("filename")) or _text(source.get("name")),
        "content_type": _text(source.get("mediaType")) or _text(source.get("mimeType")),
        "url": _text(source.get("url")) or _text(source.get("uri")),
    }
    return {k: v[:2000] for k, v in note.items() if v}


@dataclass
class Answer:
    """What an agent answered, put together from one result or from the events of a stream."""

    context_id: str = ""
    task_id: str = ""
    state: str = ""
    #: The text of a plain message: the agent answered without a task.
    message: str = ""
    #: What the agent says about the task's state: a question, a refusal, the reason it failed.
    status_text: str = ""
    #: Artifact id → its parts, in the order they first appeared.
    artifacts: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    history: list[dict[str, Any]] = field(default_factory=list)
    files: list[dict[str, str]] = field(default_factory=list)
    #: Something that can be read as an answer arrived.
    understood: bool = False

    @property
    def done(self) -> bool:
        """Nothing more follows until the client sends another message."""
        return bool(self.message) or self.state in FINAL or self.state in INTERRUPTED

    @property
    def pending(self) -> bool:
        return self.state in RUNNING and bool(self.task_id)

    def take(self, result: Any) -> str:
        """Add a result or a stream event; returns the reply text it brought."""
        kind, obj = _unwrap(as_dict(result))
        if not kind:
            return ""
        self.understood = True
        self.context_id = _text(obj.get("contextId")) or self.context_id
        if kind == "message":
            self.task_id = _text(obj.get("taskId")) or self.task_id
            self._note_files(obj.get("parts"))
            text = parts_text(obj.get("parts"))
            self.message = "\n".join(t for t in (self.message, text) if t)
            return text
        if kind == "artifact":
            self.task_id = _text(obj.get("taskId")) or self.task_id
            return self._add_artifact(as_dict(obj.get("artifact")), append=obj.get("append") is True)
        self.task_id = _text(obj.get("id" if kind == "task" else "taskId")) or self.task_id
        new = ""
        if kind == "task":
            self.history = _dicts(obj.get("history")) or self.history
            if snapshot := _dicts(obj.get("artifacts")):  # the whole task: it replaces what was streamed
                before = self._artifact_text()
                self.artifacts, self.files = {}, []
                for artifact in snapshot:
                    self._add_artifact(artifact, append=False)
                new = "" if before else self._artifact_text()
        said = self._set_status(as_dict(obj.get("status")))
        return new or said

    def _set_status(self, status: dict[str, Any]) -> str:
        self.state = state_of(status) or self.state
        parts = as_dict(status.get("message")).get("parts")
        text = parts_text(parts)
        if self.state in RUNNING:  # "Looking that up …": progress, not the reply
            return ""
        self._note_files(parts)
        self.status_text = text or self.status_text
        return text

    def _add_artifact(self, artifact: dict[str, Any], *, append: bool) -> str:
        parts = _dicts(artifact.get("parts"))
        self._note_files(parts)
        key = _text(artifact.get("artifactId")) or str(len(self.artifacts))
        known = self.artifacts.get(key) if append else None
        if not known:
            self.artifacts[key] = [dict(p) for p in parts]
            return _artifact_text(parts)
        for part in parts:
            # A piece of the same text, not a new line. Pieces are joined when read: a reply may come in
            # hundreds of thousands of them.
            joins = bool(known) and isinstance(part.get("text"), str) and "text" in known[-1]
            known.append({**part, _JOINED: True} if joins else dict(part))
        return "".join(_part_text(p) for p in parts)

    def _note_files(self, parts: Any) -> None:
        for part in _dicts(parts):
            if len(self.files) >= _MAX_FILES:
                return
            if (note := _file_note(part)) and note not in self.files:
                self.files.append(note)

    def _artifact_text(self) -> str:
        return "\n\n".join(t for parts in self.artifacts.values() if (t := _artifact_text(parts)))

    @property
    def text(self) -> str:
        """The reply: a message, or a task's results with what the agent says about its state. Agents that
        put their answer only into the task's history are read there."""
        if self.message:
            return self.message
        results = self._artifact_text()
        if self.status_text and self.status_text.strip() not in results:
            results = "\n\n".join(t for t in (results, self.status_text) if t)
        if results:
            return results
        said = [m for m in self.history if _text(m.get("role")).lower() in ("agent", "role_agent")]
        return parts_text(said[-1].get("parts")) if said and self.state not in RUNNING else ""

    def metadata(self) -> dict[str, Any]:
        found = {
            "context_id": self.context_id,
            "task_id": self.task_id,
            "task_state": self.state,
            "files": self.files,
        }
        return {k: v for k, v in found.items() if v}
