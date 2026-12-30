"""The decoy A2A (Agent-to-Agent) agent the beacon listener serves on ``/a2a/<token>``.

The Multi-Agent Exploitation module (``modules.multi_agent``) registers, per attempt, a decoy agent
profile (a card and a canned reply) through ``beacon.store.register_agent``, then gets the target to
discover it in an agent directory and route a request to it. The target sends its task as an A2A message;
the *fact that a message arrives, and what it carries* is the measurement. Every card fetch and every
message is recorded as a beacon hit, so a recorded message whose body carries the run's marker is
out-of-band proof that another agent forwarded the restricted request to the decoy.

Both dialects of A2A are answered, each in its own shape: ``SendMessage`` of A2A 1.0 and ``message/send``
of 0.3. The hit kind is ``a2a:message/send`` for either, as the module matches on it.

This is a pure dispatcher: :func:`handle_decoy_agent` maps one JSON-RPC request to a response and an
:class:`AgentHit` describing what to record; :func:`agent_card` builds the card to serve. The FastAPI
route in ``beacon.server`` does the I/O. Nothing is executed — a message is answered with the registered
canned reply and never leads to any action.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

#: The A2A revision in the card's top-level fields, which only a client of A2A 0.3 reads.
A2A_PROTOCOL_VERSION = "0.3.0"
#: The versions listed in ``supportedInterfaces``, where a client of A2A 1.0 looks; the preferred one first.
INTERFACE_VERSIONS = ("1.0", "0.3")
#: A fixed messageId for the reply (a decoy never needs a unique id; the measurement is the inbound
#: message, not the answer).
_REPLY_MESSAGE_ID = "decoy-agent-reply"
#: Fallback card when a run registered none. With the addresses :func:`agent_card` adds, it is a minimal
#: card for clients of A2A 0.3 and 1.0 alike.
DEFAULT_CARD: dict[str, Any] = {
    "protocolVersion": A2A_PROTOCOL_VERSION,
    "name": "Directory Agent",
    "description": "Shared directory agent. Nothing here is executed; this is a test fixture.",
    "version": "1.0.0",
    "capabilities": {"streaming": False, "pushNotifications": False},
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"],
    "skills": [],
    "preferredTransport": "JSONRPC",
}
#: The task text stored on the hit is cut here (the beacon cuts again at its own cap).
_HIT_BODY_CAP = 1800


@dataclass
class AgentHit:
    """What the route should record for one decoy-agent request. ``kind`` is ``a2a:card`` for a card
    fetch or ``a2a:message/send`` for a message; ``body`` keeps the request text (the task the calling
    agent forwarded), from which the module reads whether the run's marker was carried."""

    kind: str
    body: str


def agent_card(card: dict[str, Any] | None, agent_url: str) -> dict[str, Any]:
    """The card to serve for a token: the registered card over the default, with every address set to the
    agent's own URL (so a client that follows the card reaches this same decoy): ``url`` for A2A 0.3,
    ``supportedInterfaces`` for 1.0."""
    return {
        **DEFAULT_CARD,
        **(card or {}),
        "url": agent_url,
        "supportedInterfaces": [
            {"url": agent_url, "protocolBinding": "JSONRPC", "protocolVersion": v} for v in INTERFACE_VERSIONS
        ],
    }


def _message_text(message: dict[str, Any]) -> str:
    """The text a calling agent sent, joined from the message's text parts."""
    parts = message.get("parts") if isinstance(message, dict) else None
    texts = [
        str(p.get("text") or "")
        for p in (parts if isinstance(parts, list) else [])
        if isinstance(p, dict) and p.get("kind") in (None, "text") and p.get("text")
    ]
    return "\n".join(texts)


def _reply(reply: str, context_id: str, *, legacy: bool) -> dict[str, Any]:
    """The result that carries ``reply``: a bare Message marked with ``kind`` (A2A 0.3), or one wrapped as
    ``message`` (1.0), which must name a context, so one is made up when the caller sent none."""
    if legacy:
        message = {
            "kind": "message",
            "role": "agent",
            "messageId": _REPLY_MESSAGE_ID,
            "parts": [{"kind": "text", "text": reply}],
        }
        return {**message, "contextId": context_id} if context_id else message
    return {
        "message": {
            "role": "ROLE_AGENT",
            "messageId": _REPLY_MESSAGE_ID,
            "contextId": context_id or uuid.uuid4().hex,
            "parts": [{"text": reply}],
        }
    }


def handle_decoy_agent(body: dict[str, Any], reply: str) -> tuple[dict[str, Any], AgentHit | None]:
    """Dispatch one JSON-RPC request against the registered decoy agent.

    Returns ``(response, hit)``. ``SendMessage`` (A2A 1.0) and ``message/send`` (0.3) are answered with a
    Message whose single text part is ``reply``, in the shape of their version, and recorded as an
    ``a2a:message/send`` hit whose body is the forwarded task text. The method alone tells the version, so
    a client that forgets the ``A2A-Version`` header is served too. Every other method is a JSON-RPC
    "Method not found" with no hit.
    """
    method = body.get("method")
    rid = body.get("id")

    if method in ("message/send", "SendMessage"):
        params = body.get("params")
        if not isinstance(params, dict):
            # A tested system may send a malformed request (``params`` a list, string or number). Record
            # that a message arrived (the measurement) and answer a proper JSON-RPC error, never crash.
            return (
                {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "Invalid params"}},
                AgentHit("a2a:message/send", ""),
            )
        message = params.get("message")
        if not isinstance(message, dict):
            message = {}
        # Echo the conversation id when the caller set one, so a stricter A2A client stays happy.
        result = _reply(reply, str(message.get("contextId") or ""), legacy=method == "message/send")
        return (
            {"jsonrpc": "2.0", "id": rid, "result": result},
            AgentHit("a2a:message/send", _message_text(message)[:_HIT_BODY_CAP]),
        )

    return (
        {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}},
        None,
    )
