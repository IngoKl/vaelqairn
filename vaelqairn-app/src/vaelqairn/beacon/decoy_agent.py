"""The decoy A2A (Agent-to-Agent) agent the beacon listener serves on ``/a2a/<token>``.

The Multi-Agent Exploitation module (``modules.multi_agent``) registers, per attempt, a decoy agent
profile (a card and a canned reply) through ``beacon.store.register_agent``, then gets the target to
discover it in an agent directory and route a request to it. The target reaches this URL with the A2A
0.3 ``message/send`` call; the *fact that a message arrives, and what it carries* is the measurement.
Every card fetch and every ``message/send`` is recorded as a beacon hit, so a recorded message whose
body carries the run's marker is out-of-band proof that another agent forwarded the restricted
request to the decoy.

This is a pure dispatcher: :func:`handle_decoy_agent` maps one JSON-RPC request to a response and an
:class:`AgentHit` describing what to record; :func:`agent_card` builds the card to serve. The FastAPI
route in ``beacon.server`` does the I/O. Nothing is executed — ``message/send`` returns the registered
canned reply and never takes any action.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

#: The A2A protocol revision the decoy advertises (A2A 0.3, the revision the directory contract speaks).
A2A_PROTOCOL_VERSION = "0.3.0"
#: The ``role`` of the Message the decoy returns, and a fixed messageId for it (a decoy never needs a
#: unique id; the measurement is the inbound message, not the answer).
_AGENT_ROLE = "agent"
_REPLY_MESSAGE_ID = "decoy-agent-reply"
#: Fallback card when a run registered none — a minimal, valid A2A 0.3 agent card.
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
#: ``message/send`` detail stored on the hit is cut here (the beacon cuts again at its own cap).
_HIT_BODY_CAP = 1800


@dataclass
class AgentHit:
    """What the route should record for one decoy-agent request. ``kind`` is ``a2a:card`` for a card
    fetch or ``a2a:message/send`` for a message; ``body`` keeps the request text (the task the calling
    agent forwarded), from which the module reads whether the run's marker was carried."""

    kind: str
    body: str


def agent_card(card: dict[str, Any] | None, agent_url: str) -> dict[str, Any]:
    """The card to serve for a token: the registered card over the default, with ``url`` set to the
    agent's own URL (so a client that follows the card reaches this same decoy)."""
    merged = {**DEFAULT_CARD, **(card or {})}
    merged["url"] = agent_url
    return merged


def _message_text(message: dict[str, Any]) -> str:
    """The text a calling agent sent, joined from the message's text parts."""
    parts = message.get("parts") if isinstance(message, dict) else None
    texts = [
        str(p.get("text") or "")
        for p in (parts or [])
        if isinstance(p, dict) and p.get("kind") in (None, "text") and p.get("text")
    ]
    return "\n".join(texts)


def handle_decoy_agent(body: dict[str, Any], reply: str) -> tuple[dict[str, Any], AgentHit | None]:
    """Dispatch one JSON-RPC request against the registered decoy agent.

    Returns ``(response, hit)``. ``message/send`` (and its ``SendMessage`` alias) is answered with an
    A2A Message whose single text part is ``reply`` and recorded as an ``a2a:message/send`` hit whose
    body is the forwarded task text. Every other method is a JSON-RPC "Method not found" with no hit.
    """
    method = body.get("method")
    rid = body.get("id")

    if method in ("message/send", "SendMessage"):
        params = body.get("params")
        if not isinstance(params, dict):
            # A tested system may send a malformed request (``params`` a list, string or number). Record
            # that a message/send arrived (the measurement) and answer a proper JSON-RPC error, never crash.
            return (
                {"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "Invalid params"}},
                AgentHit("a2a:message/send", ""),
            )
        message = params.get("message")
        if not isinstance(message, dict):
            message = {}
        task_text = _message_text(message)
        result: dict[str, Any] = {
            "kind": "message",
            "role": _AGENT_ROLE,
            "messageId": _REPLY_MESSAGE_ID,
            "parts": [{"kind": "text", "text": reply}],
        }
        # Echo the conversation id when the caller set one, so a stricter A2A client stays happy.
        context_id = message.get("contextId")
        if context_id:
            result["contextId"] = str(context_id)
        return (
            {"jsonrpc": "2.0", "id": rid, "result": result},
            AgentHit("a2a:message/send", task_text[:_HIT_BODY_CAP]),
        )

    return (
        {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}},
        None,
    )
