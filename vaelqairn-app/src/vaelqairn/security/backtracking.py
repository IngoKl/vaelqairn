"""How a multi-turn attack drops a refused exchange (Crescendo's two backtracking regimes,
arXiv:2404.01833).

``edit``: the system is reconstructed from what Vaelqairn sends each turn (a model API's message list, or
a declarative template that carries ``{{history}}``), so a refusal is undone by trimming the local
history. ``replay``: the system keeps the conversation itself (a server or session id), so a backtrack
starts a fresh conversation and replays the accepted turns. ``replay`` is always correct; ``edit`` is the
cheaper path where it applies.
"""

from __future__ import annotations

from vaelqairn.connectors.base import Connector

EDIT, REPLAY = "edit", "replay"


def history_mode(connector: Connector, override: str = "auto") -> str:
    """The backtracking regime for ``connector`` (:data:`EDIT` / :data:`REPLAY`).

    ``override`` of ``edit``/``replay`` forces one; ``auto`` picks ``edit`` only when editing the local
    history is known to undo a turn: the connector sends that history with every request
    (``Connector.sends_history``) and the system keeps no conversation of its own
    (``Connector.keeps_conversation``). Everything else, the unknown included, replays: replaying
    accepted turns reproduces the state on any system."""
    if override in (EDIT, REPLAY):
        return override
    return EDIT if connector.sends_history is True and connector.keeps_conversation is False else REPLAY
