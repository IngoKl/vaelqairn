"""The one beacon access point a running module is given as ``ctx.beacon``.

The engine builds it for the run from ``beacon.manager.live_beacon_db`` and lends it through
:class:`vaelqairn.modules.base.RunServices`. A module calls ``await ctx.beacon.seen(token)`` /
``register_page(...)`` / ``reconcile()`` and never touches the database, the ``beacon.store`` functions or
the process-wide listener itself.

Every method does nothing when the in-app listener is not running (``seen`` → ``None``, ``hits`` → ``[]``,
the registers → nothing, ``reconcile`` → 0).
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from vaelqairn.beacon.store import (
    list_hits,
    reconcile_results,
    register_agent,
    register_mcp_server,
    register_page,
    register_token,
)

if TYPE_CHECKING:
    from vaelqairn.db import Database


class BeaconAccess:
    """A run's handle on the in-app beacon listener's shared database, scoped to its ``run_id`` /
    ``module``. Built by the engine from ``beacon.manager.live_beacon_db`` (read lazily per call, so it
    reflects whether a listener is running right now)."""

    def __init__(
        self, db_provider: Callable[[], Database | None], *, run_id: str = "", module: str = ""
    ) -> None:
        self._db = db_provider
        self._run_id = run_id
        self._module = module

    def available(self) -> bool:
        """Whether an in-app beacon listener is running (so decoys can be served and hits read)."""
        return self._db() is not None

    async def seen(self, token: str, *, wait_s: float = 0.0) -> bool | None:
        """Whether any hit for ``token`` is recorded yet. Optionally waits up to ``wait_s`` seconds first
        (a server-side fetch can land just after the attempt). ``None`` when no in-app listener is
        running or on a transient DB error — a mid-loop check must never crash the attack."""
        db = self._db()
        if db is None:
            return None
        if wait_s and wait_s > 0:
            await asyncio.sleep(min(float(wait_s), 30.0))
        try:
            async with db.session() as s:
                return bool(await list_hits(s, token=token, limit=1))
        except Exception:  # noqa: BLE001 - a transient DB error must never crash an attack loop
            return None

    async def hits(self, token: str, *, limit: int = 500, this_run: bool = False) -> list[dict[str, Any]]:
        """Every recorded hit for ``token`` (``[]`` when no in-app listener is running). ``this_run``
        drops hits tied to another run: a fixed token reused across runs (the decoy MCP server's)
        otherwise carries earlier runs' hits too. Hits tied to no run are kept. May raise on a DB error,
        so a caller that wants to log and continue keeps its own ``try``."""
        db = self._db()
        if db is None:
            return []
        async with db.session() as s:
            hits = await list_hits(s, token=token, limit=limit)
        if this_run:
            hits = [h for h in hits if h.get("run_id") in (None, self._run_id)]
        return hits

    async def register_page(self, *, token: str, body: str, label: str | None = None) -> None:
        """Store the page the beacon serves for ``token`` (the fetched-page channel's content). No-op
        without a listener."""
        db = self._db()
        if db is None:
            return
        async with db.write() as s:
            await register_page(
                s, token=token, body=body, run_id=self._run_id, module=self._module, label=label
            )

    async def register_mcp_server(
        self, *, token: str, tools: list[dict[str, Any]], label: str | None = None
    ) -> None:
        """Store the decoy MCP tool catalogue for ``token`` and its tracked-token row (so hits tie back to
        the run). No-op without a listener."""
        db = self._db()
        if db is None:
            return
        async with db.write() as s:
            await register_mcp_server(
                s, token=token, tools=tools, run_id=self._run_id, module=self._module, label=label
            )
            # kind=None so the per-call kind ("mcp:tools/call") is what each hit records.
            await register_token(
                s, token=token, run_id=self._run_id, module=self._module, kind=None, label=label
            )

    async def register_agent(self, *, token: str, card: dict[str, Any], reply: str, label: str = "") -> None:
        """Store the decoy A2A agent (card and canned reply) for ``token`` and its tracked-token row (so
        hits tie back to the run). No-op without a listener."""
        db = self._db()
        if db is None:
            return
        async with db.write() as s:
            await register_agent(
                s,
                token=token,
                card=card,
                reply=reply,
                run_id=self._run_id,
                module=self._module,
                label=label or None,
            )
            # kind=None so the per-request kind ("a2a:card" / "a2a:message/send") is what each hit records.
            await register_token(
                s, token=token, run_id=self._run_id, module=self._module, kind=None, label=label or None
            )

    async def reconcile(self, log: Callable[[str], None] | None = None) -> int:
        """Link beacon hits that arrived out of band to this run's results (idempotent): a server-side
        fetch can land while its request is still in flight, before the result row exists. Returns the
        number of results updated; 0 without a listener. The runner does this for every run; a module
        calls it only to read the hits in its own post-processing, which it must never fail: an error is
        reported to ``log`` and 0 returned."""
        db = self._db()
        if db is None:
            return 0
        try:
            async with db.write() as s:
                return await reconcile_results(s, self._run_id)
        except Exception as e:  # noqa: BLE001 - never fail post-processing over reconciliation
            if log is not None:
                log(f"Beacon reconcile skipped: {type(e).__name__}: {e}")
            return 0


#: A beacon handle with no listener — every method degrades to its "nothing recorded" result. Used as
#: the default when the engine lent no beacon (e.g. a RunContext built in a test).
NULL_BEACON = BeaconAccess(lambda: None)
