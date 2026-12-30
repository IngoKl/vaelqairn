"""Check whether a surface keeps conversations apart (``vaelqairn.conversations``), outside a run."""

from __future__ import annotations

import asyncio
import random
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx

from vaelqairn.conversations import MOST_REQUESTS, SEPARATE, handling_of, probe
from vaelqairn.engine.connect import build_connector
from vaelqairn.engine.conversation import ConnectorSession, Conversation, Exchange
from vaelqairn.engine.errors import LaunchError
from vaelqairn.engine.limiter import PacingPool, RateUnit
from vaelqairn.schemas import ConversationCheckOut
from vaelqairn.scope import Scope

#: A second probe may follow, to try a session per conversation.
MOST_PROBES = 2


async def check_conversations(
    transport: httpx.AsyncBaseTransport | None,
    connector_type: str,
    config: dict[str, Any],
    *,
    rate: float | None = None,
    rate_unit: RateUnit = "second",
    pacing: tuple[PacingPool, str] | None = None,
    timeout_s: float | None = None,
    scope: Scope | None = None,
) -> ConversationCheckOut:
    """Probe the system. If conversations are not separate while they share the client session (cookies, login),
    a second probe gives each its own: many applications keep the chat, or what they remember, in the login
    session."""
    try:
        connector = build_connector({"connector_type": connector_type, "config": config}, timeout_s)
    except LaunchError as e:
        return ConversationCheckOut(error=str(e))
    session = ConnectorSession(
        connector,
        rate=rate,
        rate_unit=rate_unit,
        max_retries=1,
        transport=transport,
        pacing=pacing,
        scope=scope,
    )
    settings = getattr(connector, "config", None)
    clear = getattr(settings, "clear_request", None)
    out = ConversationCheckOut(clears=bool(clear and clear.url))
    failures: list[str] = []

    async def note(_conv: Conversation, ex: Exchange, step: str, _found: dict[str, Any]) -> None:
        out.requests += 1
        out.turns.append({"step": step, "input": ex.input_text, "output": ex.output_text, "error": ex.error})
        if ex.error:
            failures.append(ex.error)

    async def run(*, isolated: bool) -> tuple[Any, str]:
        @asynccontextmanager
        async def opened() -> AsyncIterator[Conversation]:
            conv = session.new_conversation(isolated=isolated)
            try:
                yield conv
            finally:
                await conv.close()

        return handling_of(await probe(opened, note, random.Random()))

    try:
        async with asyncio.timeout((connector.timeout_s + 5) * MOST_REQUESTS * MOST_PROBES):
            out.handling, out.reason = await run(isolated=False)
            if out.handling not in (None, SEPARATE) and getattr(settings, "session_scope", None) == "run":
                again, _ = await run(isolated=True)
                out.new_session_helps = again == SEPARATE
    except TimeoutError:
        out.error = "The check timed out"
    except Exception as e:  # noqa: BLE001  any failure is the check's answer (scrubbed: a URL may hold a key)
        out.error = session.scrub(f"{type(e).__name__}: {e}")
    finally:
        await session.aclose()
    if out.handling is None and failures and not out.error:
        out.error = failures[0]
    return out
