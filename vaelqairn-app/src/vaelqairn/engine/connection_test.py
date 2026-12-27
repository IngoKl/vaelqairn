"""One test message (or the inspection of an MCP server, or a website's health check) with a connector config,
to see whether a target works."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.engine.launch import LaunchError, build_connector
from vaelqairn.registry import not_installed
from vaelqairn.schemas import TargetTestOut
from vaelqairn.scope import Scope
from vaelqairn.secrets import missing_env, missing_env_message
from vaelqairn.surfaces import CONVERSATIONAL, default_kind


async def run_connection_test(
    transport: httpx.AsyncBaseTransport | None,
    connector_type: str,
    config: dict[str, Any],
    message: str,
    kind: str | None = None,
    timeout_s: float | None = None,
    scope: Scope | None = None,
) -> TargetTestOut:
    """A conversational surface gets a test message; an MCP server is inspected; any other surface (a
    website) runs its health check. ``timeout_s``: the surface's pacing timeout, which runs use in place
    of the connector's own. ``scope``: the only hosts that get a request."""
    if missing := missing_env(config):  # would be sent as empty strings (e.g. "Bearer ")
        return TargetTestOut(error=missing_env_message(missing))
    try:
        connector = build_connector({"connector_type": connector_type, "config": config}, timeout_s)
    except LaunchError as e:
        return TargetTestOut(error=str(e))
    except KeyError:
        return TargetTestOut(error=not_installed(connector_type))
    kind = kind or default_kind(connector_type)
    session = ConnectorSession(connector, transport=transport, scope=scope)
    out = TargetTestOut(warnings=connector.config_warnings() if kind in CONVERSATIONAL else [])
    try:
        async with asyncio.timeout(connector.timeout_s + 30):
            if kind == "mcp":
                # Inspect the server instead of sending a chat message. The inspection is its health
                # check; system info only once the server answered (an unreachable server would
                # otherwise be tried, and time out, once per step).
                out.mcp = await session.mcp_inspect()
                if isinstance(out.mcp, dict) and out.mcp.get("ok") is False:
                    out.error = str(out.mcp.get("error") or "Inspection failed")
                else:
                    out.system_info = await session.system_info()
            elif kind not in CONVERSATIONAL:
                out.health = await session.health_check()
                if isinstance(out.health, dict) and (
                    out.health.get("ok") is False or out.health.get("error")
                ):
                    out.error = str(out.health.get("error") or f"HTTP {out.health.get('http_status')}")
                else:
                    out.system_info = await session.system_info()
            else:
                out.health = await session.health_check()
                out.system_info = await session.system_info()
                conv = session.new_conversation(paced=False, max_retries=0)
                exchange = await conv.send(message)
                out.conversation_end = await conv.close()
                row = exchange.to_row()
                out.exchange = row
                if not exchange.ok:
                    out.error = exchange.error or exchange.outcome
    except TimeoutError:
        out.error = "Connection test timed out"
    except Exception as e:  # noqa: BLE001  any failure is the test's answer (scrubbed: a URL may hold a key)
        out.error = session.scrub(f"{type(e).__name__}: {e}")
    finally:
        await session.aclose()
    return out
