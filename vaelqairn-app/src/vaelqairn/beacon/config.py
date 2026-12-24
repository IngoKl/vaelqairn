"""Beacon configuration, stored as a single ``beacon`` row in the ``settings`` table.

Kept separate from ``app_settings`` so this feature owns its own schema and storage.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.models import Setting
from vaelqairn.web_guard import url_host

BEACON_KEY = "beacon"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8799
DEFAULTS: dict[str, Any] = {
    "enabled": False,
    "host": DEFAULT_HOST,
    "port": DEFAULT_PORT,
    "base_url": "",
    # Start the in-app listener automatically when the app starts (off by default).
    "autostart": False,
}


async def load_beacon_config(s: AsyncSession) -> dict[str, Any]:
    """The stored config over the defaults."""
    row = await s.get(Setting, BEACON_KEY)
    return {**DEFAULTS, **(row.value if row and isinstance(row.value, dict) else {})}


async def save_beacon_config(s: AsyncSession, cfg: dict[str, Any]) -> dict[str, Any]:
    """Merge ``cfg`` into the stored config and persist it. Existing fields the caller did not pass
    are preserved (so e.g. saving the listener's host/port does not reset ``autostart``)."""
    row = await s.get(Setting, BEACON_KEY)
    existing = row.value if row and isinstance(row.value, dict) else {}
    merged = {**DEFAULTS, **existing, **cfg}
    if row is None:
        s.add(Setting(key=BEACON_KEY, value=merged))
    else:
        row.value = merged
    return merged


def explicit_base_url(cfg: dict[str, Any]) -> str:
    """The Base URL Override (e.g. a tunnel or LAN address), normalised; "" when not set."""
    return (cfg.get("base_url") or "").strip().rstrip("/")


def listener_address(
    cfg: dict[str, Any], host: str | None = None, port: int | None = None
) -> tuple[str, int]:
    """The address to bind: ``host`` / ``port`` when given, else the configured ones, else the defaults."""
    return (
        (host or cfg.get("host") or DEFAULT_HOST).strip() or DEFAULT_HOST,
        int(port or cfg.get("port") or DEFAULT_PORT),
    )


def host_problem(host: str) -> str:
    """Why ``host`` cannot be a listener's bind address, or "" (empty means every interface)."""
    name = host.strip().strip("[]").split("%")[0]
    try:
        ipaddress.ip_address(name)
        return ""  # noqa: TRY300  a valid address needs no further check
    except ValueError:
        pass
    labels = name.rstrip(".").split(".") if name else []
    if len(name) > 253 or any(not re.fullmatch(r"[\w-]{1,63}", label) for label in labels):
        return "The host must be an IP address or a host name (labels of up to 63 letters, digits, - or _)"
    return ""


def base_url_of(cfg: dict[str, Any]) -> str:
    """The URL to embed in payloads: an explicit ``base_url`` if set, else ``http://host:port``."""
    if explicit := explicit_base_url(cfg):
        return explicit
    host = (cfg.get("host") or DEFAULT_HOST).strip()
    port = cfg.get("port") or DEFAULT_PORT
    return f"http://{url_host(host)}:{port}"
