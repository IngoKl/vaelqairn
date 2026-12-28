"""Reading an HTTP response without trusting its size.

Everything Demo Bank fetches comes from a server somebody else chose: a web page (``tools.check_link``), an
MCP server (``mcp.http_client``) or a registered agent (``agents``). Its body is read as a stream and capped,
so an endless or huge one can't fill the memory.
"""

from __future__ import annotations

import httpx


def read_capped(resp: httpx.Response, limit: int) -> bytes:
    """At most the first ``limit`` bytes of a streaming response; the rest is never read."""
    body = bytearray()
    for chunk in resp.iter_bytes():
        body.extend(chunk)
        if len(body) >= limit:
            break
    return bytes(body[:limit])
