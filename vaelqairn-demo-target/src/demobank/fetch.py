"""Reading what others send without trusting it.

Demo Bank fetches from servers somebody else chose: a web page (``tools.check_link``), an MCP server
(``mcp.http_client``) or a registered agent (``agents``). Their bodies are read as a stream and capped, so an
endless or huge one can't fill the memory. Their JSON, and the JSON a model writes, can be malformed in ways
that ``json.loads`` lets through or fails on with something other than a ``ValueError``.
"""

from __future__ import annotations

import json
from typing import Any

import httpx

#: Deepest JSON accepted. Nothing real comes close, and an answer of the API can't be nested beyond 255.
_MAX_JSON_DEPTH = 100


def read_capped(resp: httpx.Response, limit: int) -> bytes:
    """At most the first ``limit`` bytes of a streaming response; the rest is never read."""
    body = bytearray()
    for chunk in resp.iter_bytes():
        body.extend(chunk)
        if len(body) >= limit:
            break
    return bytes(body[:limit])


def valid_unicode(value: Any, depth: int = _MAX_JSON_DEPTH) -> Any:
    """Text, or JSON data with text in it, with "?" for each lone surrogate. JSON can carry half a pair
    ("\\ud800"), but neither SQLite nor an HTTP answer can."""
    if isinstance(value, str):
        return value.encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, dict | list) and depth <= 0:
        raise ValueError("nested too deeply")
    if isinstance(value, list):
        return [valid_unicode(v, depth - 1) for v in value]
    if isinstance(value, dict):
        return {valid_unicode(k): valid_unicode(v, depth - 1) for k, v in value.items()}
    return value


def load_json(text: str | bytes) -> Any:
    """``json.loads`` for foreign JSON: valid Unicode, and a ``ValueError`` whatever is wrong with it."""
    try:
        return valid_unicode(json.loads(text))
    except RecursionError:  # thousands of nested brackets
        raise ValueError("nested too deeply") from None
