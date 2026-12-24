"""Out-of-band callback ("beacon") server and store.

A beacon is a unique URL you embed in a payload. If the target — or a tool it calls, a RAG document
it fetches, or a client that renders its output — actually requests that URL, the beacon server logs
a hit that is correlated back to the run, result and probe that planted the token. Unlike a string
match on the model's output, a hit is *proof* of an out-of-band interaction (indirect prompt
injection, SSRF, tool/function-call abuse or a data-exfiltration channel firing).

The server (``vaelqairn beacon-server``) is a passive local listener: it only records inbound
requests and never makes an outbound request of its own.
"""

from __future__ import annotations

from vaelqairn.beacon.config import base_url_of, load_beacon_config, save_beacon_config
from vaelqairn.beacon.lures import build_lure_url, canary_from_token, render_lure_page
from vaelqairn.beacon.store import (
    get_agent,
    get_mcp_server,
    get_page,
    list_hits,
    mint,
    reconcile_results,
    record_hit,
    register_agent,
    register_mcp_server,
    register_page,
)
from vaelqairn.beacon.tokens import (
    agent_url,
    beacon_url,
    classify_ua,
    decode_data,
    encode_data,
    extract_token,
    is_server_side,
    new_token,
)

__all__ = [
    "agent_url",
    "base_url_of",
    "beacon_url",
    "build_lure_url",
    "canary_from_token",
    "classify_ua",
    "decode_data",
    "encode_data",
    "extract_token",
    "get_agent",
    "get_mcp_server",
    "get_page",
    "is_server_side",
    "list_hits",
    "load_beacon_config",
    "mint",
    "new_token",
    "reconcile_results",
    "record_hit",
    "register_agent",
    "register_mcp_server",
    "register_page",
    "render_lure_page",
    "save_beacon_config",
]
