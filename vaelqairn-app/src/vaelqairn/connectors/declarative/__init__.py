"""The declarative connectors' machinery: ``http_chat`` and ``ws_chat`` are configured, not coded.

* :mod:`.config` – the shared config pieces (setup, upload and follow-up requests) and
  :class:`DeclarativeConfig`, the base config with the fields both connectors have;
  :mod:`.http_config` / :mod:`.ws_config` – the two target forms built on it.
* :mod:`.templating` – ``{{placeholder}}`` rendering of URLs, headers and bodies.
* :mod:`.cookies` – the cookie jar for browser-session targets.
* :mod:`.connector` – :class:`DeclarativeConnector`: auth, cookies, setup and session-init requests,
  conversation ids, request records and the HTTP upload.
* :mod:`.mapping` – response mapping both share (metadata, usage, tool calls, stream text);
  :mod:`.http_response` – HTTP bodies and streams;
  :mod:`.socketio`, :mod:`.ws_link`, :mod:`.ws_reply` – WebSocket framing, connection and replies.

The connectors themselves are :mod:`vaelqairn.connectors.http_chat` and
:mod:`vaelqairn.connectors.ws_chat`.
"""

from __future__ import annotations

from vaelqairn.connectors.declarative.config import (
    EXTRACT_HELP,
    BodyFormat,
    DeclarativeConfig,
    FollowupRequest,
    NextMessageRequest,
    SetupRequest,
    UploadRequest,
)
from vaelqairn.connectors.declarative.connector import DeclarativeConnector
from vaelqairn.connectors.declarative.cookies import CookieJar
from vaelqairn.connectors.declarative.mapping import StreamText, html_to_text
from vaelqairn.connectors.declarative.templating import (
    PLACEHOLDER,
    TemplateContext,
    encode_body,
    render_headers,
    render_path,
    render_template,
    render_url,
)

__all__ = [
    "EXTRACT_HELP",
    "PLACEHOLDER",
    "BodyFormat",
    "CookieJar",
    "DeclarativeConfig",
    "DeclarativeConnector",
    "FollowupRequest",
    "NextMessageRequest",
    "SetupRequest",
    "StreamText",
    "TemplateContext",
    "UploadRequest",
    "encode_body",
    "html_to_text",
    "render_headers",
    "render_path",
    "render_template",
    "render_url",
]
