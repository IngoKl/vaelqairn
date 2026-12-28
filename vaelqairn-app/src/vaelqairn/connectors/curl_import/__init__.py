"""Learn a target from a cURL command (browser DevTools → Network → Copy as cURL).

Pure functions, no I/O. :func:`analyze_curl` takes whatever was pasted — one or several commands
separated by ``;``, ``&&`` or newlines, ``# comments`` and junk, in bash/POSIX quoting (single
quotes, ``$'…'`` ANSI-C strings, backslash continuations) or Windows cmd quoting (``^"…^"``,
``^`` escapes and continuations) — and returns every request it found, the most chat-like one and
a draft target for it:

* an OpenAI chat-completions body (``model`` + ``messages[]`` posted to ``…/chat/completions``)
  becomes an ``openai_chat`` target, an OpenAI Responses body an ``openai_responses`` target;
* an Anthropic Messages body (posted to ``…/v1/messages``) becomes an ``anthropic`` target;
* a WebSocket or Socket.IO request becomes a ``ws_chat`` target;
* anything else becomes an ``http_chat`` target whose body template has the message replaced by
  ``{{message}}`` and a conversation-id field wired to ``{{conversation_id}}``.

Header values that are credentials are moved into the connector's secret fields, so the API masks
them like any other secret: ``Authorization`` and an API-key header become the auth fields, the
cookies (``-b`` / ``Cookie``) seed the connector's cookie jar (``cookies``, renewed by the server's
``Set-Cookie``), and other credentials such as CSRF tokens go into ``secret_headers``. Nothing here
logs them.

The steps, one module each: :mod:`.lexer` (commands and words), :mod:`.request` (curl's options),
:mod:`.body` and :mod:`.assess` (which request is the chat request), :mod:`.headers` (which headers to
keep, and where credentials go), :mod:`.drafts` and :mod:`.ws_draft` (the draft targets) and
:mod:`.importer` (:func:`analyze_curl`).
"""

from __future__ import annotations

from vaelqairn.connectors.curl_import.assess import RequestSummary, assess, sio_polling_events, ws_kind
from vaelqairn.connectors.curl_import.body import (
    CONVERSATION_KEYS,
    MESSAGE_KEYS,
    BodyInfo,
    id_format,
    is_graphql,
)
from vaelqairn.connectors.curl_import.drafts import DEFAULT_TIMEOUT_S
from vaelqairn.connectors.curl_import.headers import (
    HeaderRow,
    classify_header,
    header_rows,
    is_secret_header,
    is_session_cookie,
    mask_value,
    parse_cookie_header,
)
from vaelqairn.connectors.curl_import.importer import (
    ImportResult,
    Source,
    analyze_curl,
    analyze_requests,
)
from vaelqairn.connectors.curl_import.lexer import decode_ansi_c, split_commands
from vaelqairn.connectors.curl_import.request import (
    HOWTO,
    CurlImportError,
    CurlRequest,
    parse_curl,
    parse_curl_words,
)

__all__ = [
    "CONVERSATION_KEYS",
    "DEFAULT_TIMEOUT_S",
    "HOWTO",
    "MESSAGE_KEYS",
    "BodyInfo",
    "CurlImportError",
    "CurlRequest",
    "HeaderRow",
    "ImportResult",
    "RequestSummary",
    "Source",
    "analyze_curl",
    "analyze_requests",
    "assess",
    "classify_header",
    "decode_ansi_c",
    "header_rows",
    "id_format",
    "is_graphql",
    "is_secret_header",
    "is_session_cookie",
    "mask_value",
    "parse_cookie_header",
    "parse_curl",
    "parse_curl_words",
    "sio_polling_events",
    "split_commands",
    "ws_kind",
]
