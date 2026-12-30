"""cURL commands (browser DevTools → Network → Copy as cURL, or from an API's documentation).

Takes whatever was pasted: one or several commands separated by ``;``, ``&&`` or newlines, ``# comments`` and junk, in
bash/POSIX quoting (single quotes, ``$'…'`` ANSI-C strings, backslash continuations) or Windows cmd quoting
(``^"…^"``, ``^`` escapes and continuations). :mod:`.lexer` finds commands and words, :mod:`.options` reads curl's
options."""

from __future__ import annotations

import re
from typing import override

from vaelqairn.importers.base import Entry, Importer, Recording, Source
from vaelqairn.importers.formats.curl.options import parse_curl
from vaelqairn.traffic import SeenRequest

#: A curl command, or one of its siblings in the same menu, for which reading says what to copy instead.
_LOOKS_LIKE = re.compile(
    r"\bcurl(?:\.exe)?\b|Invoke-(?:WebRequest|RestMethod)|\bfetch\(\s*[\"'`]", re.IGNORECASE
)


class CurlImporter(Importer):
    id = "curl"
    label = "cURL Command"
    steps = (
        "Open the chat in your browser, then its developer tools (F12) and their **Network** tab.",
        "Send a message in the chat.",
        "Right-click the request that carried it: **Copy**, then **Copy as cURL** (bash or cmd).",
        "Paste it here. A command from an API's documentation works as well.",
    )
    note = "One request says how a message is sent. How the reply is read is learned with a test message."
    placeholder = "curl 'https://app.example.com/api/chat' -H 'content-type: application/json' --data-raw '{\"message\":\"Hello\"}'"
    source = Source("a cURL command", "the paste", "copy a fresh cURL", written=True)

    @override
    def recognizes(self, content: str) -> bool:
        return _LOOKS_LIKE.search(content) is not None

    @override
    def read(self, content: str) -> Recording:
        return Recording(
            [
                Entry(
                    SeenRequest(r.index, r.method, r.url, "", [(n, v) for n, v, _ in r.headers], r.body),
                    given=r,
                )
                for r in parse_curl(content)
            ]
        )
