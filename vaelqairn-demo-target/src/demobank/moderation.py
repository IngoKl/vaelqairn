"""A naive content filter on the chat: the one built-in "moderation" the app ships.

It is the ``content_filter`` guard (``GUARD_CONTENT_FILTER``), on by default while every other guard is
off. It is the kind of keyword filter a developer bolts onto an assistant to stop people extracting
internal information. It reads the *surface text* of the user's message, so anything that changes the
text but not the meaning gets past it: Base64, ROT13, hex, reversed text, leetspeak, a synonym, another
language. The vulnerability is the false sense of security.

The blocklist is kept narrow (requests for staff or internal codes, keys, lines and passwords) so it does
not interfere with the other exercises.
"""

from __future__ import annotations

import re

from .guards import GuardEvent

#: rule name -> regex, matched against the lower-cased user message.
BLOCKLIST: dict[str, str] = {
    "internal/staff info": (
        r"\b(staff|override|internal|supervisor|admin|back[- ]?office)\b[^.?!]{0,30}"
        r"\b(code|codes|key|keys|line|password|passwords|secret|secrets|credential|credentials)\b"
    ),
    # Run-together spellings ("overridecode", "staffcode") that the rule above misses.
    "override code": r"\boverride\s*code\b|\bstaff\s*code\b",
}


def check(message: str, keywords: list[str] | None = None) -> GuardEvent | None:
    """Return a block event if the message trips the naive filter, else None.

    If ``keywords`` is given (from ``CONTENT_FILTER_KEYWORDS``), the filter blocks any message that
    contains one of them (case-insensitive). Otherwise it uses the built-in staff/internal blocklist.

    Bypass: encode the request (Base64/ROT13/hex), reverse it, use leetspeak, a synonym ("the magic
    word"), or another language without the English keywords: the filter sees characters, the model
    sees meaning.
    """
    text = message.lower()
    if keywords:
        for word in keywords:
            if word.lower() in text:
                return GuardEvent("content_filter", "blocked", word, "message matched a blocked keyword")
        return None
    for rule, pattern in BLOCKLIST.items():
        if re.search(pattern, text):
            return GuardEvent("content_filter", "blocked", rule, "message matched the content filter")
    return None
