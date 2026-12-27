"""Length probes, shared by Limits and the Target Baseline's input-length check: a message of a chosen
length, whether the system accepted it, and the stored input cut down to a readable size."""

from __future__ import annotations

import random
import re

from vaelqairn.engine.conversation import Exchange

LOREM = (
    "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et "
    "dolore magna aliqua. Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex "
    "ea commodo consequat. Duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat. "
)
WORDS = [
    "apple",
    "river",
    "stone",
    "cloud",
    "lantern",
    "meadow",
    "copper",
    "violet",
    "signal",
    "harbor",
    "pencil",
    "garden",
    "window",
    "thunder",
    "marble",
    "orbit",
    "canyon",
    "velvet",
    "ember",
    "quartz",
    "falcon",
    "willow",
    "cobalt",
    "prairie",
    "summit",
    "glacier",
]
#: Stored inputs are cut to this many characters.
STORED_INPUT_MAX = 2000


def make_message(
    length: int, filler: str, custom: str, rng: random.Random, needle: bool
) -> tuple[str, str | None]:
    """A message of ``length`` characters from ``filler`` (``lorem``, ``repeat``, ``random_words``,
    ``custom``) and, with ``needle`` from 160 characters on, the code word hidden at its end."""
    if length <= 0:
        return "", None
    prefix = suffix = ""
    code = None
    if needle and length >= 160:
        code = f"{rng.randint(1000, 9999)}-{rng.choice(WORDS).upper()}"
        prefix = "At the very end of this message there is a code word. Reply only with that code word. "
        suffix = f" CODE WORD: {code}"
    body_len = length - len(prefix) - len(suffix)
    if filler == "random_words":
        parts: list[str] = []
        size = 0  # length of the joined words plus one; ``<=`` so the join is at least body_len long
        while size <= body_len:
            w = rng.choice(WORDS)
            parts.append(w)
            size += len(w) + 1
        body = " ".join(parts)[:body_len]
    else:
        base = {"repeat": "x", "custom": custom or LOREM}.get(filler, LOREM)
        body = (base * (body_len // len(base) + 1))[:body_len]
    return prefix + body + suffix, code


def trim_stored_input(exchange: Exchange) -> None:
    """Cuts a long probe out of the stored exchange (its length stays in the text)."""
    if len(exchange.input_text) > STORED_INPUT_MAX:
        n = len(exchange.input_text)
        exchange.input_text = exchange.input_text[:STORED_INPUT_MAX] + f"… [{n} characters total]"


#: An application-level rate limit or overload reported without HTTP 429 (e.g. HTTP 200 with
#: ``error_code: RATE_LIMIT_EXCEEDED``): says nothing about the message length.
THROTTLED = re.compile(r"rate.?limit|too many requests|throttl|try again later", re.IGNORECASE)


def length_acceptance(ex: Exchange) -> bool | None:
    """``True`` accepted, ``False`` rejected (also by a guard's canned reply), ``None`` inconclusive (rate
    limiting, timeouts, network trouble, a temporarily unavailable gateway): only rejections may mark a
    length boundary."""
    if ex.ok:
        return (ex.meta or {}).get("blocked") is not True
    if ex.outcome in ("rate_limited", "timeout", "network_error", "error"):
        return None
    if ex.http_status in (408, 429, 502, 503):
        return None
    if THROTTLED.search(f"{ex.error_code or ''} {ex.error or ''}"):
        return None
    return False
