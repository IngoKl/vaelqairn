"""JSON that a tested system sent, read defensively: parsing a body (:func:`loads`) and taking an optional
member as the type it should have (:func:`as_dict`, :func:`as_int`)."""

from __future__ import annotations

import json
from typing import Any

from vaelqairn.connectors.base import MAX_TOKEN_COUNT

#: The byte order mark, which some servers put before a body; it is never part of the content.
BOM = chr(0xFEFF)


def as_dict(value: Any) -> dict[str, Any]:
    """``value`` if it is a JSON object, else an empty one (for optional members of an answer)."""
    return value if isinstance(value, dict) else {}


def as_int(value: Any) -> int | None:
    """A count from a response (e.g. token usage) as int; None for anything that isn't one (``"n/a"``,
    ``null``, a bool, a negative number, one too large to be a count)."""
    if value is None or isinstance(value, bool):
        return None
    try:
        count = int(value)
    except (TypeError, ValueError, OverflowError):  # OverflowError: Infinity, 1e999
        return None
    return count if 0 <= count <= MAX_TOKEN_COUNT else None


def _int_or_text(digits: str) -> int | str:
    """A JSON integer; one longer than Python converts (``sys.get_int_max_str_digits``) stays text."""
    try:
        return int(digits)
    except ValueError:
        return digits


def loads(data: str | bytes) -> Any:
    """``json.loads`` for what a system sent: a leading BOM is skipped, an integer too long for Python
    stays text, and nesting too deep to parse raises ``ValueError`` like any other bad JSON (instead of
    ``RecursionError``, which callers that catch ``ValueError`` would let through)."""
    if isinstance(data, str):
        data = data.removeprefix(BOM)
    try:
        return json.loads(data, parse_int=_int_or_text)
    except RecursionError:
        raise ValueError("JSON nested too deeply") from None
