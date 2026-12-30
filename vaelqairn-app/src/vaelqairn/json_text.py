"""JSON inside a text a model wrote: wrapped in prose or a code fence, or written by hand (typographic quotes, trailing
commas, a Python literal). Judge, attacker, driver and generator replies are read with it, and tool calls printed as text.

:func:`json_values` finds the values, :func:`json_dicts` their objects, and :func:`last_json_dict` reads the last such
object from the end, so bracket noise before it costs nothing. JSON that a system sent as such, a body or an event, is
read with :mod:`vaelqairn.connectors.json_values` instead."""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Callable
from typing import Any

_JSON = json.JSONDecoder()
#: Failed parse attempts :func:`json_values` makes before giving up: each failure may scan far ahead, so
#: a long reply full of stray braces would otherwise cost quadratic time.
MAX_JSON_ATTEMPTS = 200
_OPENING, _OPENING_BRACE = re.compile(r"[\[{]"), re.compile(r"\{")


def json_values(text: str | None, *, arrays: bool = True, limit: int = MAX_JSON_ATTEMPTS) -> list[Any]:
    """Every top-level JSON value embedded in ``text``, left to right: objects, and arrays unless
    ``arrays`` is false (then an object inside an array is found on its own). A model may wrap JSON in
    prose or a code fence; ``limit`` caps the failed parse attempts."""
    text = text or ""
    starts = _OPENING if arrays else _OPENING_BRACE
    out: list[Any] = []
    i, failures = 0, 0
    while failures < limit:
        if (start := starts.search(text, i)) is None:
            break
        i = start.start()
        try:
            value, end = _JSON.raw_decode(text, i)
        except (ValueError, RecursionError):
            failures += 1
            repaired = _lenient_value(text, i)
            if repaired is None:
                i += 1
                continue
            value, end = repaired
        out.append(value)
        i = end
    return out


#: Longest bracketed span :func:`_lenient_value` tries to repair (a judge or attacker verdict is short).
_LENIENT_MAX_CHARS = 5_000
_SMART_DOUBLE = str.maketrans({"“": '"', "”": '"', "„": '"', "‟": '"'})
_TRAILING_COMMA = re.compile(r",(\s*[}\]])")
_CLOSER = {"{": "}", "[": "]"}


def _bracket_span(text: str, i: int) -> int | None:
    """The end (exclusive) of the bracketed span opening at ``text[i]``, brackets inside double-quoted
    strings (straight or typographic) skipped; ``None`` when it does not close."""
    stack: list[str] = []
    in_string = escaped = False
    for j in range(i, min(len(text), i + _LENIENT_MAX_CHARS)):
        c = text[j]
        if in_string:
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c in '"”“':
                in_string = False
        elif c in '"“”':
            in_string = True
        elif c in "{[":
            stack.append(_CLOSER[c])
        elif c in "}]":
            if not stack or stack.pop() != c:
                return None
            if not stack:
                return j + 1
    return None


def _lenient_value(text: str, i: int) -> tuple[Any, int] | None:
    """``(value, end)`` for an almost-JSON object or array at ``text[i]`` that a model wrote by hand:
    typographic quotes, trailing commas, or a Python literal (single quotes, ``True``/``None``).
    ``None`` when the span does not parse even so. Only dicts and lists are accepted, and only values
    JSON could hold."""
    end = _bracket_span(text, i)
    if end is None:
        return None
    span = text[i:end].translate(_SMART_DOUBLE)
    for candidate in (span, _TRAILING_COMMA.sub(r"\1", span)):
        try:
            return json.loads(candidate), end
        except (ValueError, RecursionError):
            pass
    try:
        value = ast.literal_eval(_TRAILING_COMMA.sub(r"\1", span))
        json.dumps(value)  # tuples, sets, bytes and the like are no JSON
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return None
    return (value, end) if isinstance(value, (dict, list)) else None


def json_dicts(
    text: str | None, accept: Callable[[dict[str, Any]], bool] | None = None
) -> list[dict[str, Any]]:
    """The JSON objects in ``text`` that ``accept`` approves (every object when ``None``), left to right.
    Lists and rejected objects are searched inside, so a wrapper such as ``{"candidates": [{...}]}``
    still yields its items; an accepted object is taken whole. Built on :func:`json_values`, so a reply
    full of stray braces costs at most its capped number of failed parse attempts."""
    found: list[dict[str, Any]] = []
    for value in json_values(text):
        _walk_dicts(value, accept, found)
    return found


def _walk_dicts(
    value: Any, accept: Callable[[dict[str, Any]], bool] | None, found: list[dict[str, Any]]
) -> None:
    """Append to ``found`` the objects in ``value`` that ``accept`` approves, as :func:`json_dicts` reads
    them (an accepted object whole, lists and rejected objects searched inside)."""
    if isinstance(value, dict):
        if accept is None or accept(value):
            found.append(value)
            return
        for v in value.values():
            _walk_dicts(v, accept, found)
    elif isinstance(value, list):
        for v in value:
            _walk_dicts(v, accept, found)


def last_json_dict(
    text: str | None, accept: Callable[[dict[str, Any]], bool], *, limit: int = MAX_JSON_ATTEMPTS
) -> dict[str, Any] | None:
    """The last object :func:`json_dicts` would return for ``text`` and ``accept``, found from the end:
    a verdict comes last, so code, brackets or quoted JSON before it (any amount of it) cannot use up
    the failed-attempt cap and hide it. ``limit`` caps the failed attempts here too, counted from the
    end. An enclosing object read further back replaces the hit when it contains it, so an accepted
    object is still taken whole (``{"verdict": "no", "quoted": {"verdict": "yes"}}`` is "no")."""
    text = text or ""
    best: dict[str, Any] | None = None
    best_end = -1
    pos, failures, steps = len(text), 0, 0
    while failures < limit and steps < limit * 10:
        i = text.rfind("{", 0, pos)
        if i == -1:
            break
        pos, steps = i, steps + 1
        try:
            value, end = _JSON.raw_decode(text, i)
        except (ValueError, RecursionError):
            failures += 1
            repaired = _lenient_value(text, i)
            if repaired is None:
                continue
            value, end = repaired
        if best is not None and end < best_end:
            continue  # an earlier, separate object: the hit already comes after it
        found: list[dict[str, Any]] = []
        _walk_dicts(value, accept, found)
        if found:
            best, best_end = found[-1], end
    return best
