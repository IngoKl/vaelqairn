"""Key paths into JSON values, for the importers that learn a config from an example request or
response (:mod:`.curl_import`, :mod:`.response_learn`): walking a value, reading and writing at a
path, and writing a path as the JMESPath a config stores."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any

#: A path of dict keys and list indexes, e.g. ``("choices", 0, "message", "content")``.
KeyPath = tuple[str | int, ...]

_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_NOT_ALNUM = re.compile(r"[^a-z0-9]")


def norm_key(key: Any) -> str:
    """A key for loose matching: lower case, letters and digits only (``Conversation_ID`` →
    ``conversationid``)."""
    return _NOT_ALNUM.sub("", str(key).lower())


def jmespath_of(path: KeyPath) -> str:
    """A JMESPath expression for a key/index path (keys quoted where needed)."""
    out = ""
    for p in path:
        if isinstance(p, int):
            out += f"[{p}]"
        else:
            segment = p if _IDENTIFIER.fullmatch(p) else json.dumps(p)
            out += ("." if out else "") + segment
    return out


def walk(
    value: Any, *, max_depth: int, max_items: int, path: KeyPath = ()
) -> Iterator[tuple[KeyPath, str, Any]]:
    """``(path, key, value)`` for every dict entry, depth-first, down to ``max_depth`` levels and the
    first ``max_items`` items of each list."""
    if len(path) > max_depth:
        return
    if isinstance(value, dict):
        for k, v in value.items():
            yield (*path, k), str(k), v
            yield from walk(v, max_depth=max_depth, max_items=max_items, path=(*path, k))
    elif isinstance(value, list):
        for i, v in enumerate(value[:max_items]):
            yield from walk(v, max_depth=max_depth, max_items=max_items, path=(*path, i))


def get_path(obj: Any, path: KeyPath) -> Any:
    """The value at ``path`` (raises ``KeyError`` / ``IndexError`` if there is none)."""
    for p in path:
        obj = obj[p]
    return obj


def set_path(obj: Any, path: KeyPath, value: Any) -> None:
    """Replace the value at ``path`` (which must exist down to its parent)."""
    get_path(obj, path[:-1])[path[-1]] = value
