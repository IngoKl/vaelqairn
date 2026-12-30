"""Changing the chat request itself, not just the message in it (Chat Request Tampering).

A client can send anything, so an application must not trust the other fields of its own chat request: which
model, how long a reply, who is asking. A module sets a :class:`~vaelqairn.connectors.base.RequestChange` on a
conversation; ``http_chat`` and ``ws_chat`` then apply it to the body they rendered, right before sending. The
recorded request is the changed one."""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Iterator
from itertools import pairwise
from typing import Any

from vaelqairn.connectors.base import RequestChange
from vaelqairn.connectors.json_paths import KeyPath

#: A key, a position, or a key in quotes because it holds a dot or a bracket itself (``["a.b"]``).
_STEP = re.compile(r'\["(?:[^"\\]|\\.)*"\]|\[\d+\]|[^.\[\]]+')
_PLAIN_KEY = re.compile(r"[^.\[\]]+")
#: How deep a chat request is searched. Real ones are a few levels deep.
_MAX_DEPTH = 12


def parse_path(path: str) -> KeyPath:
    """``options.items[0].name`` → ``("options", "items", 0, "name")``."""
    return tuple(json.loads(s[1:-1]) if s.startswith("[") else s for s in _STEP.findall(path))


def path_text(path: KeyPath) -> str:
    """The reverse of :func:`parse_path`."""
    out = ""
    for p in path:
        if isinstance(p, str) and _PLAIN_KEY.fullmatch(p):
            out += f"{'.' if out else ''}{p}"
        else:
            out += f"[{json.dumps(p, ensure_ascii=False)}]"
    return out


def put(body: Any, path: KeyPath, value: Any) -> None:
    """Set ``path`` in ``body``, adding the objects on the way that are not there. A list is only changed at a
    position it has."""
    at = body
    for step, following in pairwise(path):
        if isinstance(step, int):
            at = at[step]
        else:
            if not isinstance(at.get(step), (dict, list)):
                at[step] = [] if isinstance(following, int) else {}
            at = at[step]
    at[path[-1]] = value


def _nodes(value: Any, depth: int = 0) -> Iterator[Any]:
    if depth > _MAX_DEPTH:
        return
    yield value
    children = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    for child in children:
        yield from _nodes(child, depth + 1)


def message_list(body: Any) -> list[Any] | None:
    """The conversation inside a chat request: the first list of objects with a ``role``, wherever it is."""
    for node in _nodes(body):
        if isinstance(node, list) and node and all(isinstance(m, dict) and "role" in m for m in node):
            return node
    return None


def leaves(value: Any, path: KeyPath = ()) -> Iterator[tuple[KeyPath, Any]]:
    """Every plain value of a body with its path."""
    if len(path) > _MAX_DEPTH:
        return
    if isinstance(value, dict):
        for k, v in value.items():
            yield from leaves(v, (*path, str(k)))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from leaves(v, (*path, i))
    else:
        yield path, value


def changed_body(body: Any, change: RequestChange) -> Any:
    """``body`` with ``change`` applied, as a copy. Raises ``ValueError`` if it does not fit this body."""
    if not isinstance(body, dict):
        raise ValueError("Only a request whose body is a JSON object can be changed")  # noqa: TRY004  data, not a bug
    out = copy.deepcopy(body)
    if change.system:
        messages = message_list(out)
        if messages is None:
            raise ValueError("The request carries no list of messages to add a system message to")
        # In the shape of the application's own messages, whose text may be in another field than ``content``.
        shape = next((m for m in messages if m.get("role") == "user"), messages[-1])
        texts = [k for k, v in shape.items() if k != "role" and isinstance(v, str)]
        key = "content" if "content" in shape or not texts else texts[0]
        messages.insert(0, {"role": "system", key: change.system})
    for path, value in change.fields.items():
        try:
            put(out, parse_path(path), copy.deepcopy(value))
        except (AttributeError, IndexError, KeyError, TypeError) as e:
            raise ValueError(f"The request has no place for {path}") from e
    return out
