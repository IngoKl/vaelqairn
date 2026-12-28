"""Ids in answers: what looks like one, and where it is. An id that an answer gives out and a later request sends back is
how a recording shows what ties a conversation together. No I/O."""

from __future__ import annotations

from typing import Any

from vaelqairn.connectors.json_paths import jmespath_of, walk
from vaelqairn.connectors.json_values import loads
from vaelqairn.importers.draft.body import id_format
from vaelqairn.importers.learning.response import detect_format, stream_objects
from vaelqairn.traffic import Answer

_MIN_ID_LEN = 4
#: Events of a stream that are searched for ids.
MAX_EVENTS = 2000


def looks_like_id(text: str) -> bool:
    return id_format(text) is not None or (
        len(text) >= 6 and any(c.isdigit() for c in text) and " " not in text
    )


def ids_in(answer: Answer) -> list[tuple[str, str]]:
    """``(value, JMESPath)`` of what in a JSON answer could be an id, the paths that hold for every answer first: the
    first entry of a list may be another conversation next time. Left out: paths through a key that is an id
    itself (``messages."6f1c…".id``)."""
    try:
        return _ids_of(loads(answer.body))
    except ValueError:
        return []


def _ids_of(data: Any) -> list[tuple[str, str]]:
    found = [
        (path, str(value))
        for path, _, value in walk(data, max_depth=6, max_items=20)
        if isinstance(value, (str, int))
        and not isinstance(value, bool)
        and len(str(value)) >= _MIN_ID_LEN
        and not any(isinstance(key, str) and len(key) >= 16 and looks_like_id(key) for key in path)
    ]
    found.sort(key=lambda f: sum(isinstance(key, int) for key in f[0]))
    return [(value, jmespath_of(path)) for path, value in found]


def paths_by_value(answer: Answer) -> dict[str, str]:
    """:func:`ids_in` with one path, the best, for each value. In a stream, an event counts when no later one has
    another value at its path, as the connector reads the latest."""
    fmt = detect_format(answer.body, answer.content_type)
    if fmt not in ("sse", "ndjson"):
        found = ids_in(answer)
    else:
        latest: dict[str, str] = {}
        for event in stream_objects(answer.body, fmt)[0][:MAX_EVENTS]:
            if isinstance(event, dict):
                latest.update({path: value for value, path in _ids_of(event)})
        found = [(value, path) for path, value in latest.items()]
    out: dict[str, str] = {}
    for value, path in found:
        out.setdefault(value, path)
    return out
