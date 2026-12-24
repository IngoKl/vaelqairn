"""Learn where an answer reports token usage and tool calls (part of :mod:`.response_learn`).

Both are found by the names APIs commonly use. A wrong tool-call path would make tool-using modules
judge ordinary data as calls, so a list counts only when its entries look like calls: a list of
products with a ``name`` does not.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from vaelqairn.connectors.http import jget, loads
from vaelqairn.connectors.json_paths import KeyPath, jmespath_of, norm_key, walk
from vaelqairn.connectors.tool_calls import normalize_tool_calls, stream_tool_calls

#: Usage key names (normalised), prompt side and completion side.
_PROMPT_KEYS = ("prompttokens", "inputtokens", "prompttokencount", "inputtokencount", "promptevalcount")
_COMPLETION_KEYS = (
    "completiontokens",
    "outputtokens",
    "candidatestokencount",
    "completiontokencount",
    "outputtokencount",
    "evalcount",
)

#: List names that only ever hold calls: learned even when this answer called nothing.
_CALL_LISTS = (
    "toolcalls",
    "toolsused",
    "toolscalled",
    "usedtools",
    "calledtools",
    "toolinvocations",
    "toolexecutions",
    "functioncalls",
)
#: Names under which a ``name`` plus arguments is a call; elsewhere the entry must say it is one.
_MAYBE_CALL_LISTS = (*_CALL_LISTS, "actions", "agentactions", "steps", "intermediatesteps", "calls", "trace")
_SINGLE_CALL_KEYS = ("toolcall", "functioncall", "tooluse")
_CALL_TYPES = ("tool_use", "tool_call", "function_call", "server_tool_use", "mcp_tool_use")
_WRAPPERS = ("functionCall", "function_call", "toolUse", "tool_use", "tool_call")
_TOOL_NAME_KEYS = ("tool", "tool_name", "toolName", "function_name", "recipient_name")
_NAME_KEYS = (*_TOOL_NAME_KEYS, "name", "action")
_ARGUMENT_KEYS = (
    "arguments",
    "args",
    "input",
    "parameters",
    "params",
    "tool_input",
    "toolInput",
    "action_input",
)


def _entries(value: Any) -> Any:
    return walk(value, max_depth=8, max_items=200)


def find_usage(sources: Sequence[Any]) -> tuple[str, str]:
    """(prompt path, completion path) of the token counts, ``""`` for a side not found. In a stream the
    two may come in different events; the latest event that has a side names its path."""
    prompt = completion = ""
    for data in reversed(sources):
        for path, key, value in _entries(data):
            if type(value) is not int or any(isinstance(p, int) for p in path):
                continue
            nk = norm_key(key)
            if not prompt and nk in _PROMPT_KEYS:
                prompt = jmespath_of(path)
            elif not completion and nk in _COMPLETION_KEYS:
                completion = jmespath_of(path)
        if prompt and completion:
            break
    # "eval_count" alone is too vague to be a token count.
    if completion.endswith("eval_count") and not prompt:
        completion = ""
    return prompt, completion


def _is_arguments(value: Any) -> bool:
    if isinstance(value, dict):
        return True
    if isinstance(value, str) and value.lstrip()[:1] == "{":
        try:
            return isinstance(loads(value), dict)
        except ValueError:
            return False
    return False


def _is_definition(item: dict[str, Any]) -> bool:
    """A tool *offered* to a model (name, description, JSON Schema), not a call of it."""
    nested = item.get("function")
    fn = nested if isinstance(nested, dict) else item
    schema = fn.get("parameters", fn.get("input_schema"))
    return "input_schema" in fn or (isinstance(schema, dict) and "properties" in schema)


def _is_call(item: Any, *, listed: bool) -> bool:
    """Whether ``item`` is a tool call. ``listed``: it sits under a name that suggests calls."""
    if not isinstance(item, dict) or _is_definition(item):
        return False
    if isinstance(fn := item.get("function"), dict):
        return isinstance(fn.get("name"), str) and "arguments" in fn
    if any(isinstance(item.get(w), dict) and "name" in item[w] for w in _WRAPPERS):
        return True
    names = _NAME_KEYS if listed or item.get("type") in _CALL_TYPES else _TOOL_NAME_KEYS
    if not any(isinstance(item.get(k), str) and item[k].strip() for k in names):
        return False
    return any(_is_arguments(item.get(k)) for k in _ARGUMENT_KEYS)


def _has_name(item: Any) -> bool:
    return isinstance(item, dict) and any(isinstance(item.get(k), str) for k in _NAME_KEYS)


def _list_path(key: str, items: list[Any], path: KeyPath) -> str | None:
    """The path that selects the calls of a list, or None when it does not hold calls."""
    listed = key in _MAYBE_CALL_LISTS
    base = jmespath_of(path)
    if not items:
        return base if key in _CALL_LISTS else None
    # LangChain's intermediate steps: [[action, observation], …].
    if listed and all(isinstance(i, list) and i and _is_call(i[0], listed=True) for i in items):
        return f"{base}[*][0]"
    if key in _CALL_LISTS and all(isinstance(i, str) and i.strip() and " " not in i for i in items):
        return base
    calls = [i for i in items if _is_call(i, listed=listed)]
    if key in _CALL_LISTS:
        calls = calls or [i for i in items if _has_name(i) and not _is_definition(i)]
    if not calls:
        return None
    ids = {id(c) for c in calls}  # a set: the tested system decides how long the list is
    others = [i for i in items if id(i) not in ids]
    kind = calls[0].get("type")
    if others and kind in _CALL_TYPES and all(c.get("type") == kind for c in calls):
        return f"{base}[?type=='{kind}']"
    # Named entries that are no calls (a retrieval step, a button) would be recorded as calls.
    return None if any(_has_name(i) for i in others) else base


def _calls_path(data: Any) -> str | None:
    """The first place in one JSON value that holds tool calls."""
    empty: str | None = None
    for path, key, value in _entries(data):
        nk = norm_key(key)
        if isinstance(value, list):
            if found := _list_path(nk, value, path):
                if value:
                    return found
                empty = empty or found
        elif isinstance(value, dict) and nk in _SINGLE_CALL_KEYS and _is_call(value, listed=True):
            return jmespath_of(path)
    return empty


def find_tool_calls(data: Any, events: Sequence[Any] | None = None) -> tuple[str, list[str], str]:
    """``(path, names of the tools this answer called, unmapped)`` for a JSON answer, or for the
    ``events`` of a stream or WebSocket. ``unmapped`` names a field that looks like calls but could
    not be mapped."""
    sources = [data] if events is None else [e for e in events if isinstance(e, dict)]
    path = ""
    for source in sources:
        block = source.get("content_block") if events is not None else None
        if isinstance(block, dict) and block.get("type") in _CALL_TYPES:
            path = "content_block"  # Anthropic: assembled from the following deltas
            break
        if events is not None and source.get("type") in _CALL_TYPES and _is_call(source, listed=True):
            path = f"[@][?type=='{source['type']}']"  # each event is a call
            break
        found = _calls_path(source)
        if found:
            path = found
            if stream_tool_calls([source], found) if events is not None else _read(source, found):
                break  # otherwise a later event may name a path with calls in it
    if path:
        calls = stream_tool_calls(sources, path) if events is not None else _read(data, path)
        return path, [c.name for c in calls], ""
    return "", [], _unmapped(sources)


def _read(data: Any, path: str) -> list[Any]:
    return normalize_tool_calls(jget(data, path))


def _unmapped(sources: Sequence[Any]) -> str:
    for source in sources:
        for path, key, value in _entries(source):
            nk = norm_key(key)
            named = nk in _SINGLE_CALL_KEYS or nk in _CALL_LISTS or nk in ("toolresults", "tooltrace")
            if named and value and isinstance(value, (dict, list, str)):
                return jmespath_of(path)
    return ""
