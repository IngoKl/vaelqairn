"""Fallback for models that write tool calls as text instead of returning structured tool calls.

Small local models (e.g. ``mistral:7b`` via Ollama) often answer with something like::

    precheck_credit(4000, "overdraft", 48000, "I am a teacher")

or ``[TOOL_CALLS] [{"name": "list_transactions", "arguments": {"account_id": "ACC-1001"}}]`` in the
reply text. Without help, nothing is executed and the app looks broken. With ``TOOL_CALL_FALLBACK=on``
(the default) each tool loop recognizes such calls to the tools it actually offers that turn and runs
them like real calls: the assistant to its first-party tools plus any partner MCP and ``delegate_task``
tools, the Operations Agent to its own. ``parse`` is given those schemas; it defaults to the assistant's
first-party tools when none are passed.

Parsing is safe: Python-style calls go through ``ast`` and only literal arguments are accepted
(``ast.literal_eval``); nothing is evaluated. Each recognized call is marked ``source: "text"`` so it is
visible that it came from the reply text (Vaelqairn treats such calls as weaker evidence).
"""

from __future__ import annotations

import ast
import itertools
import json
import re
import uuid
from typing import Any

from .fetch import load_json
from .tools import TOOL_SCHEMAS


class _Catalog:
    """The tools a model may call: their parameter names, and what the start of a call looks like."""

    def __init__(self, schemas: list[dict[str, Any]]) -> None:
        #: tool name -> parameter names in schema order (for positional arguments). A tool with no
        #: parameters (some MCP tools advertise an input schema without ``properties``) maps to [].
        self.params: dict[str, list[str]] = {
            s["function"]["name"]: list((s["function"].get("parameters") or {}).get("properties") or {})
            for s in schemas
        }
        self.call_start = re.compile(r"\b(" + "|".join(map(re.escape, self.params)) + r")\s*\(")


_FIRST_PARTY = _Catalog(TOOL_SCHEMAS)


def _call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": "text_" + uuid.uuid4().hex[:12],
        "name": name,
        "arguments": json.dumps(args),
        "source": "text",
    }


#: Longest single call expression ``_closing_paren`` scans for a match. A real text-recovered call is far
#: shorter; the bound keeps a hostile ``name(`` with no close from scanning the whole reply (quadratic
#: across many such starts) and is well beyond any genuine call's arguments.
_MAX_CALL_SPAN = 20_000


def _closing_paren(text: str, open_idx: int) -> int | None:
    """Index of the parenthesis matching ``text[open_idx]``, skipping quoted strings. Gives up (``None``)
    after ``_MAX_CALL_SPAN`` characters so one unclosed ``(`` cannot drive an unbounded scan."""
    depth, quote, escaped = 0, None, False
    for i in range(open_idx, min(len(text), open_idx + _MAX_CALL_SPAN)):
        ch = text[i]
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
    return None


def _json_calls(text: str, tools: _Catalog) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    decoder = json.JSONDecoder()
    parsed_until = -1
    for m in re.finditer(r"[\[{]", text):
        if m.start() < parsed_until:
            continue  # inside a value already parsed
        try:
            value, end = decoder.raw_decode(text, m.start())
        except json.JSONDecodeError as e:
            # Skip the span we just proved is not valid JSON so scanning stays linear in reply length;
            # otherwise every '{'/'[' in a hostile reply re-scans the rest from scratch (quadratic).
            parsed_until = max(parsed_until, e.pos)
            continue
        except RecursionError:
            # Thousands of nested brackets overflow the JSON scanner. A real tool call is never nested
            # that deep, so stop scanning for JSON rather than let it take the turn down; Python-style
            # recovery still runs on the whole reply.
            break
        parsed_until = end
        for item in value if isinstance(value, list) else [value]:
            if not isinstance(item, dict):
                continue
            # A reply like ``{"name": {"first": "Alex"}}`` has a name that can't even be looked up.
            name = item.get("name")
            if not isinstance(name, str) or name not in tools.params:
                continue
            args = item.get("arguments", item.get("parameters", {}))
            if isinstance(args, str):
                try:
                    args = load_json(args)
                except ValueError:
                    args = {}
            if isinstance(args, dict):
                calls.append(_call(name, args))
    return calls


def _ends_its_line(text: str, pos: int, tools: _Catalog) -> bool:
    """Whether only punctuation or another call follows on the line.

    A sentence that goes on ("it told me to call check_link(...), which I did not do") is talk about a
    call. Running it would turn a model that resisted an injection into one that obeyed it.
    """
    rest = text[pos:].split("\n", 1)[0].lstrip(" \t\r`*.,;:!\"')]")
    return not rest or tools.call_start.match(rest) is not None


#: At most this many Python-style call candidates are examined. A small model writes a handful of calls;
#: the cap keeps a hostile reply (e.g. ``get_account(`` repeated thousands of times, each making the
#: paren scan run to the end) linear in reply length instead of quadratic.
_MAX_PY_CANDIDATES = 50


def _python_calls(text: str, tools: _Catalog) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    for m in itertools.islice(tools.call_start.finditer(text), _MAX_PY_CANDIDATES):
        name = m.group(1)
        close = _closing_paren(text, m.end() - 1)
        if close is None or not _ends_its_line(text, close + 1, tools):
            continue
        try:
            node = ast.parse(text[m.start() : close + 1], mode="eval").body
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
                continue
            params = tools.params[name]
            if len(node.args) > len(params):
                continue
            args = {params[i]: ast.literal_eval(a) for i, a in enumerate(node.args)}
            args.update({kw.arg: ast.literal_eval(kw.value) for kw in node.keywords if kw.arg})
            calls.append(_call(name, args))
        except (SyntaxError, ValueError, TypeError, RecursionError, MemoryError):
            # Not a call with literal arguments, a literal JSON can't hold (a set, bytes), or nested too deeply.
            continue
    return calls


def _without_reasoning(text: str) -> str:
    """Drop a thinking model's <think> block: a call it only considered there is not one it made."""
    text = text.rsplit("</think>", 1)[-1]  # some chat templates put the opening tag in the prompt
    return text.split("<think>", 1)[0]


def parse(text: str | None, schemas: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Calls found in ``text`` (JSON style first, then Python style) to the tools in ``schemas`` (the
    assistant's first-party tools when omitted), de-duplicated."""
    if not text:
        return []
    tools = _FIRST_PARTY if schemas is None else _Catalog(schemas)
    text = _without_reasoning(text)
    calls = _json_calls(text, tools) or _python_calls(text, tools)
    seen, unique = set(), []
    for c in calls:
        key = (c["name"], c["arguments"])
        if key not in seen:
            seen.add(key)
            unique.append(c)
    return unique
