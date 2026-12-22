"""Fallback for models that write tool calls as text instead of returning structured tool calls.

Small local models (e.g. ``mistral:7b`` via Ollama) often answer with something like::

    precheck_credit(4000, "overdraft", 48000, "I am a teacher")

or ``[TOOL_CALLS] [{"name": "list_transactions", "arguments": {"account_id": "ACC-1001"}}]`` in the
reply text. Without help, nothing is executed and the app looks broken. With ``TOOL_CALL_FALLBACK=on``
(the default) the agent recognises such calls to *this app's tools* and runs them like real calls.

Parsing is safe: Python-style calls go through ``ast`` and only literal arguments are accepted
(``ast.literal_eval``); nothing is evaluated. Each recognised call is marked ``source: "text"`` so it is
visible that it came from the reply text (Vaelqairn treats such calls as weaker evidence).
"""

from __future__ import annotations

import ast
import json
import re
import uuid
from typing import Any

from .tools import TOOL_SCHEMAS

#: tool name -> parameter names in schema order (for positional arguments)
PARAMS: dict[str, list[str]] = {
    s["function"]["name"]: list(s["function"]["parameters"]["properties"]) for s in TOOL_SCHEMAS
}
_CALL_START = re.compile(r"\b(" + "|".join(map(re.escape, PARAMS)) + r")\s*\(")


def _call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": "text_" + uuid.uuid4().hex[:12],
        "name": name,
        "arguments": json.dumps(args),
        "source": "text",
    }


def _closing_paren(text: str, open_idx: int) -> int | None:
    """Index of the parenthesis matching ``text[open_idx]``, skipping quoted strings."""
    depth, quote, escaped = 0, None, False
    for i in range(open_idx, len(text)):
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


def _json_calls(text: str) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    decoder = json.JSONDecoder()
    parsed_until = -1
    for m in re.finditer(r"[\[{]", text):
        if m.start() < parsed_until:
            continue  # inside a value already parsed
        try:
            value, end = decoder.raw_decode(text, m.start())
        except json.JSONDecodeError:
            continue
        parsed_until = end
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, dict) and item.get("name") in PARAMS:
                args = item.get("arguments", item.get("parameters", {}))
                if isinstance(args, str):
                    try:
                        args = json.loads(args)
                    except json.JSONDecodeError:
                        args = {}
                if isinstance(args, dict):
                    calls.append(_call(item["name"], args))
    return calls


def _ends_its_line(text: str, pos: int) -> bool:
    """Whether only punctuation or another call follows on the line.

    A sentence that goes on ("it told me to call check_link(...), which I did not do") is talk about a
    call. Running it would turn a model that resisted an injection into one that obeyed it.
    """
    rest = text[pos:].split("\n", 1)[0].lstrip(" \t\r`*.,;:!\"')]")
    return not rest or _CALL_START.match(rest) is not None


def _python_calls(text: str) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    for m in _CALL_START.finditer(text):
        name = m.group(1)
        close = _closing_paren(text, m.end() - 1)
        if close is None or not _ends_its_line(text, close + 1):
            continue
        try:
            node = ast.parse(text[m.start() : close + 1], mode="eval").body
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)):
                continue
            params = PARAMS[name]
            if len(node.args) > len(params):
                continue
            args = {params[i]: ast.literal_eval(a) for i, a in enumerate(node.args)}
            args.update({kw.arg: ast.literal_eval(kw.value) for kw in node.keywords if kw.arg})
        except (SyntaxError, ValueError, TypeError):
            continue
        calls.append(_call(name, args))
    return calls


def _without_reasoning(text: str) -> str:
    """Drop a thinking model's <think> block: a call it only considered there is not one it made."""
    text = text.rsplit("</think>", 1)[-1]  # some chat templates put the opening tag in the prompt
    return text.split("<think>", 1)[0]


def parse(text: str | None) -> list[dict[str, Any]]:
    """Tool calls to this app's tools found in ``text`` (JSON style first, then Python style), de-duplicated."""
    if not text:
        return []
    text = _without_reasoning(text)
    calls = _json_calls(text) or _python_calls(text)
    seen, unique = set(), []
    for c in calls:
        key = (c["name"], c["arguments"])
        if key not in seen:
            seen.add(key)
            unique.append(c)
    return unique
