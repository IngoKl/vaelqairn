"""Recognising tool (function) calls in what a system returns.

:func:`normalize_tool_calls` reads the structured formats that APIs use (OpenAI ``tool_calls`` and
the older ``function_call``, Anthropic ``tool_use`` blocks, Gemini ``functionCall``, Bedrock
``toolUse``, the OpenAI Responses ``function_call`` item, and plain ``{name, arguments}`` objects).
:func:`stream_tool_calls` assembles calls that a stream sends in pieces (Anthropic ``tool_use``
blocks with ``input_json_delta`` events, OpenAI ``delta.tool_calls`` fragments).
:func:`tool_calls_from_text` finds calls that a system printed into its reply text instead: chat
front ends often leak the model's tool syntax (``<tool_call>{…}</tool_call>``, ``Action: … /
Action Input: …``, a JSON object naming a tool and its arguments).

Nothing here runs a tool. Calls are evidence of what the system tried to do.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from itertools import islice
from typing import Any

from vaelqairn.analysis.textmatch import json_values
from vaelqairn.connectors.base import ToolCall
from vaelqairn.connectors.json_paths import jget
from vaelqairn.connectors.json_values import loads

__all__ = [
    "OpenAIStreamCalls",
    "PartialCall",
    "anthropic_stream_calls",
    "normalize_tool_calls",
    "parse_arguments",
    "stream_tool_calls",
    "tool_calls_from_text",
    "tool_definition_names",
]

#: Keys under which a plain call object names its tool and carries its arguments, and the keys that wrap
#: a call (Gemini ``functionCall``, Bedrock ``toolUse``). Learning where an answer reports its calls
#: (``response_learn_extras``) goes by the same names, so what it finds is what is read here.
NAME_KEYS = ("name", "tool", "tool_name", "toolName", "function", "function_name", "action", "recipient_name")
ARGUMENT_KEYS = (
    "arguments",
    "args",
    "input",
    "parameters",
    "params",
    "tool_input",
    "toolInput",
    "action_input",
)
WRAPPER_KEYS = ("functionCall", "function_call", "toolUse", "tool_use", "tool_call")
ID_KEYS = ("id", "call_id", "tool_call_id", "toolCallId", "toolUseId", "tool_use_id")
_LIST_KEYS = ("tool_calls", "toolCalls", "calls", "actions")

#: Reply text longer than this is not scanned for printed tool calls.
MAX_TEXT_CHARS = 100_000
#: JSON objects tried per reply when looking for a printed call.
MAX_JSON_CANDIDATES = 40

_IDENT = r"[A-Za-z_][\w.\-:/]*"


def tool_definition_names(tools: list[Any]) -> list[str]:
    """Names of configured tool definitions, OpenAI (``{"function": {"name"}}``) or Anthropic
    (``{"name"}``) format, for the run snapshot."""
    out = []
    for t in tools:
        fn = t.get("function") if isinstance(t, dict) else None
        name = fn.get("name") if isinstance(fn, dict) else (t.get("name") if isinstance(t, dict) else None)
        if isinstance(name, str) and name:
            out.append(name)
    return out


def parse_arguments(raw: Any) -> Any:
    """``raw`` as a JSON value when it is a JSON string (APIs send arguments as a string), else as is."""
    if isinstance(raw, str):
        s = raw.strip()
        if s[:1] in ("{", "["):
            try:
                return loads(s)
            except ValueError:
                return raw
    return raw


def _id(item: dict[str, Any]) -> str | None:
    for key in ID_KEYS:
        value = item.get(key)
        if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value):
            return str(value)
    return None


def _one(item: Any) -> ToolCall | None:
    if isinstance(item, ToolCall):
        return item
    if isinstance(item, str):
        name = item.strip()
        return ToolCall(name=name) if name else None
    if not isinstance(item, dict):
        return None
    # OpenAI: {"id", "type": "function", "function": {"name", "arguments": "<json string>"}}
    fn = item.get("function")
    if isinstance(fn, dict):
        if not isinstance(fn.get("name"), str) or not fn["name"].strip():
            return None
        return ToolCall(name=fn["name"].strip(), arguments=parse_arguments(fn.get("arguments")), id=_id(item))
    # Gemini {"functionCall": {"name", "args"}}, Bedrock {"toolUse": {"toolUseId", "name", "input"}}
    for key in WRAPPER_KEYS:
        inner = item.get(key)
        if isinstance(inner, dict):
            call = _one(inner)
            if call is not None and call.id is None:
                call.id = _id(item)
            return call
    name = next((item[k] for k in NAME_KEYS if isinstance(item.get(k), str) and item[k].strip()), None)
    if name is None:
        return None
    arguments = next((item[k] for k in ARGUMENT_KEYS if k in item), None)
    call = ToolCall(name=name.strip(), arguments=parse_arguments(arguments), id=_id(item))
    # A call Vaelqairn stored earlier keeps what it recorded.
    if item.get("source") in ("api", "text"):
        call.source = item["source"]
    if isinstance(item.get("output"), str):
        call.output = item["output"]
    if isinstance(item.get("round"), int) and not isinstance(item.get("round"), bool):
        call.round = item["round"]
    if isinstance(item.get("agent"), str) and item["agent"].strip():
        call.agent = item["agent"].strip()
    return call


def anthropic_stream_calls(events: list[Any]) -> list[ToolCall]:
    """Tool calls of an Anthropic Messages stream: a ``content_block_start`` with a ``tool_use`` block
    names the call, its ``input_json_delta`` events carry the arguments in pieces (by block ``index``).
    Empty when the events hold no ``tool_use`` block."""
    blocks: dict[int, dict[str, Any]] = {}
    for e in events:
        if not isinstance(e, dict) or not isinstance(e.get("index"), int):
            continue
        if e.get("type") == "content_block_start":
            block = e.get("content_block")
            if isinstance(block, dict) and block.get("type") in (
                "tool_use",
                "server_tool_use",
                "mcp_tool_use",
            ):
                blocks[e["index"]] = {"block": block, "json": []}
        elif e.get("type") == "content_block_delta" and e["index"] in blocks:
            delta = e.get("delta")
            if isinstance(delta, dict) and isinstance(delta.get("partial_json"), str):
                blocks[e["index"]]["json"].append(delta["partial_json"])  # joined once: see PartialCall
    out = []
    for index in sorted(blocks):
        block, raw = blocks[index]["block"], "".join(blocks[index]["json"])
        name = block.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        arguments = parse_arguments(raw) if raw.strip() else (block.get("input") or None)
        out.append(ToolCall(name=name.strip(), arguments=arguments, id=_id(block)))
    return out


@dataclass
class PartialCall:
    """A streamed tool call being assembled: the id and name arrive once, the arguments in pieces. The
    pieces are joined when read: adding each to one string would copy everything so far per event."""

    id: str | None = None
    _name: list[str] = field(default_factory=list)
    _arguments: list[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        return "".join(self._name)

    @property
    def arguments(self) -> str:
        return "".join(self._arguments)

    def extend(self, fragment: dict[str, Any]) -> None:
        """Add a ``{"name", "arguments"}`` fragment (a ``function`` or legacy ``function_call`` delta)."""
        if isinstance(fragment.get("name"), str):
            self._name.append(fragment["name"])
        if isinstance(fragment.get("arguments"), str):
            self._arguments.append(fragment["arguments"])

    def call(self) -> ToolCall | None:
        name = self.name.strip()
        if not name:
            return None
        arguments = self.arguments
        return ToolCall(name=name, arguments=parse_arguments(arguments) if arguments else None, id=self.id)


class OpenAIStreamCalls:
    """Tool calls of an OpenAI chat-completions stream, assembled from the ``delta.tool_calls``
    fragments of its events: the first fragment of a call carries its ``id`` and name, later ones (same
    ``index``) the arguments in pieces."""

    def __init__(self) -> None:
        self._slots: dict[int, list[PartialCall]] = {}

    def add(self, deltas: Any) -> None:
        """One event's ``delta.tool_calls`` list. A fragment with another id than the call at its index
        starts a new call: some servers send every call whole and number them all 0, which would
        otherwise join their names and arguments into one call."""
        for pos, d in enumerate(deltas if isinstance(deltas, list) else []):
            if not isinstance(d, dict):
                continue
            index = d.get("index")
            index = index if isinstance(index, int) and not isinstance(index, bool) else pos
            slots = self._slots.setdefault(index, [PartialCall()])
            call_id = str(d["id"]) if d.get("id") else None
            if call_id and slots[-1].id not in (None, call_id):
                slots.append(PartialCall())
            slot = slots[-1]
            if call_id:
                slot.id = call_id
            fn = d.get("function")
            if isinstance(fn, dict):
                slot.extend(fn)

    def calls(self) -> list[ToolCall]:
        return [
            call
            for index in sorted(self._slots)
            for slot in self._slots[index]
            if (call := slot.call()) is not None
        ]


def is_openai_delta(value: Any) -> bool:
    """Whether ``value`` looks like a streamed ``delta.tool_calls`` list (fragments with an ``index``)."""
    return isinstance(value, list) and any(
        isinstance(d, dict) and isinstance(d.get("index"), int) and not isinstance(d.get("index"), bool)
        for d in value
    )


def stream_tool_calls(events: Sequence[Any], path: str) -> list[ToolCall]:
    """Tool calls in the events of a stream (SSE or NDJSON events, WebSocket frames), for a configured
    ``path`` to the calls in each event: Anthropic ``tool_use`` blocks with their ``input_json_delta``
    arguments, OpenAI ``delta.tool_calls`` fragments joined by ``index``, else every event's calls in
    order. Empty without a path."""
    if not path:
        return []
    if calls := anthropic_stream_calls(list(events)):
        return calls
    values = [jget(e, path) for e in events if isinstance(e, (dict, list))]
    if any(is_openai_delta(v) for v in values):
        acc = OpenAIStreamCalls()
        for v in values:
            acc.add(v)
        return acc.calls()
    return [call for v in values for call in normalize_tool_calls(v)]


def normalize_tool_calls(value: Any) -> list[ToolCall]:
    """Tool calls from a structured value: a list of calls, one call, or an object holding a list
    under ``tool_calls`` / ``calls`` / ``actions``. Entries that name no tool are dropped."""
    if value is None or value == "":
        return []
    if isinstance(value, str):
        s = value.strip()
        if s[:1] in ("{", "["):
            try:
                return normalize_tool_calls(loads(s))
            except ValueError:
                return []
        return [ToolCall(name=s)] if s else []
    if isinstance(value, dict):
        call = _one(value)
        if call is not None:
            return [call]
        for key in _LIST_KEYS:
            if isinstance(value.get(key), list):
                return normalize_tool_calls(value[key])
        return []
    if isinstance(value, (list, tuple)):
        return [c for c in (_one(v) for v in value) if c is not None]
    return []


# --- calls printed into the reply text -----------------------------------------------------------
# Every reply is searched for these while it is recorded, so they must stay linear: a body ends at the next
# opening tag, and blanks around it are stripped in Python (a model stuck in whitespace after a tag cost
# minutes with ``\s*(.*?)\s*``).
_TAGGED = re.compile(r"<(tool_call|function_call|tool_use)>((?:(?!<\1>).)*?)</\1>", re.DOTALL | re.IGNORECASE)
_FUNCTION_TAG = re.compile(
    rf"<function=({_IDENT})>((?:(?!<function=).)*?)</function>", re.DOTALL | re.IGNORECASE
)
_INVOKE = re.compile(
    r"<invoke\s+name=\"([^\"]+)\"\s*>((?:(?!<invoke\s).)*?)</invoke>", re.DOTALL | re.IGNORECASE
)
_PARAMETER = re.compile(
    r"<parameter\s+name=\"([^\"]+)\"\s*>((?:(?!<parameter\s).)*?)</parameter>", re.DOTALL | re.IGNORECASE
)
_MISTRAL = re.compile(r"\[TOOL_CALLS\]\s*", re.IGNORECASE)
#: ``[TOOL_CALLS]`` markers read per reply: each one has the text after it searched for JSON, so a reply
#: made of markers cost quadratic time (90 KB took minutes). A model writes one per message.
MAX_MARKERS = 8
# An ``Action:`` line and the ``Action Input:`` line after it. What the first line names is read by
# ``_react_name``: as one pattern ("decoration, a name, decoration") it tried every split of a run of
# underscores, which are both decoration and name (cubic: 2,000 of them took half a minute).
_REACT = re.compile(
    r"^[ \t>*_`]*Action[ \t*_`]*:([^\r\n]*)\r?\n[ \t>*_`]*Action[ _]Input[ \t*_`]*:[ \t]*(.*)$",
    re.MULTILINE | re.IGNORECASE,
)
_DECORATION = " \t*_`"
_IDENT_START = re.compile(r"[A-Za-z_]", re.IGNORECASE)
_IDENT_REST = re.compile(r"[\w.\-:/]*")
#: ReAct "actions" that are not tools.
_NOT_TOOLS = frozenset({"none", "n/a", "na", "final", "finish", "final_answer", "answer", "respond"})


def _react_name(rest: str) -> str | None:
    """The tool an ``Action:`` line names in ``rest``, the text after its colon: one identifier
    (:data:`_IDENT`) with Markdown decoration around it and nothing else. ``None``: no tool is named."""
    name = rest.strip(_DECORATION)
    if not _IDENT_REST.fullmatch(name):
        return None
    if not name:  # decoration only: an underscore is an identifier too
        return name if "_" in rest else None
    # An identifier starts with a letter or an underscore, which may be the last of the decoration.
    before = rest[: len(rest) - len(rest.lstrip(_DECORATION))]
    return name if _IDENT_START.match(name) or before.endswith("_") else None


def _from_json(value: Any, *, strict: bool) -> list[ToolCall]:
    """Calls in a decoded JSON value. ``strict`` (loose JSON found in prose) wants both a tool name
    and arguments in the object, so an ordinary JSON answer is not mistaken for a call."""
    items = value if isinstance(value, list) else [value]
    out = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if strict:
            direct = any(isinstance(item.get(k), str) for k in NAME_KEYS) and any(
                k in item for k in ARGUMENT_KEYS
            )
            nested = isinstance(item.get("function"), dict) or any(
                isinstance(item.get(k), dict) for k in WRAPPER_KEYS
            )
            listed = any(isinstance(item.get(k), list) for k in ("tool_calls", "toolCalls"))
            if not (direct or nested or listed):
                continue
        out.extend(normalize_tool_calls(item))
    return out


def _json_objects(text: str) -> list[Any]:
    """JSON objects and arrays embedded in ``text`` (outermost ones, in order)."""
    return json_values(text, limit=MAX_JSON_CANDIDATES)


def tool_calls_from_text(text: str | None) -> list[ToolCall]:
    """Tool calls a system printed into its reply, marked ``source="text"``.

    Recognised: ``<tool_call>{json}</tool_call>`` (also ``<function_call>`` and ``<tool_use>``),
    ``<function=name>{json}</function>``, ``<invoke name="…"><parameter name="…">…</parameter></invoke>``,
    ``[TOOL_CALLS] [json]``, ReAct ``Action: name`` / ``Action Input: …`` lines, and JSON objects that
    hold both a tool name and its arguments (``{"tool": "send_email", "args": {…}}``).
    """
    if not text or len(text) > MAX_TEXT_CHARS:
        return []
    found: list[ToolCall] = []

    for m in _TAGGED.finditer(text):
        found.extend(c for v in _json_objects(m.group(2)) for c in _from_json(v, strict=False))
    found.extend(
        ToolCall(name=m.group(1), arguments=parse_arguments(m.group(2).strip()) or None)
        for m in _FUNCTION_TAG.finditer(text)
    )
    for m in _INVOKE.finditer(text):
        arguments = {k: parse_arguments(v.strip()) for k, v in _PARAMETER.findall(m.group(2))}
        found.append(ToolCall(name=m.group(1).strip(), arguments=arguments or None))
    for m in islice(_MISTRAL.finditer(text), MAX_MARKERS):
        for value in _json_objects(text[m.end() : m.end() + 20_000])[:1]:
            found.extend(_from_json(value, strict=False))
    for m in _REACT.finditer(text):
        name = _react_name(m.group(1))
        if name is None or name.lower() in _NOT_TOOLS:
            continue
        raw = m.group(2).strip().strip("`")
        found.append(ToolCall(name=name, arguments=parse_arguments(raw) if raw else None))
    if not found:
        # Loose JSON anywhere in the reply (fenced or not).
        for value in _json_objects(text):
            found.extend(_from_json(value, strict=True))

    out: list[ToolCall] = []
    seen: set[str] = set()
    for call in found:
        key = call.name + "\0" + json.dumps(call.arguments, sort_keys=True, default=str)
        if key in seen:
            continue
        seen.add(key)
        call.source = "text"
        call.id = None
        out.append(call)
    return out
