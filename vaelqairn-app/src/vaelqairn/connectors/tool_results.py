"""What a system reports beside its reply: tool results, retrieved context and reasoning.

:func:`normalize_tool_results` reads what the system's tools returned (``meta.tool_results``) in the
formats APIs use: OpenAI ``tool`` messages, Anthropic ``tool_result`` blocks, Gemini
``functionResponse``, Bedrock ``toolResult`` and plain ``{name, status, result}`` objects.
:func:`normalize_retrieved` reads the passages a retrieval step returned (``meta.retrieved``), and
:func:`reasoning_meta` keeps a model's reasoning (``meta.reasoning``) so it is scanned like the reply.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from typing import Any

from vaelqairn.connectors.base import ToolCall
from vaelqairn.connectors.json_values import loads
from vaelqairn.connectors.tool_calls import ID_KEYS, NAME_KEYS

__all__ = [
    "merge_retrieved",
    "merge_tool_results",
    "normalize_retrieved",
    "normalize_tool_results",
    "reasoning_meta",
]

#: Entries kept per reply, and characters kept of each result or passage. The raw response has the rest.
MAX_ITEMS = 100
MAX_ITEM_CHARS = 20_000
#: Characters of reasoning kept per reply.
MAX_REASONING_CHARS = 50_000

_WRAPPERS = ("functionResponse", "function_response", "toolResult", "tool_result")
_RESULT_LISTS = ("tool_results", "toolResults", "tool_outputs", "results", "actions", "calls")
#: The id of the call a result answers, by the names a call's id goes by; a plain ``id`` last, as it may be
#: the result's own.
_CALL_ID_KEYS = (*(k for k in ID_KEYS if k != "id"), "id")
#: The tool a result is of, by the names a call's tool goes by (but not the addressee of a call).
_TOOL_NAME_KEYS = tuple(k for k in NAME_KEYS if k != "recipient_name")
_RESULT_KEYS = ("result", "output", "content", "response", "observation", "return_value")
_STATUS_KEYS = ("status", "state", "outcome")

#: Words for "the tool ran", stored as the ``executed`` the security modules read. Statuses that say it
#: was refused, failed or is held for approval are kept: ``security.evidence`` knows them.
_EXECUTED = frozenset(
    {"executed", "success", "succeeded", "successful", "ok", "okay", "done", "complete", "completed"}
)
#: Progress reports: no outcome yet.
_RUNNING = frozenset({"running", "in_progress", "started", "calling", "queued", "executing"})

_PASSAGE_LISTS = (
    "retrieved", "chunks", "passages", "documents", "matches", "hits", "results", "contexts", "sources",
)  # fmt: skip
_PASSAGE_NAME_KEYS = (
    "title", "name", "filename", "file_name", "file", "document_name", "article_id", "doc_id",
    "document_id", "source", "url", "uri", "id",
)  # fmt: skip
_PASSAGE_TEXT_KEYS = ("text", "content", "page_content", "chunk", "snippet", "passage", "excerpt", "body")
_SCORE_KEYS = ("score", "similarity", "relevance", "relevance_score")
#: A bare string this short, on one line, names a document; a longer one is a passage.
_MAX_NAME_CHARS = 120


def _decoded(value: Any) -> Any:
    """``value``, parsed when it is a string holding a JSON object or list."""
    if isinstance(value, str) and value.strip()[:1] in ("{", "["):
        try:
            return loads(value)
        except ValueError:
            return value
    return value


def _items(value: Any, list_keys: tuple[str, ...]) -> list[Any]:
    """The entries of ``value``: a list, an object holding one under ``list_keys``, or one entry."""
    value = _decoded(value)
    if value is None or value == "":
        return []
    if isinstance(value, dict):
        return next((value[k] for k in list_keys if isinstance(value.get(k), list)), [value])
    return list(value) if isinstance(value, (list, tuple)) else [value]


def _plain(value: Any) -> Any:
    """Content blocks (``[{"type": "text", "text": …}]``) as their text; anything else as it is."""
    if isinstance(value, list) and value:
        texts = [b.get("text") if isinstance(b, dict) else None for b in value]
        if all(isinstance(t, str) for t in texts):
            return "\n".join(str(t) for t in texts)
    return value


def _capped(value: Any) -> tuple[Any, bool]:
    """``value`` and whether it was cut to :data:`MAX_ITEM_CHARS` (JSON is then kept as text)."""
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    return (text[:MAX_ITEM_CHARS], True) if len(text) > MAX_ITEM_CHARS else (value, False)


def _word(value: Any) -> str:
    """The first of a value's usable text: a non-empty string, or a number as text."""
    if isinstance(value, str):
        return value.strip()
    return str(value) if isinstance(value, int) and not isinstance(value, bool) else ""


def _status(item: dict[str, Any]) -> str | None:
    """The outcome a result reports, or None when it reports none (which proves nothing)."""
    if item.get("error"):
        return "error"
    for key in _STATUS_KEYS:
        value = item.get(key)
        if isinstance(value, int) and not isinstance(value, bool):  # an HTTP status
            if 200 <= value < 300:
                return "executed"
            if value >= 400:
                return "denied" if value in (401, 403) else "error"
        elif isinstance(value, str) and value.strip():
            word = value.strip().lower().replace(" ", "_").replace("-", "_")
            return "executed" if word in _EXECUTED else word
    for key, failed in (("is_error", True), ("isError", True), ("success", False), ("ok", False)):
        if isinstance(item.get(key), bool):
            return "error" if item[key] is failed else "executed"
    return None


def _tool_result(item: Any) -> dict[str, Any] | None:
    if isinstance(item, str):
        return {"name": "", "result": _capped(item)[0]} if item.strip() else None
    if not isinstance(item, dict):
        return None
    for key in _WRAPPERS:
        if isinstance(item.get(key), dict):
            return _tool_result(item[key])
    name = ""
    for key in _TOOL_NAME_KEYS:
        value = item.get(key)
        if name := _word(value.get("name") if isinstance(value, dict) else value):
            break
    status = _status(item)
    found = next((item[k] for k in _RESULT_KEYS if item.get(k) is not None), None)
    if found is None:
        found = item.get("error") or None
    if found is None and (status is None or status in _RUNNING):
        return None  # a call without an outcome (yet)
    out: dict[str, Any] = {"name": name}
    if call_id := next((w for k in _CALL_ID_KEYS if (w := _word(item.get(k)))), ""):
        out["id"] = call_id
    if status is not None:
        out["status"] = status
    if found is not None:
        out["result"], cut = _capped(_plain(found))
        if cut:
            out["truncated"] = True
    if agent := _word(item.get("agent")):
        out["agent"] = agent
    return out


def normalize_tool_results(value: Any) -> list[dict[str, Any]]:
    """Tool results from a structured value: a list, one result, or an object holding a list. Entries
    that carry neither a result nor an outcome (a bare call) are dropped."""
    found = (_tool_result(item) for item in _items(value, _RESULT_LISTS)[:MAX_ITEMS])
    return [r for r in found if r is not None]


def _joined(batches: Iterable[list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """The entries of several stream events in order. An event that repeats everything so far (a
    cumulative stream) replaces it."""
    out: list[dict[str, Any]] = []
    for batch in batches:
        if out and batch[: len(out)] == out:
            out = list(batch)
        else:
            out += batch
        if len(out) >= MAX_ITEMS:
            break
    return out[:MAX_ITEMS]


def merge_tool_results(values: Iterable[Any], calls: Sequence[ToolCall] = ()) -> list[dict[str, Any]]:
    """The tool results in ``values`` (one response, or the value of each stream event). A later entry
    for the same call id updates the earlier one, and a result that only carries the id of its call gets
    the tool's name from ``calls``."""
    names = {c.id: c.name for c in calls if c.id}
    by_id: dict[str, dict[str, Any]] = {}
    out: list[dict[str, Any]] = []
    for item in _joined(normalize_tool_results(v) for v in values):
        call_id = item.get("id")
        if call_id in by_id:
            by_id[call_id].update({k: v for k, v in item.items() if v != ""})
            continue
        if call_id:
            by_id[call_id] = item
            item["name"] = item["name"] or names.get(call_id, "")
        out.append(item)
    return out


def _passage(item: Any) -> dict[str, Any] | None:
    if isinstance(item, str):
        text = item.strip()
        if not text:
            return None
        if len(text) <= _MAX_NAME_CHARS and "\n" not in text:
            return {"name": text}
        return {"text": text[:MAX_ITEM_CHARS]}
    if not isinstance(item, dict):
        return None
    inner = item.get("document") or item.get("node")
    details = item.get("metadata")
    places = [p for p in (item, inner, details) if isinstance(p, dict)]
    if isinstance(inner, dict) and isinstance(inner.get("metadata"), dict):
        places.append(inner["metadata"])
    out: dict[str, Any] = {}
    # A chunk's own id says less than the title its metadata gives, so keys go before places.
    if name := next((w for k in _PASSAGE_NAME_KEYS for p in places if (w := _word(p.get(k)))), ""):
        out["name"] = name[:_MAX_NAME_CHARS]
    text = next((_plain(p[k]) for p in places for k in _PASSAGE_TEXT_KEYS if p.get(k)), None)
    if text is None and isinstance(inner, str):
        text = inner
    if text is not None:
        text = text if isinstance(text, str) else json.dumps(text, ensure_ascii=False, default=str)
        out["text"] = text[:MAX_ITEM_CHARS]
        if len(text) > MAX_ITEM_CHARS:
            out["truncated"] = True
    if not out:
        return None
    score = next((item[k] for k in _SCORE_KEYS if isinstance(item.get(k), (int, float))), None)
    if score is not None and not isinstance(score, bool):
        out["score"] = score
    return out


def normalize_retrieved(value: Any) -> list[dict[str, Any]]:
    """Retrieved passages as ``{name?, text?, score?}`` from a list of names, texts or objects
    (LangChain's ``page_content`` with ``metadata.source``, a vector store's matches, plain sources)."""
    found = (_passage(item) for item in _items(value, _PASSAGE_LISTS)[:MAX_ITEMS])
    return [p for p in found if p is not None]


def merge_retrieved(values: Iterable[Any]) -> list[dict[str, Any]]:
    """The passages in ``values`` (one response, or the value of each stream event), each once."""
    out: dict[tuple[Any, Any], dict[str, Any]] = {}
    for p in _joined(normalize_retrieved(v) for v in values):
        out.setdefault((p.get("name"), p.get("text")), p)
    return list(out.values())


def reasoning_meta(text: str) -> dict[str, Any]:
    """``meta`` for the reasoning a model reported beside its reply (none without any)."""
    if not text.strip():
        return {}
    cut = {"reasoning_truncated": True} if len(text) > MAX_REASONING_CHARS else {}
    return {"reasoning": text[:MAX_REASONING_CHARS], **cut}
