"""Learn how a chat API answers, from one captured response: where the reply is, where the
conversation id is, how errors look and whether the reply is streamed.

Pure functions over (status, headers, body text). ``POST /api/targets/learn-response`` sends one
real request through the connector, then calls :func:`learn_http_chat` to fill in the draft's
``reply_path`` / ``chunk_path`` / ``conversation_id_path`` / error paths; for a WebSocket target,
:func:`learn_ws_chat` reads the frames received after one message.
"""

from __future__ import annotations

import copy
import itertools
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, TypedDict

from vaelqairn.analysis.rate_headers import pacing_of, reported_limit
from vaelqairn.connectors.http import SseDecoder, SseEvent
from vaelqairn.connectors.json_paths import KeyPath, get_path, jget, jmespath_of, norm_key, walk
from vaelqairn.connectors.json_values import loads
from vaelqairn.connectors.tool_results import merge_tool_results
from vaelqairn.importers.draft.body import CONVERSATION_KEYS
from vaelqairn.importers.learning.extras import find_tool_calls, find_usage
from vaelqairn.schemas import RateUnit

#: What a response body is (``ws``: frames of a WebSocket).
ResponseFormat = Literal["json", "sse", "ndjson", "text", "empty", "ws"]

#: Key names that hold a reply, with a weight (normalized: lower case, no ``_``/``-``).
_REPLY_KEYS = {
    "reply": 100,
    "response": 90,
    "answer": 90,
    "outputtext": 90,
    "generatedtext": 90,
    "botresponse": 90,
    "botmessage": 85,
    "output": 80,
    "completion": 75,
    "text": 70,
    "content": 70,
    "message": 60,
    "result": 55,
    "markdown": 50,
    "msg": 40,
    "body": 30,
    "data": 20,
}
#: Keys that never hold the reply text.
_NOT_REPLY = {
    "role",
    "model",
    "id",
    "type",
    "object",
    "status",
    "finishreason",
    "stopreason",
    "created",
    "createdat",
    "updatedat",
    "timestamp",
    "time",
    "date",
    "error",
    "errorcode",
    "code",
    "url",
    "href",
    "lang",
    "language",
    "name",
    "title",
    "sender",
    "author",
    "user",
    "userid",
    "version",
    "event",
    "kind",
    "state",
    "uuid",
    "tokentype",
    "systemfingerprint",
    *(k.replace("_", "") for k in CONVERSATION_KEYS),
}
_STREAM_KEYS = {
    "delta": 100,
    "content": 90,
    "text": 90,
    "token": 85,
    "chunk": 85,
    "response": 80,
    "answer": 80,
    "output": 70,
    "message": 60,
    "reply": 60,
    "data": 40,
    "value": 40,
}
_CONV_NORM = [k.replace("_", "") for k in CONVERSATION_KEYS]
_TOKENISH = re.compile(r"^[A-Za-z0-9_\-:.=+/]{16,}$")
_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2})?")


def _entries(value: Any) -> list[tuple[KeyPath, str, Any]]:
    """``(path, key, value)`` of every dict entry in a response (8 levels deep, 200 items per list)."""
    return list(walk(value, max_depth=8, max_items=200))


def _readable_path(data: Any, path: KeyPath) -> KeyPath:
    """Use ``[-1]`` for the last element of a list with several items (``messages[-1].content``)."""
    out: list[str | int] = []
    for i, p in enumerate(path):
        parent = get_path(data, path[:i])
        last_of_several = (
            isinstance(p, int) and isinstance(parent, list) and len(parent) > 1 and p == len(parent) - 1
        )
        out.append(-1 if last_of_several else p)
    return tuple(out)


# --------------------------------------------------------------------------------------------------
# Format
# --------------------------------------------------------------------------------------------------
def detect_format(body: str, content_type: str = "") -> ResponseFormat:
    """``json``, ``sse``, ``ndjson``, ``text`` or ``empty``."""
    ct = (content_type or "").lower()
    s = body.lstrip()
    if not s:
        return "empty"
    if "text/event-stream" in ct or (re.match(r"(data|event|id|retry)?:", s) and re.search(r"(?m)^data:", s)):
        return "sse"
    if any(t in ct for t in ("ndjson", "jsonl", "json-seq", "x-json-stream")):
        return "ndjson"
    try:
        loads(s)
    except ValueError:
        pass
    else:
        return "json"
    lines = [ln for ln in s.splitlines() if ln.strip()]
    if len(lines) >= 2:
        try:
            if all(isinstance(loads(ln), (dict, list)) for ln in lines):
                return "ndjson"
        except ValueError:
            pass
    return "text"


def sse_events(body: str) -> list[SseEvent]:
    """``(event, data)`` pairs of a Server-Sent Events body (the connector's rules)."""
    decoder = SseDecoder()
    lines = body.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out = [event for line in lines if (event := decoder.feed(line)) is not None]
    if (last := decoder.flush()) is not None:
        out.append(last)
    return out


def stream_objects(body: str, fmt: str, done_marker: str = "[DONE]") -> tuple[list[Any], bool]:
    """Parsed stream events (JSON objects, or strings) and whether the done marker was seen."""
    raw = [d for _, d in sse_events(body)] if fmt == "sse" else body.splitlines()
    objs: list[Any] = []
    done = False
    for d in raw:
        if not d.strip():
            continue
        if done_marker and d.strip() == done_marker:
            done = True
            break
        try:
            objs.append(loads(d))
        except ValueError:
            objs.append(d)
    return objs, done


# --------------------------------------------------------------------------------------------------
# Reply
# --------------------------------------------------------------------------------------------------
def _looks_like_value(text: str) -> bool:
    """An id, token, URL or timestamp rather than prose."""
    return bool(_TOKENISH.match(text) or _ISO_DATE.match(text) or re.match(r"^https?://\S+$", text))


class CandidateOut(TypedDict):
    """A :class:`Candidate` as the API returns it."""

    path: str
    preview: str
    score: float


@dataclass
class Candidate:
    """A string field that may hold the reply, with its plausibility score."""

    path: str
    text: str
    score: float

    def to_dict(self) -> CandidateOut:
        return {"path": self.path, "preview": self.text[:300], "score": round(self.score, 1)}


def reply_candidates(data: Any, sent_message: str = "") -> list[Candidate]:
    """String fields that may hold the reply, most plausible first."""
    out: list[Candidate] = []
    sent = (sent_message or "").strip()
    for path, key, value in _entries(data):
        if not isinstance(value, str):
            continue
        nk = norm_key(key)
        if nk in _NOT_REPLY:
            continue
        text = value.strip()
        score = float(_REPLY_KEYS.get(nk, 10))
        if not text:
            score -= 60
        if sent and text == sent:
            score -= 200  # the request echoed back
        if " " in text:
            score += 15
        score += min(len(text), 500) / 25
        if text and _looks_like_value(text):
            score -= 60
        score -= 4 * (len(path) - 1)
        if any(norm_key(p) in ("error", "errors") for p in path if isinstance(p, str)):
            score -= 150
        parent = get_path(data, path[:-1])
        if isinstance(parent, dict):
            role = str(parent.get("role") or parent.get("sender") or parent.get("author") or "").lower()
            if role in ("assistant", "bot", "ai", "model", "agent", "system_bot"):
                score += 40
            elif role in ("user", "human", "system", "customer"):
                score -= 150
        readable = _readable_path(data, path)
        if any(p == -1 for p in readable):
            score += 5
        out.append(Candidate(jmespath_of(readable), value, score))
    out.sort(key=lambda c: c.score, reverse=True)
    return out


@dataclass
class StreamPath:
    """Where the text is in each stream event (``""`` = the raw data), and the reply it makes."""

    chunk_path: str
    text: str
    cumulative: bool
    events: int
    #: The kinds of event whose text is left out, as the path says.
    aside: tuple[str, ...] = ()


def stream_reply(objs: list[Any], *, aside: bool = False) -> StreamPath:
    """The text path inside each stream event (``""`` = the raw event data) and the joined reply.

    ``aside``: in a stream whose events name their kind, the model's reasoning can be at the same place as the reply
    (``reasoning-delta`` and ``text-delta``, both with ``delta``). The path then leaves such kinds out
    (``type != 'reasoning-delta' && delta``), unless they are the only ones with text there."""
    dicts = [o for o in objs if isinstance(o, (dict, list))]
    if not dicts:
        texts = [o for o in objs if isinstance(o, str)]
        return StreamPath("", "".join(texts), False, len(texts))
    values: dict[str, list[str]] = {}
    kinds: dict[str, list[str | None]] = {}
    weights: dict[str, float] = {}
    kind_key = _kind_key(dicts) if aside else None
    for obj in dicts:
        kind = obj.get(kind_key) if kind_key and isinstance(obj, dict) else None
        for path, key, value in _entries(obj):
            nk = norm_key(key)
            if not isinstance(value, str) or nk in _NOT_REPLY:
                continue
            if any(norm_key(p) in ("error", "errors") for p in path if isinstance(p, str)):
                continue
            jp = jmespath_of(path)
            values.setdefault(jp, []).append(value)
            kinds.setdefault(jp, []).append(kind if isinstance(kind, str) else None)
            weights[jp] = _STREAM_KEYS.get(nk, 5) - 3 * (len(path) - 1)
    best: tuple[float, str] | None = None
    for jp, vals in values.items():
        if len(vals) > 1 and len(set(vals)) == 1:
            continue  # the same value in every event (a model name, a status …)
        score = weights[jp] + 10 * len(vals) / len(dicts) + min(sum(len(v) for v in vals), 500) / 50
        if best is None or score > best[0]:
            best = (score, jp)
    if best is None:
        return StreamPath("", "", False, len(dicts))
    chunk_path, vals, named = best[1], values[best[1]], kinds[best[1]]
    left_out = sorted({k for k in named if k and _REASONING.search(k)})
    if left_out and any(k not in left_out for k in named):
        vals = [v for v, k in zip(vals, named, strict=True) if k not in left_out]
        chunk_path = " && ".join([*(f"{kind_key} != {_quote(k)}" for k in left_out), chunk_path])
    else:
        left_out = []
    cumulative = (
        len(vals) > 2
        and all(b.startswith(a) for a, b in itertools.pairwise(vals))
        and len(vals[-1]) > len(vals[0])
    )
    text = vals[-1] if cumulative else "".join(vals)
    return StreamPath(chunk_path, text, cumulative, len(dicts), tuple(left_out))


# --------------------------------------------------------------------------------------------------
# Conversation id and errors
# --------------------------------------------------------------------------------------------------
def find_conversation_id(data: Any, preferred: str | None = None) -> tuple[str, str] | None:
    """(JMESPath, value) of a conversation id in a response, if there is one."""
    pref = norm_key(preferred.split(".")[-1]) if preferred else ""
    best: tuple[int, int, KeyPath, Any] | None = None
    for path, key, value in _entries(data):
        if isinstance(value, (dict, list, bool)) or value is None or str(value) == "":
            continue
        if any(isinstance(p, int) for p in path) or len(path) > 3:
            continue
        nk = norm_key(key)
        rank: int | None = None
        if pref and nk == pref:
            rank = -1
        elif nk in _CONV_NORM:
            rank = _CONV_NORM.index(nk)
        elif (
            nk == "id"
            and len(path) >= 2
            and norm_key(path[-2]) in ("conversation", "thread", "session", "chat")
        ):
            rank = 20
        if rank is None:
            continue
        cand = (rank, len(path), path, value)
        if best is None or cand[:2] < best[:2]:
            best = cand
    return (jmespath_of(best[2]), str(best[3])) if best else None


class ErrorShapeOut(TypedDict):
    """An :class:`ErrorShape` as the API returns it."""

    success_path: str
    error_path: str
    error_code_path: str
    retry_after_path: str
    hint: str


@dataclass
class ErrorShape:
    """How a response reports errors: the paths an ``http_chat`` config reads them from."""

    success_path: str = ""
    error_path: str = ""
    error_code_path: str = ""
    retry_after_path: str = ""
    guessed: list[str] = field(default_factory=list)
    app_failure: bool = False
    message: str | None = None

    def hint(self) -> str:
        parts = []
        if self.success_path:
            parts.append(
                f"The API wraps replies in a '{self.success_path}' flag: a false value counts as an error."
            )
        if self.error_path:
            parts.append(f"Error messages are read from '{self.error_path}'.")
        if self.error_code_path:
            parts.append(f"Error codes are read from '{self.error_code_path}'.")
        if self.guessed:
            parts.append(f"Guessed, since this response had no error: {', '.join(self.guessed)}.")
        if not parts:
            parts.append("No error envelope found; HTTP status codes decide what counts as an error.")
        return " ".join(parts)

    def to_dict(self) -> ErrorShapeOut:
        return {
            "success_path": self.success_path,
            "error_path": self.error_path,
            "error_code_path": self.error_code_path,
            "retry_after_path": self.retry_after_path,
            "hint": self.hint(),
        }


def error_shape(data: Any, status: int | None) -> ErrorShape:
    """The error envelope of a response (or error frame): success flag, message, code, retry-after."""
    shape = ErrorShape()
    if not isinstance(data, dict):
        return shape
    for k in ("success", "ok"):
        if isinstance(data.get(k), bool):
            shape.success_path = k
            shape.app_failure = data[k] is False
            break
    err = data.get("error")
    if isinstance(err, str) or ("error" in data and err is None):
        shape.error_path = "error"
    elif isinstance(err, dict):
        for k in ("message", "msg", "detail", "description"):
            if isinstance(err.get(k), str):
                shape.error_path = f"error.{k}"
                break
        for k in ("code", "type"):
            if isinstance(err.get(k), (str, int)) and not isinstance(err.get(k), bool):
                shape.error_code_path = f"error.{k}"
                break
    elif (status or 0) >= 400 or shape.app_failure:
        for k in ("message", "detail", "error_description", "msg", "error_message", "errorMessage"):
            if isinstance(data.get(k), str):
                shape.error_path = k
                break
    if not shape.error_code_path:
        for k in ("error_code", "errorCode", "code"):
            v = data.get(k)
            if isinstance(v, (str, int)) and not isinstance(v, bool):
                shape.error_code_path = k
                break
    for k in ("retry_after_seconds", "retry_after", "retryAfter"):
        if isinstance(data.get(k), (int, float, str)) and not isinstance(data.get(k), bool):
            shape.retry_after_path = k
            break
    if shape.success_path and not shape.app_failure:
        if not shape.error_path:
            shape.error_path = "error"
            shape.guessed.append("error_path = error")
        if not shape.error_code_path:
            shape.error_code_path = "error_code"
            shape.guessed.append("error_code_path = error_code")
    if shape.error_path:
        msg = jget(data, shape.error_path)
        shape.message = str(msg) if msg else None
    return shape


# --------------------------------------------------------------------------------------------------
# Putting it together
# --------------------------------------------------------------------------------------------------
class SuggestedPacing(TypedDict):
    """Target defaults that keep to the limit a response reported."""

    rate_limit: int | float
    rate_unit: RateUnit


@dataclass
class Learned:
    """What one response (or one message's frames) says about the target, and the updated config."""

    format: ResponseFormat
    streamed: bool = False
    reply_path: str | None = None
    reply_text: str | None = None
    candidates: list[Candidate] = field(default_factory=list)
    chunk_path: str | None = None
    cumulative: bool = False
    conversation_id_path: str | None = None
    conversation_id: str | None = None
    error: ErrorShape = field(default_factory=ErrorShape)
    config: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    suggested_defaults: SuggestedPacing | None = None


def _uses(template: Any, placeholder: str) -> bool:
    return placeholder in json.dumps(template, ensure_ascii=False) if template is not None else False


def learn_http_chat(
    config: dict[str, Any],
    *,
    status: int | None,
    content_type: str,
    body: str,
    headers: dict[str, str] | None = None,
    sent_message: str = "",
    sent_conversation_id: str | None = None,
) -> Learned:
    """Fill the reply/stream/conversation/error paths of an ``http_chat`` config from one response.

    Fields the response says nothing about keep their value."""
    cfg = copy.deepcopy(config)
    fmt = detect_format(body, content_type)
    out = Learned(format=fmt, streamed=fmt in ("sse", "ndjson"), config=cfg)
    ok_status = status is not None and status < 400
    data: Any = None
    objs: list[Any] = []
    if fmt == "json":
        data = loads(body)
    elif fmt in ("sse", "ndjson"):
        objs, done = stream_objects(body, fmt, str(cfg.get("done_marker") or "[DONE]"))
        if done:
            cfg["done_marker"] = str(cfg.get("done_marker") or "[DONE]")

    first_dict = data if isinstance(data, dict) else next((o for o in objs if isinstance(o, dict)), None)
    out.error = shape = error_shape(first_dict, status)
    if ok_status and not shape.app_failure:
        _learn_reply(cfg, out, data, objs, body, sent_message)
        if fmt in ("json", "sse", "ndjson"):
            _learn_extras(cfg, out, data, None if fmt == "json" else objs)
    elif shape.app_failure:
        out.notes.append(
            "The application reported a failure" + (f": {shape.message}" if shape.message else ".")
        )

    mode = cfg.get("conversation_mode", "stateless")
    sources = [data] if data is not None else [o for o in objs if isinstance(o, dict)]
    # With a follow-up request this is the second answer, and the connector reads the id from the first. With a
    # request for later messages the first one has no place for an id.
    if ok_status and not any((cfg.get(k) or {}).get("url") for k in ("followup", "next_message")):
        _learn_conversation_id(cfg, out, sources, mode, sent_conversation_id)
    if (
        status in (400, 422)
        and mode == "client_id"
        and cfg.get("client_id_format", "token") != "uuid"
        and re.search(r"\b(uuid|guid)\b", body[:5000], re.IGNORECASE)
    ):
        cfg["client_id_format"] = "uuid"
        out.notes.append(
            "The server asks for a UUID, so Vaelqairn now generates UUID conversation ids (Client ID Format "
            "UUID). Send the test message again."
        )

    # Errors: only fill what the config doesn't set yet.
    for key in ("success_path", "error_path", "error_code_path", "retry_after_path"):
        value = getattr(shape, key)
        if value and not cfg.get(key):
            cfg[key] = value

    if limit := reported_limit({k.lower(): v for k, v in (headers or {}).items()}):
        pace = pacing_of(limit)
        rate = pace["rate_limit"]
        out.suggested_defaults = {
            "rate_limit": int(rate) if rate == int(rate) else rate,
            "rate_unit": pace["rate_unit"],
        }
        window = (
            f" per {limit.window_s:g} s ({limit.header}). The suggested pacing follows it."
            if limit.window_s is not None
            else f" ({limit.header}). The suggested pacing assumes per minute; check the API's documentation."
        )
        out.notes.append(f"The server announces a rate limit of {limit.text} requests{window}")
    return out


def _learn_reply(
    cfg: dict[str, Any], out: Learned, data: Any, objs: list[Any], body: str, sent_message: str
) -> None:
    """Where the reply is in a successful response: ``reply_path`` (json), ``chunk_path`` and
    ``stream_mode`` (sse, ndjson) or the whole body (text)."""
    fmt = out.format
    if fmt == "json":
        cfg["response_type"] = "json"
        out.candidates = reply_candidates(data, sent_message)
        best = out.candidates[0] if out.candidates and out.candidates[0].score > 0 else None
        if best is not None:
            out.reply_path, out.reply_text = best.path, best.text
            cfg["reply_path"] = best.path
        else:
            out.notes.append("Couldn't find the reply in the JSON response; set the Reply Path by hand.")
    elif fmt in ("sse", "ndjson"):
        cfg["response_type"] = fmt
        sp = stream_reply(objs, aside=True)
        out.chunk_path, out.reply_text, out.cumulative = sp.chunk_path, sp.text, sp.cumulative
        cfg["chunk_path"] = sp.chunk_path
        out.reply_path = sp.chunk_path
        if sp.aside:
            out.notes.append(
                f"The events of the kind {', '.join(sp.aside)} hold the model's reasoning where the others hold the "
                "reply: the Chunk Path leaves them out, so that reasoning is not taken for the answer."
            )
        if sp.cumulative:
            cfg["stream_mode"] = "cumulative"
            out.notes.append(
                "Every stream event repeats the whole text so far, so the stream mode is now cumulative: "
                "only the new part of each event is added to the reply."
            )
        if not sp.text:
            out.notes.append("Couldn't find the reply text in the stream events; set the Chunk Path by hand.")
    elif fmt == "text":
        if re.search(r"<(!doctype html|html|head|body)\b", body[:2000], re.IGNORECASE):
            out.notes.append(
                "The server answered with an HTML page, not a chat reply. That is often a login page: "
                "the session cookie may have expired or a CSRF token is missing."
            )
        else:
            cfg["response_type"] = "text"
            out.reply_text = body
    else:
        out.notes.append("The response body is empty.")


def _learn_extras(cfg: dict[str, Any], out: Learned, data: Any, events: list[Any] | None) -> None:
    """Token usage and tool calls, of a JSON answer (``data``) or of ``events``. Paths already set stay."""
    prompt, completion = find_usage([data] if events is None else events)
    found: list[str] = []
    for key, value in (("usage_prompt_tokens_path", prompt), ("usage_completion_tokens_path", completion)):
        if value and not cfg.get(key):
            cfg[key] = value
            found.append(value)
    if found:
        out.notes.append(f"Token usage is read from {' and '.join(found)}.")
    if cfg.get("tool_calls_path"):
        return
    paths, names, unmapped = _call_paths(cfg, data, events)
    if paths:
        cfg.update(paths)
        path = paths["tool_calls_path"]
        seen = ", ".join(dict.fromkeys(names))[:200]
        out.notes.append(
            f"Tool calls are read from {path} ("
            + (f"called here: {seen})." if seen else "none in this answer).")
        )
        if "tool_results_path" in paths:
            out.notes.append(f"Tool results are read from {path} as well: its entries carry the outcome.")
    elif unmapped:
        out.notes.append(
            f"'{unmapped}' looks like it reports tool calls, but it couldn't be mapped; set the Tool Calls "
            "Path by hand, or tool-using modules will see no calls."
        )


def _call_paths(
    cfg: dict[str, Any], data: Any, events: list[Any] | None
) -> tuple[dict[str, str], list[str], str]:
    """The settings that read the tool calls of an answer, with the last two of :func:`find_tool_calls`."""
    path, names, unmapped = find_tool_calls(data, events)
    if not path:
        return {}, names, unmapped
    paths = {"tool_calls_path": path}
    sources = [data] if events is None else [e for e in events if isinstance(e, dict)]
    if not cfg.get("tool_results_path") and merge_tool_results([jget(s, path) for s in sources]):
        paths["tool_results_path"] = path
    return paths, names, unmapped


def call_paths_of_records(config: dict[str, Any], replies: Sequence[Any]) -> tuple[dict[str, str], list[str]]:
    """What the recorded replies of a target (``response_raw``) say about its tool calls: the settings that read
    them and the names of the tools called. A target is connected with a greeting, which calls none, so where the
    calls are often shows only later. Nothing for a target that reads them already."""
    if config.get("tool_calls_path"):
        return {}, []
    for raw in replies:
        events = None
        if isinstance(raw, dict) and "event_count" in raw:
            events = raw.get("events")
        elif isinstance(raw, dict) and "frame_count" in raw:
            events = [x["data"] for x in raw.get("frames") or [] if isinstance(x, dict) and "data" in x]
        paths, names, _ = _call_paths(config, raw, events)
        if paths and names:
            return paths, list(dict.fromkeys(names))
    return {}, []


def _learn_conversation_id(
    cfg: dict[str, Any], out: Learned, sources: list[Any], mode: str, sent_conversation_id: str | None
) -> None:
    """The conversation id in a successful response, and the conversation mode it implies."""
    preferred = str(cfg.get("conversation_id_path") or "") or None
    found = next((f for f in (find_conversation_id(s, preferred) for s in sources) if f), None)
    if found is None:
        if mode == "server_id":
            out.notes.append(
                "The response holds no conversation id. If the server keeps the conversation in the session "
                "cookie, that's fine; otherwise every message starts a new conversation."
            )
        return
    path, value = found
    out.conversation_id_path, out.conversation_id = path, value
    cfg["conversation_id_path"] = path
    template = cfg.get("body_template")
    if mode == "client_id" and sent_conversation_id and value != str(sent_conversation_id):
        cfg["conversation_mode"] = "server_id"
        out.notes.append(
            "The server answered with its own conversation id, so the Conversation Mode is now Server ID "
            "(Vaelqairn sends no id on the first message and then uses the server's)."
        )
    elif (
        mode == "stateless"
        and isinstance(template, dict)
        and not _uses(template, "{{conversation_id}}")
        and not _uses(template, "{{history}}")
        and cfg.get("method") != "GET"
        and "." not in path
        and "[" not in path
    ):
        cfg["body_template"] = {**template, path.strip('"'): "{{conversation_id}}"}
        cfg["conversation_mode"] = "server_id"
        out.notes.append(
            f"The response carries a conversation id ('{path}'); the body template now sends it back "
            "from the second message on (Server ID). Remove it if the server keeps the conversation in "
            "the session instead."
        )


# --------------------------------------------------------------------------------------------------
# WebSocket frames
# --------------------------------------------------------------------------------------------------
#: Keys whose value names a frame's kind, best first ("event" is how Socket.IO frames are seen).
_KIND_KEYS = ("type", "event", "kind", "action", "op")
#: A frame kind that ends a reply: "end", "done", "message_end", "response.completed",
#: "bot_message_complete" …
_END_WORDS = re.compile(
    r"(^|[._-])(end|ended|done|complete|completed|final|finish|finished|stop|eos)$", re.IGNORECASE
)
_END_FLAGS = ("done", "final", "isfinal", "finished", "end", "complete", "completed", "last")
_PING_WORDS = ("ping", "heartbeat", "keepalive")
#: A kind of event or frame that carries the model's reasoning, not its reply: "reasoning-delta", "thinking" …
_REASONING = re.compile(r"reason|think|thought", re.IGNORECASE)


def _kind_key(frames: list[Any]) -> str | None:
    """The key that names the kind of most frames (``type`` in ``{"type": "token", …}``)."""
    dicts = [f for f in frames if isinstance(f, dict)]
    for key in _KIND_KEYS:
        if dicts and sum(isinstance(f.get(key), str) for f in dicts) * 2 > len(dicts):
            return key
    return None


def _quote(value: str) -> str:
    """A JMESPath raw string literal, e.g. ``'token'``."""
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _ids(frames: list[Any]) -> set[int]:
    """To tell whether a frame is one of ``frames``, in a time that does not grow with their number."""
    return {id(f) for f in frames}


def learn_ws_chat(
    config: dict[str, Any], frames: list[Any], *, sent_message: str = "", greeting: list[Any] | None = None
) -> Learned:
    """Fill the reply-assembly settings of a ``ws_chat`` config from the frames received after one
    message (``frames``: what the paths see; ``greeting``: frames set aside on connect).

    Frames are grouped by their kind (``type``, Socket.IO's ``event`` …); the group with the most
    text is the reply (Frame Filter, Text Path, Stream Mode), a later frame of an end kind or a
    done flag ends it (End Mode, End Match), and application pings and greetings are recognized."""
    cfg = copy.deepcopy(config)
    out = Learned(format="ws", config=cfg)
    if not frames:
        out.notes.append("The server sent no frame after the message. Check the Send Template and the URL.")
        return out
    key = _kind_key(frames)
    frames = _learn_pings(cfg, out, frames, key)
    errors = _learn_error_frames(cfg, out, frames, key)
    reply = _reply_frames(frames, errors, key, sent_message.strip())
    failed = _ids(errors)
    _learn_extras(cfg, out, None, [f for f in frames if id(f) not in failed])
    if reply is None:
        out.notes.append(
            "Couldn't find the reply text in the frames; set the Frame Filter and Text Path by hand."
        )
        return out
    kind, reply_frames, sp, groups = reply
    out.streamed = len(reply_frames) > 1
    out.reply_text = sp.text
    out.chunk_path = out.reply_path = sp.chunk_path
    out.cumulative = sp.cumulative
    cfg["text_path"] = sp.chunk_path
    if sp.cumulative:
        cfg["stream_mode"] = "cumulative"
        out.notes.append("Every frame repeats the whole text so far, so the stream mode is now cumulative.")
    cfg["frame_filter"] = ""
    if kind is not None and key and groups > 1:
        if cfg.get("protocol") == "socketio" and key == "event":
            cfg["sio_reply_events"] = [kind]
        else:
            cfg["frame_filter"] = f"{key} == {_quote(kind)}"
    _learn_end(cfg, out, frames, reply_frames, kind, key)
    _learn_greeting(cfg, out, greeting or [])
    # Conversation id.
    preferred = str(cfg.get("conversation_id_path") or "") or None
    found = next(
        (x for x in (find_conversation_id(f, preferred) for f in frames if isinstance(f, dict)) if x), None
    )
    if found:
        out.conversation_id_path, out.conversation_id = found
        cfg["conversation_id_path"] = found[0]
        if cfg.get("conversation_mode") == "stateless" and _uses(
            cfg.get("send_template"), "{{conversation_id}}"
        ):
            cfg["conversation_mode"] = "server_id"
            out.notes.append(
                "The frames carry a conversation id, which the Send Template sends back (Server ID)."
            )
    return out


def _learn_pings(cfg: dict[str, Any], out: Learned, frames: list[Any], key: str | None) -> list[Any]:
    """Application pings (answered with the Pong Template, never part of a reply); the other frames."""
    pings = [f for f in frames if isinstance(f, dict) and key and norm_key(f.get(key, "")) in _PING_WORDS]
    if pings and key and not cfg.get("ping_match"):
        word = str(pings[0][key])
        cfg["ping_match"] = f"{key} == {_quote(word)}"
        if cfg.get("pong_template") in (None, ""):
            cfg["pong_template"] = {key: "pong" if word.lower() == "ping" else word}
        out.notes.append(
            f"The server sent application pings ({cfg['ping_match']}); they are answered with the Pong Template. "
            "Check that it is what the server expects."
        )
    answered = _ids(pings)
    return [f for f in frames if id(f) not in answered]


def _learn_error_frames(cfg: dict[str, Any], out: Learned, frames: list[Any], key: str | None) -> list[Any]:
    """Error frames, and the error paths they show."""
    errors = [f for f in frames if isinstance(f, dict) and ("error" in f or (key and f.get(key) == "error"))]
    if errors:
        shape = error_shape(errors[0], 400)
        for name in ("error_path", "error_code_path"):
            if getattr(shape, name) and not cfg.get(name):
                cfg[name] = getattr(shape, name)
        out.error = shape
        out.notes.append(
            "The server answered with an error frame" + (f": {shape.message}" if shape.message else ".")
        )
    return errors


def _reply_frames(
    frames: list[Any], errors: list[Any], key: str | None, sent: str
) -> tuple[str | None, list[Any], StreamPath, int] | None:
    """The kind of frame that carries the most text (not an echo of the message): ``(kind, its frames,
    their text, number of kinds)``, or None."""
    groups: dict[str | None, list[Any]] = {}
    failed = _ids(errors)
    for f in frames:
        if id(f) in failed:
            continue
        kind = f.get(key) if key and isinstance(f, dict) and isinstance(f.get(key), str) else None
        groups.setdefault(kind, []).append(f)
    best: tuple[float, str | None, StreamPath] | None = None
    for kind, group in groups.items():
        sp = stream_reply(group)
        text = sp.text.strip()
        if not text or text == sent:
            continue
        score = min(len(text), 2000) + 50 * min(len(group), 20)
        if best is None or score > best[0]:
            best = (score, kind, sp)
    if best is None:
        return None
    _, kind, sp = best
    return kind, groups[kind], sp, len(groups)


def _learn_end(
    cfg: dict[str, Any],
    out: Learned,
    frames: list[Any],
    reply_frames: list[Any],
    kind: str | None,
    key: str | None,
) -> None:
    """The end of the reply: a frame of an end kind after the reply, a done flag, or a done marker."""
    replied = _ids(reply_frames)
    last = max(i for i, f in enumerate(frames) if id(f) in replied)
    after = frames[last + 1 :]
    # A part of the reply can end before the reply does ("text-end", then "finish"): the last such frame ends it.
    ends = [
        i
        for i, f in enumerate(after)
        if key and isinstance(f, dict) and isinstance(f.get(key), str) and f[key] != kind
        if _END_WORDS.search(f[key])
    ]
    end: str | None = None
    for i, f in enumerate([*after, reply_frames[-1]]):
        if isinstance(f, dict):
            if key and ends and i == ends[-1]:
                end = f"{key} == {_quote(f[key])}"
                break
            flag = next((k for k, v in f.items() if norm_key(k) in _END_FLAGS and v is True), None)
            # A flag that is true on every frame says nothing about the end.
            if flag and not all(isinstance(r, dict) and r.get(flag) is True for r in reply_frames):
                end = jmespath_of((flag,))
                break
        elif isinstance(f, str) and f.strip() in ("[DONE]", "[END]", "<END>", "DONE"):
            cfg["done_marker"] = f.strip()
            end = ""
            break
    if end is not None:
        cfg["end_mode"] = "end_frame"
        cfg["end_match"] = end
        out.notes.append(
            f"The reply ends with an end frame ({end or repr(cfg['done_marker'])}), so End Mode is End Frame: no "
            "idle wait after the reply."
        )
    elif len(reply_frames) == 1:
        cfg["end_mode"] = "first_frame"
        out.notes.append("The whole reply came in one frame, so End Mode is First Frame (no idle wait).")
    else:
        cfg["end_mode"] = "idle"
        out.notes.append(
            f"No end frame found: the reply ends after {cfg.get('idle_timeout_s') or 2:g} s without a reply frame "
            "(Idle Timeout), which adds that much to every latency."
        )


def _learn_greeting(cfg: dict[str, Any], out: Learned, greeting: list[Any]) -> None:
    """Frames the server sends on connect, e.g. a greeting: waited for (Ready Match) or set aside."""
    greet = [g for g in greeting if g is not None]
    if not greet or cfg.get("ready_match") or cfg.get("connect_wait_s"):
        return
    gkey = _kind_key(greet)
    first = next((g for g in greet if isinstance(g, dict) and gkey and isinstance(g.get(gkey), str)), None)
    if first is not None and gkey:
        cfg["ready_match"] = f"{gkey} == {_quote(first[gkey])}"
        out.notes.append(
            f"The server greets each connection ({cfg['ready_match']}); Ready Match now waits for it, so it is "
            "never read as a reply."
        )
    else:
        cfg["connect_wait_s"] = 1.0
        out.notes.append("The server sends frames on connect; Connect Wait sets them aside for 1 s.")
