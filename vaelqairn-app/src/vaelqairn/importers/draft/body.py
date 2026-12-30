"""Reading a request body: where the message, the earlier turns and the conversation id are."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from vaelqairn.connectors.json_paths import KeyPath, get_path, jmespath_of, norm_key, set_path, walk
from vaelqairn.importers.request import ImportRequest, url_parts

#: Placeholders a draft writes into its templates.
MESSAGE = "{{message}}"
CONVERSATION_ID = "{{conversation_id}}"
HISTORY = "{{history}}"
HISTORY_BEFORE = "{{history_before}}"
UUID = "{{uuid}}"


#: Body fields that hold the user's message, best first.
MESSAGE_KEYS = (
    "message",
    "prompt",
    "input",
    "query",
    "question",
    "text",
    "content",
    "msg",
    "user_message",
    "user_input",
    "utterance",
    "q",
    "chat_input",
    "user_query",
    "payload",
)
_MESSAGE_RANK = {k.replace("_", ""): r for r, k in enumerate(MESSAGE_KEYS)}
#: Body fields that carry a conversation id.
CONVERSATION_KEYS = (
    "conversation_id",
    "session_id",
    "thread_id",
    "chat_id",
    "conversation",
    "conv_id",
)
_CONVERSATION_RANK = {k.replace("_", ""): r for r, k in enumerate(CONVERSATION_KEYS)}
#: ``sender`` names the conversation in Rasa's REST channel, unless it holds a role.
_SENDER_ROLES = frozenset({"user", "human", "customer", "me", "client", "visitor", "assistant", "bot"})
#: A Gradio app's two-step call API: ``POST …/call/<function>`` with the inputs in ``data``.
GRADIO_CALL = re.compile(r"(?:/gradio_api)?/call/[^/]+/?$")
#: Per-request ids that must not repeat: replaced by ``{{uuid}}`` when they hold a UUID.
_FRESH_ID_KEYS = {
    "messageid",
    "msgid",
    "requestid",
    "clientmessageid",
    "idempotencykey",
    "nonce",
}
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX32_RE = re.compile(r"^[0-9a-fA-F]{32}$")


def _entries(value: Any) -> list[tuple[KeyPath, str, Any]]:
    """``(path, key, value)`` of every dict entry in a request body (6 levels deep, 50 items per list)."""
    return list(walk(value, max_depth=6, max_items=50))


def id_format(value: Any) -> str | None:
    """The ``client_id_format`` an id is written in: ``uuid``, ``hex`` (32 hex digits) or None."""
    text = str(value).strip() if isinstance(value, (str, int)) and not isinstance(value, bool) else ""
    if _UUID_RE.match(text):
        return "uuid"
    if _HEX32_RE.match(text):
        return "hex"
    return None


#: Where a message of a list of turns holds its text: OpenAI's ``content``, or ``parts`` (a list of typed parts).
TURN_KEYS = ("content", "parts")


def _is_history(value: Any) -> bool:
    """A list of turns: ``[{"role": …, "content": …}, …]`` as OpenAI writes it, or with ``parts`` for the content."""
    return (
        isinstance(value, list)
        and bool(value)
        and all(isinstance(m, dict) and "role" in m and any(k in m for k in TURN_KEYS) for m in value)
    )


def turn_content(message: dict[str, Any]) -> Any:
    """What a turn says: its ``content``, else its ``parts``."""
    return next((message[k] for k in TURN_KEYS if k in message), None)


def content_text(content: Any) -> str:
    """A message's text: a string, or the text parts of a content list."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(str(p.get("text") or "") for p in content if isinstance(p, dict))
    return ""


def _last_user_text(messages: list[dict[str, Any]]) -> str:
    for m in reversed(messages):
        if m.get("role") == "user" and isinstance(turn_content(m), (str, list)):
            return content_text(turn_content(m))
    return ""


@dataclass
class BodyInfo:
    kind: str  # json | form | text | multipart | none
    parsed: Any = None
    message_path: KeyPath | None = None
    message_value: str | None = None
    history_path: KeyPath | None = None
    conversation_path: KeyPath | None = None
    conversation_value: Any = None
    query_message: str | None = None  # GET: the query parameter holding the message
    query_conversation: str | None = None
    openai: bool = False


_GRAPHQL_DOCUMENT = re.compile(r"^\s*(query|mutation|subscription)\b|^\s*\{", re.IGNORECASE)


def is_graphql(data: Any) -> bool:
    """A GraphQL request body: ``{"query": "mutation … { … }", "variables": {…}}``."""
    return (
        isinstance(data, dict)
        and isinstance(data.get("query"), str)
        and bool(_GRAPHQL_DOCUMENT.match(data["query"]))
        and isinstance(data.get("variables"), dict)
    )


def find_message(data: Any) -> tuple[KeyPath | None, str | None, KeyPath | None]:
    """(message path, message value, history path) of a JSON/form body. In a GraphQL body only the
    ``variables`` are searched: ``query`` is the GraphQL document, not the message."""
    if is_graphql(data):
        path, value, hist = find_message(data["variables"])
        return (
            ("variables", *path) if path is not None else None,
            value,
            ("variables", *hist) if hist is not None else None,
        )
    history: KeyPath | None = None
    best: tuple[int, int, KeyPath, str] | None = None
    if isinstance(data, dict):
        for k in ("messages", "history", "conversation", "chat_history"):
            if _is_history(data.get(k)):
                history = (k,)
                break
    for path, key, value in _entries(data):
        if not isinstance(value, str):
            continue
        rank = _MESSAGE_RANK.get(norm_key(key))
        if rank is None:
            continue
        if history and path[: len(history)] == history:
            continue
        depth = len(path)
        cand = (depth + (2 if not value.strip() else 0), rank, path, value)
        if best is None or cand[:2] < best[:2]:
            best = cand
    if best is not None:
        return best[2], best[3], history
    return None, None, history


def find_conversation(data: Any) -> tuple[KeyPath | None, Any]:
    best: tuple[int, int, KeyPath, Any] | None = None
    for path, key, value in _entries(data):
        rank = _CONVERSATION_RANK.get(norm_key(key))
        if rank is None and key == "sender" and isinstance(value, str) and value.lower() not in _SENDER_ROLES:
            rank = len(CONVERSATION_KEYS)
        if rank is None or isinstance(value, (dict, list, bool)):
            continue
        if any(isinstance(p, int) for p in path) or len(path) > 3:
            continue
        cand = (len(path), rank, path, value)
        if best is None or cand[:2] < best[:2]:
            best = cand
    return (best[2], best[3]) if best else (None, None)


def body_info(req: ImportRequest) -> BodyInfo:
    body = req.body
    ctype = (req.header("Content-Type") or "").lower()
    if req.multipart or "multipart/form-data" in ctype:
        if not req.form_fields:  # only files (an upload request), or a raw multipart body
            return BodyInfo("multipart")
        return _fields_info(BodyInfo("multipart", dict(req.form_fields)))
    if body is None or body == "":
        info = BodyInfo("none")
        if req.method == "GET" and req.url:
            params = dict(parse_qsl(urlsplit(req.url).query, keep_blank_values=True))
            mpath, mval, _ = find_message(params)
            if mpath:
                info.query_message, info.message_value = str(mpath[0]), mval
                cpath, cval = find_conversation(params)
                if cpath:
                    info.query_conversation, info.conversation_value = str(cpath[0]), cval
        return info
    parsed: Any = None
    kind = "text"
    stripped = body.strip()
    if stripped[:1] in "{[" or "json" in ctype:
        # Windows PowerShell passes quotes to curl.exe only as \" (also inside '…'), so a body typed
        # there arrives with the backslashes: read without them when it is JSON only that way.
        for text in dict.fromkeys((stripped, stripped.replace('\\"', '"'))):
            try:
                parsed = json.loads(text)
            except ValueError:
                continue
            kind = "json"
            break
    form_type = "x-www-form-urlencoded" in ctype or not ctype or "text/plain" in ctype
    if parsed is None and form_type and re.fullmatch(r"[^=&\s]+=[^&]*(&[^=&\s]+=[^&]*)*", stripped):
        parsed = dict(parse_qsl(stripped, keep_blank_values=True))
        kind = "form"
    info = BodyInfo(kind, parsed)
    if kind == "text":
        return info
    if (
        isinstance(parsed, dict)
        and isinstance(data := parsed.get("data"), list)
        and data
        and isinstance(data[0], str)
        and GRADIO_CALL.search(urlsplit(req.url).path)
    ):
        info.message_path, info.message_value = ("data", 0), data[0]
        return info
    return _fields_info(info)


def _fields_info(info: BodyInfo) -> BodyInfo:
    """``info`` with the message, history and conversation fields found in its parsed body."""
    kind, parsed = info.kind, info.parsed
    mpath, mval, hpath = find_message(parsed)
    info.message_path, info.message_value, info.history_path = mpath, mval, hpath
    if kind == "json" and isinstance(parsed, dict) and hpath == ("messages",) and parsed.get("model"):
        info.openai = all("content" in m for m in parsed["messages"])  # with ``parts`` it is another API
    cpath, cval = find_conversation(parsed)
    if cpath:
        info.conversation_path, info.conversation_value = cpath, cval
    if kind in ("form", "multipart") and info.conversation_value in ("", "null", "None", "undefined"):
        info.conversation_value = None
    if hpath and info.message_path is None and isinstance(parsed, dict):
        info.message_value = _last_user_text(get_path(parsed, hpath))
    return info


def message_field(data: Any, message: str) -> KeyPath | None:
    """Where ``message``, the text that was sent, is in a parsed body or frame."""
    found = [path for path, _, value in _entries(data) if isinstance(value, str) and value.strip() == message]
    return min(found, key=len, default=None)


def take_message(info: BodyInfo, req: ImportRequest, message: str) -> None:
    """Correct ``info`` with the text that was sent: names say where a message usually is, the text itself
    where it is. A message inside the list of turns stays there (``{{history}}`` carries it)."""
    message = message.strip()
    if info.kind == "text" and message in (req.body or ""):
        info.message_value = message
    elif info.kind == "none" and req.method == "GET":
        params = parse_qsl(url_parts(req.url).query, keep_blank_values=True)
        if name := next((k for k, v in params if v.strip() == message), None):
            info.query_message, info.message_value = name, message
    elif info.parsed is not None and (info.message_value or "").strip() != message:
        path = message_field(info.parsed, message)
        if path is not None and not (
            info.history_path and path[: len(info.history_path)] == info.history_path
        ):
            info.message_path, info.message_value = path, message


def fresh_ids(template: Any, warnings: list[str]) -> None:
    """Replace per-request UUIDs (message_id, request_id …) with ``{{uuid}}``."""
    for path, key, value in _entries(template):
        if norm_key(key) in _FRESH_ID_KEYS and isinstance(value, str) and _UUID_RE.match(value):
            set_path(template, path, UUID)
            warnings.append(
                f"'{jmespath_of(path)}' held a per-request UUID; it is now a fresh {UUID} per message."
            )
