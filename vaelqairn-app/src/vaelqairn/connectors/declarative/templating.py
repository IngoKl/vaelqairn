"""``{{placeholder}}`` templates of the declarative connectors: URLs, headers, bodies and JMESPaths.

Rendering is structure-aware: a string that is exactly one placeholder becomes the native value (so
``"{{history}}"`` is a JSON list and ``"{{turn}}"`` a number), and values are never spliced into JSON
text, so escaping is always right. :class:`TemplateContext` lists the placeholders.

Filters: ``{{message|json}}`` is the value escaped for the inside of a JSON string, for a field that
carries JSON as text (``{"payload": "{\\"q\\": \\"{{message|json}}\\"}"}``): a message with quotes or
newlines can't break that inner JSON or add fields to it. Placeholders inside a JMESPath's quoted
literals are escaped for that literal (see :func:`render_path`).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Final, TypedDict
from urllib.parse import quote

import httpx

from vaelqairn.connectors.base import ConnectorError, Message

#: ``{{name}}`` or ``{{a.b}}``; dashes are allowed after the first character (``{{cookie.XSRF-TOKEN}}``),
#: optionally with a filter: ``{{message|json}}`` (see :data:`FILTERS`).
PLACEHOLDER: Final = re.compile(r"\{\{\s*([A-Za-z_][\w.-]*)\s*(?:\|\s*([A-Za-z_]\w*)\s*)?\}\}")
#: A template that sends the conversation's earlier turns.
HISTORY_PLACEHOLDER: Final = re.compile(r"\{\{\s*history(_before|_pairs)?\s*(?:\|[^}]*)?\}\}")
#: What :func:`lookup` returns for a name the context lacks (rendered as null or "").
MISSING: Final = object()


class TemplateContext(TypedDict, total=False):
    """The placeholders of a declarative connector's templates."""

    message: str
    conversation_id: str | None
    #: All messages as ``[{role, content}]``, the new one included; ``history_before`` without it.
    history: list[Any]
    history_before: list[Any]
    #: Earlier turns as ``[[user, assistant], …]``.
    history_pairs: list[list[str]]
    #: The session's cookies, URL-decoded: ``{{cookie.XSRF-TOKEN}}``.
    cookie: dict[str, str]
    turn: int
    uuid: str
    #: Values extracted by setup requests (e.g. a login token): ``{{state.token}}``.
    state: dict[str, Any]
    #: What ``remember`` read from the answers to the previous message: ``{{remembered.parent_id}}``.
    remembered: dict[str, Any]
    upload_id: Any
    upload_ids: list[Any]
    auth_username: str
    auth_password: str
    auth_token: str
    #: In a follow-up request: values extracted from the first response.
    job: dict[str, Any]
    #: In a ``json_base64`` upload: the file's ``name``, ``base64``, ``content_type``, ``size`` …
    file: dict[str, Any]


def lookup(values: Mapping[str, Any], dotted: str) -> Any:
    """``values["a"]["b"]`` for ``"a.b"``, or :data:`MISSING`. A name may hold dots itself (the cookie of
    ``{{cookie.csrf.token}}``)."""
    current: Any = values
    rest = dotted
    while isinstance(current, Mapping):
        if rest in current:
            return current[rest]
        part, _, rest = rest.partition(".")
        if part not in current:
            return MISSING
        current = current[part]
    return MISSING


def stringify(value: Any) -> str:
    """A value as template text: JSON for objects and lists, ``""`` for null or a missing value."""
    if value is None or value is MISSING:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def json_text(value: Any) -> str:
    """``value`` (as template text) escaped for the inside of a JSON string, without the quotes."""
    return json.dumps(stringify(value), ensure_ascii=False)[1:-1]


#: Placeholder filters: ``{{name|filter}}``. The result is always text.
FILTERS: Final = {"json": json_text}


def _value(m: re.Match[str], values: Mapping[str, Any]) -> Any:
    """A placeholder's value: native without a filter (:data:`MISSING` when unknown), else the
    filter's text. An unknown filter is a configuration error, not silently literal text."""
    found = lookup(values, m.group(1))
    name = m.group(2)
    if name is None:
        return found
    flt = FILTERS.get(name.lower())
    if flt is None:
        raise ConnectorError(
            f"Unknown template filter '|{name}' in {m.group(0)} (known: {', '.join(FILTERS)})",
            outcome="error",
            error_code="CONFIG",
        )
    return flt(found)


def _substitute(text: str, values: Mapping[str, Any]) -> str:
    return PLACEHOLDER.sub(lambda m: stringify(_value(m, values)), text)


def render_template(value: Any, values: Mapping[str, Any], *, omit_null: bool = True) -> Any:
    """``value`` (a JSON-like structure) with its placeholders filled in. A string that is exactly one
    placeholder becomes the native value; with ``omit_null`` a dict key whose placeholder renders to null is
    dropped (e.g. ``conversation_id`` before the server assigned one). A ``null`` written in the template stays."""
    if isinstance(value, str):
        if whole := PLACEHOLDER.fullmatch(value.strip()):
            found = _value(whole, values)
            return None if found is MISSING else found
        return _substitute(value, values)
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            rendered = render_template(item, values, omit_null=omit_null)
            if rendered is not None or item is None or not omit_null:
                out[key] = rendered
        return out
    if isinstance(value, list):
        return [render_template(item, values, omit_null=omit_null) for item in value]
    return value


def render_url(template: str, values: Mapping[str, Any], params: dict[str, Any] | None = None) -> str:
    """Render a URL template. Placeholder values are percent-encoded (a message with ``&``, ``#`` or
    ``?`` stays one value), except one that starts the URL (e.g. ``{{state.base_url}}/chat``).
    ``params`` are merged into the URL's own query string instead of replacing it."""
    if whole := PLACEHOLDER.fullmatch(template.strip()):
        url = stringify(_value(whole, values))
    else:

        def encoded(m: re.Match[str]) -> str:
            value = stringify(_value(m, values))
            return value if m.start() == 0 else quote(value, safe="")

        url = PLACEHOLDER.sub(encoded, template)
    if params:
        url = str(httpx.URL(url).copy_merge_params(params))
    return url


def render_headers(value: Any, values: Mapping[str, Any]) -> dict[str, str]:
    """Rendered header templates as strings (``{{turn}}`` alone renders to an int otherwise)."""
    rendered = render_template(value or {}, values)
    return {str(k): stringify(v) for k, v in rendered.items()} if isinstance(rendered, dict) else {}


def wire_headers(headers: Mapping[str, str]) -> httpx.Headers:
    """Headers as they go out. httpx encodes a header given as text as ASCII and fails on any other
    character (a name such as ``Jürgen``, a message with an umlaut put into a header) with a
    ``UnicodeEncodeError``; here such a value is sent as UTF-8, as curl does and as httpx itself does for
    a header set on a request. The record keeps the text."""
    return httpx.Headers(headers, encoding="utf-8")


#: How a value is escaped inside each kind of JMESPath literal: a raw string (``'…'``), a quoted
#: identifier (``"…"``, JSON string rules) or a JSON literal (between backticks).
_PATH_ESCAPES: Final[dict[str, Callable[[str], str]]] = {
    "'": lambda v: v.replace("'", "\\'"),
    '"': lambda v: json.dumps(v, ensure_ascii=False)[1:-1],
    "`": lambda v: v.replace("`", "\\`"),
}


def render_path(path: str, values: Mapping[str, Any]) -> str:
    """A JMESPath with placeholders filled in as text, e.g. ``activities[?replyToId=='{{job.id}}']``.
    A placeholder inside a quoted literal is escaped for it, so a value with a quote (``it's``) still
    matches instead of breaking the expression."""
    if "{{" not in path:
        return path
    out: list[str] = []
    quote_char: str | None = None  # the literal the scan is inside, if any
    i, n = 0, len(path)
    while i < n:
        m = PLACEHOLDER.match(path, i) if path.startswith("{{", i) else None
        if m is not None:
            value = stringify(_value(m, values))
            out.append(_PATH_ESCAPES[quote_char](value) if quote_char else value)
            i = m.end()
            continue
        c = path[i]
        if quote_char and c == "\\" and i + 1 < n:
            out.append(path[i : i + 2])  # an escape inside the literal
            i += 2
            continue
        if quote_char is None and c in _PATH_ESCAPES:
            quote_char = c
        elif c == quote_char:
            quote_char = None
        out.append(c)
        i += 1
    return "".join(out)


def encode_body(body_format: str, body: Any, what: str = "body_template") -> dict[str, Any]:
    """httpx keyword arguments that send ``body`` as JSON, a form (``application/x-www-form-urlencoded``),
    ``multipart/form-data`` fields or text. ``None`` sends no body."""
    if body is None:
        return {}
    if body_format == "json":
        return {"json": body}
    if body_format in ("form", "multipart"):
        if not isinstance(body, dict):
            raise ConnectorError(
                f"body_format={body_format} needs a JSON object as {what}",
                outcome="error",
                error_code="CONFIG",
            )
        fields = {str(k): stringify(v) for k, v in body.items()}
        if body_format == "form":
            return {"data": fields}
        return {"files": [(k, (None, v)) for k, v in fields.items()]}
    return {"content": stringify(body).encode()}


def history_items(
    messages: Sequence[Message], *, system: str = "", roles: Mapping[str, str] | None = None, item: Any = None
) -> list[Any]:
    """``messages`` as ``{{history}}`` items: ``system`` first (unless the history starts with a system
    message), roles renamed by ``roles`` (an empty name leaves the role's messages out), each item
    shaped by the ``item`` template (``{{role}}``, ``{{content}}``)."""
    history = [m.model_dump() for m in messages]
    if system and not (history and history[0].get("role") == "system"):
        history = [{"role": "system", "content": system}, *history]
    if not roles and item is None:
        return history
    out: list[Any] = []
    for message in history:
        role = (roles or {}).get(message["role"], message["role"])
        if not role:
            continue
        values = {"role": role, "content": message["content"]}
        out.append({**message, **values} if item is None else render_template(item, values, omit_null=False))
    return out


def history_pairs(messages: Sequence[Message]) -> list[list[str]]:
    """Earlier turns as ``[[user, assistant], …]`` (Gradio's tuple history, LangChain pairs)."""
    pairs: list[list[str]] = []
    pending: str | None = None
    for m in messages:
        if m.role == "user":
            if pending is not None:
                pairs.append([pending, ""])
            pending = m.content
        elif m.role == "assistant":
            pairs.append([pending or "", m.content])
            pending = None
    if pending is not None:
        pairs.append([pending, ""])
    return pairs
