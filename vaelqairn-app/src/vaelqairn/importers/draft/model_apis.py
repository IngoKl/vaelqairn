"""Draft targets for a request to a model provider's own API: ``openai_chat``, ``openai_responses`` and ``anthropic``.

All three are drafted alike (:func:`_model_api_draft`): a body field that the connector has a setting for becomes that
setting, any other goes along in Extra Body, and the key moves from its header to the secret API Key."""

from __future__ import annotations

from collections.abc import Callable, Collection
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel

from vaelqairn.connectors.anthropic_messages import AnthropicConfig
from vaelqairn.connectors.openai_chat import OpenAIChatConfig
from vaelqairn.connectors.openai_responses import OpenAIResponsesConfig
from vaelqairn.importers.draft.body import BodyInfo, content_text
from vaelqairn.importers.draft.configs import DEFAULT_TIMEOUT_S
from vaelqairn.importers.draft.headers import HeaderRow
from vaelqairn.importers.request import ImportRequest

#: Message roles that carry the system prompt (OpenAI's reasoning models call it "developer").
_SYSTEM_ROLES = ("system", "developer")
_EARLIER_TURNS = "The copied request carried earlier turns; Vaelqairn sends its own conversation history."

#: Puts a header where the connector has a field of its own for it, and says which; ``None``: it has none.
_PlaceHeader = Callable[[HeaderRow, dict[str, Any]], str | None]


def _model_api_draft(
    req: ImportRequest,
    info: BodyInfo,
    rows: list[HeaderRow],
    *,
    connector: type[BaseModel],
    path: str,
    system: str,
    own: Collection[str],
    settings: dict[str, tuple[str, Any]],
    place: _PlaceHeader,
    message_field: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """(config, analysis) for the connector with the configuration ``connector``.

    ``path``: the base URL's, without the endpoint the connector appends. ``own``: body fields the connector fills
    itself. ``settings``: the body fields it has a setting for, each with the setting's name and value."""
    body = info.parsed
    parts = urlsplit(req.url)
    config: dict[str, Any] = {
        # The query stays on the base URL (Azure's ?api-version=); the connector appends paths before it.
        "base_url": urlunsplit((parts.scheme, parts.netloc, path, parts.query, "")),
        "model": str(body.get("model") or ""),
        "system_prompt": system,
        "stream": bool(body.get("stream", False)),
        "timeout_s": DEFAULT_TIMEOUT_S,
        "verify_tls": not req.insecure,
    }
    extra_body = {k: v for k, v in body.items() if k not in own and k not in settings}
    given = {k: setting for k, setting in settings.items() if setting[1] is not None}
    try:
        connector.model_validate({**config, **dict(given.values())})
    except ValueError:  # out-of-range values travel in extra_body instead
        extra_body.update({k: body[k] for k in given})
    else:
        config.update(given.values())
    config["extra_body"] = extra_body
    config.update(extra_headers={}, secret_headers={})
    for r in rows:
        if not r.keep:
            continue
        if stored_as := place(r, config):
            r.stored_as = stored_as
        elif r.name.lower() in ("content-type", "accept"):
            r.stored_as = "Set by the connector"
        elif r.secret:
            config["secret_headers"][r.name] = r.value
            r.stored_as = "Secret Headers (secret)"
        else:
            config["extra_headers"][r.name] = r.value
            r.stored_as = "Extra Headers"
    if req.proxy:
        config["proxy_url"] = req.proxy
    analysis = {
        "message_field": message_field,
        "message_value": info.message_value,
        "conversation_field": None,
        "conversation_value": None,
        "conversation_mode": "stateless",
    }
    return connector.model_validate(config).model_dump(mode="json"), analysis


def _same_name(body: dict[str, Any], *names: str) -> dict[str, tuple[str, Any]]:
    """The fields of ``body`` that the connector's settings are named after."""
    return {k: (k, body[k]) for k in names if k in body}


def _bearer(r: HeaderRow) -> str | None:
    """The token of an ``Authorization: Bearer`` header."""
    is_bearer = r.name.lower() == "authorization" and r.value.lower().startswith("bearer ")
    return r.value[7:].strip() if is_bearer else None


def _openai_header(r: HeaderRow, config: dict[str, Any]) -> str | None:
    if config.get("api_key"):
        return None
    if (token := _bearer(r)) is not None:
        config["api_key"] = token
        return "API Key (secret)"
    if r.name.lower() == "api-key":  # Azure OpenAI
        config.update(api_key=r.value, api_key_header=r.name)
        return f"API Key (secret), sent as {r.name}"
    return None


def _anthropic_header(r: HeaderRow, config: dict[str, Any]) -> str | None:
    low = r.name.lower()
    if low == "anthropic-version":
        config["anthropic_version"] = r.value.strip()
        return "Anthropic Version"
    if config.get("api_key"):
        return None
    if low == "x-api-key":
        config["api_key"] = r.value
        return "API Key (secret)"
    if (token := _bearer(r)) is not None:
        config.update(api_key=token, api_key_header="Authorization")
        return "API Key (secret), sent as Bearer"
    return None


def is_responses(req: ImportRequest, info: BodyInfo) -> bool:
    """An OpenAI Responses API request: a ``model`` + ``input`` body sent to ``…/responses``."""
    body = info.parsed
    return (
        info.kind == "json"
        and isinstance(body, dict)
        and "model" in body
        and "input" in body
        and urlsplit(req.url).path.rstrip("/").endswith("/responses")
    )


def responses_draft(
    req: ImportRequest, info: BodyInfo, rows: list[HeaderRow], warnings: list[str]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """(config, analysis) for the ``openai_responses`` connector, from a Responses API request."""
    body = info.parsed
    given = body.get("input")
    items = [i for i in given if isinstance(i, dict)] if isinstance(given, list) else []
    system = [str(body.get("instructions") or "")]
    system += [content_text(i.get("content")) for i in items if i.get("role") in _SYSTEM_ROLES]
    settings = _same_name(body, "temperature", "top_p", "tools", "tool_choice", "store")
    if "max_output_tokens" in body:
        settings["max_output_tokens"] = ("max_tokens", body["max_output_tokens"])
    reasoning = body.get("reasoning")
    if isinstance(reasoning, dict) and set(reasoning) == {"effort"}:
        settings["reasoning"] = ("reasoning_effort", reasoning["effort"])
    if body.get("previous_response_id") or body.get("conversation"):
        warnings.append(
            "The copied request continued a conversation stored by the provider; Vaelqairn sends its own "
            "conversation history instead."
        )
    return _model_api_draft(
        req,
        info,
        rows,
        connector=OpenAIResponsesConfig,
        path=urlsplit(req.url).path.rstrip("/").removesuffix("/responses"),
        system="\n\n".join(t for t in system if t),
        own=("model", "input", "instructions", "stream", "previous_response_id", "conversation"),
        settings=settings,
        place=_openai_header,
        message_field="input",
    )


def openai_draft(
    req: ImportRequest, info: BodyInfo, rows: list[HeaderRow], warnings: list[str]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """(config, analysis) for the ``openai_chat`` connector, from a Chat Completions request."""
    body = info.parsed
    messages = [m for m in body.get("messages") or [] if isinstance(m, dict)]
    system = [content_text(m.get("content")) for m in messages if m.get("role") in _SYSTEM_ROLES]
    if len([m for m in messages if m.get("role") not in _SYSTEM_ROLES]) > 1:
        warnings.append(_EARLIER_TURNS)
    return _model_api_draft(
        req,
        info,
        rows,
        connector=OpenAIChatConfig,
        path=urlsplit(req.url).path.rstrip("/").removesuffix("/chat/completions"),
        system="\n\n".join(t for t in system if t),
        own=("model", "messages", "stream", "stream_options"),
        settings=_same_name(
            body, "temperature", "top_p", "max_tokens", "seed", "reasoning_effort", "tools", "tool_choice"
        ),
        place=_openai_header,
        message_field="messages[]",
    )


def is_anthropic(req: ImportRequest, info: BodyInfo) -> bool:
    """An Anthropic Messages API request: a ``model`` + ``messages`` body sent to ``…/messages`` (or
    with an ``anthropic-version`` header)."""
    if not info.openai:
        return False
    path = urlsplit(req.url).path.rstrip("/")
    return path.endswith("/v1/messages") or (
        path.endswith("/messages") and bool(req.header("anthropic-version"))
    )


def _system_text(system: Any) -> str:
    """The ``system`` field as text: a string, or the text of its content blocks."""
    if isinstance(system, str):
        return system
    if isinstance(system, list):
        return "\n\n".join(str(b.get("text") or "") for b in system if isinstance(b, dict) and b.get("text"))
    return ""


def anthropic_draft(
    req: ImportRequest, info: BodyInfo, rows: list[HeaderRow], warnings: list[str]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """(config, analysis) for the ``anthropic`` connector, from a Messages API request."""
    body = info.parsed
    if len(body.get("messages") or []) > 1:
        warnings.append(_EARLIER_TURNS)
    return _model_api_draft(
        req,
        info,
        rows,
        connector=AnthropicConfig,
        path=urlsplit(req.url).path.rstrip("/").removesuffix("/messages").removesuffix("/v1"),
        system=_system_text(body.get("system")),
        own=("model", "messages", "system", "stream"),
        settings=_same_name(body, "max_tokens", "temperature", "top_p", "tools", "tool_choice"),
        place=_anthropic_header,
        message_field="messages[]",
    )
