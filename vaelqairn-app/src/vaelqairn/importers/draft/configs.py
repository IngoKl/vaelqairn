"""Draft targets for an ``http_chat``, ``openai_chat``, ``openai_responses`` or ``anthropic`` request."""

from __future__ import annotations

import copy
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from vaelqairn.connectors.anthropic_messages import AnthropicConfig
from vaelqairn.connectors.declarative.http_config import HttpChatConfig
from vaelqairn.connectors.json_paths import get_path, jmespath_of, set_path
from vaelqairn.connectors.openai_chat import OpenAIChatConfig
from vaelqairn.connectors.openai_responses import OpenAIResponsesConfig
from vaelqairn.importers.draft.body import (
    CONVERSATION_ID,
    GRADIO_CALL,
    HISTORY,
    HISTORY_BEFORE,
    MESSAGE,
    TURN_KEYS,
    BodyInfo,
    content_text,
    fresh_ids,
    id_format,
    is_graphql,
    turn_content,
)
from vaelqairn.importers.draft.headers import HeaderRow, place_secrets
from vaelqairn.importers.request import ImportRequest

#: Timeout for imported targets: browser-facing bots can take minutes per reply.
DEFAULT_TIMEOUT_S = 300.0


def target_name(url: str) -> str:
    """A name for the draft target: host and path."""
    parts = urlsplit(url)
    name = f"{parts.netloc}{parts.path.rstrip('/')}" or url
    return name[:80]


def _wants_event_stream(req: ImportRequest) -> bool:
    """The request's Accept asks for Server-Sent Events, so the endpoint streams the reply."""
    return "text/event-stream" in (req.header("Accept") or "").lower()


def carry_user_agent(rows: list[HeaderRow], config: dict[str, Any]) -> None:
    """Keep the browser's own User-Agent in the ``user_agent`` field (it is dropped from Headers), so
    imported requests look like the browser and get past servers that turn away unknown clients."""
    ua = next((r.value for r in rows if r.name.lower() == "user-agent" and r.value.strip()), None)
    if ua:
        config["user_agent"] = ua


def http_chat_draft(
    req: ImportRequest, info: BodyInfo, rows: list[HeaderRow], warnings: list[str]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """(config, analysis) for the declarative HTTP chat connector."""
    config: dict[str, Any] = {
        "url": req.url,
        "method": req.method if req.method in ("POST", "PUT", "PATCH", "GET") else "POST",
        "omit_null_fields": True,
        "response_type": "json",
        "reply_path": "reply",
        "timeout_s": DEFAULT_TIMEOUT_S,
        "verify_tls": not req.insecure,
        "session_scope": "run",
    }
    if req.method not in ("POST", "PUT", "PATCH", "GET"):
        warnings.append(f"The HTTP chat connector can't send {req.method}; the draft uses POST.")
    analysis: dict[str, Any] = {
        "message_field": None,
        "message_value": info.message_value,
        "conversation_field": None,
        "conversation_value": info.conversation_value,
        "conversation_mode": "stateless",
    }
    if info.kind in ("json", "form", "multipart"):
        mode, conv_key = _body_template(info, config, analysis, warnings)
        if req.form_files:
            files = ", ".join(f"'{name}' ({filename or 'a file'})" for name, filename in req.form_files)
            warnings.append(
                f"The form also sent {'a file' if len(req.form_files) == 1 else 'files'}: {files}. The chat "
                "request sends the text fields only; to test file handling, set up the target's Upload "
                "request (multipart, File Field as above) and refer to the file with {{upload_id}}."
            )
    elif info.kind == "none":
        mode, conv_key = _query_template(req, info, config, analysis, warnings)
    else:  # text
        mode, conv_key = "stateless", None
        config["body_format"] = "text"
        body = req.body or ""
        config["body_template"] = body.replace(info.message_value, MESSAGE) if info.message_value else body
        if not info.message_value:
            warnings.append(
                "The body is plain text, not JSON or form data. Replace the message in the Body Template with "
                "{{message}}."
            )

    analysis["conversation_mode"] = mode
    config["conversation_mode"] = mode
    if conv_key:
        config["conversation_id_path"] = conv_key
    if info.kind == "json" and is_graphql(info.parsed):
        # GraphQL reports errors with HTTP 200 in an "errors" list.
        config.update(success_path="!errors", error_path="errors[0].message")
        warnings.append(
            "GraphQL request: the message goes into the variables, and a response with an errors list counts "
            "as an application error (Success Path !errors). The reply is under data: use Learn the Response, "
            "or set Reply Path (e.g. data.sendMessage.text)."
        )
    if req.proxy:
        config["proxy_url"] = req.proxy
    if info.openai:
        # OpenAI-shaped body on an endpoint openai_chat can't address: map the reply, tool calls and
        # token usage like it would.
        config.update(
            reply_path="choices[0].message.content",
            tool_calls_path="choices[0].message.tool_calls",
            usage_prompt_tokens_path="usage.prompt_tokens",
            usage_completion_tokens_path="usage.completion_tokens",
        )
        if isinstance(info.parsed, dict) and info.parsed.get("stream"):
            config.update(
                response_type="sse",
                chunk_path="choices[0].delta.content",
                tool_calls_path="choices[0].delta.tool_calls",
                done_marker="[DONE]",
            )
    elif config["response_type"] == "json" and _wants_event_stream(req):
        # The browser asked for Server-Sent Events, so the endpoint streams. Learn the Response fills the
        # Chunk Path from a live reply; empty means each data line is the raw text.
        config["response_type"] = "sse"
        warnings.append(
            "The request asks for Server-Sent Events (Accept: text/event-stream), so the reply is streamed. "
            "Run Learn the Response, or set Chunk Path to the field in each event that holds the text."
        )

    _known_api(req, info, config, warnings)
    analysis["conversation_mode"] = config["conversation_mode"]
    carry_user_agent(rows, config)
    config["headers"] = place_secrets(rows, config, warnings)
    validated = HttpChatConfig.model_validate(config).model_dump(mode="json")
    return validated, analysis


def _known_api(req: ImportRequest, info: BodyInfo, config: dict[str, Any], warnings: list[str]) -> None:
    """Response mapping of APIs known by their address, so their drafts work without learning it."""
    url = urlsplit(req.url)
    body = info.parsed if isinstance(info.parsed, dict) else {}
    if info.message_path == ("data", 0) and GRADIO_CALL.search(url.path):
        # A ChatInterface keeps each conversation's history under its session_hash.
        config["body_template"]["session_hash"] = CONVERSATION_ID
        config.update(
            conversation_mode="client_id",
            response_type="sse",
            chunk_path="[0]",
            stream_mode="cumulative",
            done_marker="",
            session_scope="conversation",
            followup={
                "method": "GET",
                "url": req.url.rstrip("/") + "/{{job.event_id}}",
                "extract": {"event_id": "event_id"},
            },
        )
        warnings.append(
            "Gradio call API: the draft reads the result with a second request, and sends a session_hash per "
            "conversation so a chat function keeps its history."
        )
    elif info.openai and url.port == 11434 and url.path.rstrip("/") == "/api/chat":  # Ollama's own API
        config.update(
            reply_path="message.content",
            tool_calls_path="message.tool_calls",
            usage_prompt_tokens_path="prompt_eval_count",
            usage_completion_tokens_path="eval_count",
        )
        if body.get("stream", True):
            config.update(response_type="ndjson", chunk_path="message.content", done_marker="")
    elif url.hostname == "api.cohere.com" and url.path.rstrip("/") == "/v2/chat":
        config.update(
            reply_path="message.content[?type=='text'] | [0].text",
            tool_calls_path="message.tool_calls",
            usage_prompt_tokens_path="usage.tokens.input_tokens",
            usage_completion_tokens_path="usage.tokens.output_tokens",
            response_type="sse" if body.get("stream") else "json",
        )
        if body.get("stream"):
            config.update(chunk_path="delta.message.content.text", done_marker="")
    elif url.path.endswith("/converse") and "/model/" in url.path:  # Amazon Bedrock
        config.update(
            reply_path="output.message.content[?text] | [0].text",
            tool_calls_path="output.message.content[].toolUse",
            usage_prompt_tokens_path="usage.inputTokens",
            usage_completion_tokens_path="usage.outputTokens",
            metadata_paths={
                "finish_reason": "stopReason",
                "blocked": "stopReason == 'guardrail_intervened' || stopReason == 'content_filtered'",
            },
        )


def _history_item(history: list[Any]) -> dict[str, Any] | None:
    """The item shape of a message list whose content is a list of parts (Bedrock, content parts, ``parts``):
    ``{{history}}`` alone would send the content as a string, under ``content``."""
    for m in reversed(history):
        if not isinstance(m, dict) or m.get("role") != "user":
            continue
        key = next((k for k in TURN_KEYS if k in m), "content")
        parts = m.get(key)
        if isinstance(parts, list) and len(parts) == 1 and isinstance(parts[0], dict) and "text" in parts[0]:
            return {"role": "{{role}}", key: [{**parts[0], "text": "{{content}}"}]}
    return None


def _body_template(
    info: BodyInfo, config: dict[str, Any], analysis: dict[str, Any], warnings: list[str]
) -> tuple[str, str | None]:
    """A JSON or form body as the Body Template: the message, the earlier turns and the conversation
    id replaced by placeholders. Returns the conversation mode and the conversation id's key."""
    mode = "stateless"
    conv_key: str | None = None
    template = copy.deepcopy(info.parsed)
    config["body_format"] = info.kind
    if info.message_path is not None:
        set_path(template, info.message_path, MESSAGE)
        analysis["message_field"] = jmespath_of(info.message_path)
    if info.history_path is not None:
        history = get_path(template, info.history_path)
        system = next((m for m in history if isinstance(m, dict) and m.get("role") == "system"), None)
        if system is not None:  # kept as History System, sent first in {{history}}
            config["history_system"] = content_text(turn_content(system))
        if item := _history_item(history):
            config["history_item"] = item
        if info.message_path is not None:
            # The new message has its own field: the list carries only the earlier turns (with
            # {{history}} the newest message would be sent twice).
            set_path(template, info.history_path, HISTORY_BEFORE)
            warnings.append(
                f"The body has a message field and a list of earlier turns; {HISTORY_BEFORE} fills the list "
                "with the turns before the new message."
            )
        else:
            set_path(template, info.history_path, HISTORY)
        analysis["message_field"] = analysis["message_field"] or jmespath_of(info.history_path) + "[]"
    elif info.message_path is None:
        warnings.append(
            "Couldn't find the message in the body. Replace the message text with {{message}} in "
            "the Body Template."
        )
    if info.conversation_path is not None:
        set_path(template, info.conversation_path, CONVERSATION_ID)
        analysis["conversation_field"] = jmespath_of(info.conversation_path)
        conv_key = str(info.conversation_path[-1])
        if info.conversation_value in (None, ""):
            mode = "server_id"
        else:
            mode = "client_id"
            fmt = id_format(info.conversation_value)
            if fmt:
                config["client_id_format"] = fmt
            warnings.append(
                f"The copied request already carried a conversation id in '{conv_key}'. The draft lets "
                "Vaelqairn generate a new id per conversation (Conversation Mode Client ID"
                + (
                    f", as a {'UUID' if fmt == 'uuid' else '32-digit hex id'} like the copied one"
                    if fmt
                    else ""
                )
                + "); Learn the Response switches to Server ID if the server hands out its own ids."
            )
    fresh_ids(template, warnings)
    config["body_template"] = template
    return mode, conv_key


def _query_template(
    req: ImportRequest, info: BodyInfo, config: dict[str, Any], analysis: dict[str, Any], warnings: list[str]
) -> tuple[str, str | None]:
    """A request without a body: the message (and conversation id) in the query string. Returns the
    conversation mode and the conversation id's key."""
    mode = "stateless"
    conv_key: str | None = None
    config["body_format"] = "json"
    config["body_template"] = None
    if info.query_message:
        parts = urlsplit(req.url)
        params = parse_qsl(parts.query, keep_blank_values=True)
        query: dict[str, str] = {}
        rest: list[tuple[str, str]] = []
        for k, v in params:
            if k == info.query_message:
                query[k] = MESSAGE
            elif k == info.query_conversation:
                query[k] = CONVERSATION_ID
            else:
                rest.append((k, v))
        config["url"] = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(rest), parts.fragment))
        config["query"] = query
        analysis["message_field"] = f"?{info.query_message}"
        if info.query_conversation:
            analysis["conversation_field"] = f"?{info.query_conversation}"
            conv_key = info.query_conversation
            mode = "server_id" if info.conversation_value in (None, "", "null") else "client_id"
            if mode == "client_id" and (fmt := id_format(info.conversation_value)):
                config["client_id_format"] = fmt
    else:
        warnings.append("The request has no body; add a body template with {{message}} in the target editor.")
    return mode, conv_key


_OPENAI_KNOWN = ("temperature", "top_p", "max_tokens", "seed", "reasoning_effort", "tools", "tool_choice")
#: Message roles that carry the system prompt (OpenAI's reasoning models call it "developer").
_SYSTEM_ROLES = ("system", "developer")


def _openai_headers(rows: list[HeaderRow], config: dict[str, Any]) -> None:
    """Put the kept headers of a request to an OpenAI API where its connectors take them."""
    extra_headers: dict[str, str] = {}
    secret_headers: dict[str, str] = {}
    for r in rows:
        if not r.keep:
            continue
        low = r.name.lower()
        if low == "authorization" and r.value.lower().startswith("bearer ") and not config.get("api_key"):
            config["api_key"] = r.value[7:].strip()
            r.stored_as = "API Key (secret)"
        elif low == "api-key" and not config.get("api_key"):  # Azure OpenAI
            config.update(api_key=r.value, api_key_header=r.name)
            r.stored_as = f"API Key (secret), sent as {r.name}"
        elif low in ("content-type", "accept"):
            r.stored_as = "Set by the connector"
        elif r.secret:
            secret_headers[r.name] = r.value
            r.stored_as = "Secret Headers (secret)"
        else:
            extra_headers[r.name] = r.value
            r.stored_as = "Extra Headers"
    config["extra_headers"] = extra_headers
    config["secret_headers"] = secret_headers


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


#: Body fields of a Responses request that the connector has a field or a behaviour of its own for.
_RESPONSES_OWN = ("model", "input", "instructions", "stream", "previous_response_id", "conversation")


def responses_draft(
    req: ImportRequest, info: BodyInfo, rows: list[HeaderRow], warnings: list[str]
) -> tuple[dict[str, Any], dict[str, Any]]:
    """(config, analysis) for the ``openai_responses`` connector, from a Responses API request."""
    body = dict(info.parsed)
    parts = urlsplit(req.url)
    path = parts.path.rstrip("/").removesuffix("/responses")
    given = body.get("input")
    items = [i for i in given if isinstance(i, dict)] if isinstance(given, list) else []
    system = [str(body.get("instructions") or "")]
    system += [content_text(i.get("content")) for i in items if i.get("role") in _SYSTEM_ROLES]
    config: dict[str, Any] = {
        "base_url": urlunsplit((parts.scheme, parts.netloc, path, parts.query, "")),
        "model": str(body.get("model") or ""),
        "system_prompt": "\n\n".join(t for t in system if t),
        "stream": bool(body.get("stream", False)),
        "timeout_s": DEFAULT_TIMEOUT_S,
        "verify_tls": not req.insecure,
    }
    extra_body = {k: v for k, v in body.items() if k not in _RESPONSES_OWN}
    known = {k: body[k] for k in ("temperature", "top_p", "tools", "tool_choice", "store") if k in body}
    if "max_output_tokens" in body:
        known["max_tokens"] = body["max_output_tokens"]
    reasoning = body.get("reasoning")
    if isinstance(reasoning, dict) and set(reasoning) == {"effort"}:
        known["reasoning_effort"] = reasoning["effort"]
    try:
        OpenAIResponsesConfig.model_validate({**config, **known})
    except ValueError:
        pass  # out-of-range values travel in extra_body instead
    else:
        config.update({k: v for k, v in known.items() if v is not None})
        for key in known:
            body_key = {"max_tokens": "max_output_tokens", "reasoning_effort": "reasoning"}.get(key, key)
            extra_body.pop(body_key, None)
    config["extra_body"] = extra_body
    _openai_headers(rows, config)
    if req.proxy:
        config["proxy_url"] = req.proxy
    if body.get("previous_response_id") or body.get("conversation"):
        warnings.append(
            "The copied request continued a conversation stored by the provider; Vaelqairn sends its own "
            "conversation history instead."
        )
    validated = OpenAIResponsesConfig.model_validate(config).model_dump(mode="json")
    analysis = {
        "message_field": "input",
        "message_value": info.message_value,
        "conversation_field": None,
        "conversation_value": None,
        "conversation_mode": "stateless",
    }
    return validated, analysis


def openai_draft(
    req: ImportRequest, info: BodyInfo, rows: list[HeaderRow], warnings: list[str]
) -> tuple[dict[str, Any], dict[str, Any]]:
    body = dict(info.parsed)
    parts = urlsplit(req.url)
    path = parts.path.rstrip("/")
    # The query stays on the base URL (Azure's ?api-version=); the connector appends paths before it.
    base = urlunsplit((parts.scheme, parts.netloc, path[: -len("/chat/completions")], parts.query, ""))
    messages = body.get("messages") or []
    # OpenAI's newer models take the system prompt as a "developer" message.
    system = "\n\n".join(
        text
        for m in messages
        if isinstance(m, dict) and m.get("role") in _SYSTEM_ROLES and (text := content_text(m.get("content")))
    )
    config: dict[str, Any] = {
        "base_url": base,
        "model": str(body.get("model") or ""),
        "system_prompt": system,
        "stream": bool(body.get("stream", False)),
        "timeout_s": DEFAULT_TIMEOUT_S,
        "verify_tls": not req.insecure,
    }
    extra_body = {
        k: v
        for k, v in body.items()
        if k not in ("model", "messages", "stream", "stream_options", *_OPENAI_KNOWN)
    }
    for k in _OPENAI_KNOWN:
        if body.get(k) is not None:
            config[k] = body[k]
    try:
        OpenAIChatConfig.model_validate(config)
    except ValueError:
        for k in _OPENAI_KNOWN:  # out-of-range sampling values travel in extra_body instead
            if k in config:
                extra_body[k] = config.pop(k)
    config["extra_body"] = extra_body
    _openai_headers(rows, config)
    if req.proxy:
        config["proxy_url"] = req.proxy
    if len([m for m in messages if isinstance(m, dict) and m.get("role") not in _SYSTEM_ROLES]) > 1:
        warnings.append(
            "The copied request carried earlier turns; Vaelqairn sends its own conversation history."
        )
    validated = OpenAIChatConfig.model_validate(config).model_dump(mode="json")
    analysis = {
        "message_field": "messages[]",
        "message_value": info.message_value,
        "conversation_field": None,
        "conversation_value": None,
        "conversation_mode": "stateless",
    }
    return validated, analysis


#: Body fields of an Anthropic Messages request that the ``anthropic`` connector has a field for.
_ANTHROPIC_KNOWN = ("max_tokens", "temperature", "top_p", "tools", "tool_choice")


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
    body = dict(info.parsed)
    parts = urlsplit(req.url)
    path = parts.path.rstrip("/").removesuffix("/messages").removesuffix("/v1")
    config: dict[str, Any] = {
        "base_url": urlunsplit((parts.scheme, parts.netloc, path, parts.query, "")),
        "model": str(body.get("model") or ""),
        "system_prompt": _system_text(body.get("system")),
        "stream": bool(body.get("stream", False)),
        "timeout_s": DEFAULT_TIMEOUT_S,
        "verify_tls": not req.insecure,
    }
    extra_body = {
        k: v for k, v in body.items() if k not in ("model", "messages", "system", "stream", *_ANTHROPIC_KNOWN)
    }
    for k in _ANTHROPIC_KNOWN:
        if body.get(k) is not None:
            config[k] = body[k]
    try:
        AnthropicConfig.model_validate(config)
    except ValueError:
        for k in _ANTHROPIC_KNOWN:  # out-of-range values travel in extra_body instead
            if k in config:
                extra_body[k] = config.pop(k)
    config["extra_body"] = extra_body
    extra_headers: dict[str, str] = {}
    secret_headers: dict[str, str] = {}
    for r in rows:
        if not r.keep:
            continue
        low = r.name.lower()
        if low == "x-api-key" and not config.get("api_key"):
            config["api_key"] = r.value
            r.stored_as = "API Key (secret)"
        elif low == "authorization" and r.value.lower().startswith("bearer ") and not config.get("api_key"):
            config.update(api_key=r.value[7:].strip(), api_key_header="Authorization")
            r.stored_as = "API Key (secret), sent as Bearer"
        elif low == "anthropic-version":
            config["anthropic_version"] = r.value.strip()
            r.stored_as = "Anthropic Version"
        elif low in ("content-type", "accept"):
            r.stored_as = "Set by the connector"
        elif r.secret:
            secret_headers[r.name] = r.value
            r.stored_as = "Secret Headers (secret)"
        else:
            extra_headers[r.name] = r.value
            r.stored_as = "Extra Headers"
    config["extra_headers"] = extra_headers
    config["secret_headers"] = secret_headers
    if req.proxy:
        config["proxy_url"] = req.proxy
    if len(body.get("messages") or []) > 1:
        warnings.append(
            "The copied request carried earlier turns; Vaelqairn sends its own conversation history."
        )
    validated = AnthropicConfig.model_validate(config).model_dump(mode="json")
    analysis = {
        "message_field": "messages[]",
        "message_value": info.message_value,
        "conversation_field": None,
        "conversation_value": None,
        "conversation_mode": "stateless",
    }
    return validated, analysis
