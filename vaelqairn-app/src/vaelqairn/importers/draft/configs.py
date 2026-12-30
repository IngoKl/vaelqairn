"""Draft targets for an ``http_chat`` request, and what the drafts of every connector share."""

from __future__ import annotations

import copy
from collections import Counter
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from vaelqairn.connectors.declarative.http_config import HttpChatConfig
from vaelqairn.connectors.json_paths import get_path, jmespath_of, set_path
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
        if info.kind != "json" and (repeated := _repeated_fields(req, info.kind)):
            warnings.append(
                f"The form sent more than one value for {', '.join(repeated)}; the draft keeps only the last one, "
                "as a Body Template holds one value per field."
            )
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
        config["conversation_id_path"] = jmespath_of((conv_key,))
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


def _repeated_fields(req: ImportRequest, kind: str) -> list[str]:
    """The form fields that were sent several times (``tags=a&tags=b``)."""
    sent = req.form_fields if kind == "multipart" else parse_qsl(req.body or "", keep_blank_values=True)
    return [f"'{name}'" for name, n in Counter(name for name, _ in sent).items() if n > 1]


#: How the note on a copied conversation id (Client ID) begins: whoever changes the mode withdraws it.
CARRIED_ID = "The copied request already carried a conversation id"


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
                f"{CARRIED_ID} in '{conv_key}'. The draft lets "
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
