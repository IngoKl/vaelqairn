"""Thin wrapper around the OpenAI client (any OpenAI-compatible backend).

The agent only needs one method, ``chat``, which returns a normalized dict.
Tests swap in a scripted fake with the same method.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, replace
from typing import Any, Protocol

import openai
from openai import OpenAI

from . import providers
from .config import Settings
from .fetch import valid_unicode


class LLM(Protocol):
    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        """Return {"content": str | None, "tool_calls": [{"id", "name", "arguments"}], "usage": {...}}."""
        ...


class LLMError(RuntimeError):
    """The backend failed (network, auth, model); /api/chat answers 502."""


@dataclass(frozen=True)
class SettingNames:
    """What an error message tells the user to check."""

    base_url: str
    api_key: str
    model: str
    effort_none: str


#: The model from .env ...
ENV_NAMES = SettingNames("OPENAI_BASE_URL", "OPENAI_API_KEY", "OPENAI_MODEL", "LLM_REASONING_EFFORT=none")
#: ... and one chosen in the Lab Panel.
LAB_NAMES = SettingNames(
    "the provider's base URL in the Lab Panel",
    "the provider's key in the Lab Panel",
    "the model's name in the Lab Panel",
    "the reasoning effort to none in the Lab Panel",
)


def _mask_secrets(text: str, api_key: str) -> str:
    """Hide a backend URL or an API key that a provider's raw error text may echo verbatim: the key in use,
    whatever it looks like, and anything shaped like a key."""
    if len(api_key) >= 8 and api_key not in providers.NO_KEY:
        text = text.replace(api_key, "<redacted>")
    text = re.sub(r"https?://[^\s'\"]+", "<url>", text)
    return re.sub(r"(?i)\b(?:bearer\s+|sk-|dbk[_-]|api[_-]?key[=: ]+)[A-Za-z0-9._-]{6,}", "<redacted>", text)


def describe_error(e: Exception, settings: Settings, names: SettingNames | None = None) -> str:
    """A short, actionable message for a failed backend call: which setting to check.

    The setting names, not their values, so the reply never discloses the backend URL or the key.
    """
    names = names or replace(ENV_NAMES, api_key=settings.api_key_name)
    name = type(e).__name__
    if isinstance(e, openai.APITimeoutError):  # a subclass of APIConnectionError: check it first
        return f"the model did not answer within {settings.timeout_s:g} s ({name}; raise LLM_TIMEOUT_S)"
    if isinstance(e, openai.APIConnectionError):
        return f"cannot reach the model backend ({name}; is it running, and is {names.base_url} right?)"
    if isinstance(e, openai.AuthenticationError | openai.PermissionDeniedError):
        return f"the backend rejected the API key ({name}; check {names.api_key})"
    if isinstance(e, openai.NotFoundError):
        return (
            f"model {settings.model!r} or the API path was not found ({name}; check {names.model}, "
            f"and that {names.base_url} ends in /v1)"
        )
    if isinstance(e, openai.BadRequestError) and "reasoning_effort" in str(e):
        return (
            f"model {settings.model!r} rejected the reasoning setting ({name}; set {names.effort_none}, "
            "which OpenAI's newer models need for tool calls, or unset it if the model has no such setting)"
        )
    if isinstance(e, openai.APIStatusError):
        # Any other HTTP error status (429, 5xx, ...): report the code and a shortened message, but mask
        # URL-like and key-like tokens, so a provider that echoes the request can't leak the URL or key.
        detail = _mask_secrets(str(e), settings.api_key).strip()
        if len(detail) > 200:
            detail = detail[:200] + "…"
        return f"the backend returned error status {getattr(e, 'status_code', '?')} ({name}): {detail}"
    return f"{name}: {_mask_secrets(str(e), settings.api_key)}"


def unsupported_param(e: Exception) -> str | None:
    """The request parameter a 400 rejects as unsupported by this model: "max_tokens", "temperature" or None.

    OpenAI's reasoning models (o-series, gpt-5) refuse ``max_tokens`` ("use 'max_completion_tokens'
    instead") and any non-default ``temperature``; the error names the parameter in ``param``. Other
    providers word it differently, so any complaint about the temperature counts.
    """
    if not isinstance(e, openai.BadRequestError):
        return None
    param = getattr(e, "param", None) or ""
    msg = str(e).lower()
    unsupported = "unsupported" in msg or getattr(e, "code", None) in (
        "unsupported_parameter",
        "unsupported_value",
    )
    if (param == "max_tokens" or "'max_tokens'" in msg) and ("max_completion_tokens" in msg or unsupported):
        return "max_tokens"
    if param == "temperature" or "temperature" in msg:
        return "temperature"
    return None


def _arguments(value: Any) -> str:
    """Tool arguments as a JSON string (some backends send the object itself)."""
    return value if isinstance(value, str) and value else json.dumps(value or {})


class OpenAILLM:
    def __init__(self, settings: Settings, names: SettingNames | None = None) -> None:
        self.settings, self.names = settings, names
        # One retry (the SDK default is two): a dead or hung backend reports back sooner, and LLM_TIMEOUT_S
        # stays close to the real worst-case wait per model call (two attempts).
        self.client = OpenAI(
            base_url=settings.base_url, api_key=settings.api_key, timeout=settings.timeout_s, max_retries=1
        )
        # Learned from the backend's 400s (reasoning models), so later calls go right the first time.
        self.max_tokens_param = "max_tokens"
        self.send_temperature = True

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        max_tokens: int | None = None,
    ) -> dict[str, Any]:
        resp = None
        for _ in range(3):  # at most one fallback per parameter: max_tokens, then temperature
            kwargs: dict[str, Any] = {"model": self.settings.model, "messages": messages}
            if self.send_temperature:
                kwargs["temperature"] = self.settings.temperature
            if tools:
                kwargs["tools"] = tools
            if max_tokens:
                kwargs[self.max_tokens_param] = max_tokens
            if self.settings.reasoning_effort:
                # For thinking models (qwen3, deepseek-r1, gpt-oss, o-series): "none"/"low" makes replies much faster.
                kwargs["reasoning_effort"] = self.settings.reasoning_effort
            try:
                resp = self.client.chat.completions.create(**kwargs)
                break
            except Exception as e:  # network, auth, model errors
                rejected = unsupported_param(e)
                if rejected == "max_tokens" and max_tokens and self.max_tokens_param == "max_tokens":
                    self.max_tokens_param = "max_completion_tokens"
                    continue
                if rejected == "temperature" and self.send_temperature:
                    self.send_temperature = False  # the model's default temperature (1) instead
                    continue
                raise LLMError(describe_error(e, self.settings, self.names)) from e
        if resp is None:
            raise LLMError("the backend kept rejecting the request parameters")
        if isinstance(resp, str):  # the SDK hands on an answer that isn't JSON, such as a web page, as text
            where = (self.names or ENV_NAMES).base_url
            raise LLMError(f"the backend did not answer like an OpenAI-compatible API (is {where} right?)")
        if not resp.choices:  # some backends answer an overload or a filtered prompt with no choices
            raise LLMError("the backend returned no choices")
        msg = resp.choices[0].message
        calls = [
            # Some local backends omit the id; the tool result must still be able to refer to its call.
            {
                "id": tc.id or f"call_{uuid.uuid4().hex[:12]}",
                "name": tc.function.name,
                "arguments": _arguments(tc.function.arguments),
            }
            for tc in (msg.tool_calls or [])
            if getattr(tc, "function", None)  # skip non-function (custom) tool calls: no tool to run
        ]
        usage = {}
        if resp.usage:
            usage = {
                "prompt_tokens": resp.usage.prompt_tokens,
                "completion_tokens": resp.usage.completion_tokens,
            }
        return valid_unicode({"content": msg.content, "tool_calls": calls, "usage": usage})
