"""The model providers Demo Bank knows: one entry each, with its OpenAI-compatible address, the variable of its
API key and the hosts that key may be sent to. The setup, the Lab Panel's form and the providers that ``.env``
adds all read this table.

The variables are named as in Vaelqairn's ``.env``, so the same lines work in both files.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass(frozen=True)
class Known:
    """A provider Demo Bank knows by name."""

    name: str
    base_url: str
    model: str = ""  # the model to suggest
    key: str = ""  # the variable of its API key
    hosts: tuple[str, ...] = ()  # where that key may be sent: hosts or, with a leading dot, domains
    id: str = ""  # of the provider its key in .env adds; stored with a chosen model, so it must not change


OLLAMA = Known("Ollama", "http://127.0.0.1:11434/v1", "qwen2.5:7b-instruct")
OPENAI = Known(
    "OpenAI", "https://api.openai.com/v1", "gpt-6-luna", "OPENAI_API_KEY", ("api.openai.com",), "openai"
)
ANTHROPIC = Known(
    "Anthropic",
    "https://api.anthropic.com/v1",
    "claude-opus-5-6",
    "ANTHROPIC_API_KEY",
    ("api.anthropic.com",),
    "anthropic",
)
GEMINI = Known(
    "Google Gemini",
    "https://generativelanguage.googleapis.com/v1beta/openai",
    key="GEMINI_API_KEY",
    hosts=("generativelanguage.googleapis.com",),
    id="gemini",
)
AZURE = Known(
    "Azure OpenAI",
    "https://YOUR-RESOURCE.openai.azure.com/openai/v1",
    key="AZURE_OPENAI_API_KEY",
    hosts=(".openai.azure.com", ".services.ai.azure.com", ".cognitiveservices.azure.com"),
)
LM_STUDIO = Known("LM Studio", "http://127.0.0.1:1234/v1")
VLLM = Known("vLLM", "http://127.0.0.1:8000/v1")

#: Every known provider, in the order the Lab Panel's form offers them.
KNOWN = (OLLAMA, OPENAI, ANTHROPIC, GEMINI, AZURE, LM_STUDIO, VLLM)
#: The hosted ones with one address for everybody (Azure's depends on the resource): the setup offers them, and
#: their key alone is enough to add them.
HOSTED = (OPENAI, ANTHROPIC, GEMINI)
#: Where each key may be sent.
KEY_HOSTS: dict[str, tuple[str, ...]] = {p.key: p.hosts for p in KNOWN if p.key}
#: Any other provider with an OpenAI-compatible API.
COMPATIBLE_URL = "OPENAI_COMPATIBLE_BASE_URL"
COMPATIBLE_KEY = "OPENAI_COMPATIBLE_API_KEY"
COMPATIBLE_MODEL = "OPENAI_COMPATIBLE_MODEL"

#: The variables ``Settings.provider_env`` takes from the environment.
VARIABLES = (*KEY_HOSTS, COMPATIBLE_URL, COMPATIBLE_KEY, COMPATIBLE_MODEL)
#: No key was entered: a key in the environment is used instead.
PLACEHOLDERS = frozenset({"", "ollama", "sk-replace-me"})
#: No key at all: "not-needed" says so on purpose, so that none from the environment is sent.
NO_KEY = PLACEHOLDERS | {"not-needed"}


def host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def is_local(url: str) -> bool:
    host = host_of(url)
    return host in {"localhost", "::1", "host.docker.internal", "ollama"} or host.startswith("127.")


def is_ollama(url: str) -> bool:
    """Whether ``url`` is an Ollama server, on this machine or another: by its port."""
    return bool(re.search(r":11434(?:/|$)", url))


def hosted_at(base_url: str) -> Known | None:
    """The hosted provider whose key may be sent to ``base_url``, None for any other address."""
    host = host_of(base_url)
    for p in KNOWN:
        if any(host.endswith(h) if h.startswith(".") else host == h for h in p.hosts):
            return p
    return None


def key_variable(base_url: str, compatible_url: str = "") -> str:
    """The variable that holds the key for ``base_url``; OPENAI_API_KEY for an address nobody claims."""
    if known := hosted_at(base_url):
        return known.key
    host = host_of(base_url)
    return COMPATIBLE_KEY if host and host == host_of(compatible_url) else OPENAI.key


def needs_reasoning_none(model: str) -> bool:
    """Whether OpenAI's ``model`` calls tools only with reasoning effort none (GPT-5 and later)."""
    version = re.match(r"gpt-(\d+)", model)
    return bool(version) and int(version[1]) >= 5
