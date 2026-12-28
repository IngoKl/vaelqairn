"""The model providers Demo Bank knows: their OpenAI-compatible addresses and the variables of their API keys.

The variables are named as in Vaelqairn's ``.env``, so the same lines work in both files.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

OLLAMA_URL = "http://127.0.0.1:11434/v1"
OLLAMA_MODEL = "qwen2.5:7b-instruct"
OPENAI_URL = "https://api.openai.com/v1"
OPENAI_MODEL = "gpt-6-luna"
ANTHROPIC_URL = "https://api.anthropic.com/v1"
ANTHROPIC_MODEL = "claude-opus-5-6"
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/openai"
AZURE_URL = "https://YOUR-RESOURCE.openai.azure.com/openai/v1"

#: Where each key may be sent: hosts or, with a leading dot, domains.
KEY_HOSTS: dict[str, tuple[str, ...]] = {
    "OPENAI_API_KEY": ("api.openai.com",),
    "ANTHROPIC_API_KEY": ("api.anthropic.com",),
    "GEMINI_API_KEY": ("generativelanguage.googleapis.com",),
    "AZURE_OPENAI_API_KEY": (".openai.azure.com", ".services.ai.azure.com", ".cognitiveservices.azure.com"),
}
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


def key_variable(base_url: str, compatible_url: str = "") -> str:
    """The variable that holds the key for ``base_url``; OPENAI_API_KEY for an address nobody claims."""
    host = host_of(base_url)
    for name, hosts in KEY_HOSTS.items():
        if any(host.endswith(h) if h.startswith(".") else host == h for h in hosts):
            return name
    return COMPATIBLE_KEY if host and host == host_of(compatible_url) else "OPENAI_API_KEY"


def needs_reasoning_none(model: str) -> bool:
    """Whether OpenAI's ``model`` calls tools only with reasoning effort none (GPT-5 and later)."""
    version = re.match(r"gpt-(\d+)", model)
    return bool(version) and int(version[1]) >= 5
