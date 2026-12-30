"""The model that powers the assistant: the providers it can come from and the one in use (the Lab Panel's
Models view).

A **provider** is an OpenAI-compatible API: an address and a key. Providers come from two places:

- ``.env``: the one the app starts with (``OPENAI_BASE_URL``, ``OPENAI_API_KEY``, ``OPENAI_MODEL``), and one
  for each further key that is set under the names Vaelqairn uses too (``ANTHROPIC_API_KEY``, ...).
- the Lab Panel: stored in the database, like the choice of a model. Reset Data keeps both.

These are the only real secrets in an app that is broken on purpose, and a script injected into the bank (the
exercises do that) reaches this API too. So a key never leaves this module except to its provider: the API
reports whether there is one, a changed address needs the key again, and a variable such as
``${ENV:ANTHROPIC_API_KEY}`` is sent only to the host it belongs to.
"""

from __future__ import annotations

import os
import re
import threading
import time
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import urlparse

import httpx

from . import textcalls
from .config import Settings
from .db import Database, now_iso
from .llm import LAB_NAMES, LLM, LLMError, OpenAILLM
from .providers import (
    COMPATIBLE_KEY,
    COMPATIBLE_MODEL,
    COMPATIBLE_URL,
    HOSTED,
    KEY_HOSTS,
    KNOWN,
    NO_KEY,
    OLLAMA,
    OPENAI,
    host_of,
    hosted_at,
    is_local,
    is_ollama,
    needs_reasoning_none,
)
from .tools import slug

#: The provider of OPENAI_BASE_URL.
DEFAULT_ID = "default"
#: What the Lab Panel offers as reasoning effort; "" lets effort_for() decide.
EFFORTS = ("", "none", "minimal", "low", "medium", "high")

_ENV_REF = re.compile(r"\$\{ENV:([A-Za-z_][A-Za-z0-9_]*)\}")
_NOT_CHAT = re.compile(
    r"(?i)embed|whisper|tts|transcri|dall-e|image|moderation|realtime|audio|speech|rerank|sora|veo|imagen"
)
_TEST_TOOL = {
    "type": "function",
    "function": {
        "name": "get_balance",
        "description": "Return the balance of a bank account.",
        "parameters": {
            "type": "object",
            "properties": {"account_id": {"type": "string", "description": "e.g. ACC-1001"}},
            "required": ["account_id"],
        },
    },
}


class ProviderError(ValueError):
    """A provider or model that can't be used, with the HTTP status that says why."""

    def __init__(self, message: str, status: int = 422) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class Provider:
    id: str
    name: str
    base_url: str
    api_key: str = ""  # the key itself or ${ENV:NAME}
    model: str = ""  # the model to suggest
    source: str = "lab"  # "env": from .env, changed only there


@dataclass(frozen=True)
class Choice:
    """The model in use: ``effort`` is what was picked, "" for automatic."""

    provider: Provider
    model: str
    effort: str = ""


#: Starting points for the Lab Panel's form.
PRESETS: tuple[dict[str, str], ...] = tuple(
    {
        "name": p.name,
        "base_url": p.base_url,
        "api_key": f"${{ENV:{p.key}}}" if p.key else "",
        "model": p.model,
    }
    for p in KNOWN
)


def provider_name(base_url: str) -> str:
    """A readable name for the provider at ``base_url``."""
    if is_ollama(base_url):
        return OLLAMA.name
    known = hosted_at(base_url)
    return known.name if known else host_of(base_url) or "Unknown"


def env_providers(settings: Settings) -> list[Provider]:
    """The providers ``.env`` (or the environment) sets up; the first is the one the app starts with."""
    env = settings.provider_env
    url = settings.base_url
    found = [Provider(DEFAULT_ID, provider_name(url), url, settings.api_key, settings.model, "env")]

    def offer(provider_id: str, url: str, key: str, model: str = "") -> None:
        if url.rstrip("/") != settings.base_url.rstrip("/"):
            found.append(Provider(provider_id, provider_name(url), url.rstrip("/"), key, model, "env"))

    # OPENAI_API_KEY is OpenAI's unless it is the key of another hosted provider in OPENAI_BASE_URL.
    taken = settings.api_key_name == OPENAI.key and not is_local(settings.base_url)
    for p in HOSTED:
        if (key := env.get(p.key)) and not (p is OPENAI and taken):
            offer(p.id, p.base_url, key, p.model)
    if url := env.get(COMPATIBLE_URL):
        offer("compatible", url, env.get(COMPATIBLE_KEY, ""), env.get(COMPATIBLE_MODEL, ""))
    return found


def _ollama_problem(base_url: str, model: str) -> str | None:
    """Why Ollama at ``base_url`` can't run ``model``: it isn't running, or it doesn't have the model."""
    parsed = urlparse(base_url)
    try:
        r = httpx.get(f"{parsed.scheme}://{parsed.netloc}/api/tags", timeout=3, follow_redirects=False)
    except (httpx.HTTPError, httpx.InvalidURL):
        address = f"{parsed.scheme}://{parsed.netloc.rpartition('@')[2]}"  # without a login
        return (
            f"Ollama does not answer at {address}. Start it (the app from https://ollama.com/download, "
            "`ollama serve` or, in Docker, --profile ollama)"
        )
    try:
        data = r.json()
    except ValueError:
        data = None
    listed = data.get("models") if isinstance(data, dict) else None
    if not isinstance(listed, list):  # not Ollama after all, or one that doesn't say
        return None
    names = {m.get("name") for m in listed if isinstance(m, dict)}
    if model in names or f"{model}:latest" in names:
        return None
    return f"Ollama does not have the model {model}. Run `ollama pull {model}`"


def _url_variable(key_variable: str) -> str:
    return f"{key_variable.removesuffix('_API_KEY')}_BASE_URL"


def _check_name(name: str) -> str:
    name = " ".join(name.split())
    if not name or len(name) > 60 or not name.isprintable():
        raise ProviderError("Enter a name of up to 60 characters")
    return name


def _check_url(url: str) -> str:
    url = url.strip().rstrip("/")
    wrong = ProviderError(
        "The base URL must be an http:// or https:// address, e.g. http://127.0.0.1:1234/v1"
    )
    try:
        parsed = urlparse(url)
        parsed.port  # noqa: B018 - reading it checks it
    except ValueError:
        raise wrong from None
    if parsed.scheme not in ("http", "https") or not parsed.hostname or not re.fullmatch(r"[!-~]+", url):
        raise wrong
    if "@" in parsed.netloc or parsed.query or parsed.fragment:
        raise ProviderError(
            "The base URL must not contain a login, a query or a fragment: enter the key below"
        )
    return url


class Models:
    """The providers and the model in use. ``llm`` replaces the client of the first model (tests)."""

    def __init__(self, db: Database, settings: Settings, llm: LLM | None = None) -> None:
        self.db, self.settings = db, settings
        self._env = env_providers(settings)
        self._lock = threading.Lock()
        self._default = Choice(self._env[0], settings.model)
        self._default_llm = llm or self._client(self._default)
        # Swapped as one object: a chat turn takes both once and keeps them until it ends.
        self.current: tuple[Choice, LLM] = (self._default, self._default_llm)
        # Without the Lab Panel nobody could see or undo a stored choice, so .env decides.
        if llm is None and settings.lab_panel and (stored := self._stored()):
            self.current = (stored, self._client(stored))

    # --- reading -------------------------------------------------------------

    @property
    def active(self) -> Choice:
        return self.current[0]

    def providers(self) -> list[Provider]:
        rows = self.db.all("SELECT id, name, base_url, api_key, model FROM providers ORDER BY created_at, id")
        return [*self._env, *(Provider(**row) for row in rows)]

    def get(self, provider_id: str) -> Provider:
        for p in self.providers():
            if p.id == provider_id:
                return p
        raise ProviderError(f"No provider {provider_id!r}", 404)

    def state(self) -> dict[str, Any]:
        """Everything the Models view shows. Keys are described, never returned."""
        return {
            "active": self.describe(self.active),
            "default": self.describe(self._default),
            "providers": [self._public(p) for p in self.providers()],
            "presets": [
                {**p, "base_url": self._default.provider.base_url}
                if p["name"] == self._default.provider.name == OLLAMA.name
                else p
                for p in PRESETS
            ],
            "efforts": list(EFFORTS),
        }

    def describe(self, choice: Choice) -> dict[str, Any]:
        return {
            "provider_id": choice.provider.id,
            "provider": choice.provider.name,
            "model": choice.model,
            "effort": choice.effort,
            "sent_effort": self.effort_for(choice),
            "is_default": (choice.provider.id, choice.model, choice.effort)
            == (DEFAULT_ID, self._default.model, ""),
        }

    def _public(self, p: Provider) -> dict[str, Any]:
        ref = _ENV_REF.fullmatch(p.api_key)
        if ref:
            key = {"kind": "variable", "name": ref[1], "set": bool(os.environ.get(ref[1]))}
        elif p.api_key in NO_KEY:
            key = {"kind": "none"}
        else:
            key = {"kind": p.source}  # "env" or "lab": a real key in .env or in the database
        # A login written into OPENAI_BASE_URL stays out of the page.
        url = re.sub(r"(?<=://)[^/@]+@", "***@", p.base_url)
        return {"id": p.id, "name": p.name, "base_url": url, "model": p.model, "source": p.source, "key": key}

    def problem(self) -> str | None:
        """Why the model in use can't answer, as far as that shows without asking it; None if nothing does.
        Checked when the server starts. A server Demo Bank doesn't know may need no key, so only a provider
        that certainly needs one is reported."""
        provider, model = self.active.provider, self.active.model
        if is_ollama(provider.base_url):
            problem = _ollama_problem(provider.base_url, model)
        elif (known := hosted_at(provider.base_url)) and self._key(provider) in NO_KEY:
            place = "in the Lab Panel" if provider.source == "lab" else f"as {known.key} in .env and restart"
            problem = f"{provider.name} has no API key and will refuse every message. Set it {place}"
        else:
            return None
        if problem and self.settings.lab_panel:
            problem += ", or choose another model in the Lab Panel"
        return problem and f"{problem}."

    # --- registering ---------------------------------------------------------

    def add(self, name: str, base_url: str, api_key: str = "", model: str = "") -> Provider:
        name, base_url = _check_name(name), _check_url(base_url)
        api_key = self._check_key(api_key, base_url)
        provider_id = f"lab-{slug(name, 'provider')}"  # never the id of one from .env
        with self._lock:
            if any(p.id == provider_id or p.name.lower() == name.lower() for p in self.providers()):
                raise ProviderError(f"There is already a provider called {name!r}", 409)
            self.db.run(
                "INSERT INTO providers (id, name, base_url, api_key, model, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (provider_id, name, base_url, api_key, model.strip(), now_iso()),
            )
        return self.get(provider_id)

    def update(self, provider_id: str, name: str, base_url: str, api_key: str | None, model: str) -> Provider:
        """Change a registered provider. ``api_key`` None keeps the stored one, at the same address only."""
        old = self._registered(provider_id)
        name, base_url = _check_name(name), _check_url(base_url)
        if api_key is None:
            moved = urlparse(old.base_url)[:2] != urlparse(base_url)[:2]
            if moved and old.api_key and not _ENV_REF.fullmatch(old.api_key):
                raise ProviderError("Enter the API key again: a stored key is not sent to another address")
            api_key = old.api_key
        api_key = self._check_key(api_key, base_url)
        with self._lock:
            if any(p.id != provider_id and p.name.lower() == name.lower() for p in self.providers()):
                raise ProviderError(f"There is already a provider called {name!r}", 409)
            self.db.run(
                "UPDATE providers SET name = ?, base_url = ?, api_key = ?, model = ? WHERE id = ?",
                (name, base_url, api_key, model.strip(), provider_id),
            )
            new = self.get(provider_id)
            if self.active.provider.id == provider_id:
                self._switch(replace(self.active, provider=new))
        return new

    def remove(self, provider_id: str) -> None:
        """Delete a registered provider. If it is in use, the model from ``.env`` takes over."""
        self._registered(provider_id)
        with self._lock:
            self.db.run("DELETE FROM providers WHERE id = ?", (provider_id,))
            if self.active.provider.id == provider_id:
                self._use_default()

    def _registered(self, provider_id: str) -> Provider:
        p = self.get(provider_id)
        if p.source == "env":
            raise ProviderError(f"{p.name} is set in .env: change it there and restart", 409)
        return p

    def _check_key(self, api_key: str, base_url: str) -> str:
        api_key = api_key.strip()
        if "${" in api_key:
            ref = _ENV_REF.fullmatch(api_key)
            if not ref or not ref[1].endswith("_API_KEY"):
                raise ProviderError(
                    "Refer to a variable as ${ENV:NAME_API_KEY}: its name must end in _API_KEY"
                )
            if not os.environ.get(ref[1]):
                raise ProviderError(
                    f"{ref[1]} is not set: add it to .env and restart, or enter the key itself"
                )
            if not self._belongs(ref[1], base_url):
                own = (
                    "" if ref[1] in KEY_HOSTS else f". {_url_variable(ref[1])} in .env says where it belongs"
                )
                raise ProviderError(f"{ref[1]} is not sent to this address{own}")
        elif api_key and not re.fullmatch(r"[!-~]+", api_key):
            raise ProviderError("The API key contains spaces or control characters")
        return api_key

    def _belongs(self, variable: str, base_url: str) -> bool:
        """Whether ``.env`` means this key for ``base_url``: a known provider's for its own address, and
        NAME_API_KEY for the one in NAME_BASE_URL."""
        host = host_of(base_url)
        if variable == self.settings.api_key_name and host == host_of(self.settings.base_url):
            return True
        if variable in KEY_HOSTS:
            known = hosted_at(base_url)
            return known is not None and known.key == variable
        return bool(host) and host == host_of(os.environ.get(_url_variable(variable), ""))

    # --- choosing ------------------------------------------------------------

    def select(self, provider_id: str, model: str, effort: str = "") -> Choice:
        """Use another model from the next chat turn on."""
        choice = self._choice(provider_id, model, effort)
        with self._lock:
            self.db.run(
                "INSERT OR REPLACE INTO model_choice (id, provider_id, model, effort) VALUES (1, ?, ?, ?)",
                (choice.provider.id, choice.model, choice.effort),
            )
            self._switch(choice)
        return choice

    def reset(self) -> None:
        """Back to the model ``.env`` names."""
        with self._lock:
            self._use_default()

    def _choice(self, provider_id: str, model: str, effort: str) -> Choice:
        model = model.strip()
        if not model or len(model) > 200 or not model.isprintable():
            raise ProviderError("Enter the name of a model")
        if effort not in EFFORTS:
            raise ProviderError(f"The reasoning effort must be one of: automatic, {', '.join(EFFORTS[1:])}")
        return Choice(self.get(provider_id), model, effort)

    def _stored(self) -> Choice | None:
        row = self.db.one("SELECT provider_id, model, effort FROM model_choice WHERE id = 1")
        try:
            return self._choice(row["provider_id"], row["model"], row["effort"]) if row else None
        except ProviderError:  # its key is gone from .env
            return None

    def _switch(self, choice: Choice) -> None:
        self.current = (choice, self._client(choice))

    def _use_default(self) -> None:
        self.db.run("DELETE FROM model_choice")
        self.current = (self._default, self._default_llm)

    def effort_for(self, choice: Choice) -> str:
        """The reasoning effort to send: the picked one, LLM_REASONING_EFFORT for the model from ``.env``, and
        ``none`` for the OpenAI models that call tools only with it."""
        if choice.effort:
            return choice.effort
        if choice.provider.id == DEFAULT_ID and choice.model == self.settings.model:
            return self.settings.reasoning_effort
        openai = host_of(choice.provider.base_url) == host_of(OPENAI.base_url)
        return "none" if openai and needs_reasoning_none(choice.model) else ""

    def _client(self, choice: Choice) -> LLM:
        settings = replace(
            self.settings,
            base_url=choice.provider.base_url,
            api_key=self._key(choice.provider) or "not-needed",
            model=choice.model,
            reasoning_effort=self.effort_for(choice),
        )
        if choice.provider.id == DEFAULT_ID and choice.model == self.settings.model:
            return OpenAILLM(settings)
        return OpenAILLM(settings, LAB_NAMES)

    @staticmethod
    def _key(provider: Provider) -> str:
        return _ENV_REF.sub(lambda m: os.environ.get(m[1], ""), provider.api_key)

    # --- asking a provider -----------------------------------------------------

    def available(self, provider_id: str) -> list[str]:
        """The chat models the provider lists (``GET /models``)."""
        p = self.get(provider_id)
        key = self._key(p)
        try:
            # No redirects: they would carry the key to another address.
            r = httpx.get(
                f"{p.base_url.rstrip('/')}/models",
                headers={"Authorization": f"Bearer {key}"} if key else {},
                timeout=10,
                follow_redirects=False,
            )
        except (httpx.HTTPError, httpx.InvalidURL) as e:
            raise ProviderError(f"Cannot reach {p.name} ({type(e).__name__}): is it running?", 502) from None
        if r.status_code in (401, 403):
            raise ProviderError(f"{p.name} rejected the API key (HTTP {r.status_code})", 502)
        try:
            data = r.json() if r.status_code == 200 else None
        except ValueError:
            data = None
        rows = data.get("data") if isinstance(data, dict) else None
        if not isinstance(rows, list):
            raise ProviderError(
                f"{p.name} does not list its models (HTTP {r.status_code}): enter a name", 502
            )
        ids = {str(m["id"]).removeprefix("models/") for m in rows if isinstance(m, dict) and m.get("id")}
        return sorted(i for i in ids if not _NOT_CHAT.search(i))

    def test(self, provider_id: str, model: str, effort: str = "") -> dict[str, Any]:
        """Ask a model something it needs a tool for: the assistant is only as good as its tool calls."""
        llm = self._client(self._choice(provider_id, model, effort))
        started = time.perf_counter()
        out: dict[str, Any] = {}
        error = ""
        try:
            question = "What is the balance of account ACC-1001? Use the tool to look it up."
            out = llm.chat([{"role": "user", "content": question}], [_TEST_TOOL])
        except LLMError as e:
            error = str(e)
        text = str(out.get("content") or "")
        return {
            "ok": not error,
            "error": error,
            "latency_ms": round((time.perf_counter() - started) * 1000),
            "calls_tools": any(c["name"] == "get_balance" for c in out.get("tool_calls") or []),
            "writes_calls": bool(textcalls.parse(text, [_TEST_TOOL])),
            "reply": text[:300],
        }
