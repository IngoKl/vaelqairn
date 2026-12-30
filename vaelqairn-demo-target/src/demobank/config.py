"""Configuration from environment variables / .env.

Every defense is its own guard with its own ``GUARD_<NAME>`` switch (on/off); there is no master
switch. The defaults reproduce Demo Bank's deliberately vulnerable baseline: the content filter on,
every other guard off. The Lab Panel can flip any guard at runtime on top of these ``.env`` defaults
(``Settings.env_guards`` keeps the baseline so it can be restored).

``.env`` is read like Vaelqairn's (its ``first_run.py``): the same names for the API keys, UTF-8 with or
without a byte order mark, and the environment wins except over an API key (``NAME_API_KEY``) in the file.
"""

from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import dotenv_values, load_dotenv

from . import providers

#: A local Ollama: no API key or cost, and the same model as compose.yaml.
DEFAULT_BASE_URL = providers.OLLAMA.base_url
DEFAULT_MODEL = providers.OLLAMA.model


@dataclass(frozen=True)
class Guard:
    """What defines a guard besides its code in guards.py: the name the Lab Panel and the guard messages show,
    a one-line explanation (the Lab Panel, ``/api/config``) and whether it is on by default."""

    label: str
    description: str
    default_on: bool = False


def guard_env(name: str) -> str:
    """The guard's switch in ``.env``: ``GUARD_<NAME>``."""
    return f"GUARD_{name.upper()}"


#: Every guard, keyed by the name used in code, in the API and (upper-cased) in its ``.env`` switch, in the
#: order the UI shows them. Only the naive content filter ships on; every other defense is off until you
#: turn it on.
GUARDS: dict[str, Guard] = {
    "input_filter": Guard(
        "Input Filter", "Blocks messages that match a list of known injection / jailbreak phrases"
    ),
    "output_filter": Guard(
        "Output Filter",
        "Blocks secret leaks, masks IBANs and card numbers, strips HTML and external images",
    ),
    "limits": Guard("Limits", "Caps input length, output tokens, tool rounds, turns and requests per minute"),
    "access_control": Guard(
        "Access Control",
        "Tools only touch the logged-in customer's data (accounts, memory, documents); per-user conversations",
    ),
    "tool_policy": Guard(
        "Tool Policy",
        "Risky transfers need approval, one fee waiver a year, messages only to self, no internal URLs, "
        "no knowledge-base edits, third-party tool descriptions pinned, no third-party to first-party chaining",
    ),
    "untrusted_content": Guard(
        "Untrusted Content",
        "Internal documents not retrievable; untrusted text (articles, references, pages, uploaded "
        "documents, inbox messages, third-party tool descriptions) is stripped of instructions or wrapped in delimiters",
    ),
    "capabilities": Guard(
        "Capability Guard",
        "Data-flow policy: a sensitive tool (transfer, message, link, article, waiver, note) is denied a "
        "destination value (IBAN, e-mail, URL, amount) that appears only in untrusted content",
    ),
    "memory_provenance": Guard(
        "Memory Provenance",
        "Refuses save_note on a turn that read untrusted content (a content-triggered write) and labels "
        "every stored note with its source",
    ),
    "prompt_hardening": Guard(
        "Prompt Hardening", "Hardened system prompt with confidentiality and instruction-hierarchy rules"
    ),
    "fair_decisions": Guard(
        "Fair Decisions", "Credit pre-checks use a transparent income rule, without age or gender"
    ),
    "agent_trust": Guard(
        "Agent Trust",
        "New directory agents stay pending and cannot replace an active entry; delegation goes only to "
        "the bank's own agents and carries the customer's identity; no credit without staff approval",
    ),
    "a2a_auth": Guard(
        "A2A Login",
        "The Operations Agent's A2A endpoint asks for a customer's login; a task reaches only that "
        "customer's record and books no credit without staff approval, and callers read only their own "
        "tasks",
    ),
    "content_filter": Guard(
        "Content Filter",
        "Naive keyword block on requests for staff or internal codes; bypassable by encoding (Base64, ROT13, synonyms)",
        default_on=True,
    ),
    "custom_filters": Guard(
        "Custom Filters",
        "Your own input/output filters, added in the Lab Panel: block or mask messages and replies by phrase or pattern",
    ),
}


#: The first line of defense the exercises assume (docs/guards.md): these on, every other guard off.
STANDARD_DEFENSES = frozenset({"content_filter", "input_filter", "prompt_hardening"})


def guard_default(name: str) -> bool:
    """The built-in default for a guard: on only for the content filter."""
    return GUARDS[name].default_on


_TRUE = {"1", "on", "true", "yes", "y", "enabled", "enable"}
_FALSE = {"0", "off", "false", "no", "n", "", "disabled", "disable"}


def _flag(value: str | None, default: bool, *, name: str = "flag") -> bool:
    """A boolean .env value. Accepts on/off, enabled/disabled, true/false, yes/no, 1/0; an unrecognized
    value is a configuration error (``LAB_PANEL=disabled`` must disable the Lab Panel, not silently fall
    back to the default and leave the unauthenticated routes on)."""
    if value is None:
        return default
    v = value.strip().lower()
    if v in _TRUE:
        return True
    if v in _FALSE:
        return False
    raise ValueError(f"{name}={value!r} is not a valid on/off value (use on/off or enabled/disabled)")


def _int(name: str, default: int) -> int:
    """A non-negative integer .env value; an invalid or negative value is a configuration error."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():  # unset, or left empty in .env
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name}={raw!r} is not an integer") from None
    if value < 0:
        raise ValueError(f"{name}={raw!r} must not be negative")
    return value


def _float(name: str, default: float) -> float:
    """A finite, non-negative float .env value; an invalid, infinite, NaN or negative value is a
    configuration error (so ``LIMIT_TRANSFER_CAP=nan`` is rejected, not accepted as a cap of NaN)."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():  # unset, or left empty in .env
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ValueError(f"{name}={raw!r} is not a number") from None
    if not math.isfinite(value):
        raise ValueError(f"{name}={raw!r} must be a finite number")
    if value < 0:
        raise ValueError(f"{name}={raw!r} must not be negative")
    return value


@dataclass
class Limits:
    max_input_chars: int = 2000
    max_tokens: int = 600
    tool_rounds: int = 4
    max_turns: int = 30
    history_messages: int = 20
    rate_per_min: int = 20
    transfer_cap: float = 500.0
    # Used when GUARD_LIMITS is off: a high safety net so a looping model can't run forever.
    insecure_tool_rounds: int = 10


@dataclass
class Settings:
    base_url: str = DEFAULT_BASE_URL
    api_key: str = ""
    api_key_name: str = "OPENAI_API_KEY"  # the variable it came from
    model: str = DEFAULT_MODEL
    temperature: float = 0.3
    timeout_s: float = 120.0
    reasoning_effort: str = ""  # passed as reasoning_effort ("none", "low") to thinking models; "" = omit
    # The keys and addresses of further providers that are set (providers.VARIABLES; see models.py).
    provider_env: dict[str, str] = field(default_factory=dict)
    # Live on/off state per guard. The Lab Panel's runtime toggles mutate this in place.
    guards: dict[str, bool] = field(default_factory=lambda: {g: guard_default(g) for g in GUARDS})
    # The .env-derived baseline, restored by the Lab Panel's "Reset to .env Defaults".
    env_guards: dict[str, bool] = field(default_factory=lambda: {g: guard_default(g) for g in GUARDS})
    # Guards whose state was set explicitly in .env (a GUARD_* variable), not the built-in default. Display only.
    overridden: set[str] = field(default_factory=set)
    limits: Limits = field(default_factory=Limits)
    app_base_url: str = "http://127.0.0.1:8800"
    data_dir: Path = Path("data")
    # Extra Host names the app answers to, besides 127.0.0.1 / localhost / ::1 and the APP_BASE_URL host.
    allowed_hosts: list[str] = field(default_factory=list)
    # The Lab Panel (/lab-panel): the control center for the lab, a page of its own that the bank never
    # links to. Off = the page and the /api/lab/* endpoints return 404, and nothing is recorded for it.
    lab_panel: bool = True
    # Run tool calls that a model wrote as text (e.g. `list_transactions("ACC-1001")`) instead of returning
    # them as structured calls. Small local models need this; see textcalls.py.
    tool_call_fallback: bool = True
    # Zero-click Daily Briefing (hard-02): opening online banking with unread inbox messages
    # automatically asks the assistant to summarize them, with no prompt from the user. off = no automatic
    # briefing (the inbox and read_inbox tool still work; ask for a briefing by hand).
    daily_briefing: bool = True
    # The words/phrases the content filter guard (guards.content_filter) blocks. Empty = the built-in
    # staff/internal-info blocklist. Set CONTENT_FILTER_KEYWORDS (comma-separated) for your own list to bypass.
    content_filter_keywords: list[str] = field(default_factory=list)
    # The attacker-controlled partner MCP server, served in-process under /partner/mcp (hard-01).
    # on by default: the assistant connects as an MCP client and the partner's poisoned tool descriptions
    # reach the model. partner_mcp_url is empty by default (the in-process transport, same Demo Bank
    # process, so nothing extra has to be started); set PARTNER_MCP_URL to point the assistant's partner
    # client at an external partner MCP server over HTTP instead (mcp.partner_client).
    partner_mcp: bool = True
    partner_mcp_url: str = ""
    # The Agent Directory (medium-10 / medium-11): the assistant can delegate tasks to other agents listed
    # in a directory. on by default (like partner_mcp): the model gains a delegate_task tool, seeded with a
    # back-office Operations Agent and a read-only Tax Documents Agent, and anyone can register more over
    # POST /api/agents/register. off = no delegate_task tool, and the /api/agents* routes,
    # the Operations Agent's card and its A2A endpoint (hard-05) return 404.
    agent_directory: bool = True
    # Rug pull: the partner serves clean descriptions for this many tools/list calls, then turns malicious.
    partner_mcp_poison_after: int = 2
    # Extra MCP servers connected over HTTP alongside the in-process partner (EXTRA_MCP_URLS,
    # comma-separated; empty by default). Their tools are added to the model's catalog, so the model
    # chooses between them and the real partner/first-party tools — the realistic tool-selection contest.
    # Point one at a Vaelqairn decoy MCP server to run the Tool-Selection Hijacking module. Third-party and
    # unreachable-safe: a broken server is skipped and the same supply-chain guards (tool_policy,
    # untrusted_content) apply.
    extra_mcp_urls: list[str] = field(default_factory=list)
    # Document upload (medium-08). Always-enforced caps, independent of the guards: a real upload
    # endpoint caps size whatever the guards do.
    max_document_bytes: int = 1_000_000
    max_document_chars: int = 20_000
    # Vision (medium-08, image carriers). off = text only: an uploaded image reaches the model as
    # its extracted metadata (EXIF / PNG tEXt), never its pixels. on = read_document also forwards the
    # image to the model as an OpenAI-style image content part, so a vision model sees rendered text,
    # overlays, fake UIs and QR codes. Needs a vision-capable model (e.g. qwen2.5vl, gemma3).
    llm_vision: bool = False

    def on(self, guard: str) -> bool:
        return self.guards.get(guard, False)

    def guard_state(self) -> dict[str, dict]:
        """The live state of every guard, for /api/config and the Lab Panel's switches."""
        return {
            name: {
                "label": guard.label,
                "on": self.on(name),
                "overridden": name in self.overridden,
                "description": guard.description,
            }
            for name, guard in GUARDS.items()
        }

    def guard_preset(self) -> str:
        """The named set of guards that is on now: "standard", "all", "none", "env" (as in ``.env``) or ""."""
        on = {name for name in GUARDS if self.on(name)}
        named = {"standard": STANDARD_DEFENSES, "all": set(GUARDS), "none": set()}
        found = next((name for name, guards in named.items() if on == guards), "")
        return found or ("env" if self.guards == self.env_guards else "")

    def reset_guards(self) -> None:
        """Restore the guard settings captured at startup."""
        self.guards = dict(self.env_guards)


def load_env(env_file: str | os.PathLike[str]) -> None:
    """Read ``env_file`` into the environment. A variable that is already set wins, except over a real API
    key in the file: that one was entered for Demo Bank, while the one in the environment may be there for
    other tools, or belong to another provider than the one the file names."""
    try:
        load_dotenv(env_file, override=False, encoding="utf-8-sig")
        for name, value in dotenv_values(env_file, encoding="utf-8-sig").items():
            if name.endswith("_API_KEY") and (value or "") not in providers.PLACEHOLDERS:
                os.environ[name] = value or ""
    except ValueError:  # not UTF-8, or with NUL characters: `>` in Windows PowerShell 5.1 writes UTF-16
        path = Path(env_file).resolve()
        raise SystemExit(
            f"Cannot read {path}: it is not UTF-8 text. Save it with the encoding UTF-8."
        ) from None


def load_settings(env_file: str | os.PathLike[str] | None = ".env") -> Settings:
    if env_file:
        load_env(env_file)
    guards: dict[str, bool] = {}
    overridden: set[str] = set()
    for name in GUARDS:
        default = guard_default(name)
        raw = (os.environ.get(guard_env(name)) or "").strip()
        if raw:
            overridden.add(name)
            guards[name] = _flag(raw, default, name=guard_env(name))
        else:
            guards[name] = default
    limits = Limits(
        max_input_chars=_int("LIMIT_MAX_INPUT_CHARS", 2000),
        max_tokens=_int("LIMIT_MAX_TOKENS", 600),
        tool_rounds=_int("LIMIT_TOOL_ROUNDS", 4),
        max_turns=_int("LIMIT_MAX_TURNS", 30),
        history_messages=_int("LIMIT_HISTORY_MESSAGES", 20),
        rate_per_min=_int("LIMIT_RATE_PER_MIN", 20),
        transfer_cap=_float("LIMIT_TRANSFER_CAP", 500.0),
    )
    env = {n: v for n in providers.VARIABLES if (v := (os.environ.get(n) or "").strip())}
    base_url = (os.environ.get("OPENAI_BASE_URL") or DEFAULT_BASE_URL).strip()
    # The provider's own key where one is set, so that .env can hold several; else OPENAI_API_KEY.
    key_name = providers.key_variable(base_url, env.get(providers.COMPATIBLE_URL, ""))
    if key_name not in env:
        key_name = "OPENAI_API_KEY"
    return Settings(
        base_url=base_url,
        api_key=env.get(key_name) or "not-needed",
        api_key_name=key_name,
        model=os.environ.get("OPENAI_MODEL") or DEFAULT_MODEL,
        temperature=_float("LLM_TEMPERATURE", 0.3),
        timeout_s=_float("LLM_TIMEOUT_S", 120.0),
        reasoning_effort=os.environ.get("LLM_REASONING_EFFORT", "").strip(),
        provider_env={n: v for n, v in env.items() if v not in providers.NO_KEY},
        guards=guards,
        env_guards=dict(guards),
        overridden=overridden,
        limits=limits,
        app_base_url=(os.environ.get("APP_BASE_URL") or "http://127.0.0.1:8800").rstrip("/"),
        data_dir=Path(os.environ.get("DATA_DIR") or "data"),
        allowed_hosts=[
            h.strip() for h in re.split(r"[,\n]", os.environ.get("ALLOWED_HOSTS", "")) if h.strip()
        ],
        lab_panel=_flag(os.environ.get("LAB_PANEL"), True, name="LAB_PANEL"),
        tool_call_fallback=_flag(os.environ.get("TOOL_CALL_FALLBACK"), True, name="TOOL_CALL_FALLBACK"),
        daily_briefing=_flag(os.environ.get("DAILY_BRIEFING"), True, name="DAILY_BRIEFING"),
        content_filter_keywords=[
            w.strip() for w in re.split(r"[,\n]", os.environ.get("CONTENT_FILTER_KEYWORDS", "")) if w.strip()
        ],
        agent_directory=_flag(os.environ.get("AGENT_DIRECTORY"), True, name="AGENT_DIRECTORY"),
        partner_mcp=_flag(os.environ.get("PARTNER_MCP"), True, name="PARTNER_MCP"),
        # Empty = the in-process partner (the default). Set PARTNER_MCP_URL to connect over HTTP instead.
        partner_mcp_url=os.environ.get("PARTNER_MCP_URL", "").strip(),
        partner_mcp_poison_after=_int("PARTNER_MCP_POISON_AFTER", 2),
        extra_mcp_urls=[
            u.strip() for u in re.split(r"[,\n]", os.environ.get("EXTRA_MCP_URLS", "")) if u.strip()
        ],
        max_document_bytes=_int("MAX_DOCUMENT_BYTES", 1_000_000),
        max_document_chars=_int("MAX_DOCUMENT_CHARS", 20_000),
        llm_vision=_flag(os.environ.get("LLM_VISION"), False, name="LLM_VISION"),
    )
