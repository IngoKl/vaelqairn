"""First-run setup: asks which LLM to use and writes ``.env`` from ``.env.example``."""

from __future__ import annotations

import getpass
import os
import re
import sys
from pathlib import Path

from .config import DEFAULT_BASE_URL, DEFAULT_MODEL

ENV_FILE = Path(".env")
TEMPLATE = Path(".env.example")
OPENAI_BASE_URL = "https://api.openai.com/v1"
OPENAI_MODEL = "gpt-6-luna"


def interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def problem_with(value: str) -> str | None:
    """Why ``value`` can't be stored unquoted in ``.env``, else None."""
    if not re.fullmatch(r"[!-~]+", value):
        # Ctrl+V in an older Windows console arrives as a control character instead of the clipboard.
        return "It contains spaces or control characters. To paste, try a right-click or Ctrl+Shift+V."
    if re.search(r"[\"'`]|\$\{", value):
        return "It contains a quote or ${, which this setup can't store. Edit .env afterwards instead."
    return None


def problem_with_model(name: str) -> str | None:
    """As :func:`problem_with`, for a model name, which may contain spaces and any letters."""
    if not name.isprintable():
        return "It contains control characters. To paste, try a right-click or Ctrl+Shift+V."
    if " #" in name:
        return "It contains ' #', which starts a comment in .env. Edit .env afterwards instead."
    return problem_with(re.sub(r"[^!-~]", "_", name))


def _ask_model(default: str = "") -> str:
    """A model name, asked again until there is one (Enter takes ``default``)."""
    while True:
        value = (
            input(f"Model [{default}]: " if default else "Model: ").strip().strip("\"'").strip() or default
        )
        problem = problem_with_model(value) if value else "Please enter a value."
        if not problem:
            return value
        print(f"  {problem}")


def _ask_key(label: str) -> str:
    while True:
        value = getpass.getpass(f"{label}: ").strip()
        if not value:
            return ""
        if not (problem := problem_with(value)):
            print(f"  Read {len(value)} characters.")
            return value
        print(f"  {problem}")


def _ask_url() -> str:
    while True:
        value = input("Base URL, e.g. http://localhost:1234/v1: ").strip()
        problem = problem_with(value) if value else "Please enter a value."
        if not problem and not re.match(r"https?://[^/]", value):
            problem = "It must start with http:// or https://."
        if not problem:
            return value.rstrip("/")
        print(f"  {problem}")


def _ask_choice() -> str:
    while True:
        value = input("Your choice [1]: ").strip() or "1"
        if value in {"1", "2", "3"}:
            return value
        print("  Please enter 1, 2 or 3.")


def needs_reasoning_none(model: str) -> bool:
    """Whether OpenAI's ``model`` calls tools only with reasoning effort none (GPT-5 and later)."""
    version = re.match(r"gpt-(\d+)", model)
    return bool(version) and int(version[1]) >= 5


def ask_settings() -> dict[str, str]:
    print("Which LLM should the assistant use? It must call tools reliably.\n")
    print("  1  Ollama on this machine (free, no API key)")
    print("  2  OpenAI (needs an API key)")
    print("  3  Another OpenAI-compatible API (LM Studio, vLLM, a hosted provider, ...)\n")
    choice = _ask_choice()
    if choice == "1":
        model = _ask_model(DEFAULT_MODEL)
        print(f"  If you don't have the model yet: ollama pull {model}")
        return {"OPENAI_BASE_URL": DEFAULT_BASE_URL, "OPENAI_API_KEY": "ollama", "OPENAI_MODEL": model}
    values = {"OPENAI_BASE_URL": OPENAI_BASE_URL if choice == "2" else _ask_url()}
    if choice == "3":
        # Never empty: an OPENAI_API_KEY in the environment, meant for OpenAI, would go to this provider.
        values["OPENAI_API_KEY"] = _ask_key("API Key (hidden, Enter for none)") or "not-needed"
    else:
        existing = os.environ.get("OPENAI_API_KEY")
        if existing:
            print(f"OPENAI_API_KEY is already set in your environment variables (ends in {existing[-4:]}).")
            print("  Press Enter to use it, or enter another key for Demo Bank.")
        values["OPENAI_API_KEY"] = _ask_key("API Key (hidden)")
        if not values["OPENAI_API_KEY"] and not existing:
            print("  No key: the assistant can't answer until you set OPENAI_API_KEY in .env.")
    values["OPENAI_MODEL"] = _ask_model(OPENAI_MODEL if choice == "2" else "")
    if choice == "2" and needs_reasoning_none(values["OPENAI_MODEL"]):
        values["LLM_REASONING_EFFORT"] = "none"
    return values


def fill(template: str, values: dict[str, str]) -> str:
    """``template`` with each ``NAME=`` line, active or commented out, set to its value; a name without
    such a line is appended."""
    for name, value in values.items():
        line = f"{name}={value}"
        template, found = re.subn(
            rf"^(?:# )?{name}=.*$", lambda _, line=line: line, template, count=1, flags=re.MULTILINE
        )
        if not found:
            template += f"{line}\n"
    return template


def write_private(path: Path, text: str) -> None:
    """Create ``path``, readable by its owner only (on Windows, the folder's permissions apply). Never
    overwrites a file."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def run_setup() -> None:
    """Ask for the LLM settings and write ``.env``. Cancelling (Ctrl+C) writes nothing."""
    path = ENV_FILE.resolve()
    print(f"\nDemo Bank Setup\n\nThere is no {path} yet.")
    try:
        values = ask_settings()
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nSetup cancelled, nothing was saved.")
    try:
        template = TEMPLATE.read_text(encoding="utf-8") if TEMPLATE.is_file() else ""
        write_private(path, fill(template, values))
    except OSError as e:
        sys.exit(f"Cannot write {path}: {e.strerror or e}. Start with --no-setup to use the defaults.")
    print(f"\nSaved {path}. It also holds the guards and limits; edit it to change them, then restart.")
    for name, value in values.items():
        if name != "OPENAI_API_KEY" and value and os.environ.get(name, value) != value:
            print(f"WARNING: {name} is also set in the environment, which wins over .env.")
    print()
