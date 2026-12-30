"""The ``.env`` file and the first-run setup that writes it.

Every command reads ``.env`` in the current folder into the environment, where ``${ENV:NAME}`` in a target
finds it. A variable that is already set wins, except over an API key in the file: that one was entered for
Vaelqairn, while one in the environment may be there for other tools. ``serve`` asks for the keys once, while
there is no file. Demo Bank reads its ``.env`` by the same rules, with the same names for the keys.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

import typer
from dotenv import dotenv_values, load_dotenv

ENV_FILE = Path(".env")
#: What the setup fills in; an installed package has none, so :func:`render` can do without.
TEMPLATE = Path(".env.example")

#: What the setup asks for: variable and label. The names are those the example targets reference.
KEYS: dict[str, str] = {
    "OPENAI_API_KEY": "OpenAI API Key",
    "ANTHROPIC_API_KEY": "Anthropic API Key",
    "GEMINI_API_KEY": "Google Gemini API Key",
    "AZURE_OPENAI_API_KEY": "Azure OpenAI API Key",
}
#: Any other provider with an OpenAI-compatible API (examples/targets/openai_compatible.json).
BASE_URL = "OPENAI_COMPATIBLE_BASE_URL"
API_KEY = "OPENAI_COMPATIBLE_API_KEY"
MODEL = "OPENAI_COMPATIBLE_MODEL"

HEADER = """\
# Vaelqairn's environment, read at start (restart after a change). Variables set outside this file win,
# except over an API key (NAME_API_KEY) in it.
# Keep it private: it may hold API keys. Use a value in a target or helper model as ${ENV:NAME}, and add
# any further NAME=value your own targets need.
"""


def load_env() -> None:
    path = ENV_FILE.resolve()
    try:
        load_dotenv(path, override=False, encoding="utf-8-sig")
        for name, value in dotenv_values(path, encoding="utf-8-sig").items():
            if value and name.endswith("_API_KEY"):
                os.environ[name] = value
    except OSError as e:
        typer.echo(f"Cannot read {path}: {e.strerror or e}", err=True)
        raise typer.Exit(2) from None  # not 1, which `run` uses for findings
    except ValueError:  # not UTF-8, or with NUL characters: `>` in Windows PowerShell 5.1 writes UTF-16
        typer.echo(f"Cannot read {path}: it is not UTF-8 text. Save it with the encoding UTF-8.", err=True)
        raise typer.Exit(2) from None


def interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def problem_with(value: str) -> str | None:
    """Why ``value`` can't be stored unquoted in ``.env``, else None."""
    if not re.fullmatch(r"[!-~]+", value):
        # Ctrl+V in an older Windows console arrives as a control character instead of the clipboard.
        return "It contains spaces or control characters. To paste, try a right-click or Ctrl+Shift+V."
    if re.search(r"[\"'`]|\$\{", value):
        return "It contains a quote or ${, which this setup can't store. Leave it empty and edit .env."
    return None


def problem_with_model(name: str) -> str | None:
    """As :func:`problem_with`, for a model name, which may contain spaces and any letters."""
    if not name.isprintable():
        return "It contains control characters. To paste, try a right-click or Ctrl+Shift+V."
    if " #" in name:
        return "It contains ' #', which starts a comment in .env. Edit .env afterwards instead."
    return problem_with(re.sub(r"[^!-~]", "_", name))


def _ask_url() -> str:
    while True:
        value = typer.prompt(
            "Base URL, e.g. https://api.example.com/v1", default="", show_default=False
        ).strip()
        if not value:
            return ""
        problem = problem_with(value)
        if not problem and not re.match(r"https?://[^/]", value):
            problem = "It must start with http:// or https://."
        if not problem:
            return value.rstrip("/")
        typer.echo(f"  {problem}")


def _ask_model() -> str:
    while True:
        value = typer.prompt("Model", default="", show_default=False).strip().strip("\"'").strip()
        if not value or not (problem := problem_with_model(value)):
            return value
        typer.echo(f"  {problem}")


def _ask_key(label: str) -> str:
    while True:
        value = typer.prompt(label, default="", show_default=False, hide_input=True).strip()
        if not value:
            return ""
        if not (problem := problem_with(value)):
            typer.echo(f"  Read {len(value)} characters.")
            return value
        typer.echo(f"  {problem}")


def render(values: dict[str, str]) -> str:
    """The file's text: ``.env.example`` with the values filled in, a key without one left commented out."""
    if TEMPLATE.is_file():
        text = TEMPLATE.read_text(encoding="utf-8")
    else:
        text = HEADER + "\n" + "".join(f"# {name}=\n" for name in (*KEYS, BASE_URL, API_KEY, MODEL))
    for name, value in values.items():
        if not value:
            continue
        line = f"{name}={value}"
        text, found = re.subn(
            rf"^(?:# )?{name}=.*$", lambda _, line=line: line, text, count=1, flags=re.MULTILINE
        )
        if not found:
            text += f"{line}\n"
    return text


def write_private(path: Path, text: str) -> None:
    """Create ``path``, readable by its owner only (on Windows, the folder's permissions apply). Never
    overwrites a file."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def run_setup() -> None:
    """Ask for the API keys, write ``.env`` and load it. Canceling (Ctrl+C) writes nothing."""
    path = ENV_FILE.resolve()
    typer.echo("\nVaelqairn Setup\n")
    typer.echo(
        f"There is no {path} yet. Vaelqairn runs without any API key; add the ones of the model APIs you want\n"
        "to test, or to use as a judge, attacker or planner. What you type stays hidden.\n"
        "Press Enter to skip a key.\n"
    )
    values: dict[str, str] = {}
    for name, label in KEYS.items():
        if os.environ.get(name):
            typer.echo(
                f"{name} is already set in your environment variables (ends in {os.environ[name][-4:]}).\n"
                "  Press Enter to use it, or enter another key for Vaelqairn."
            )
        values[name] = _ask_key(label)
    typer.echo("\nAnother provider or server with an OpenAI-compatible API (Enter to skip):")
    if url := _ask_url():
        values[BASE_URL] = url
        # Not empty: a reference to an empty variable is reported as not set.
        values[API_KEY] = _ask_key("API Key (Enter for none)") or "not-needed"
        values[MODEL] = _ask_model()
    try:
        write_private(path, render(values))
    except OSError as e:
        typer.echo(
            f"Cannot write {path}: {e.strerror or e}. Start with --no-setup to go on without.", err=True
        )
        raise typer.Exit(1) from None
    load_env()
    typer.echo(f"\nSaved {path}. Edit it to change or add a key, then restart.")
    available = [name for name in KEYS if os.environ.get(name)]
    if available:
        typer.echo(
            f"In a target or helper model, enter ${{ENV:{available[0]}}} as the API key, or import a file from "
            "examples/targets."
        )
    if url:
        typer.echo("For the other provider, import examples/targets/openai_compatible.json.")
    typer.echo("")
