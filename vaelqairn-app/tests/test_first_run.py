"""The first-run setup: when `serve` asks, what it writes, and that every command reads .env."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from vaelqairn import cli, first_run
from vaelqairn.secrets import resolve_env

ROOT = Path(__file__).parents[1]
EXAMPLE = ROOT / "examples" / "targets" / "openai_compatible.json"
#: The settings that both apps' .env share.
PROVIDERS = (*first_run.KEYS, first_run.BASE_URL, first_run.API_KEY, first_run.MODEL)

runner = CliRunner()


@pytest.fixture(autouse=True)
def scratch(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(first_run, "ENV_FILE", tmp_path / ".env")
    monkeypatch.setattr(first_run, "interactive", lambda: True)
    monkeypatch.setattr(cli.uvicorn, "run", lambda *a, **kw: None)
    # setenv first, so monkeypatch removes what the command puts there.
    names = ("VAELQAIRN_DATA_DIR", "VAELQAIRN_PLUGINS_DIR", "VAELQAIRN_PORT", "VAELQAIRN_BIND_HOST")
    for name in (*PROVIDERS, *names):
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)
    return tmp_path


@pytest.mark.parametrize("template", [True, False])
def test_serve_asks_once_and_uses_the_keys(scratch, template):
    if template:  # an installed package has none
        (scratch / ".env.example").write_bytes((ROOT / ".env.example").read_bytes())
    result = runner.invoke(cli.app, ["serve", "--no-browser"], input="sk-test#1\n\n\n\n\n")
    assert result.exit_code == 0, result.output
    assert "sk-test#1" not in result.output and "${ENV:OPENAI_API_KEY}" in result.output
    text = (scratch / ".env").read_text(encoding="utf-8")
    assert "\nOPENAI_API_KEY=sk-test#1\n" in text and "\n# GEMINI_API_KEY=\n" in text
    assert ("VAELQAIRN_DATA_DIR" in text) is template
    assert os.environ["OPENAI_API_KEY"] == "sk-test#1"
    assert "Setup" not in runner.invoke(cli.app, ["serve", "--no-browser"]).output


def test_skipping_every_key_still_counts_as_set_up(scratch):
    assert runner.invoke(cli.app, ["setup"], input="\n\n\n\n\n").exit_code == 0
    assert (scratch / ".env").is_file()
    assert "exists: edit it" in runner.invoke(cli.app, ["setup"]).output


def test_a_key_that_cannot_be_stored_is_asked_again(scratch):
    result = runner.invoke(cli.app, ["setup"], input="a b\n'quoted'\ngood\n\n\n\n\n")
    assert "spaces or control characters" in result.output and "contains a quote" in result.output
    assert "OPENAI_API_KEY=good" in (scratch / ".env").read_text(encoding="utf-8")


def test_canceling_writes_nothing_and_does_not_start(monkeypatch, scratch):
    monkeypatch.setattr(cli.uvicorn, "run", lambda *a, **kw: pytest.fail("started"))
    assert runner.invoke(cli.app, ["serve", "--no-browser"], input="sk-1\n").exit_code == 1
    assert not (scratch / ".env").exists()


@pytest.mark.parametrize(("entered", "used"), [("", "secret-from-shell"), ("sk-mine", "sk-mine")])
def test_a_key_in_the_environment_can_be_used_or_replaced(monkeypatch, scratch, entered, used):
    monkeypatch.setenv("OPENAI_API_KEY", "secret-from-shell")
    output = runner.invoke(cli.app, ["setup"], input=f"{entered}\n\n\n\n\n").output
    assert "(ends in hell)" in output and "secret" not in output
    assert "from-shell" not in (scratch / ".env").read_text(encoding="utf-8")
    assert os.environ["OPENAI_API_KEY"] == used


@pytest.mark.parametrize(("key", "stored"), [("sk-other", "sk-other"), ("", "not-needed")])
def test_a_compatible_provider_fills_its_example_target(scratch, key, stored):
    answers = f'\n\n\n\nexample.com\nhttps://api.example.com/v1/\n{key}\nbad  #name\n"Qwen3.8 27B KI:Inferenz.nrw"\n'
    result = runner.invoke(cli.app, ["setup"], input=answers)
    assert result.exit_code == 0 and "must start with http" in result.output, result.output
    config = resolve_env(json.loads(EXAMPLE.read_text(encoding="utf-8"))["config"])
    assert (config["base_url"], config["api_key"], config["model"]) == (
        "https://api.example.com/v1",
        stored,
        "Qwen3.8 27B KI:Inferenz.nrw",
    )


@pytest.mark.parametrize(("args", "tty"), [(["--no-setup"], True), ([], False)])
def test_no_questions_without_a_terminal_or_with_no_setup(monkeypatch, scratch, args, tty):
    monkeypatch.setattr(first_run, "interactive", lambda: tty)
    result = runner.invoke(cli.app, ["serve", "--no-browser", *args])
    assert result.exit_code == 0 and "Setup" not in result.output
    assert not (scratch / ".env").exists()


def test_every_command_reads_env_and_only_its_api_keys_win(monkeypatch, scratch):
    (scratch / ".env").write_text("GEMINI_API_KEY=file\nOPENAI_COMPATIBLE_MODEL=file\n", encoding="utf-8-sig")
    monkeypatch.setenv("GEMINI_API_KEY", "shell")
    monkeypatch.setenv(first_run.MODEL, "shell")
    runner.invoke(cli.app, ["modules"])
    assert (os.environ["GEMINI_API_KEY"], os.environ[first_run.MODEL]) == ("file", "shell")


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le"])
def test_an_env_file_that_is_not_utf_8_is_named_not_traced(scratch, encoding):
    (scratch / ".env").write_text("OPENAI_API_KEY=sk-file\n", encoding=encoding)
    result = runner.invoke(cli.app, ["modules"])
    assert result.exit_code == 2 and "is not UTF-8 text" in result.output, result.output
    assert "sk-file" not in result.output


def test_both_apps_name_the_providers_alike():
    """The provider lines of one .env work in the other."""
    for folder in (ROOT, ROOT.parent / "vaelqairn-demo-target"):
        example = folder / ".env.example"
        if not example.is_file():
            pytest.skip("Demo Bank is not next to Vaelqairn")
        lines = example.read_text(encoding="utf-8").splitlines()
        assert [f"# {name}=" for name in PROVIDERS] == [n for n in lines if n[2:-1] in PROVIDERS], folder
