"""The first-run setup: the settings each choice writes, and when `serve` asks."""

from __future__ import annotations

from pathlib import Path

import pytest
from dotenv import dotenv_values

from demobank import cli, first_run
from demobank.config import load_env, load_settings
from demobank.providers import VARIABLES

EXAMPLE = Path(__file__).resolve().parents[1] / ".env.example"
LLM = ("OPENAI_BASE_URL", "OPENAI_MODEL", "LLM_REASONING_EFFORT", *VARIABLES)
OPENAI, ANTHROPIC = "https://api.openai.com/v1", "https://api.anthropic.com/v1"
GEMINI = "https://generativelanguage.googleapis.com/v1beta/openai"


@pytest.fixture
def answers(monkeypatch, tmp_path):
    """Answer the questions, hidden ones included, in order; an exhausted list is an end of input."""
    monkeypatch.chdir(tmp_path)
    Path(".env.example").write_bytes(EXAMPLE.read_bytes())
    monkeypatch.setattr(first_run, "interactive", lambda: True)
    for name in LLM:
        # setenv first, so that what load_settings puts there is undone after the test
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)

    def give(*values: str) -> None:
        queue = list(values)

        def answer(prompt: str = "") -> str:
            if not queue:
                raise EOFError
            return queue.pop(0)

        monkeypatch.setattr("builtins.input", answer)
        monkeypatch.setattr(first_run.getpass, "getpass", answer)

    return give


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        (["", ""], ["http://127.0.0.1:11434/v1", "qwen2.5:7b-instruct", None, {}]),
        (["2", "sk-#1", ""], [OPENAI, "gpt-6-luna", "none", {"OPENAI_API_KEY": "sk-#1"}]),
        (["2", "sk-1", "gpt-4o"], [OPENAI, "gpt-4o", None, {"OPENAI_API_KEY": "sk-1"}]),
        (["3", "sk-ant", ""], [ANTHROPIC, "claude-opus-5-6", None, {"ANTHROPIC_API_KEY": "sk-ant"}]),
        (["4", "g-1", "", "gemini-x"], [GEMINI, "gemini-x", None, {"GEMINI_API_KEY": "g-1"}]),
        (
            ["9", "5", "nope", "http://localhost:1234/v1/", "", "", "a #b", '"Qwen3.8 27B KI:Inferenz.nrw"'],
            [
                "http://localhost:1234/v1",
                "Qwen3.8 27B KI:Inferenz.nrw",
                None,
                {"OPENAI_API_KEY": "not-needed"},
            ],
        ),
    ],
)
def test_choices(answers, given, expected):
    answers(*given)
    cli.main(["setup"])
    written = dotenv_values(".env")
    assert [written.get(name) for name in LLM[:3]] == expected[:3]
    assert {k: v for k, v in written.items() if k in VARIABLES} == expected[3]
    # Everything else is as in the example.
    example = dotenv_values(EXAMPLE)
    assert {k: v for k, v in written.items() if k not in LLM} == {
        k: v for k, v in example.items() if k not in LLM
    }


def test_an_existing_file_is_kept(answers, capsys):
    Path(".env").write_text("OPENAI_MODEL=mine\n")
    answers()
    cli.main(["setup"])
    assert "exists: edit it" in capsys.readouterr().out
    assert Path(".env").read_text() == "OPENAI_MODEL=mine\n"


def test_canceling_writes_nothing(answers):
    answers("2")
    with pytest.raises(SystemExit, match="nothing was saved"):
        cli.main(["serve"])
    assert not Path(".env").exists()


@pytest.mark.parametrize(
    ("given", "used"),
    [
        (["2", "", ""], "from-shell"),
        (["2", "sk-mine", ""], "sk-mine"),
        # Another provider never gets the key meant for OpenAI.
        (["3", "sk-ant", ""], "sk-ant"),
        (["5", "https://api.example.com/v1", "sk-other", "m"], "sk-other"),
        (["5", "https://api.example.com/v1", "", "m"], "not-needed"),
    ],
)
def test_which_key_is_used_when_the_environment_has_one(answers, monkeypatch, given, used):
    monkeypatch.setenv("OPENAI_API_KEY", "from-shell")
    answers(*given)
    cli.main(["setup"])
    lines = [f"{k}={v}" for k, v in dotenv_values(".env").items() if k in LLM]
    Path("llm.env").write_text("\n".join(lines))
    assert load_settings("llm.env").api_key == used


@pytest.mark.parametrize(("args", "tty"), [(["--no-setup"], True), ([], False)])
def test_no_questions_without_a_terminal_or_with_no_setup(answers, monkeypatch, tmp_path, args, tty):
    import uvicorn

    monkeypatch.setattr(first_run, "interactive", lambda: tty)
    monkeypatch.setattr(first_run, "run_setup", lambda: pytest.fail("asked"))
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: None)
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    cli.main(["serve", *args])
    assert not Path(".env").exists()


def test_an_env_file_in_utf_16_gives_a_message_instead_of_a_traceback(tmp_path):
    path = tmp_path / ".env"
    path.write_text("OPENAI_MODEL=x\n", encoding="utf-16")
    with pytest.raises(SystemExit, match="not UTF-8 text"):
        load_env(path)
