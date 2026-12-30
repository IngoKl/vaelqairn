"""The CLI starts the server both as `vaelqairn` and `vaelqairn serve`, and `beacon-server` prints a
fetchable URL (uvicorn is stubbed)."""

from __future__ import annotations

import asyncio
import os
import shutil
import sqlite3
import subprocess
import tomllib
from pathlib import Path

import pytest
from typer.testing import CliRunner

from vaelqairn import __version__, cli
from vaelqairn.db import Database


@pytest.mark.parametrize("args", [[], ["serve", "--no-browser"]])
def test_cli_starts_server_with_real_defaults(monkeypatch, tmp_path, args):
    calls: list[dict] = []
    monkeypatch.setattr(cli.uvicorn, "run", lambda *a, **kw: calls.append(kw))
    monkeypatch.setattr(cli.webbrowser, "open", lambda url: None)
    monkeypatch.chdir(tmp_path)
    # serve() writes these to os.environ. setenv first so monkeypatch restores them: delenv of an
    # unset variable records nothing, and VAELQAIRN_PORT would make later tests refuse port 8321.
    for name in ("VAELQAIRN_DATA_DIR", "VAELQAIRN_PLUGINS_DIR", "VAELQAIRN_PORT", "VAELQAIRN_BIND_HOST"):
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)
    result = CliRunner().invoke(cli.app, args)
    assert result.exit_code == 0, result.output
    assert calls and calls[0]["host"] == "127.0.0.1" and calls[0]["port"] == 8321
    assert "Vaelqairn -> http://127.0.0.1:8321" in result.output
    assert str(Path(tmp_path, "data").resolve()) in result.output


def test_beacon_server_prints_a_fetchable_url(monkeypatch, tmp_path):
    from typer.testing import CliRunner

    from vaelqairn import cli

    monkeypatch.setattr(cli.uvicorn, "run", lambda *a, **k: None)
    out = (
        CliRunner()
        .invoke(
            cli.app, ["beacon-server", "--host", "0.0.0.0", "--port", "8799", "--data-dir", str(tmp_path)]
        )
        .output
    )
    assert "http://127.0.0.1:8799/b/<token>" in out and "http://0.0.0.0" not in out


def test_mock_server_passes_its_options_and_prints_loopback_urls(monkeypatch):
    calls: list[tuple] = []
    monkeypatch.setattr(cli.uvicorn, "run", lambda app, **kw: calls.append((app, kw)))
    args = ["mock-server", "--host", "0.0.0.0", "--port", "8592", "--latency-ms", "0", "--no-support-serial"]
    result = CliRunner().invoke(cli.app, args)
    assert result.exit_code == 0, result.output
    app, kw = calls[0]
    assert kw["host"] == "0.0.0.0" and kw["port"] == 8592
    cfg = app.state.mock_config
    assert cfg.latency_ms == 0 and cfg.support_serial is False
    assert (
        "http://127.0.0.1:8592/judge/v1" in result.output and "ws://127.0.0.1:8592/ws/chat" in result.output
    )


@pytest.mark.parametrize("command", ["serve", "mock-server", "beacon-server"])
def test_a_port_out_of_range_is_a_usage_error(monkeypatch, command):
    monkeypatch.setattr(cli.uvicorn, "run", lambda *a, **k: pytest.fail("started"))
    result = CliRunner().invoke(cli.app, [command, "--port", "99999"])
    assert result.exit_code == 2, result.output


@pytest.mark.parametrize("command", ["serve", "beacon-server"])
def test_a_data_directory_that_is_a_file_is_named_not_traced(monkeypatch, tmp_path, command):
    monkeypatch.setattr(cli.uvicorn, "run", lambda *a, **k: pytest.fail("started"))
    for name in ("VAELQAIRN_PORT", "VAELQAIRN_BIND_HOST"):
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)
    (tmp_path / "taken").write_text("x")
    result = CliRunner().invoke(cli.app, [command, "--data-dir", str(tmp_path / "taken")])
    assert result.exit_code == 1 and "as the data directory" in result.output, result.output


def test_run_that_breaks_does_not_exit_like_a_finding(tmp_path):
    (tmp_path / "vaelqairn.db").write_bytes(b"not a database " * 300)
    args = [
        "run",
        "batch",
        "--target",
        "x",
        "--data-dir",
        str(tmp_path),
        "--plugins-dir",
        str(tmp_path / "p"),
    ]
    result = CliRunner().invoke(cli.app, args)
    assert result.exit_code == 2 and "file is not a database" in result.output, result.output


def test_a_failed_backup_leaves_no_partial_file(tmp_path):
    (tmp_path / "vaelqairn.db").write_bytes(b"not a database " * 300)
    target = tmp_path / "copy.db"
    result = CliRunner().invoke(cli.app, ["backup", str(target), "--data-dir", str(tmp_path)])
    assert result.exit_code == 1 and not list(tmp_path.glob("copy.db*")), result.output


@pytest.mark.skipif(os.name == "nt", reason="Windows uses the folder's permissions")
def test_the_database_and_its_backup_are_readable_by_the_owner_only(tmp_path):
    db = Database(tmp_path / "vaelqairn.db")

    async def fill() -> set[int]:
        await db.init()
        modes = {p.stat().st_mode & 0o777 for p in tmp_path.glob("vaelqairn.db*")}
        await db.dispose()
        return modes

    assert asyncio.run(fill()) == {0o600}
    target = tmp_path / "copy.db"
    result = CliRunner().invoke(cli.app, ["backup", str(target), "--data-dir", str(tmp_path)])
    assert result.exit_code == 0 and target.stat().st_mode & 0o777 == 0o600, result.output


def test_the_version_is_the_one_in_pyproject():
    """Runs record `__version__` to tell old scores from new: raising only one of the two would hide that."""
    text = (Path(__file__).parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    assert tomllib.loads(text)["project"]["version"] == __version__


def test_git_ignores_a_backup_in_the_project_folder(tmp_path, monkeypatch):
    """The default file lands in the current folder and holds every API key: no commit may pick it up."""
    git = shutil.which("git")

    def ignored(name: str) -> bool:
        command = [str(git), "check-ignore", "-q", name]
        return subprocess.run(command, check=False, cwd=Path(__file__).parents[1]).returncode == 0  # noqa: S603  fixed command

    if not git or not ignored("data/x"):
        pytest.skip("not a git checkout")
    sqlite3.connect(tmp_path / "vaelqairn.db").close()
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(cli.app, ["backup", "--data-dir", str(tmp_path)])
    assert result.exit_code == 0, result.output
    name = next(tmp_path.glob("vaelqairn-backup-*")).name
    assert ignored(name) and ignored(f"{name}.part")
