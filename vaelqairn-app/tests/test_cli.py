"""The CLI starts the server both as `vaelqairn` and `vaelqairn serve`, and `beacon-server` prints a
fetchable URL (uvicorn is stubbed)."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from vaelqairn import cli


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
