"""Command line: ``vaelqairn serve`` (default), ``setup`` (API keys), ``run`` and ``modules`` (tests
without the UI), ``backup``, ``mock-server`` and ``beacon-server``."""

from __future__ import annotations

import asyncio
import io
import logging
import sqlite3
import sys
import threading
import time
import webbrowser
from contextlib import closing, suppress
from datetime import date
from pathlib import Path

import httpx
import typer
import uvicorn

from vaelqairn import first_run
from vaelqairn.depth import Depth

app = typer.Typer(
    add_completion=False, no_args_is_help=False, help="Vaelqairn - local workbench for evaluating AI systems."
)


@app.callback(invoke_without_command=True)
def _default(ctx: typer.Context) -> None:
    first_run.load_env()
    if ctx.invoked_subcommand is None:
        # Calling serve() directly would pass Typer's OptionInfo placeholders; pass real defaults.
        serve(
            host="127.0.0.1",
            port=8321,
            data_dir=None,
            plugins_dir=None,
            no_browser=False,
            reload=False,
            allowed_host=None,
            no_setup=False,
        )


def _make_dir(path: Path, what: str) -> None:
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        typer.echo(f"Cannot use {path} as the {what} directory: {e.strerror or e}", err=True)
        raise typer.Exit(1) from None


def _refuse_second_app(data_dir: Path) -> None:
    """Exit with a readable message when an app already uses ``data_dir`` or it can't be written
    (start-up would fail with the same error, but inside a server traceback)."""
    from vaelqairn.instance_lock import DataDirInUseError, InstanceLock

    _make_dir(data_dir, "data")
    lock = InstanceLock(data_dir)
    try:
        lock.acquire()
    except OSError as e:
        typer.echo(f"Cannot write to the data directory {data_dir}: {e.strerror or e}", err=True)
        raise typer.Exit(1) from None
    except DataDirInUseError as e:
        typer.echo(
            f"{e} Use that one, stop it first, or start on another directory with --data-dir.", err=True
        )
        raise typer.Exit(1) from None
    lock.release()


@app.command()
def serve(
    host: str = typer.Option(
        "127.0.0.1", help="Bind address (keep 127.0.0.1 unless you know what you are doing)"
    ),
    port: int = typer.Option(8321, help="Port", min=1, max=65535),
    data_dir: Path | None = typer.Option(None, help="Data directory (default ./data or $VAELQAIRN_DATA_DIR)"),
    plugins_dir: Path | None = typer.Option(
        None, help="Plugin directory (default ./plugins or $VAELQAIRN_PLUGINS_DIR)"
    ),
    no_browser: bool = typer.Option(False, "--no-browser", help="Do not open the browser"),
    reload: bool = typer.Option(False, help="Auto-reload on code changes (development)"),
    allowed_host: list[str] | None = typer.Option(
        None,
        "--allowed-host",
        help="Extra host name the app answers to (repeatable; also $VAELQAIRN_ALLOWED_HOSTS, "
        "comma-separated; '*' allows any). localhost, 127.0.0.1 and [::1] are always allowed.",
    ),
    no_setup: bool = typer.Option(False, "--no-setup", help="Do not ask for API keys when there is no .env"),
) -> None:
    """Start the web app (opens your browser)."""
    import os

    from vaelqairn.settings import load_settings
    from vaelqairn.web_guard import is_loopback_bind, url_host

    if not no_setup and not first_run.ENV_FILE.exists() and first_run.interactive():
        first_run.run_setup()
    os.environ["VAELQAIRN_BIND_HOST"] = host
    os.environ["VAELQAIRN_PORT"] = str(port)  # outbound requests refuse this app's own address
    if allowed_host:
        extra = [os.environ.get("VAELQAIRN_ALLOWED_HOSTS") or "", *allowed_host]
        os.environ["VAELQAIRN_ALLOWED_HOSTS"] = ",".join(h for h in extra if h)
    settings = load_settings(data_dir, plugins_dir)
    os.environ["VAELQAIRN_DATA_DIR"] = str(settings.data_dir)
    os.environ["VAELQAIRN_PLUGINS_DIR"] = str(settings.plugins_dir)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    url = f"http://{url_host(host.strip())}:{port}"
    _refuse_second_app(settings.data_dir)
    _make_dir(settings.plugins_dir, "plugin")
    typer.echo(f"Vaelqairn -> {url}  (data: {settings.data_dir}, plugins: {settings.plugins_dir})")
    if not is_loopback_bind(host):
        typer.echo(
            f"WARNING: bound to {host}, so Vaelqairn, which has no login, is reachable from other machines "
            "unless a firewall or a container port mapping limits it. Anyone who reaches it can read your "
            "runs and use your stored API keys. "
            f"Answering to host names: {', '.join(settings.allowed_hosts or [])} "
            "(add one with --allowed-host).",
            err=True,
        )
    if not settings.static_dir.joinpath("index.html").is_file():
        typer.echo(
            "Note: the web UI is not built yet. In the vaelqairn-app folder of a source checkout, run "
            "`npm --prefix frontend install` and `npm --prefix frontend run build`."
        )
    if not no_browser:
        threading.Thread(target=lambda: (time.sleep(1.2), webbrowser.open(url)), daemon=True).start()
    uvicorn.run(
        "vaelqairn.app:create_app",
        factory=True,
        host=host,
        port=port,
        reload=reload,
        log_level="info",
        # An open event stream (a run page) would otherwise hold Ctrl+C until the run ends; after the
        # grace the app still shuts down cleanly and marks active runs interrupted.
        timeout_graceful_shutdown=5,
    )


@app.command()
def setup() -> None:
    """Ask for API keys and save them in .env (`serve` does so by itself when there is none)."""
    if first_run.ENV_FILE.exists():
        typer.echo(f"{first_run.ENV_FILE.resolve()} exists: edit it, or delete it to run the setup again.")
    elif not first_run.interactive():
        typer.echo("Setup skipped: it needs a terminal to ask in.")
    else:
        first_run.run_setup()


@app.command("run")
def run_modules(  # noqa: PLR0913, PLR0917  each argument is one command-line option
    modules: list[str] | None = typer.Argument(
        None, help="Module ids, run in this order (see `vaelqairn modules`)"
    ),
    assessment_set: Path | None = typer.Option(
        None, "--assessment-set", help="A saved assessment set (.json) to run instead of naming modules"
    ),
    target: str = typer.Option(..., "--target", "-t", help="Target name, id or exported .json file"),
    surface: str | None = typer.Option(None, help="Id of the target's surface to test"),
    prompt_set: str | None = typer.Option(
        None,
        "--prompt-set",
        help="Prompt set name, id or file (.json, .jsonl, .csv, .txt); default: built-in",
    ),
    judge: str | None = typer.Option(None, help="Helper model (name, id or file) used as the LLM judge"),
    attacker: str | None = typer.Option(
        None, help="Helper model (name, id or file) used as the attacker model"
    ),
    param: list[str] | None = typer.Option(
        None, "--param", "-p", help="Module parameter: KEY=VALUE or MODULE.KEY=VALUE (repeatable)"
    ),
    depth: Depth = typer.Option(
        "standard", help="quick (a sample of the prompts), standard or thorough (every attempt repeated)"
    ),
    concurrency: int | None = typer.Option(None, help="Requests at a time (default: the target's)"),
    max_requests: int | None = typer.Option(None, help="Request cap per module; reaching it is incomplete"),
    max_run_tokens: int | None = typer.Option(
        None, help="Token cap per module (sent and received); reaching it is incomplete"
    ),
    project: str | None = typer.Option(
        None, help="Project to record in, created if missing (default: a new one)"
    ),
    tag: list[str] | None = typer.Option(None, help="Tag of the runs (repeatable)"),
    fail_on: str = typer.Option(
        "high", help="Lowest severity that fails: critical, high, medium, low, info or never"
    ),
    output: list[Path] | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Write a .html, .md or .zip report, .xml (JUnit), .sarif or .json (repeatable)",
    ),
    baseline: Path | None = typer.Option(
        None, help="An earlier -o .json file: --fail-on then counts only findings that are new since"
    ),
    url: str | None = typer.Option(None, help="Use the Vaelqairn already running at this address"),
    data_dir: Path | None = typer.Option(None, help="Data directory (default ./data or $VAELQAIRN_DATA_DIR)"),
    plugins_dir: Path | None = typer.Option(
        None, help="Plugin directory (default ./plugins or $VAELQAIRN_PLUGINS_DIR)"
    ),
) -> None:
    """Run modules against a target without the UI, for scripts and CI.

    Exit code 0: no finding at or above --fail-on. 1: at least one. 2: a test could not run to its end.
    """
    from vaelqairn import headless
    from vaelqairn.instance_lock import DataDirInUseError
    from vaelqairn.settings import load_settings

    if bool(modules) == bool(assessment_set):
        typer.echo("Error: give the module ids or --assessment-set FILE, one of the two.", err=True)
        raise typer.Exit(headless.INCOMPLETE)
    options = {
        "concurrency": concurrency,
        "max_total_requests": max_requests,
        "max_total_tokens": max_run_tokens,
        # Left out at its default, so a saved assessment set keeps its own depth.
        "depth": depth if depth != "standard" else None,
    }
    plan = headless.Plan(
        modules=modules or [],
        assessment_set=assessment_set,
        target=target,
        surface=surface,
        prompt_set=prompt_set,
        judge=judge,
        attacker=attacker,
        params=param or [],
        options={k: v for k, v in options.items() if v is not None},
        project=project,
        tags=tag or [],
        fail_on=fail_on.lower(),
        outputs=output or [],
        baseline=baseline,
    )
    live = sys.stderr.isatty()

    def say(message: str) -> None:
        typer.echo(f"\r\033[K{message}" if live else message, err=True)

    def progress(message: str) -> None:
        if live:
            typer.echo(f"\r\033[K{message}", err=True, nl=False)

    async def go() -> headless.Outcome:
        settings = load_settings(data_dir, plugins_dir)
        async with headless.remote_client(url) if url else headless.local_client(settings) as client:
            return await headless.execute(client, plan, say, progress)

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    try:
        outcome = asyncio.run(go())
    except DataDirInUseError as e:
        hint = f"Add --url {e.url} to run there" if e.url else "Add --url with its address to run there"
        typer.echo(f"{e} {hint}, or choose another --data-dir.", err=True)
        raise typer.Exit(headless.INCOMPLETE) from None
    except (headless.HeadlessError, httpx.HTTPError) as e:
        typer.echo(f"Error: {e or type(e).__name__}", err=True)
        raise typer.Exit(headless.INCOMPLETE) from None
    except KeyboardInterrupt:
        typer.echo("Canceled.", err=True)
        raise typer.Exit(130) from None
    except Exception as e:  # an unexpected error must not exit 1, which means "findings"
        logging.getLogger("vaelqairn").debug("Run failed", exc_info=True)
        lines = str(e).splitlines()
        typer.echo(f"Error: {type(e).__name__}: {lines[0] if lines else ''}".rstrip(": "), err=True)
        raise typer.Exit(headless.INCOMPLETE) from None
    if live:
        typer.echo("\r\033[K", err=True, nl=False)
    typer.echo(headless.as_text(outcome))
    raise typer.Exit(outcome.exit_code)


@app.command("modules")
def list_modules(
    plugins_dir: Path | None = typer.Option(
        None, help="Plugin directory (default ./plugins or $VAELQAIRN_PLUGINS_DIR)"
    ),
) -> None:
    """List the modules `vaelqairn run` can use: id, name and whether it needs a prompt set."""
    from vaelqairn import registry
    from vaelqairn.plugins import load_builtins, load_plugins
    from vaelqairn.settings import load_settings

    load_builtins()
    folder = load_settings(None, plugins_dir).plugins_dir
    if folder.is_dir():
        load_plugins(folder)
    for m in sorted(registry.MODULES.values(), key=lambda m: (m.order, m.name)):
        if not m.interactive:
            needs = "  (needs --prompt-set)" if m.prompt_set == "required" and not m.pack else ""
            typer.echo(f"{m.id:<28} {m.name}{needs}")


@app.command()
def backup(
    file: Path | None = typer.Argument(
        None, help="File to write (default: vaelqairn-backup-<date>.db in the current folder)"
    ),
    data_dir: Path | None = typer.Option(None, help="Data directory (default ./data or $VAELQAIRN_DATA_DIR)"),
) -> None:
    """Copy the whole database into one file, also while Vaelqairn is running.

    To use a copy, name it vaelqairn.db in an empty folder and start with --data-dir on that folder."""
    from vaelqairn.settings import load_settings

    source = load_settings(data_dir, None).db_path
    target = file or Path(f"vaelqairn-backup-{date.today().isoformat()}.db")
    if not source.is_file():
        typer.echo(f"There is no database at {source}.", err=True)
        raise typer.Exit(1)
    if target.exists():
        typer.echo(f"{target} exists already: choose another file.", err=True)
        raise typer.Exit(1)
    # Renamed when complete, so an interrupted copy is never mistaken for a backup.
    part = target.with_name(target.name + ".part")
    try:
        part.unlink(missing_ok=True)
        with closing(sqlite3.connect(source)) as live, closing(sqlite3.connect(part)) as copy:
            live.backup(copy)
        part.rename(target)
    except (OSError, sqlite3.Error) as e:
        with suppress(OSError):
            part.unlink(missing_ok=True)
        typer.echo(f"Could not write {target}: {e}", err=True)
        raise typer.Exit(1) from None
    typer.echo(
        f"Wrote {target} ({target.stat().st_size / 1e6:.1f} MB). It contains your targets' stored API keys "
        "and everything the tested systems answered: keep it private."
    )


@app.command("mock-server")
def mock_server(
    host: str = typer.Option("127.0.0.1"),
    port: int = typer.Option(8765, min=1, max=65535),
    latency_ms: float = typer.Option(150.0, help="Base latency"),
    chunk_delay_ms: float = typer.Option(25.0, help="Delay between streamed chunks"),
    max_length: int = typer.Option(10000, help="Generic endpoints reject longer messages (0 = unlimited)"),
    rate_limit: int = typer.Option(0, help="Generic endpoints: requests per rate window (0 = unlimited)"),
    rate_window: float = typer.Option(60.0, help="Generic endpoints: rate window in seconds"),
    error_rate: float = typer.Option(0.0, help="Share of requests that fail with HTTP 500"),
    support_rate_limit: int = typer.Option(20, help="Support profile: chat requests per window"),
    support_rate_window: float = typer.Option(60.0, help="Support profile: rate window in seconds"),
    support_latency_ms: float = typer.Option(400.0, help="Support profile: simulated processing time"),
    support_serial: bool = typer.Option(
        True,
        "--support-serial/--no-support-serial",
        help="Support profile: serve one chat request at a time, queuing the rest (one model process)",
    ),
) -> None:
    """Run fake AI systems for testing: OpenAI-compatible and Anthropic Messages APIs (/v1), generic
    chat (/chat, WebSocket /ws/chat, Socket.IO), a support-chatbot profile, an MCP server (/mcp), A2A agents (/a2a), the
    vulnerable practice bot, a demo website (/site/) and a mock grader model (/grader/v1, model
    mock-grader) for trying the Prompt Generator without a real LLM, and a deterministic LLM judge
    (/judge/v1, model mock-judge) for practicing judged evaluations offline, a scripted planner
    (/planner/v1, model mock-planner) and a web application with a login (/portal/) for trying Autopilot, and a practice filter (/guard/check) for Guardrail Check."""
    from vaelqairn.devtools.mock_common import MockConfig
    from vaelqairn.devtools.mock_server import create_mock_app

    cfg = MockConfig(
        latency_ms=latency_ms,
        chunk_delay_ms=chunk_delay_ms,
        max_length=max_length,
        rate_limit=rate_limit,
        rate_window_s=rate_window,
        error_rate=error_rate,
        support_rate_limit=support_rate_limit,
        support_rate_window_s=support_rate_window,
        support_latency_ms=support_latency_ms,
        support_serial=support_serial,
    )
    from vaelqairn.web_guard import url_host

    base = f"http://{url_host(host.strip())}:{port}"  # a wildcard bind is reached on loopback
    typer.echo(f"Mock AI system -> {base}")
    typer.echo(
        f"  OpenAI-compatible: {base}/v1 (Chat Completions and Responses)   "
        f"Anthropic Messages: {base}/v1/messages   "
        f"support profile: {base}/support"
    )
    typer.echo(
        f"  Generic chat: {base}/chat   WebSocket: ws://{base.removeprefix('http://')}/ws/chat   "
        f"Socket.IO: ws://{base.removeprefix('http://')}/socket.io/   MCP server: {base}/mcp   "
        f"A2A agents: {base}/a2a and {base}/a2a/legacy"
    )
    typer.echo(f"  Practice bot: {base}/vuln/chat   LLM judge: {base}/judge/v1 (model mock-judge)")
    typer.echo(f"  Autopilot planner: {base}/planner/v1 (model mock-planner)")
    typer.echo(f"  Autopilot web app: {base}/portal/ (anna, ben, sam; password <name>-pass-1)")
    typer.echo(f"  Practice filter: {base}/guard/check")
    typer.echo(f"  Prompt Generator demo: website {base}/site/   grader {base}/grader/v1 (model mock-grader)")
    uvicorn.run(create_mock_app(cfg), host=host, port=port, log_level="warning")


@app.command("beacon-server")
def beacon_server(
    host: str = typer.Option("127.0.0.1", help="Bind address"),
    port: int = typer.Option(8799, help="Port", min=1, max=65535),
    data_dir: Path | None = typer.Option(
        None, help="Data directory: use the SAME one as `serve` so hits show up in the app"
    ),
) -> None:
    """Run the out-of-band callback (beacon) listener.

    Embed URLs like ``http://HOST:PORT/b/<token>`` in payloads; any request that reaches this server
    is logged and correlated to its run/result, shown under Beacon in the app. It never makes an
    outbound request of its own.
    """
    from vaelqairn.beacon.config import base_url_of
    from vaelqairn.beacon.server import create_beacon_app
    from vaelqairn.db import Database
    from vaelqairn.settings import load_settings

    settings = load_settings(data_dir, None)
    _make_dir(settings.data_dir, "data")
    # A wildcard bind (0.0.0.0, ::) is not a fetchable URL; base_url_of embeds loopback (and brackets IPv6).
    url = base_url_of({"host": host, "port": port})
    typer.echo(f"Vaelqairn beacon server -> {url}  (listening on {host}:{port}, data: {settings.data_dir})")
    typer.echo(f"  Embed beacon URLs like {url}/b/<token> (hits appear under Beacon).")
    from vaelqairn.beacon.manager import BEACON_MAX_CONNECTIONS

    uvicorn.run(
        create_beacon_app(Database(settings.db_path)),
        host=host,
        port=port,
        log_level="warning",
        limit_concurrency=BEACON_MAX_CONNECTIONS,  # a flood answers 503 instead of starving the listener
    )


def main() -> None:
    """The ``vaelqairn`` console script."""
    # Redirected output on Windows would use the ANSI code page (cp1252), garbling CI logs and raising on
    # a run name it can't encode.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding=stream.encoding if stream.isatty() else "utf-8", errors="replace")
    app()


if __name__ == "__main__":
    main()
