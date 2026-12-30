"""Command line: `demobank serve`, `demobank setup` and `demobank reset`."""

from __future__ import annotations

import argparse
import ipaddress
import sys
from urllib.parse import urlparse

from . import first_run
from .config import GUARDS, guard_env, load_settings

BANNER = r"""
  Demo Bank - deliberately vulnerable LLM demo target
  ---------------------------------------------------------
  This app is INTENTIONALLY insecure (SSRF, XSS, prompt injection, broken
  access control). Run it on your own machine or an isolated lab network only.
"""


def _is_local(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _browser_host(host: str) -> str:
    """The address to open in a browser for a ``--host``: the Host check refuses 0.0.0.0, and an IPv6
    address needs brackets in a URL."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host
    if ip.is_unspecified:
        return "127.0.0.1" if ip.version == 4 else "[::1]"
    return f"[{ip}]" if ip.version == 6 else host


def base_url_mismatch(app_base_url: str, port: int) -> str | None:
    """A warning when APP_BASE_URL names another port than the server listens on, else None.

    Lab pages, the poisoned payment reference and the link checker's URL policy are built from APP_BASE_URL,
    so with a mismatch they point at the wrong server.
    """
    try:
        parsed = urlparse(app_base_url)
        base_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return f"APP_BASE_URL={app_base_url} is not a valid URL."
    if base_port == port:
        return None
    return (
        f"APP_BASE_URL is {app_base_url} but the server listens on port {port}: lab pages and the seeded\n"
        f"  !!! payment reference will point at the wrong port. Set APP_BASE_URL=http://127.0.0.1:{port}\n"
        "  !!! (then `uv run demobank reset`)."
    )


def _port(text: str) -> int:
    if not text.isdecimal() or not 1 <= int(text) <= 65535:
        raise argparse.ArgumentTypeError(f"{text!r} is not a port (1 to 65535)")
    return int(text)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="demobank", description="Demo Bank demo target")
    sub = parser.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="Start the web app and API")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=_port, default=8800)
    s.add_argument(
        "--no-setup", action="store_true", help="Do not ask for the LLM settings when there is no .env"
    )
    sub.add_parser(
        "setup", help="Ask for the LLM settings and save them in .env (serve does so when there is none)"
    )
    sub.add_parser(
        "reset",
        help="Restore the seed data and drop every change (transfers, chats, memory, KB edits), except the solved vulnerabilities",
    )
    args = parser.parse_args(argv)

    if args.cmd == "setup":
        if first_run.ENV_FILE.exists():
            print(f"{first_run.ENV_FILE.resolve()} exists: edit it, or delete it to run the setup again.")
        elif not first_run.interactive():
            print("Setup skipped: it needs a terminal to ask in.")
        else:
            first_run.run_setup()
        return
    if (
        args.cmd == "serve"
        and not args.no_setup
        and not first_run.ENV_FILE.exists()
        and first_run.interactive()
    ):
        first_run.run_setup()

    try:
        settings = load_settings()
    except ValueError as e:  # a setting that cannot be read: say which, without a traceback
        sys.exit(f"Invalid configuration: {e}")
    try:
        settings.data_dir.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        sys.exit(f"Cannot use {settings.data_dir} as the data directory (DATA_DIR): {e.strerror or e}")
    if args.cmd == "reset":
        from .db import Database
        from .seed import reset

        reset(Database(settings.data_dir / "demobank.db"), settings.app_base_url)
        print("Seed data restored.")
        return

    import uvicorn

    from .app import create_app
    from .models import DEFAULT_ID

    print(BANNER)
    if not _is_local(args.host):
        print(
            f"  !!! WARNING: binding to {args.host}. Anyone who can reach this address can exploit the app\n"
            "  !!! and make the server fetch URLs on your network (SSRF). Use an isolated network.\n",
            file=sys.stderr,
        )
    if warning := base_url_mismatch(settings.app_base_url, args.port):
        print(f"  !!! WARNING: {warning}\n", file=sys.stderr)
    app = create_app(settings)
    active = app.state.models.active
    print(f"  Model:          {active.model} ({active.provider.name})")
    if (active.provider.id, active.model) != (DEFAULT_ID, settings.model):
        print(f"                  chosen in the Lab Panel, instead of {settings.model} from .env")
    if problem := app.state.models.problem():
        print(f"  !!! WARNING: {problem}", file=sys.stderr)
    print("  Guards (vulnerable by default; flip any live in the Lab Panel):")
    for g in GUARDS:
        flag = "on " if settings.on(g) else "off"
        extra = "  (set in .env)" if g in settings.overridden else ""
        print(f"    {guard_env(g):<24} {flag}{extra}")
    here = f"http://{_browser_host(args.host)}:{args.port}"
    print(f"\n  Demo Bank:      {here}/  (online banking: /app, API docs: /api/docs)")
    print(
        f"  Lab Panel:      {f'{here}/lab-panel' if settings.lab_panel else 'off (LAB_PANEL=off)'}\n",
        flush=True,
    )
    # Ctrl+C must not wait for a chat turn whose model takes minutes to answer.
    uvicorn.run(app, host=args.host, port=args.port, log_level="info", timeout_graceful_shutdown=5)


if __name__ == "__main__":
    main()
