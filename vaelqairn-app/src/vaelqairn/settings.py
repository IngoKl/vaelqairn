"""Runtime settings: where data, plugins and the built frontend live, and which host names the app
answers to."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent


@dataclass
class Settings:
    data_dir: Path
    plugins_dir: Path
    static_dir: Path = field(default_factory=lambda: PACKAGE_DIR / "static")
    #: Host names the app answers to (``Host`` header; DNS-rebinding defence, see ``web_guard``).
    #: ``None`` skips the check (tests, embedding); :func:`load_settings`, which ``serve`` uses, always
    #: sets it: the loopback names plus ``$VAELQAIRN_ALLOWED_HOSTS`` and a specific bind address.
    allowed_hosts: list[str] | None = None

    @property
    def db_path(self) -> Path:
        return self.data_dir / "vaelqairn.db"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.plugins_dir.mkdir(parents=True, exist_ok=True)


def load_settings(data_dir: str | Path | None = None, plugins_dir: str | Path | None = None) -> Settings:
    """Resolve settings from explicit arguments, environment variables, then defaults.

    Defaults are relative to the current working directory: ``./data`` and ``./plugins``. Allowed
    hosts: the loopback names, ``$VAELQAIRN_ALLOWED_HOSTS`` (comma-separated; ``*`` allows any) and
    ``$VAELQAIRN_BIND_HOST`` (set by ``serve``) when it is a specific address.
    """
    from vaelqairn.web_guard import allowed_host_list

    data = Path(data_dir or os.environ.get("VAELQAIRN_DATA_DIR") or "data").resolve()
    plugins = Path(plugins_dir or os.environ.get("VAELQAIRN_PLUGINS_DIR") or "plugins").resolve()
    hosts = allowed_host_list(
        [os.environ.get("VAELQAIRN_ALLOWED_HOSTS") or ""], os.environ.get("VAELQAIRN_BIND_HOST")
    )
    return Settings(data_dir=data, plugins_dir=plugins, allowed_hosts=hosts)
