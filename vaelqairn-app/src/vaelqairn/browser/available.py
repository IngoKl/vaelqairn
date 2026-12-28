"""Whether a browser can be opened here: Playwright (an optional extra) and an installed Chrome, Edge or
Chromium."""

from __future__ import annotations

import importlib.metadata
import importlib.util
import os
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

#: A browser of your choice: the path of any Chromium-based one.
BROWSER_ENV = "VAELQAIRN_BROWSER"
INSTALL_PLAYWRIGHT = (
    "Install it with `uv sync --extra browser` in the vaelqairn-app folder, then restart Vaelqairn."
)

_WINDOWS = (
    ("Google Chrome", r"Google\Chrome\Application\chrome.exe"),
    ("Microsoft Edge", r"Microsoft\Edge\Application\msedge.exe"),
)
_MAC = (
    ("Google Chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
    ("Microsoft Edge", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
    ("Chromium", "/Applications/Chromium.app/Contents/MacOS/Chromium"),
)
_LINUX = (
    ("Google Chrome", "google-chrome"),
    ("Google Chrome", "google-chrome-stable"),
    ("Microsoft Edge", "microsoft-edge"),
    ("Chromium", "chromium"),
    ("Chromium", "chromium-browser"),
)


@dataclass(frozen=True)
class Availability:
    #: Why no browser can be opened, with what to do about it; empty: one can.
    problem: str
    browser: str = ""
    path: str = ""
    playwright: str = ""

    @property
    def ok(self) -> bool:
        return not self.problem


def _is_file(path: Path) -> bool:
    """Whether ``path`` is a file. A path that cannot be looked at (a network drive that refuses the
    login, say) is no browser either: ``Path.is_file`` raises for it."""
    try:
        return path.is_file()
    except OSError:
        return False


def find_browser() -> tuple[str, str] | None:
    """``(name, path)`` of the browser to use."""
    if chosen := os.environ.get(BROWSER_ENV):
        return (Path(chosen).stem, chosen) if _is_file(Path(chosen)) else None
    if sys.platform == "win32":
        roots = [os.environ.get(v) for v in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA")]
        found = [(name, Path(root) / rest) for name, rest in _WINDOWS for root in roots if root]
    elif sys.platform == "darwin":
        found = [(name, Path(path)) for name, path in _MAC]
    else:
        found = [(name, Path(path)) for name, command in _LINUX if (path := shutil.which(command))]
    return next(((name, str(path)) for name, path in found if _is_file(path)), None)


def availability() -> Availability:
    if importlib.util.find_spec("playwright") is None:
        return Availability(f"Playwright, which drives the browser, is not installed. {INSTALL_PLAYWRIGHT}")
    version = importlib.metadata.version("playwright")
    if (found := find_browser()) is None:
        chosen = os.environ.get(BROWSER_ENV)
        problem = (
            f"There is no browser at {chosen} (from {BROWSER_ENV})."
            if chosen
            else "No Chrome, Edge or Chromium was found. Install one, or name its path in the environment "
            f"variable {BROWSER_ENV}."
        )
        return Availability(problem, playwright=version)
    return Availability("", *found, playwright=version)
