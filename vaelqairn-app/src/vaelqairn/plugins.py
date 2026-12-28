"""Loading built-ins and user plugins (``./plugins/*.py`` and the ``vaelqairn.plugins`` entry-point group)."""

from __future__ import annotations

import importlib.util
import logging
import sys
import traceback
from collections.abc import Callable
from importlib.metadata import entry_points
from pathlib import Path
from typing import Any, TypedDict

from vaelqairn import registry
from vaelqairn.packs import pack_errors

log = logging.getLogger("vaelqairn.plugins")

#: Lines of traceback kept in a failed plugin's status.
_TRACEBACK_LIMIT = 6


class PluginLoad(TypedDict):
    """The outcome of loading one plugin (``schemas.PluginStatus``); the Projects page lists failures."""

    path: str
    ok: bool
    error: str | None
    connectors: list[str]
    modules: list[str]
    importers: list[str]


def load_builtins() -> None:
    """Register the built-in connectors, import formats and modules."""
    from vaelqairn.connectors import load_builtin_connectors
    from vaelqairn.importers.formats import load_builtin_importers
    from vaelqairn.modules import load_builtin_modules

    with registry.registering_as(registry.BUILTIN):
        load_builtin_connectors()
        load_builtin_importers()
        load_builtin_modules()


def _registered_by(source: str, kind: str) -> list[str]:
    prefix = f"{kind}:"
    return [
        k.removeprefix(prefix) for k, v in registry.SOURCES.items() if v == source and k.startswith(prefix)
    ]


def _catalogues() -> list[dict[str, Any]]:
    """What a plugin registers outside ``registry``: bypasses, scorers, fingerprint families and signatures."""
    from vaelqairn.analysis.fingerprint.catalogue import FAMILIES, SIGNATURES
    from vaelqairn.analysis.scorers import SCORERS
    from vaelqairn.security.bypasses import BYPASSES

    return [BYPASSES, SCORERS, FAMILIES, SIGNATURES]


def _restore_catalogues(saved: list[dict[str, Any]]) -> None:
    from vaelqairn.analysis.fingerprint.catalogue import family_regexes

    for catalogue, before in zip(_catalogues(), saved, strict=True):
        catalogue.clear()
        catalogue.update(before)
    family_regexes.cache_clear()  # compiled from the families


def _load(source: str, load: Callable[[], object], cleanup: Callable[[], object] | None = None) -> PluginLoad:
    """Run ``load`` with registrations attributed to ``source``; a failure is reported, not raised.
    A plugin that fails part-way registers nothing: classes it defined before the error are removed
    again, and so are its bypasses, scorers and fingerprint entries (and a built-in it replaced comes
    back), so no half-loaded plugin can be used."""
    ok, error = True, None
    before, catalogues = registry.snapshot(), [dict(c) for c in _catalogues()]
    with registry.registering_as(source):
        try:
            load()
        except (Exception, SystemExit):  # noqa: BLE001  a broken plugin (even one calling sys.exit) must not stop the app
            registry.restore(before)
            _restore_catalogues(catalogues)
            if cleanup is not None:
                cleanup()
            ok, error = False, traceback.format_exc(limit=_TRACEBACK_LIMIT)
            log.warning("Plugin %s failed to load:\n%s", source, error)
    return {
        "path": source,
        "ok": ok,
        "error": error,
        "connectors": _registered_by(source, "connector"),
        "modules": _registered_by(source, "module"),
        "importers": _registered_by(source, "importer"),
    }


def load_plugin_file(path: Path) -> PluginLoad:
    """Import one plugin file as ``vaelqairn_plugins.<stem>``; its subclasses register themselves."""
    mod_name = f"vaelqairn_plugins.{path.stem}"

    def load() -> None:
        spec = importlib.util.spec_from_file_location(mod_name, path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Cannot load {path}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = module
        spec.loader.exec_module(module)

    return _load(str(path), load, cleanup=lambda: sys.modules.pop(mod_name, None))


def load_plugins(plugins_dir: Path | None) -> list[PluginLoad]:
    """Load every ``*.py`` in ``plugins_dir`` (except ``_``-prefixed files), then the entry points."""
    statuses: list[PluginLoad] = []
    if plugins_dir and plugins_dir.is_dir():
        statuses += [
            load_plugin_file(path)
            for path in sorted(plugins_dir.glob("*.py"))
            if not path.name.startswith("_")
        ]
    statuses += [_load(f"entry-point:{ep.name}", ep.load) for ep in entry_points(group="vaelqairn.plugins")]
    # Listed with the plugin errors: a pack file somebody edited into invalid JSON is left out.
    for path, reason in pack_errors():
        log.warning("Test data pack %s left out: %s", path, reason)
        error = f"Test data pack left out. {reason}"
        statuses.append(
            {"path": path, "ok": False, "error": error, "connectors": [], "modules": [], "importers": []}
        )
    return statuses
