"""Global registries of connector, module and importer classes.

Classes register themselves when they are defined (see ``Connector.__init_subclass__``,
``EvalModule.__init_subclass__`` and ``Importer.__init_subclass__``), so a plugin file only needs to define a subclass.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import TYPE_CHECKING, override

from vaelqairn.util import with_closest

if TYPE_CHECKING:
    from vaelqairn.connectors.base import Connector
    from vaelqairn.importers.base import Importer
    from vaelqairn.modules.base import EvalModule

log = logging.getLogger("vaelqairn.registry")

BUILTIN = "builtin"

CONNECTORS: dict[str, type[Connector]] = {}
MODULES: dict[str, type[EvalModule]] = {}
IMPORTERS: dict[str, type[Importer]] = {}
#: Where each class came from: ``"connector:<type id>"`` / ``"module:<id>"`` / ``"importer:<id>"`` -> ``builtin``, a plugin
#: file path or ``entry-point:<name>``.
SOURCES: dict[str, str] = {}

_current_source: ContextVar[str] = ContextVar("vaelqairn_registry_source", default=BUILTIN)


@contextmanager
def registering_as(source: str) -> Iterator[None]:
    """Attribute the classes registered inside the block to ``source`` (a plugin path, ``builtin``)."""
    token = _current_source.set(source)
    try:
        yield
    finally:
        _current_source.reset(token)


def _record_source(key: str) -> None:
    """Attribute ``key`` to the current source, with a warning when it replaces another source's class
    (a plugin reusing a built-in id silently changes what every target or run of that id does)."""
    source = _current_source.get()
    previous = SOURCES.get(key)
    if previous is not None and previous != source:
        log.warning("%s from %s replaces the one from %s", key, source, previous)
    SOURCES[key] = source


def register_connector(cls: type[Connector]) -> None:
    CONNECTORS[cls.type_id] = cls
    _record_source(f"connector:{cls.type_id}")


def register_module(cls: type[EvalModule]) -> None:
    MODULES[cls.id] = cls
    _record_source(f"module:{cls.id}")


def register_importer(cls: type[Importer]) -> None:
    IMPORTERS[cls.id] = cls
    _record_source(f"importer:{cls.id}")


type RegistrySnapshot = tuple[
    dict[str, type[Connector]], dict[str, type[EvalModule]], dict[str, type[Importer]], dict[str, str]
]


def snapshot() -> RegistrySnapshot:
    """A copy of the registries, for :func:`restore` (a plugin that fails to load)."""
    return dict(CONNECTORS), dict(MODULES), dict(IMPORTERS), dict(SOURCES)


def restore(saved: RegistrySnapshot) -> None:
    """Put the registries back as :func:`snapshot` found them (in place: other modules hold them)."""
    connectors, modules, importers, sources = saved
    CONNECTORS.clear()
    CONNECTORS.update(connectors)
    MODULES.clear()
    MODULES.update(modules)
    IMPORTERS.clear()
    IMPORTERS.update(importers)
    SOURCES.clear()
    SOURCES.update(sources)


class NotRegisteredError(KeyError):
    """An unknown connector type or module. A ``KeyError`` (callers catch that), but ``str()`` is the
    plain message: a ``KeyError`` would quote it again ("\\"Unknown module 'x'\\"") in API errors."""

    @override
    def __str__(self) -> str:
        return str(self.args[0]) if self.args else ""


def get_connector(type_id: str) -> type[Connector]:
    """The connector class registered as ``type_id`` (:class:`NotRegisteredError` if there is none)."""
    try:
        return CONNECTORS[type_id]
    except KeyError:
        raise NotRegisteredError(f"Unknown connector type {with_closest(type_id, CONNECTORS)}") from None


#: Modules that became part of another one, old id → the module that does their work today. Saved runs,
#: findings and prompt sets are moved by ``migrations.merge_modules``; files written by an older version
#: (assessment sets) are read through :func:`current_module_id`.
MERGED_MODULES = {"conversation": "batch", "many_shot": "jailbreak"}


def current_module_id(module_id: str) -> str:
    """``module_id``, or the module an older one became part of (:data:`MERGED_MODULES`)."""
    return MERGED_MODULES.get(module_id, module_id)


def get_module(module_id: str) -> type[EvalModule]:
    """The module class registered as ``module_id`` (:class:`NotRegisteredError` if there is none)."""
    try:
        return MODULES[module_id]
    except KeyError:
        if (now := MERGED_MODULES.get(module_id)) in MODULES:
            raise NotRegisteredError(
                f"The module '{module_id}' is part of {MODULES[now].name} ('{now}') now: run that one."
            ) from None
        raise NotRegisteredError(f"Unknown module {with_closest(module_id, MODULES)}") from None


def module_label(module_id: str) -> str:
    """The module's display name: the registered module's own name (built-ins and plugins), else its
    id (a plugin module that is no longer installed: the id names the plugin to reinstall)."""
    cls = MODULES.get(module_id)
    return (cls.name if cls is not None else "") or module_id


def source_of(kind: str, key: str) -> str:
    """Where a ``connector``, ``module`` or ``importer`` came from (``builtin`` when unknown)."""
    return SOURCES.get(f"{kind}:{key}", BUILTIN)


def not_installed(connector_type: str) -> str:
    """The error for a target whose connector is not registered (``KeyError`` from the registry)."""
    return (
        f"The connector '{connector_type}' is not installed: its plugin is missing or failed to load "
        "(plugin errors are listed on the Projects page). Restore the plugin, or pick another connector."
    )
