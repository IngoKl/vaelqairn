"""Surfaces: the interfaces through which a target (an AI *system*) can be reached and tested.

A target holds several surfaces, each a connector plus its config, of one *kind*: ``website`` (a site
and its HTTP APIs), ``chat`` (an application's conversational interface), ``model_api`` (a bare model
endpoint) or ``mcp`` (an MCP server endpoint). Modules bind to the surface of the kind they test
(:func:`resolve_surface`); one surface is the target's *primary*, the default.

Storage (``targets``):

* the primary's connector, config and second account live in the ``connector_type``, ``config`` and
  ``second_account`` columns;
* ``surfaces`` (JSON) lists every surface: for the primary only its metadata (``id``, ``name``,
  ``kind``, ``defaults``, ``primary: true``), for the others everything. NULL means the primary only.

Connectors may also *derive* surfaces from their own config (:meth:`Connector.derived_surfaces`, e.g.
the MCP server a Demo Bank target serves): those are listed read-only, after the stored ones.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from vaelqairn import registry
from vaelqairn.util import headline

KINDS = ("website", "chat", "model_api", "mcp")
#: Kinds a module that sends prompts can talk to.
CONVERSATIONAL = ("chat", "model_api")
KIND_LABELS = {"website": "Website", "chat": "Chat Assistant", "model_api": "Model API", "mcp": "MCP Server"}
PRIMARY = "primary"
#: Between a target's name and a surface's label (:func:`system_label`).
SURFACE_SEPARATOR = " › "


class SurfaceError(ValueError):
    """A surface could not be resolved (the launcher turns it into a ``LaunchError``)."""


@dataclass(frozen=True)
class Surface:
    id: str
    kind: str
    connector_type: str
    config: dict[str, Any] = field(default_factory=dict)
    name: str = ""
    second_account: dict[str, Any] | None = None
    #: Pacing overrides (fields of ``TargetDefaults``) on top of the target's defaults.
    defaults: dict[str, Any] | None = None
    primary: bool = False
    #: Derived from the primary connector's config (read-only).
    derived: bool = False

    @property
    def label(self) -> str:
        return self.name or KIND_LABELS.get(self.kind, headline(self.kind))

    @property
    def conversational(self) -> bool:
        return self.kind in CONVERSATIONAL

    def spec(self, account: str = "primary") -> dict[str, Any]:
        """``{"connector_type", "config"}`` for ``build_connector``; ``account="second"`` applies the
        second account's credential overrides."""
        config = dict(self.config or {})
        if account == "second":
            overrides = (self.second_account or {}).get("config") or {}
            if not overrides:
                raise SurfaceError(f"The surface '{self.label}' has no second account")
            config.update(overrides)
        return {"connector_type": self.connector_type, "config": config}

    def effective_defaults(self, target_defaults: dict[str, Any] | None) -> dict[str, Any]:
        """The target's pacing defaults with this surface's overrides on top."""
        out = dict(target_defaults or {})
        if not self.primary:  # what holds for the primary says nothing about another interface
            out.pop("conversations", None)
        out.update({k: v for k, v in (self.defaults or {}).items() if v is not None})
        return out

    def stored(self) -> dict[str, Any]:
        """The entry stored in ``targets.surfaces`` (metadata only for the primary)."""
        if self.primary:
            entry: dict[str, Any] = {"id": self.id, "name": self.name, "kind": self.kind, "primary": True}
        else:
            entry = {
                "id": self.id,
                "name": self.name,
                "kind": self.kind,
                "connector_type": self.connector_type,
                "config": dict(self.config or {}),
            }
            if self.second_account:
                entry["second_account"] = dict(self.second_account)
        if self.defaults:
            entry["defaults"] = dict(self.defaults)
        return entry


# --- kinds ---------------------------------------------------------------------------------------
def default_kind(connector_type: str) -> str:
    """The connector's own kind (``chat`` for a connector that is not installed)."""
    cls = registry.CONNECTORS.get(connector_type)
    return str(getattr(cls, "kind", "chat")) if cls else "chat"


def allowed_kinds(connector_type: str) -> tuple[str, ...]:
    """The kinds a surface on this connector may take (its ``surface_kinds``)."""
    cls = registry.CONNECTORS.get(connector_type)
    if cls is None:
        return ("chat",)
    kinds = tuple(getattr(cls, "surface_kinds", ()) or ())
    return kinds or (str(getattr(cls, "kind", "chat")),)


def valid_kind(connector_type: str, kind: str | None) -> str:
    """``kind`` if the connector allows it, else (empty) its default; raises for a disallowed kind."""
    if not kind:
        return default_kind(connector_type)
    if registry.CONNECTORS.get(connector_type) is not None and kind not in allowed_kinds(connector_type):
        raise SurfaceError(
            f"A {connector_type} surface cannot be of kind '{kind}' (allowed: {', '.join(allowed_kinds(connector_type))})"
        )
    return kind


def system_label(target_name: str, surface_label: str | None, primary: bool) -> str:
    """What a run, chat or finding calls its system: the target, or "Target › Surface" on a surface other
    than the primary. From a :class:`Surface` (``label``, ``primary``) or a run's ``target_snapshot.surface``."""
    return target_name if primary or not surface_label else f"{target_name}{SURFACE_SEPARATOR}{surface_label}"


def labels_target(label: str, target_name: str) -> bool:
    """Whether a :func:`system_label` is of the target with this name, on any of its surfaces ("Support Bot" is
    not "Support Bot v2")."""
    return f"{label}{SURFACE_SEPARATOR}".startswith(f"{target_name}{SURFACE_SEPARATOR}")


def kinds_label(kinds: Iterable[str]) -> str:
    return " or ".join(KIND_LABELS.get(k, k) for k in kinds)


def _article(label: str) -> str:
    return "an" if label[:1].upper() in "AEIOU" or label.startswith("MCP") else "a"


def kind_phrase(kind: str) -> str:
    """ "a Chat Assistant", "an MCP Server" …"""
    label = KIND_LABELS.get(kind, kind)
    return f"{_article(label)} {label}"


# --- reading -------------------------------------------------------------------------------------
def _primary_from(target: Any, meta: dict[str, Any] | None) -> Surface:
    meta = meta or {}
    connector_type = str(target.connector_type or "")
    kind = str(meta.get("kind") or "") or default_kind(connector_type)
    return Surface(
        id=str(meta.get("id") or PRIMARY),
        name=str(meta.get("name") or ""),
        kind=kind,
        connector_type=connector_type,
        config=dict(target.config or {}),
        second_account=dict(target.second_account) if (target.second_account or {}).get("config") else None,
        defaults=dict(meta["defaults"]) if isinstance(meta.get("defaults"), dict) else None,
        primary=True,
    )


def _derived_id(index: int, connector_type: str, name: str) -> str:
    return "s" + hashlib.sha256(f"{index}:{connector_type}:{name}".encode()).hexdigest()[:10]


def stored_surfaces(target: Any) -> list[Surface]:
    """The target's stored surfaces, primary first (no derived ones)."""
    entries = target.surfaces if isinstance(getattr(target, "surfaces", None), list) else []
    meta = next((e for e in entries if isinstance(e, dict) and e.get("primary")), None)
    out = [_primary_from(target, meta)]
    for i, e in enumerate(entries):
        if not isinstance(e, dict) or e.get("primary") or not e.get("connector_type"):
            continue
        ct = str(e["connector_type"])
        sa = e.get("second_account")
        out.append(
            Surface(
                # An entry without an id (hand-edited data) gets one derived from its place, so a run's
                # surface_id still resolves on the next read.
                id=str(e.get("id") or _derived_id(i, ct, str(e.get("name") or ""))),
                name=str(e.get("name") or ""),
                kind=str(e.get("kind") or "") or default_kind(ct),
                connector_type=ct,
                config=dict(e.get("config") or {}),
                second_account=dict(sa) if isinstance(sa, dict) and sa.get("config") else None,
                defaults=dict(e["defaults"]) if isinstance(e.get("defaults"), dict) else None,
            )
        )
    return out


def _url_of(s: Surface) -> str:
    cfg = s.config or {}
    return str(cfg.get("url") or cfg.get("base_url") or "").rstrip("/")


def derived_surfaces(target: Any, stored: Sequence[Surface] | None = None) -> list[Surface]:
    """Surfaces the primary connector derives from its config (``Connector.derived_surfaces``), minus
    any whose URL a stored surface already covers. Built from the raw config: nothing is resolved."""
    stored = list(stored) if stored is not None else stored_surfaces(target)
    cls = registry.CONNECTORS.get(str(target.connector_type or ""))
    if cls is None or not callable(getattr(cls, "derived_surfaces", None)):
        return []
    try:
        connector = cls(dict(target.config or {}))
        found = connector.derived_surfaces() or []
    except Exception:  # noqa: BLE001  an invalid config derives nothing; launching reports the error
        return []
    seen = {(s.kind, _url_of(s)) for s in stored}
    out: list[Surface] = []
    for d in found:
        if not isinstance(d, dict) or not d.get("connector_type"):
            continue
        kind = str(d.get("kind") or default_kind(str(d["connector_type"])))
        s = Surface(
            id="",
            name=str(d.get("name") or ""),
            kind=kind,
            connector_type=str(d["connector_type"]),
            config=dict(d.get("config") or {}),
            derived=True,
        )
        key = (kind, _url_of(s))
        if key in seen:
            continue
        seen.add(key)
        digest = hashlib.sha1(
            f"{kind}|{key[1]}|{s.connector_type}".encode(), usedforsecurity=False
        ).hexdigest()[:10]
        out.append(replace(s, id=f"derived-{digest}"))
    return out


def target_surfaces(target: Any, *, derived: bool = True) -> list[Surface]:
    """Every surface of the target: the primary, the other stored ones, then derived ones."""
    stored = stored_surfaces(target)
    return [*stored, *derived_surfaces(target, stored)] if derived else stored


def primary_surface(target: Any) -> Surface:
    return stored_surfaces(target)[0]


def get_surface(target: Any, surface_id: str | None) -> Surface | None:
    """The surface with this id; ``None``/``""`` and ``"primary"`` mean the surface whose id is
    ``"primary"`` (or, when no surface has that id, the current primary)."""
    surfaces = target_surfaces(target)
    sid = surface_id or PRIMARY
    hit = next((s for s in surfaces if s.id == sid), None)
    if hit is None and sid == PRIMARY:
        return surfaces[0]
    return hit


def ref_surface(target: Any, surface_id: str | None) -> Surface | None:
    """The surface a helper reference names (see :func:`parse_ref`): a bare target id means the target's
    current primary, whatever its id; ``"<target id>/<surface id>"`` that very surface. (Unlike
    :func:`get_surface`, which maps ``None`` to the surface with the id ``"primary"`` for runs.)"""
    return get_surface(target, surface_id) if surface_id else primary_surface(target)


# --- resolving -----------------------------------------------------------------------------------
def resolve_surface(
    target: Any,
    kinds: Sequence[str],
    surface_id: str | None = None,
    *,
    preferred: Sequence[str] = (),
    mode: str = "one",
    what: str = "This module",
) -> Surface:
    """The surface a module binds to:

    1. an explicit ``surface_id`` (it must exist and be of one of ``kinds``);
    2. the only surface of a ``preferred`` kind, tried in order (e.g. Site & API Discovery prefers a
       website);
    3. the primary, if its kind fits;
    4. the only fitting surface.

    Several candidates at step 2 or 4 raise a :class:`SurfaceError` naming them, except in ``mode="all"``
    (the module uses every surface of its kinds), where the first one is bound."""
    surfaces = target_surfaces(target)
    name = getattr(target, "name", "") or "This target"
    if surface_id:
        s = get_surface(target, surface_id)
        if s is None:
            raise SurfaceError(f"{name} has no surface '{surface_id}' (was it deleted?)")
        if s.kind not in kinds:
            raise SurfaceError(
                f"{what} cannot run against {name}{SURFACE_SEPARATOR}{s.label}: it is {kind_phrase(s.kind)} "
                f"surface, and the module needs {_article(kinds_label(kinds))} {kinds_label(kinds)} surface."
            )
        return s

    def pick(cands: list[Surface]) -> Surface | None:
        if not cands:
            return None
        if len(cands) == 1 or mode == "all":
            return cands[0]
        raise SurfaceError(
            f"{name} has several surfaces this module can use ({', '.join(c.label for c in cands)}): pick one."
        )

    for k in preferred:
        if (hit := pick([s for s in surfaces if s.kind == k])) is not None:
            return hit
    primary = surfaces[0]
    if primary.kind in kinds:
        return primary
    if (hit := pick([s for s in surfaces if s.kind in kinds])) is not None:
        return hit
    if set(kinds) <= set(CONVERSATIONAL):
        raise SurfaceError(
            f"{what} cannot run against {name}: it is not a chat system (no {kinds_label(kinds)} surface; "
            f"its primary surface is {kind_phrase(primary.kind)})."
        )
    raise SurfaceError(
        f"{what} cannot run against {name}: it has no {kinds_label(kinds)} surface "
        f"(its primary surface is {kind_phrase(primary.kind)})."
    )


def parse_ref(ref: str) -> tuple[str, str | None, str]:
    """``"<target id>[/<surface id>][#second]"`` → ``(target id, surface id or None, account)``."""
    head, _, account = ref.partition("#")
    tid, _, sid = head.partition("/")
    return tid, (sid or None), ("second" if account == "second" else "primary")


def ref_target_id(ref: str) -> str:
    return parse_ref(ref)[0]


def account_ref(target_id: str, surface_id: str, account: str = "primary") -> str:
    """Who an exchange was sent as: ``"<target id>/<surface id>"``, with ``#second`` for the surface's second
    account and ``#anonymous`` for a client that did not log in (``meta.identity.ref`` of a result)."""
    return f"{target_id}/{surface_id}" + ("" if account == "primary" else f"#{account}")


def same_account(ref: str, sent_as: str) -> bool:
    """Whether an exchange sent as ``sent_as`` (:func:`account_ref`) belongs to the account ``ref`` names. A
    ``ref`` without a surface means the account on any surface of the target."""
    head, _, account = ref.partition("#")
    tid, _, sid = head.partition("/")
    sent_head, _, sent_account = sent_as.partition("#")
    sent_tid, _, sent_sid = sent_head.partition("/")
    return tid == sent_tid and account == sent_account and sid in ("", sent_sid)


# --- writing -------------------------------------------------------------------------------------
def write_surfaces(target: Any, surfaces: Sequence[Surface]) -> None:
    """Store ``surfaces`` (exactly one primary; derived ones are dropped): the primary's content goes
    to the target's columns, everything else to ``targets.surfaces``."""
    stored = [s for s in surfaces if not s.derived]
    primaries = [s for s in stored if s.primary]
    if len(primaries) != 1:
        raise SurfaceError("A target needs exactly one primary surface")
    ids = [s.id for s in stored]
    if len(set(ids)) != len(ids) or not all(ids):
        raise SurfaceError("Surface ids must be unique and not empty")
    p = primaries[0]
    target.connector_type = p.connector_type
    target.config = dict(p.config or {})
    target.second_account = dict(p.second_account) if p.second_account else None
    target.surfaces = [p.stored(), *(s.stored() for s in stored if not s.primary)]


def set_conversations(target: Any, surface_id: str, handling: str) -> None:
    """Note on the surface how it keeps conversations (the primary's goes to the target's defaults, where the
    editor shows it)."""
    stored = stored_surfaces(target)
    if stored[0].id == surface_id:
        target.defaults = {**(target.defaults or {}), "conversations": handling}
        stored = [
            replace(s, defaults=_without(s.defaults, "conversations")) if s.primary else s for s in stored
        ]
    else:
        stored = [
            replace(s, defaults={**(s.defaults or {}), "conversations": handling})
            if s.id == surface_id
            else s
            for s in stored
        ]
    write_surfaces(target, stored)


def _without(d: dict[str, Any] | None, key: str) -> dict[str, Any] | None:
    return {k: v for k, v in (d or {}).items() if k != key} or None


def settle_conversations(
    surfaces: Sequence[Surface], defaults: dict[str, Any] | None, owner: str | None
) -> tuple[list[Surface], dict[str, Any]]:
    """The surfaces and target defaults to store, with every answer on how conversations are kept in its
    place. The answer belongs to a surface, not to the target, but the primary's is stored in the target's
    ``defaults`` (:func:`set_conversations`). ``owner``: the id of the surface ``defaults["conversations"]``
    is about, which is the primary before this write (``None`` for a new target: the primary among
    ``surfaces``). When another surface became the primary, the answers move with their surfaces: the
    owner takes the target's along, the new primary's becomes the target's. An owner that is gone takes
    its answer with it."""
    defaults = dict(defaults or {})
    primary = next((s for s in surfaces if s.primary), None)
    if primary is None:  # refused by ``write_surfaces``
        return list(surfaces), defaults
    owner = primary.id if owner is None else owner
    kept = defaults.get("conversations")

    def answer(s: Surface) -> Any:
        own = (s.defaults or {}).get("conversations")
        return kept if s.id == owner and kept is not None else own

    settled = []
    for s in surfaces:
        rest = _without(s.defaults, "conversations")
        mine = None if s.primary else answer(s)
        settled.append(replace(s, defaults={**(rest or {}), "conversations": mine} if mine else rest))
    return settled, {**defaults, "conversations": answer(primary)}
