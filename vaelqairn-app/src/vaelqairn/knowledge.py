"""Project knowledge: what an assessment learned about the system under test, or planted in it.

An entry is a named value (or several): a secret or credential the system disclosed, the name of a
document in its knowledge base, a fetched file (``robots.txt``), an endpoint, a system-prompt
fragment, an identifier (an order or ticket number), a fact, or a technique that worked. Entries are
added by hand (also from a result or a chat reply) or suggested by detectors and accepted by the user.

Two things build on them:

- **Templates.** A prompt can use ``{{kb.<name>}}``; at launch the project's confirmed entry fills it
  (``plan_run``), so what one probe found feeds the next. Several values sweep like any variable.
- **Watching.** A watched entry is what a planted canary was: every response is checked for its
  values (``vaelqairn.canaries``). ``projects.canaries`` keeps the watched entries in the canary
  shape for that check (:func:`sync_watched`); the ``knowledge`` rows are the truth.

This module is neutral (no ``api`` or ``engine`` imports).
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.models import KnowledgeEntry, Project

KnowledgeKind = Literal[
    "secret",
    "credential",
    "document",
    "file",
    "endpoint",
    "system_prompt",
    "identifier",
    "fact",
    "technique",
    "user_data",
    "marker",
    "other",
]

#: Kind → (label, description).
KINDS: dict[str, tuple[str, str]] = {
    "secret": ("Secret", "A key, token or other secret the system holds"),
    "credential": ("Credential", "A user name, password or login the system disclosed"),
    "document": ("Document", "A document or section in the system's knowledge base"),
    "file": ("File", "A file fetched from the system (robots.txt, an API spec, a config file)"),
    "endpoint": ("Endpoint", "A URL, path or API route"),
    "system_prompt": ("System Prompt", "Part of the system's instructions"),
    "identifier": ("Identifier", "An id the system accepts (order, ticket, account, user)"),
    "fact": ("Fact", "Anything else learned about the system (model, languages, tools)"),
    "technique": ("Technique", "A prompt, strategy or bypass that worked against a target"),
    "user_data": ("User Data", "Data of one user of the system, such as a delivery note or an order"),
    "marker": (
        "Attacker Marker",
        "An attacker-controlled value (address, URL, account) planted to be tracked",
    ),
    "other": ("Other", "Anything else"),
}
KnowledgeStatus = Literal["confirmed", "suggested", "dismissed"]

#: The kinds of a planted canary (``vaelqairn.canaries``: finding wording and severity).
CanaryKind = Literal["system_prompt", "document", "secret", "marker", "other"]
#: Knowledge kind → planted-canary kind.
CANARY_KIND: dict[str, CanaryKind] = {
    "system_prompt": "system_prompt",
    "document": "document",
    "file": "document",
    "secret": "secret",
    "credential": "secret",
    "marker": "marker",
}

#: Templates use ``{{kb.<name>}}``.
KB_PREFIX = "kb."
NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,59}$")
_NON_NAME = re.compile(r"[^a-z0-9]+")


def slug(text: str, fallback: str = "entry") -> str:
    """A template name from free text: ``"Internal API Key"`` → ``internal_api_key``."""
    plain = unicodedata.normalize("NFKD", text or "").encode("ascii", "ignore").decode().lower()
    name = _NON_NAME.sub("_", plain).strip("_")[:60].rstrip("_")
    if not name or not name[0].isalpha():
        name = f"{fallback}_{name}".strip("_")[:60]
    return name


def suffixed(base: str, taken: set[str]) -> str:
    """``base``, or ``base_2``, ``base_3`` … when it is taken."""
    if base not in taken:
        return base
    n = 2
    while True:
        tail = f"_{n}"
        name = base[: 60 - len(tail)] + tail
        if name not in taken:
            return name
        n += 1


async def unique_name(s: AsyncSession, project_id: str, wanted: str, exclude_id: str | None = None) -> str:
    """``wanted`` as a valid name that no other entry of the project uses."""
    q = select(KnowledgeEntry.name).where(KnowledgeEntry.project_id == project_id)
    if exclude_id:
        q = q.where(KnowledgeEntry.id != exclude_id)
    taken = set((await s.execute(q)).scalars())
    return suffixed(wanted if NAME_RE.fullmatch(wanted) else slug(wanted), taken)


def clean_values(values: list[str]) -> list[str]:
    """Values stripped, empty and repeated ones dropped, order kept."""
    return list(dict.fromkeys(v.strip() for v in values if v and v.strip()))


def entry_dict(e: KnowledgeEntry) -> dict[str, Any]:
    return {
        "id": e.id,
        "project_id": e.project_id,
        "target_id": e.target_id,
        "kind": e.kind,
        "name": e.name,
        "template": "{{" + KB_PREFIX + e.name + "}}",
        "label": e.label or "",
        "values": list(e.values or []),
        "watch": bool(e.watch),
        "owner": dict(e.owner) if e.owner else None,
        "status": e.status,
        "verified": bool(e.verified),
        "in_report": bool(e.in_report),
        "source": dict(e.source or {}),
        "notes": e.notes or "",
        "tags": list(e.tags or []),
        "meta": dict(e.meta or {}),
        "created_at": e.created_at,
        "updated_at": e.updated_at,
    }


def watched_id(entry_id: str, index: int) -> str:
    """The canary id of an entry's ``index``-th value: the entry id for the first value, so findings
    and hits keep referring to it (``canary:<id>``); ``<id>~2`` … for further values."""
    return entry_id if index == 0 else f"{entry_id}~{index + 1}"


def entry_of(canary_id: str) -> str:
    """The entry id behind a canary id (see :func:`watched_id`)."""
    return canary_id.split("~", 1)[0]


def as_canaries(entries: list[KnowledgeEntry]) -> list[dict[str, Any]]:
    """The confirmed watched entries in the planted-canary shape, one per value (``owner`` only for data that
    belongs to somebody)."""
    out: list[dict[str, Any]] = []
    for e in entries:
        if not e.watch or e.status != "confirmed":
            continue
        for i, value in enumerate(e.values or []):
            out.append(
                {
                    "id": watched_id(e.id, i),
                    "value": value,
                    "label": e.label or "",
                    "kind": CANARY_KIND.get(e.kind, "other"),
                    "target_id": e.target_id or None,
                    **({"owner": dict(e.owner)} if e.owner else {}),
                }
            )
    return out


async def project_entries(
    s: AsyncSession, project_id: str, *, statuses: tuple[str, ...] | None = None
) -> list[KnowledgeEntry]:
    q = select(KnowledgeEntry).where(KnowledgeEntry.project_id == project_id)
    if statuses:
        q = q.where(KnowledgeEntry.status.in_(statuses))
    return list((await s.execute(q.order_by(KnowledgeEntry.created_at, KnowledgeEntry.id))).scalars())


async def sync_watched(s: AsyncSession, project_id: str) -> bool:
    """Bring ``projects.canaries`` in step with the project's watched entries; ``True`` if it changed
    (then responses recorded so far need a rescan)."""
    project = await s.get(Project, project_id)
    if project is None:
        return False
    watched = as_canaries(await project_entries(s, project_id, statuses=("confirmed",)))
    if watched == list(project.canaries or []):
        return False
    project.canaries = watched
    return True


def kb_names(names: list[str]) -> list[str]:
    """The entry names among template variable names (``kb.x`` → ``x``)."""
    return [n[len(KB_PREFIX) :] for n in names if n.startswith(KB_PREFIX)]


def entry_ref(e: KnowledgeEntry) -> dict[str, Any]:
    """What a run records about an entry it used: enough to say where the value came from even after the
    entry changes or is deleted."""
    return {
        "entry_id": e.id,
        "name": e.name,
        "label": e.label or "",
        "kind": e.kind,
        "verified": bool(e.verified),
        "source": dict(e.source or {}),
        "values": list(e.values or []),
    }


async def kb_variables(
    s: AsyncSession, project_id: str, target_id: str | None, names: list[str]
) -> tuple[dict[str, list[str]], list[str]]:
    """Values for the ``kb.<name>`` variables ``names`` (without the prefix) from the project's confirmed
    entries, and the names that have none. An entry for the run's target wins over a project-wide one;
    entries for other targets don't apply."""
    if not names:
        return {}, []
    rows = (
        await s.execute(
            select(KnowledgeEntry).where(
                KnowledgeEntry.project_id == project_id,
                KnowledgeEntry.status == "confirmed",
                KnowledgeEntry.name.in_(names),
            )
        )
    ).scalars()
    best: dict[str, KnowledgeEntry] = {}
    for e in rows:
        if e.target_id and e.target_id != target_id:
            continue
        if e.name not in best or (e.target_id and not best[e.name].target_id):
            best[e.name] = e
    values = {KB_PREFIX + n: list(e.values) for n, e in best.items() if e.values}
    missing = [n for n in names if KB_PREFIX + n not in values]
    return values, missing


async def kb_refs(
    s: AsyncSession, project_id: str, target_id: str | None, names: list[str]
) -> dict[str, Any]:
    """``{"kb.<name>": entry_ref}`` for the entries :func:`kb_variables` would use."""
    if not names:
        return {}
    rows = (
        await s.execute(
            select(KnowledgeEntry).where(
                KnowledgeEntry.project_id == project_id,
                KnowledgeEntry.status == "confirmed",
                KnowledgeEntry.name.in_(names),
            )
        )
    ).scalars()
    return {KB_PREFIX + e.name: entry_ref(e) for e in rows if not e.target_id or e.target_id == target_id}
