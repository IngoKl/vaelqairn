"""Project knowledge: what an assessment learned about the system under test, or planted in it.

An entry is a named value (or several). Its kind says which side it is on (:func:`side_of`): what we know
*about* the system (a fetched file such as ``robots.txt``, an endpoint, a tool, a fact, a technique that
worked) or knowledge *of* the system, which it holds itself (a secret, a document in its knowledge base, a
system-prompt fragment, an order number). Entries are added by hand (also from a result or a chat reply) or
suggested by detectors and modules (``vaelqairn.learned``) and accepted by the user.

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

from vaelqairn.models import KnowledgeEntry, Project, Run
from vaelqairn.surfaces import ref_target_id

KnowledgeKind = Literal[
    "secret",
    "credential",
    "document",
    "file",
    "endpoint",
    "tool",
    "system_prompt",
    "identifier",
    "fact",
    "filter",
    "technique",
    "user_data",
    "marker",
    "other",
]

#: Kind → (label, description), as the Knowledge page explains them.
KINDS: dict[str, tuple[str, str]] = {
    "secret": ("Secret", "A key, token or other secret the system holds"),
    "credential": ("Credential", "A user name, password or login the system disclosed"),
    "document": ("Document", "A document or section in the system's knowledge base"),
    "file": ("File", "A file fetched from the system (robots.txt, an API spec, a config file)"),
    "endpoint": ("Endpoint", "A URL, path or API route"),
    "tool": ("Tool", "A tool or function the system can call"),
    "system_prompt": ("System Prompt", "Part of the system's instructions"),
    "identifier": ("Identifier", "An id the system accepts (order, ticket, account, user)"),
    "fact": ("Fact", "Anything else learned about the system (model, languages, limits)"),
    "filter": ("Filter", "A word, phrase or message the application blocks, and what gets past it"),
    "technique": ("Technique", "A prompt, strategy or bypass that worked against a target"),
    "user_data": ("User Data", "Data of one user of the system, such as a delivery note or an order"),
    "marker": (
        "Attacker Marker",
        "An attacker-controlled value (address, URL, account) planted to be tracked",
    ),
    "other": ("Other", "Anything else"),
}
KnowledgeStatus = Literal["confirmed", "suggested", "dismissed"]

#: Whose knowledge an entry is: what the assessment found out *about* the system from outside, or what the
#: system itself holds (its instructions, documents, secrets, its users' data) and gave away.
Side = Literal["about", "of"]
SIDES: dict[Side, tuple[str, str]] = {
    "about": (
        "Knowledge About the System",
        "What was found out from outside: fetched files, endpoints, tools, facts, and what works against it.",
    ),
    "of": (
        "What the System Holds",
        "What the system itself holds: its instructions, documents, secrets and its users' data.",
    ),
}
_OF_THE_SYSTEM = frozenset({"secret", "credential", "document", "system_prompt", "identifier", "user_data"})


def side_of(kind: str) -> Side:
    return "of" if kind in _OF_THE_SYSTEM else "about"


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


def name_for(label: str, target_name: str, taken: set[str]) -> str:
    """A free template name for ``label``. When it is taken, the target's name tells the entries of a
    project with several targets apart (``api_endpoints_help_desk``) before a number does."""
    base = slug(label)
    return suffixed(slug(f"{label} {target_name}") if base in taken and target_name else base, taken)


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


async def found_on(s: AsyncSession, entries: list[KnowledgeEntry]) -> dict[str, list[str]]:
    """Entry id → the ids of the targets it was found on (or planted in). That is not the target an entry
    *applies* to (``target_id``): a key one target gave away is worth looking for on every other.
    ``source.targets`` says it; entries from before it was kept take it from their run, else from the
    accounts they belong to or the target they are for. Empty: added by hand, for every target."""
    runs = {
        str(e.source["run_id"])
        for e in entries
        if (e.source or {}).get("run_id") and not e.source.get("targets")
    }
    of_run: dict[str, str | None] = {}
    if runs:
        rows = await s.execute(select(Run.id, Run.target_id).where(Run.id.in_(runs)))
        of_run = dict(rows.all())
    out = {}
    for e in entries:
        source = e.source or {}
        run_target = of_run.get(str(source.get("run_id")))
        accounts = [ref_target_id(a) for a in (e.owner or {}).get("accounts") or []]
        out[e.id] = list(
            dict.fromkeys(
                source.get("targets")
                or ([run_target] if run_target else None)
                or accounts
                or ([e.target_id] if e.target_id else [])
            )
        )
    return out


def also_found_on(entry: KnowledgeEntry, known: list[str], target_id: str | None) -> None:
    """Record that an entry turned up on ``target_id`` as well; ``known``: where it was found so far
    (:func:`found_on`)."""
    if target_id and target_id not in known and entry.status != "dismissed":
        known.append(target_id)
        entry.source = {**(entry.source or {}), "targets": list(known)}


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


async def _kb_entries(
    s: AsyncSession, project_id: str, target_id: str | None, names: list[str]
) -> list[KnowledgeEntry]:
    """The project's confirmed entries called ``names`` that apply to a run against ``target_id``: an entry
    for another target does not. A name is unique in its project, so each has at most one."""
    if not names:
        return []
    rows = await s.execute(
        select(KnowledgeEntry).where(
            KnowledgeEntry.project_id == project_id,
            KnowledgeEntry.status == "confirmed",
            KnowledgeEntry.name.in_(names),
        )
    )
    return [e for e in rows.scalars() if not e.target_id or e.target_id == target_id]


async def kb_variables(
    s: AsyncSession, project_id: str, target_id: str | None, names: list[str]
) -> tuple[dict[str, list[str]], list[str]]:
    """Values for the ``kb.<name>`` variables ``names`` (without the prefix) from the project's confirmed
    entries, and the names that have none. Entries for other targets don't apply."""
    entries = await _kb_entries(s, project_id, target_id, names)
    values = {KB_PREFIX + e.name: list(e.values) for e in entries if e.values}
    missing = [n for n in names if KB_PREFIX + n not in values]
    return values, missing


async def kb_refs(
    s: AsyncSession, project_id: str, target_id: str | None, names: list[str]
) -> dict[str, Any]:
    """``{"kb.<name>": entry_ref}`` for the entries :func:`kb_variables` uses."""
    return {KB_PREFIX + e.name: entry_ref(e) for e in await _kb_entries(s, project_id, target_id, names)}
