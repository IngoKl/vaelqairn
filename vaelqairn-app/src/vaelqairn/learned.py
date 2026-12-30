"""From what runs found to suggested knowledge entries.

Three sources, besides the values that detection finds in a response (``detection.Suggester``):

- **A module's results.** :meth:`EvalModule.learned` reads the stored summary and names what the run found out:
  the files it fetched, endpoints, tools, documents, the input limit. :func:`suggest` turns that into entries
  when the summary is stored.
- **What was read from a chat** (:func:`suggest_items`, ``vaelqairn.chat_learning``).
- **What a retrieval reported.** Documents a system names beside its reply (``meta.retrieved``, ``sources`` …)
  are suggested with the response they came with (:func:`suggest_documents`).

Entries wait as ``suggested`` until the user accepts them. A value the project already has under the same kind
(dismissed entries included) is not suggested again, so a repeated run or a recomputed summary adds nothing.

What a module finds is about one system, so its entries apply to the run's target only. What detection finds (a
key, a password) applies to every target of the project, and says on which it turned up (``source.targets``).
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.types import Text

from vaelqairn import registry
from vaelqairn.analysis.replies import SOURCE_KEYS, reported_sources
from vaelqairn.db import Database, run_result_batches
from vaelqairn.detection import EXTRA_KEY, MAX_SUGGESTED, Suggester, hits_of
from vaelqairn.detection_settings import settings_of
from vaelqairn.filters import FILTER_KIND, FilterBypass, learn_side, merge_bypasses, meta_of
from vaelqairn.knowledge import also_found_on, clean_values, found_on, name_for
from vaelqairn.models import KnowledgeEntry, Project, Result, Run, Target
from vaelqairn.surfaces import PRIMARY, account_ref
from vaelqairn.util import new_id, now_iso

log = logging.getLogger(__name__)

#: Values one entry holds at most (as ``KnowledgeIn.values``).
MAX_VALUES = 200
#: Characters kept of a fetched file (``meta.content``).
MAX_CONTENT = 16_384


@dataclass(frozen=True)
class Learned:
    """Something a run found out about the system, as a knowledge entry to suggest."""

    kind: str
    label: str
    values: list[str]
    #: Proven, not only something the system said: Vaelqairn fetched it, or the system's API reported it.
    verified: bool = False
    notes: str = ""
    result_id: int | None = None
    #: Where it was found.
    url: str | None = None
    #: The text of a fetched file. A ``file`` without it takes the recorded body of its result.
    content: str | None = None
    #: The other account the values belong to: ``second_account`` or ``observer`` (the run's Observer).
    owner: str = ""
    owner_label: str = ""
    #: A list that grows (endpoints, tools): new values join the entry of that name while it still waits.
    grows: bool = False
    #: Further ``meta`` of the entry. A filter's is a ``filters.FilterMeta``.
    meta: dict[str, Any] = field(default_factory=dict)
    #: A filter's bypasses as they were tested. They also update the entry of a filter known already.
    bypasses: tuple[FilterBypass, ...] = ()


def tools_learned(called: list[str], named: list[str]) -> list[Learned]:
    """Tools the system's API reported as called, and those only named or written out in a reply."""
    note = "Only named or written out in a reply; no call was seen."
    return [
        Learned("tool", "Tools Called", called, verified=True, grows=True),
        Learned("tool", "Tools Named in Replies", named, notes=note, grows=True),
    ]


def filters_learned(rows: Any) -> list[Learned]:
    """The filters of ``summary["filters"]``, which Filter Discovery and Bypass Discovery write: what is
    blocked, and how each bypass did."""
    out = []
    for row in rows if isinstance(rows, list) else []:
        if not (trigger := str(row.get("trigger") or "").strip()) or row.get("active") is False:
            continue
        tested = tuple(
            FilterBypass(
                chain=b.get("chain") or [],
                replacement=b.get("replacement") or "",
                ask=b.get("ask") or "",
                works=b.get("works"),
                by="",
                result_id=b.get("result_id"),
            )
            for b in row.get("bypasses") or []
        )
        meta = {k: row.get(k) or "" for k in ("type", "side", "example", "response", "topic")}
        label = f"Filter: “{trigger[:80]}{'…' if len(trigger) > 80 else ''}”"
        out.append(
            Learned(
                FILTER_KIND,
                label,
                [trigger],
                verified=not row.get("fixed_reply"),
                notes="Several messages got the same fixed reply: the application's notice, or the model's "
                "standard refusal."
                if row.get("fixed_reply")
                else "",
                result_id=row.get("result_id"),
                meta=meta,
                bypasses=tested,
            )
        )
    return out


def _norm(value: str) -> str:
    return " ".join(value.casefold().split())


@dataclass
class _Known:
    """What a project knows already, and how many suggestions wait."""

    entries: list[KnowledgeEntry] = field(default_factory=list)
    #: Entry id → the targets it was found on.
    found_on: dict[str, list[str]] = field(default_factory=dict)

    @classmethod
    async def load(cls, s: AsyncSession, project_id: str) -> _Known:
        q = select(KnowledgeEntry).where(KnowledgeEntry.project_id == project_id)
        entries = list((await s.execute(q)).scalars())
        return cls(entries, await found_on(s, entries))

    def values(self, kind: str, target_id: str | None) -> dict[str, KnowledgeEntry]:
        """The values of ``kind`` that apply to ``target_id``, with their entries: what is known of another
        target only is new here. A file counts by its address as well: an entry saved by hand may hold its
        text."""
        out: dict[str, KnowledgeEntry] = {}
        for e in self.entries:
            if e.kind == kind and (not e.target_id or e.target_id == target_id):
                for v in e.values or []:
                    out.setdefault(_norm(v), e)
                if kind == "file" and (url := (e.source or {}).get("url")):
                    out.setdefault(_norm(str(url)), e)
        return out

    @property
    def names(self) -> set[str]:
        return {e.name for e in self.entries}

    @property
    def full(self) -> bool:
        return sum(e.status == "suggested" for e in self.entries) >= MAX_SUGGESTED

    def waiting(self, item: Learned, target_id: str | None, module: str) -> KnowledgeEntry | None:
        """The waiting entry that new values of ``item`` join."""
        if not item.grows:
            return None
        for e in self.entries:
            same = (e.status, e.kind, e.label, e.target_id) == (
                "suggested",
                item.kind,
                item.label,
                target_id,
            )
            if same and (e.source or {}).get("module") == module and len(e.values or []) < MAX_VALUES:
                return e
        return None


@dataclass(frozen=True)
class _Origin:
    """The run that found something."""

    run_id: str
    module: str
    project_id: str
    target_id: str | None
    surface_id: str
    params: dict[str, Any]

    @classmethod
    def of(cls, run: Run) -> _Origin | None:
        if not run.project_id:
            return None
        params = (run.params or {}).get("module") or {}
        surface = run.surface_id or PRIMARY
        return cls(run.id, run.module, run.project_id, run.target_id, surface, params)

    def owner(self, item: Learned) -> dict[str, Any] | None:
        if item.owner == "second_account" and self.target_id:
            account = account_ref(self.target_id, self.surface_id, "second")
        elif item.owner == "observer" and self.params.get("observer_target_id"):
            account = str(self.params["observer_target_id"])
        else:
            return None
        return {"label": item.owner_label or "Another Account", "accounts": [account]}


async def _add(
    s: AsyncSession, origin: _Origin, items: Iterable[Learned], known: _Known, *, earlier: bool = False
) -> int:
    """Suggest what is new in ``items``. Returns how many entries were added or got new values. ``earlier``: the
    run was read before, so the side it saw a filter on does not replace the one noted since."""
    changed = 0
    target_name = ""
    if origin.target_id:
        target_name = await s.scalar(select(Target.name).where(Target.id == origin.target_id)) or ""
    for item in items:
        have = known.values(item.kind, origin.target_id)
        tested = [b.model_copy(update={"run_id": origin.run_id, "by": origin.module}) for b in item.bypasses]
        for v in clean_values(item.values):
            if entry := have.get(_norm(v)):
                also_found_on(entry, known.found_on.setdefault(entry.id, []), origin.target_id)
                if item.kind == FILTER_KIND and entry.status != "dismissed":
                    merged = merge_bypasses(entry, tested)
                    side = "" if earlier and meta_of(entry).side else str(item.meta.get("side") or "")
                    if learn_side(entry, side) or merged:
                        entry.updated_at = now_iso()  # an editor open on the entry must not undo it
                        changed += 1
        new = list({_norm(v): v for v in clean_values(item.values) if _norm(v) not in have}.values())
        if not new:
            continue
        if entry := known.waiting(item, origin.target_id, origin.module):
            entry.values = [*entry.values, *new][:MAX_VALUES]
            entry.updated_at = now_iso()
            changed += 1
            continue
        if known.full:
            continue  # what comes next may still belong to an entry the project has
        content = item.content
        if item.kind == "file" and content is None and item.result_id is not None:
            content = await s.scalar(select(Result.output_text).where(Result.id == item.result_id))
        targets = [origin.target_id] if origin.target_id else []
        source = {"run_id": origin.run_id, "module": origin.module, "by": origin.module, "targets": targets}
        entry = KnowledgeEntry(
            id=new_id(),
            project_id=origin.project_id,
            target_id=origin.target_id,
            kind=item.kind,
            name=name_for(item.label, target_name, known.names),
            label=item.label[:300],
            values=new[:MAX_VALUES],
            owner=origin.owner(item),
            status="suggested",
            verified=item.verified,
            source={
                **source,
                **({"result_id": item.result_id} if item.result_id is not None else {}),
                **({"url": item.url[:2000]} if item.url else {}),
            },
            notes=item.notes,
            meta={**item.meta, **({"content": content[:MAX_CONTENT]} if content else {})},
        )
        merge_bypasses(entry, tested)
        s.add(entry)
        known.entries.append(entry)
        known.found_on[entry.id] = list(targets)
        changed += 1
    if changed:
        await s.flush()
    return changed


def _learned(module: str, summary: dict[str, Any]) -> list[Learned]:
    """What the module names in ``summary``. A plugin that fails, or is gone, adds nothing."""
    try:
        return registry.get_module(module)().learned(summary)
    except Exception:
        log.warning("Reading what a %s run learned failed", module, exc_info=True)
        return []


def _documents(names: list[str], result_id: int) -> list[Learned]:
    note = "The system's own retrieval reported it with a reply."
    return [Learned("document", n, [n], verified=True, notes=note, result_id=result_id) for n in names]


async def suggest(s: AsyncSession, run_id: str, summary: dict[str, Any], *, always: bool = False) -> int:
    """Suggest entries for what a run found, unless the project's **Suggest Knowledge Entries** is off
    (``always``: the user asked for it, for earlier runs). Returns how many entries changed."""
    run = await s.get(Run, run_id)
    origin = _Origin.of(run) if run is not None else None
    if origin is None or not (items := _learned(origin.module, summary)):
        return 0
    project = await s.get(Project, origin.project_id)
    if project is None or not (always or settings_of(project.detection).suggest_knowledge):
        return 0
    return await _add(s, origin, items, await _Known.load(s, origin.project_id), earlier=always)


async def suggest_items(s: AsyncSession, run_id: str, items: list[Learned]) -> int:
    """Suggest what somebody else read from a run's results (the caller checked the setting)."""
    run = await s.get(Run, run_id) if items else None
    origin = _Origin.of(run) if run is not None else None
    if origin is None:
        return 0
    return await _add(s, origin, items, await _Known.load(s, origin.project_id))


async def suggest_documents(s: AsyncSession, run_id: str, result_id: int, meta: Any) -> int:
    """Suggest the documents a system's retrieval reported with one response (the caller checked the setting)."""
    if not (names := reported_sources(meta)):
        return 0
    run = await s.get(Run, run_id)
    origin = _Origin.of(run) if run is not None else None
    if origin is None:
        return 0
    return await _add(s, origin, _documents(names, result_id), await _Known.load(s, origin.project_id))


async def collect(db: Database, project_id: str) -> int:
    """Suggest entries for everything the project's runs and chats found so far. Returns how many changed."""
    async with db.session() as s:
        q = select(Run.id).where(Run.project_id == project_id).order_by(Run.created_at, Run.id)
        run_ids = list((await s.execute(q)).scalars())
    meta = Result.meta.cast(Text)
    reported = or_(*(meta.contains(f'"{key}"') for key in SOURCE_KEYS))
    changed = 0
    for run_id in run_ids:
        async with db.write() as s:
            run = await s.get(Run, run_id)
            if run is not None and run.summary:
                changed += await suggest(s, run_id, run.summary, always=True)
        async for rows in run_result_batches(db, run_id, Result.meta, where=reported):
            async with db.write() as s:
                run = await s.get(Run, run_id)
                origin = _Origin.of(run) if run is not None else None
                if origin is None:
                    break
                items = [x for rid, m in rows for x in _documents(reported_sources(m), rid)]
                changed += await _add(s, origin, items, await _Known.load(s, project_id))
        detected = Result.extra.cast(Text).contains(f'"{EXTRA_KEY}"')
        async for rows in run_result_batches(db, run_id, Result.extra, where=detected):
            async with db.write() as s:
                run = await s.get(Run, run_id)
                if run is None:
                    break
                suggester = await Suggester.load(s, project_id, run.module, run_id)
                for rid, extra in rows:
                    changed += await suggester.add(s, run_id, rid, hits_of({"extra": extra}))
    return changed
