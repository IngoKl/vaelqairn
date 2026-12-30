"""Project knowledge: entries the assessment collected (or planted), usable as ``{{kb.<name>}}``."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn import learned, rescan
from vaelqairn.api.deps import (
    AppState,
    bad_request,
    body_project,
    check_watched,
    contains_text,
    get_or_404,
    state,
)
from vaelqairn.engine.connect import load_ref
from vaelqairn.engine.launch import load_bypass_catalog
from vaelqairn.export.report.provenance import describe_sources
from vaelqairn.filters import FILTER_KIND, MAX_BYPASSES, FilterBypass, meta_of, write_bypasses
from vaelqairn.knowledge import NAME_RE, clean_values, entry_dict, found_on, sync_watched, unique_name
from vaelqairn.models import KnowledgeEntry, Project, Run, Target
from vaelqairn.prompts.sets import PromptSetError, create_prompt_set
from vaelqairn.schemas import (
    FilterBypassIn,
    KnowledgeCollect,
    KnowledgeCollectOut,
    KnowledgeCombine,
    KnowledgeCombineOut,
    KnowledgeIn,
    KnowledgeOut,
    KnowledgeOwner,
    KnowledgePatch,
    PromptSetIn,
)
from vaelqairn.surfaces import parse_ref
from vaelqairn.technique_sets import combined_prompts
from vaelqairn.util import now_iso

router = APIRouter(prefix="/knowledge", tags=["knowledge"])


async def _check_target(s: AsyncSession, target_id: str | None) -> None:
    if target_id and await s.get(Target, target_id) is None:
        raise bad_request("Unknown target")


async def _owner(s: AsyncSession, owner: KnowledgeOwner | None) -> dict[str, Any] | None:
    """The stored owner: its accounts must exist, and without a label it is called as the first one."""
    if owner is None:
        return None
    label = owner.label.strip()
    for ref in owner.accounts:
        account = parse_ref(ref)[2]
        target, surface = await load_ref(s, ref)
        if target is None or surface is None:
            raise bad_request("The entry's owner names an unknown target")
        if account == "second" and not surface.second_account:
            raise bad_request(f"{target.name} has no second account to own the entry")
        label = label or str(
            (surface.second_account or {}).get("label") or "" if account == "second" else target.name
        )
    return {**owner.model_dump(exclude_defaults=True), "label": label or "Second Account"}


async def _name(s: AsyncSession, project_id: str, wanted: str, fallback: str, exclude: str | None) -> str:
    """An explicit name must be valid and free; an empty one is made from ``fallback``."""
    wanted = wanted.strip()
    if not wanted:
        return await unique_name(s, project_id, fallback, exclude)
    if not NAME_RE.fullmatch(wanted):
        raise bad_request(
            "A name starts with a lowercase letter and has only lowercase letters, digits and underscores"
        )
    if await unique_name(s, project_id, wanted, exclude) != wanted:
        raise bad_request(f"The project already has an entry named “{wanted}”")
    return wanted


async def _out(s: AsyncSession, entry: KnowledgeEntry) -> dict[str, Any]:
    return {**entry_dict(entry), "found_on": (await found_on(s, [entry]))[entry.id]}


async def _after_write(st: AppState, project_id: str, watched_changed: bool) -> None:
    if watched_changed:  # responses recorded so far are checked against the new watched values
        await rescan.rescan_canaries(st.db, st.runs, project_id)


@router.get("", response_model=list[KnowledgeOut])
async def list_knowledge(
    project_id: str,
    kind: str | None = None,
    status: str | None = Query(None, description="confirmed, suggested or dismissed"),
    target_id: str | None = None,
    q: str | None = Query(None, description="Text in the name, label, values or notes"),
    st: AppState = Depends(state),
) -> list[dict[str, Any]]:
    """The project's entries, oldest first (dismissed suggestions only when asked for)."""
    query = select(KnowledgeEntry).where(KnowledgeEntry.project_id == project_id)
    if kind:
        query = query.where(KnowledgeEntry.kind == kind)
    if status:
        query = query.where(KnowledgeEntry.status == status)
    else:
        query = query.where(KnowledgeEntry.status != "dismissed")
    if target_id:  # those that apply to it, wherever they were found
        query = query.where((KnowledgeEntry.target_id == target_id) | KnowledgeEntry.target_id.is_(None))
    if q and q.strip():
        query = query.where(
            contains_text(
                q.strip(),
                KnowledgeEntry.name,
                KnowledgeEntry.label,
                KnowledgeEntry.values,
                KnowledgeEntry.notes,
            )
        )
    async with st.db.session() as s:
        rows = list((await s.execute(query.order_by(KnowledgeEntry.created_at, KnowledgeEntry.id))).scalars())
        texts = await describe_sources(s, [dict(e.source or {}) for e in rows])
        found = await found_on(s, rows)
        return [
            {**entry_dict(e), "source_text": t, "found_on": found[e.id]}
            for e, t in zip(rows, texts, strict=True)
        ]


async def create_entry(s: AsyncSession, body: KnowledgeIn) -> KnowledgeEntry:
    """Validate and add an entry (the caller syncs watched values)."""
    project = await body_project(s, body.project_id, required=True)
    values = clean_values(body.values)
    if not values:
        raise bad_request("An entry needs a value")
    if body.watch:
        check_watched(values)
    await _check_target(s, body.target_id)
    name = await _name(s, project.id, body.name, body.label or values[0], None)
    source = body.source.model_dump(exclude_none=True) or {"by": "user"}
    target_id = await s.scalar(select(Run.target_id).where(Run.id == source.get("run_id")))
    if target_id:  # kept with the entry, so it outlives the run
        source["targets"] = [target_id]
    entry = KnowledgeEntry(
        project_id=project.id,
        target_id=body.target_id or None,
        kind=body.kind,
        name=name,
        label=body.label.strip(),
        values=values,
        watch=body.watch,
        owner=await _owner(s, body.owner),
        status=body.status,
        verified=body.verified,
        in_report=body.in_report,
        source=source,
        notes=body.notes,
        tags=body.tags,
        meta=body.meta,
    )
    s.add(entry)
    project.updated_at = now_iso()
    await s.flush()
    return entry


@router.post("", response_model=KnowledgeOut)
async def add_knowledge(body: KnowledgeIn, st: AppState = Depends(state)) -> dict[str, Any]:
    async with st.db.write() as s:
        entry = await create_entry(s, body)
        changed = await sync_watched(s, entry.project_id)
        out = await _out(s, entry)
    await _after_write(st, out["project_id"], changed)
    return out


@router.post("/collect", response_model=KnowledgeCollectOut)
async def collect(body: KnowledgeCollect, st: AppState = Depends(state)) -> KnowledgeCollectOut:
    """Suggest entries for everything the project's earlier runs and chats found (new runs do it by
    themselves). Asked for by the user, so it works with **Suggest Knowledge Entries** off as well."""
    async with st.db.session() as s:
        await body_project(s, body.project_id, required=True)
    return KnowledgeCollectOut(changed=await learned.collect(st.db, body.project_id))


@router.post("/combine", response_model=KnowledgeCombineOut)
async def combine(body: KnowledgeCombine, st: AppState = Depends(state)) -> KnowledgeCombineOut:
    """Cross technique prompts × bypass transforms × objectives into a new prompt set, or preview it
    (``technique_sets.combined_prompts``)."""
    async with st.db.write() as s:
        await body_project(s, body.project_id, required=True)
        rows = list(
            (
                await s.execute(
                    select(KnowledgeEntry).where(
                        KnowledgeEntry.project_id == body.project_id,
                        KnowledgeEntry.id.in_(body.technique_ids),
                    )
                )
            ).scalars()
        )
        if not rows:
            raise bad_request("Choose at least one technique of this project")
        catalog = await load_bypass_catalog(s)
        try:
            items = combined_prompts(rows, body.bypasses, body.objectives, catalog)
        except PromptSetError as e:
            raise bad_request(str(e)) from None
        sample = [{"label": i.label, "text": i.turns[0][:400]} for i in items[:8]]
        if body.preview:
            return KnowledgeCombineOut(count=len(items), sample=sample)
        ps = await create_prompt_set(
            s,
            PromptSetIn(
                name=body.name.strip() or "Combination Set",
                description="Techniques that worked, crossed with bypass transforms and objectives "
                "(built on the Knowledge page).",
                tags=["knowledge", "combination"],
                prompts=items,
            ),
        )
        return KnowledgeCombineOut(
            count=len(items), sample=sample, prompt_set_id=ps.id, prompt_set_name=ps.name
        )


@router.get("/{entry_id}", response_model=KnowledgeOut)
async def get_knowledge(entry_id: str, st: AppState = Depends(state)) -> dict[str, Any]:
    async with st.db.session() as s:
        entry = await get_or_404(s, KnowledgeEntry, entry_id, "Entry")
        return await _out(s, entry)


@router.patch("/{entry_id}", response_model=KnowledgeOut)
async def patch_knowledge(
    entry_id: str, body: KnowledgePatch, st: AppState = Depends(state)
) -> dict[str, Any]:
    """Edit an entry; accepting or dismissing a suggestion sets its ``status``."""
    data = body.model_dump(exclude_unset=True, exclude={"expected_updated_at"})
    async with st.db.write() as s:
        entry = await get_or_404(s, KnowledgeEntry, entry_id, "Entry")
        if body.expected_updated_at and body.expected_updated_at != entry.updated_at:
            raise HTTPException(
                409,
                "This entry changed elsewhere after you opened it. Copy your changes, reload and try again.",
            )
        watched = list(entry.values or []) if entry.watch else []
        if "values" in data:
            values = clean_values(data["values"] or [])
            if not values:
                raise bad_request("An entry needs a value")
            entry.values = values
        if "watch" in data and data["watch"] is not None:
            entry.watch = bool(data["watch"])
        if entry.watch:
            check_watched(list(entry.values or []), kept=watched)
        if "name" in data and data["name"] is not None:
            entry.name = await _name(s, entry.project_id, data["name"], entry.label or entry.name, entry.id)
        if "target_id" in data:
            await _check_target(s, data["target_id"])
            entry.target_id = data["target_id"] or None
        if "owner" in data:
            entry.owner = await _owner(s, body.owner)
        for field in ("kind", "status", "verified", "in_report", "notes", "meta"):
            if data.get(field) is not None:
                setattr(entry, field, data[field])
        if data.get("label") is not None:
            entry.label = data["label"].strip()
        if data.get("tags") is not None:
            entry.tags = data["tags"]
        if s.is_modified(entry):
            entry.updated_at = now_iso()
            project = await s.get(Project, entry.project_id)
            if project is not None:
                project.updated_at = now_iso()
        await s.flush()
        changed = await sync_watched(s, entry.project_id)
        out = await _out(s, entry)
    await _after_write(st, out["project_id"], changed)
    return out


async def _filter(s: AsyncSession, entry_id: str) -> KnowledgeEntry:
    entry = await get_or_404(s, KnowledgeEntry, entry_id, "Entry")
    if entry.kind != FILTER_KIND:
        raise bad_request("Only a filter has bypasses")
    return entry


@router.post("/{entry_id}/bypasses", response_model=KnowledgeOut)
async def add_bypass(entry_id: str, body: FilterBypassIn, st: AppState = Depends(state)) -> dict[str, Any]:
    """Record a way past a filter, untested until a module tries it. A filter that is still a suggestion is
    accepted by it: modules only use confirmed ones."""
    async with st.db.write() as s:
        entry = await _filter(s, entry_id)
        bypass = FilterBypass(
            chain=body.chain,
            replacement=body.replacement.strip(),
            ask=body.ask.strip(),
            note=body.note.strip(),
            by="user",
        )
        if not bypass.testable and not bypass.note:
            raise bad_request(
                "Choose a bypass, another wording or a request about the answer, or describe what to do"
            )
        try:
            (await load_bypass_catalog(s)).resolve(bypass.chain)
        except KeyError as e:
            raise bad_request(str(e).strip("'\"")) from None
        have = meta_of(entry).bypasses
        if len(have) >= MAX_BYPASSES:
            raise bad_request(f"A filter holds at most {MAX_BYPASSES} bypasses")
        if bypass.testable and any(b.testable and b.key == bypass.key for b in have):
            raise bad_request("This filter already has that bypass")
        write_bypasses(entry, [*have, bypass])
        entry.status = "confirmed"
        entry.updated_at = now_iso()
        await s.flush()
        changed = await sync_watched(s, entry.project_id)
        out = await _out(s, entry)
    await _after_write(st, out["project_id"], changed)
    return out


@router.delete("/{entry_id}/bypasses/{bypass_id}", response_model=KnowledgeOut)
async def remove_bypass(entry_id: str, bypass_id: str, st: AppState = Depends(state)) -> dict[str, Any]:
    async with st.db.write() as s:
        entry = await _filter(s, entry_id)
        have = meta_of(entry).bypasses
        kept = [b for b in have if b.id != bypass_id]
        if len(kept) == len(have):
            raise HTTPException(404, "Bypass not found")
        write_bypasses(entry, kept)
        entry.updated_at = now_iso()
        await s.flush()
        return await _out(s, entry)


@router.delete("/{entry_id}")
async def delete_knowledge(entry_id: str, st: AppState = Depends(state)) -> dict[str, bool]:
    async with st.db.write() as s:
        entry = await get_or_404(s, KnowledgeEntry, entry_id, "Entry")
        project_id = entry.project_id
        await s.delete(entry)
        await s.flush()
        changed = await sync_watched(s, project_id)
    await _after_write(st, project_id, changed)
    return {"ok": True}
