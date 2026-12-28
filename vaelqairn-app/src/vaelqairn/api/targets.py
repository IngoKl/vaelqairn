"""Targets: AI systems and the surfaces (interfaces) they are reached through."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import func, select

from vaelqairn import registry
from vaelqairn import target_editing as editing
from vaelqairn.api.deps import (
    AppState,
    attachment,
    bad_request,
    get_or_404,
    not_found,
    safe_filename,
    state,
)
from vaelqairn.app_settings import clear_target_defaults
from vaelqairn.connectors.outline import Outline, outline_of
from vaelqairn.engine.connect import account_config, build_connector, run_refs
from vaelqairn.engine.connection_test import run_connection_test
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.engine.conversation_check import check_conversations
from vaelqairn.engine.errors import LaunchError
from vaelqairn.helper_models import HELPER, Purpose
from vaelqairn.models import ACTIVE_STATUSES, CHAT_MODULE, Project, Run, Target
from vaelqairn.project_scope import forget_target
from vaelqairn.schemas import (
    ConversationCheckOut,
    ModelList,
    Strict,
    TargetDefaults,
    TargetExport,
    TargetIn,
    TargetOut,
    TargetTestIn,
    TargetTestOut,
)
from vaelqairn.surfaces import (
    CONVERSATIONAL,
    get_surface,
    parse_ref,
    set_conversations,
)
from vaelqairn.target_editing import target_out
from vaelqairn.target_profile import TargetProfile, profile_of

router = APIRouter(prefix="/targets", tags=["targets"])


class TargetUsage(BaseModel):
    """What uses a target (shown before deleting it)."""

    runs: int = 0
    chats: int = 0
    projects: int = 0
    #: Queued or running runs on the target (as target or helper): they block the delete.
    active_runs: int = 0


@contextmanager
def _refusing() -> Iterator[None]:
    """The refusals of ``target_editing`` as HTTP errors: a 422 that names the config fields, else a 400."""
    try:
        yield
    except editing.ConfigError as e:
        raise HTTPException(status_code=422, detail=e.detail) from e
    except editing.TargetError as e:
        raise bad_request(str(e)) from e


async def _checked(body: TargetIn) -> str:
    """The target's name, once its patterns were checked."""
    with _refusing():
        await editing.check_signatures(body)
        return editing.target_name(body)


@router.get("", response_model=list[TargetOut])
async def list_targets(st: AppState = Depends(state)) -> list[TargetOut]:
    async with st.db.session() as s:
        rows = (await s.execute(select(Target).order_by(Target.name))).scalars().all()
    return [target_out(t) for t in rows]


@router.post("", response_model=TargetOut)
async def create_target(body: TargetIn, st: AppState = Depends(state)) -> TargetOut:
    t = Target(name=await _checked(body), notes=body.notes)
    with _refusing():
        editing.apply(t, body, creating=True)
    async with st.db.write() as s:
        s.add(t)
    return target_out(t)


@router.get("/{target_id}", response_model=TargetOut)
async def get_target(target_id: str, st: AppState = Depends(state)) -> TargetOut:
    async with st.db.session() as s:
        t = await get_or_404(s, Target, target_id, "Target")
    return target_out(t)


@router.put("/{target_id}", response_model=TargetOut)
async def update_target(target_id: str, body: TargetIn, st: AppState = Depends(state)) -> TargetOut:
    name = await _checked(body)
    async with st.db.write() as s:
        t = await get_or_404(s, Target, target_id, "Target")
        if body.expected_updated_at and body.expected_updated_at != t.updated_at:
            raise HTTPException(
                409,
                "This target was changed elsewhere (another tab?) after you opened it. Reload it, then "
                "make your changes again.",
            )
        with _refusing():
            editing.apply(t, body, creating=False)
        t.name = name
        t.notes = body.notes
    return target_out(t)


async def _active_runs_using(s: Any, target_id: str) -> list[Run]:
    """Queued or running runs that talk to the target: as their target, or as a judge, embedding,
    observer or other helper model named in their parameters (``connect.run_refs``)."""
    rows = (await s.execute(select(Run).where(Run.status.in_(ACTIVE_STATUSES)))).scalars().all()
    return [
        r
        for r in rows
        if r.target_id == target_id
        or any(parse_ref(ref)[0] == target_id for ref in run_refs(r.module, (r.params or {}).get("module")))
    ]


@router.get("/{target_id}/usage", response_model=TargetUsage)
async def target_usage(target_id: str, st: AppState = Depends(state)) -> TargetUsage:
    """What deleting the target affects: its runs and chats, the projects that list it, and runs that
    are still active on it (which block the delete)."""
    async with st.db.session() as s:
        await get_or_404(s, Target, target_id, "Target")
        counts = dict(
            (
                await s.execute(
                    select(Run.module == CHAT_MODULE, func.count())
                    .where(Run.target_id == target_id)
                    .group_by(Run.module == CHAT_MODULE)
                )
            ).all()
        )
        projects = sum(
            1 for p in (await s.execute(select(Project))).scalars() if target_id in (p.target_ids or [])
        )
        active = len(await _active_runs_using(s, target_id))
    return TargetUsage(
        runs=int(counts.get(False, 0)), chats=int(counts.get(True, 0)), projects=projects, active_runs=active
    )


@router.get("/{target_id}/profile", response_model=TargetProfile)
async def target_profile(target_id: str, st: AppState = Depends(state)) -> TargetProfile:
    """What runs found out about the target, in every project (``vaelqairn.target_profile``)."""
    async with st.db.session() as s:
        await get_or_404(s, Target, target_id, "Target")
        return await profile_of(s, target_id)


@router.delete("/{target_id}")
async def delete_target(target_id: str, st: AppState = Depends(state)) -> dict[str, bool]:
    async with st.db.write() as s:
        t = await get_or_404(s, Target, target_id, "Target")
        if active := await _active_runs_using(s, target_id):
            # The run would fail part-way (e.g. its judge or second-account session can't be opened).
            names = ", ".join(f'"{r.name}"' for r in active[:3]) + (" …" if len(active) > 3 else "")
            raise HTTPException(
                409,
                f"{len(active)} run{'s' if len(active) != 1 else ''} still using this target "
                f"({names}). Wait for {'them' if len(active) != 1 else 'it'} to finish or cancel "
                f"{'them' if len(active) != 1 else 'it'}, then delete the target.",
            )
        await s.delete(t)
        # A default judge, attacker or embeddings endpoint that no longer exists would block saving Settings.
        await clear_target_defaults(s, target_id)
        await forget_target(s, target_id)
    return {"ok": True}


@router.post("/{target_id}/duplicate", response_model=TargetOut)
async def duplicate_target(
    target_id: str, purpose: Purpose | None = None, st: AppState = Depends(state)
) -> TargetOut:
    """A copy in the same list, or with another ``purpose`` in the other one, where it keeps its name."""
    async with st.db.write() as s:
        t = await get_or_404(s, Target, target_id, "Target")
        copy_ = editing.duplicate(t, purpose)
        s.add(copy_)
    return target_out(copy_)


class MoveIn(BaseModel):
    purpose: Purpose


@router.post("/{target_id}/move", response_model=TargetOut)
async def move_target(target_id: str, body: MoveIn, st: AppState = Depends(state)) -> TargetOut:
    """Between the targets and the helper models. Its runs stay; a helper model leaves the projects that listed
    it, and a target is no default judge, attacker, planner or embeddings model any more."""
    async with st.db.write() as s:
        t = await get_or_404(s, Target, target_id, "Target")
        if t.purpose != body.purpose:
            t.purpose = body.purpose
            if body.purpose == HELPER:
                await forget_target(s, target_id)
            else:
                await clear_target_defaults(s, target_id)
    return target_out(t)


async def _unsaved_config(st: AppState, body: TargetTestIn) -> dict[str, Any]:
    """The editor's (unsaved) config with its masked secrets filled in (``target_editing.unsaved_config``)."""
    async with st.db.session() as s:
        with _refusing():
            return await editing.unsaved_config(s, body)


class OutlineIn(Strict):
    connector_type: str
    config: dict[str, Any]


@router.post("/outline", response_model=Outline)
async def outline(body: OutlineIn) -> Outline:
    """How a target with this configuration works, saved or not (``connectors/outline.py``). Sends nothing."""
    try:
        return outline_of(registry.get_connector(body.connector_type), body.config)
    except (registry.NotRegisteredError, ValueError) as e:
        raise bad_request(str(e)) from e


@router.post("/test", response_model=TargetTestOut)
async def test_config(body: TargetTestIn, st: AppState = Depends(state)) -> TargetTestOut:
    config = await _unsaved_config(st, body)
    return await run_connection_test(st.runs.transport, body.connector_type or "", config, body.message)


class SurfaceRefIn(Strict):
    #: Empty: the primary.
    surface_id: str | None = None


@router.post("/check-conversations", response_model=ConversationCheckOut)
async def check_unsaved_conversations(
    body: TargetTestIn, st: AppState = Depends(state)
) -> ConversationCheckOut:
    """Whether the system keeps conversations apart, with the editor's (unsaved) config."""
    config = await _unsaved_config(st, body)
    return await check_conversations(st.runs.transport, body.connector_type or "", config)


@router.post("/{target_id}/check-conversations", response_model=ConversationCheckOut)
async def check_saved_conversations(
    target_id: str, body: SurfaceRefIn, st: AppState = Depends(state)
) -> ConversationCheckOut:
    """The same for a saved target's surface; the answer is stored in its defaults."""
    async with st.db.session() as s:
        t = await get_or_404(s, Target, target_id, "Target")
    if (surface := get_surface(t, body.surface_id)) is None:
        raise not_found("Surface not found")
    if surface.kind not in CONVERSATIONAL:
        raise bad_request("Only a surface that chats has conversations")
    pacing = st.runs.pacing_for(t, surface)
    if pacing and (holder := st.runs.turns.holder(pacing[1])):
        raise HTTPException(409, f"“{holder}” is using this system: check it when the run has finished.")
    defaults = TargetDefaults.model_validate(surface.effective_defaults(t.defaults))
    async with st.runs.turns.take([pacing[1]] if pacing else [], "Check Conversations"):
        found = await check_conversations(
            st.runs.transport,
            surface.connector_type,
            account_config(t, "primary", surface),
            rate=defaults.rate_limit,
            rate_unit=defaults.rate_unit,
            pacing=pacing,
            timeout_s=defaults.timeout_s,
        )
    if found.handling and not surface.derived:
        async with st.db.write() as s:
            if (t := await s.get(Target, target_id)) is not None:
                set_conversations(t, surface.id, found.handling)
    return found


@router.post("/models", response_model=ModelList)
async def list_models(body: TargetTestIn, st: AppState = Depends(state)) -> ModelList:
    """Ask the system which models it offers. ``models`` is null when it cannot tell us."""
    config = await _unsaved_config(st, body)
    try:
        connector = build_connector({"connector_type": body.connector_type, "config": config})
    except LaunchError as e:
        return ModelList(models=None, error=str(e))
    session = ConnectorSession(connector, transport=st.runs.transport)
    try:
        async with asyncio.timeout(min(20.0, connector.timeout_s)):
            await session.ensure_setup()
            models = await connector.list_models(session.hook_ctx())
        return ModelList(models=models)
    except TimeoutError:
        return ModelList(models=None, error="Model listing timed out")
    except Exception as e:  # noqa: BLE001  shown next to the model field instead of a 500
        return ModelList(models=None, error=session.scrub(f"{type(e).__name__}: {e}"))
    finally:
        await session.aclose()


@router.post("/{target_id}/test", response_model=TargetTestOut)
async def test_target(target_id: str, body: TargetTestIn, st: AppState = Depends(state)) -> TargetTestOut:
    async with st.db.session() as s:
        t = await get_or_404(s, Target, target_id, "Target")
    surface = get_surface(t, body.surface_id)
    if surface is None:
        raise not_found("Surface not found")
    try:
        config = account_config(t, body.account, surface)
    except LaunchError as e:
        raise bad_request(str(e)) from e
    # The pacing timeout (target and surface defaults), as runs apply it.
    timeout = surface.effective_defaults(t.defaults).get("timeout_s")
    return await run_connection_test(
        st.runs.transport,
        surface.connector_type,
        config,
        body.message,
        surface.kind,
        float(timeout) if timeout else None,
    )


# --- export / import ---------------------------------------------------------------------------
@router.get("/{target_id}/export", response_model=TargetExport)
async def export_target(target_id: str, st: AppState = Depends(state)) -> JSONResponse:
    async with st.db.session() as s:
        t = await get_or_404(s, Target, target_id, "Target")
    data = editing.exported(t)
    filename = f"{safe_filename(t.name, 'target')}.target.json"
    return JSONResponse(data.model_dump(mode="json"), headers=attachment(filename))


@router.post("/import", response_model=TargetOut)
async def import_target(body: TargetExport, st: AppState = Depends(state)) -> TargetOut:
    """A file with ``surfaces`` imports them all; one without imports its primary only."""
    values, unread = editing.imported(body)
    created = await create_target(values, st)
    return created.model_copy(update={"import_warnings": body.import_warnings(unread)})
