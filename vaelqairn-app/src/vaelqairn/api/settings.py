"""App-wide settings: the default LLM judge, attacker and embeddings endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.api.deps import AppState, bad_request, state
from vaelqairn.app_settings import (
    DEFAULTED_TARGET_FIELDS,
    helper_target_problem,
    load_app_settings,
    save_app_settings,
)
from vaelqairn.jsonschema import field_title
from vaelqairn.models import Target
from vaelqairn.schemas import AppSettings
from vaelqairn.surfaces import parse_ref, ref_surface

router = APIRouter(prefix="/settings", tags=["settings"])


async def _without_dangling(s: AsyncSession, settings: AppSettings) -> AppSettings:
    """Defaults that point at a deleted target or surface read as empty (``plan_run`` ignores them too),
    so the Settings page never shows, or re-submits, a reference that a save would reject. A default is
    a target id, or ``"<target id>/<surface id>"`` for a surface other than the primary."""
    stale = []
    for f in DEFAULTED_TARGET_FIELDS:
        if ref := getattr(settings, f):
            tid, sid, _account = parse_ref(ref)
            target = await s.get(Target, tid)
            if target is None or ref_surface(target, sid) is None:
                stale.append(f)
    return settings.model_copy(update=dict.fromkeys(stale)) if stale else settings


@router.get("", response_model=AppSettings)
async def get_settings(st: AppState = Depends(state)) -> AppSettings:
    async with st.db.session() as s:
        return await _without_dangling(s, await load_app_settings(s))


async def _save(s: AsyncSession, body: AppSettings, current: AppSettings) -> AppSettings:
    """Validate ``body`` against the stored ``current`` settings and store it (400 on a bad target)."""
    for field in DEFAULTED_TARGET_FIELDS:
        ref = getattr(body, field)
        if not ref:
            continue
        tid, sid, _account = parse_ref(ref)
        target = await s.get(Target, tid)
        surface = ref_surface(target, sid) if target is not None else None
        if target is None or surface is None:
            raise bad_request(f"Default {field_title(field)}: target not found (was it deleted?)")
        # Only a changed field is checked, so an older saved value never blocks saving the others.
        if ref != getattr(current, field) and (why := helper_target_problem(field, target, surface)):
            raise bad_request(f"Default {field_title(field)}: “{target.name}” cannot be used: it {why}")
    await save_app_settings(s, body)
    return body


@router.put("", response_model=AppSettings)
async def update_settings(body: AppSettings, st: AppState = Depends(state)) -> AppSettings:
    """Replace every setting (a field left out becomes empty)."""
    async with st.db.write() as s:
        return await _save(s, body, await load_app_settings(s))


@router.patch("", response_model=AppSettings)
async def patch_settings(body: AppSettings, st: AppState = Depends(state)) -> AppSettings:
    """Change only the fields sent (``null`` empties one); the others keep their stored value, so two
    pages saving different fields don't overwrite each other."""
    async with st.db.write() as s:
        current = await load_app_settings(s)
        # A default whose target is gone reads as empty (as GET shows it), so it can't block the save.
        merged = (await _without_dangling(s, current)).model_copy(update=body.model_dump(exclude_unset=True))
        return await _save(s, AppSettings.model_validate(merged.model_dump()), current)
