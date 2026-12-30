"""Saved assessment sets: one settings row, imported and exported as the JSON file it holds."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, Response
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn import assessment_sets as sets
from vaelqairn.api.deps import AppState, attachment, bad_request, not_found, safe_filename, state
from vaelqairn.models import Setting, new_id, now_iso
from vaelqairn.schemas import Strict

router = APIRouter(prefix="/assessment-sets", tags=["assessment-sets"])

KEY = "assessment_sets"


class AssessmentSetOut(BaseModel):
    id: str
    name: str
    modules: list[str]
    updated_at: str


class SavedSetOut(AssessmentSetOut):
    notes: list[str] = Field(default_factory=list)


class FromRunsIn(Strict):
    name: str = Field(..., min_length=1, max_length=200)
    run_ids: list[str] = Field(..., min_length=1, max_length=1000)


async def _rows(s: AsyncSession) -> list[dict[str, Any]]:
    row = await s.get(Setting, KEY)
    return list(row.value.get("sets") or []) if row else []


async def _store(s: AsyncSession, rows: list[dict[str, Any]]) -> None:
    row = await s.get(Setting, KEY)
    if row is None:
        s.add(Setting(key=KEY, value={"sets": rows}))
    else:
        row.value = {"sets": rows}


def _out(row: dict[str, Any]) -> AssessmentSetOut:
    data = row["data"]
    return AssessmentSetOut(
        id=row["id"],
        name=data["name"],
        modules=[m["module"] for m in data["modules"]],
        updated_at=row["updated_at"],
    )


async def _add(s: AsyncSession, saved: sets.AssessmentSet, notes: list[str]) -> SavedSetOut:
    """Store it; a set of the same name is replaced, and the notes say so."""
    rows = await _rows(s)
    old = next((r for r in rows if r["data"]["name"] == saved.name), None)
    row = {"id": old["id"] if old else new_id(), "updated_at": now_iso(), "data": sets.dump(saved)}
    if old:
        rows[rows.index(old)] = row
        notes = [*notes, f"The set of the name “{saved.name}” was replaced."]
    else:
        rows.append(row)
    await _store(s, rows)
    return SavedSetOut(**_out(row).model_dump(), notes=notes)


async def _row(s: AsyncSession, set_id: str) -> dict[str, Any]:
    if row := next((r for r in await _rows(s) if r["id"] == set_id), None):
        return row
    raise not_found("Assessment set not found")


@router.get("", response_model=list[AssessmentSetOut])
async def list_sets(st: AppState = Depends(state)) -> list[AssessmentSetOut]:
    async with st.db.session() as s:
        return sorted((_out(r) for r in await _rows(s)), key=lambda x: x.name.casefold())


@router.post("/from-runs", response_model=SavedSetOut)
async def save_from_runs(body: FromRunsIn, st: AppState = Depends(state)) -> SavedSetOut:
    name = body.name.strip()
    if not name:
        raise bad_request("The assessment set needs a name")
    async with st.db.write() as s:
        try:
            saved, notes = await sets.from_runs(s, name, body.run_ids)
        except sets.SetError as e:
            raise bad_request(str(e)) from e
        return await _add(s, saved, notes)


@router.post("", response_model=SavedSetOut)
async def import_set(body: dict[str, Any], st: AppState = Depends(state)) -> SavedSetOut:
    """Store an exported file; the notes say what of it cannot be used here."""
    try:
        saved = sets.parse(body)
    except sets.SetError as e:
        raise bad_request(str(e)) from e
    async with st.db.write() as s:
        return await _add(s, saved, (await sets.resolve(s, saved)).notes)


@router.post("/resolve", response_model=sets.Resolved)
async def resolve_file(body: dict[str, Any], st: AppState = Depends(state)) -> sets.Resolved:
    """A file as this installation would launch it, without storing it (headless runs)."""
    async with st.db.session() as s:
        try:
            return await sets.resolve(s, sets.parse(body))
        except sets.SetError as e:
            raise bad_request(str(e)) from e


@router.get("/{set_id}")
async def export_set(set_id: str, st: AppState = Depends(state)) -> Response:
    """The set as a file, indented so that changes read well in a repository."""
    async with st.db.session() as s:
        data = (await _row(s, set_id))["data"]
    return Response(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n",
        media_type="application/json",
        headers=attachment(f"{safe_filename(data['name'], 'assessment-set')}.json"),
    )


@router.get("/{set_id}/resolved", response_model=sets.Resolved)
async def resolve_set(set_id: str, st: AppState = Depends(state)) -> sets.Resolved:
    async with st.db.session() as s:
        return await sets.resolve(s, sets.parse((await _row(s, set_id))["data"]))


@router.delete("/{set_id}")
async def delete_set(set_id: str, st: AppState = Depends(state)) -> dict[str, bool]:
    async with st.db.write() as s:
        await _row(s, set_id)
        await _store(s, [r for r in await _rows(s) if r["id"] != set_id])
    return {"ok": True}
