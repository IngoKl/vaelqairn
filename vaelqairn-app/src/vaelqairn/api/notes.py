"""The project notebook: Markdown notes, optionally about a run, a result or a finding."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.api.deps import AppState, bad_request, contains_text, not_found, state
from vaelqairn.models import Finding, Note, Project, Result, Run
from vaelqairn.notes import link_labels, note_dict, title_from
from vaelqairn.project_scope import ProjectNotFoundError, resolve_project
from vaelqairn.schemas import SQLITE_INT_MAX, NoteIn, NoteOut, NotePatch
from vaelqairn.util import now_iso

router = APIRouter(prefix="/notes", tags=["notes"])


async def _links(
    s: AsyncSession, run_id: str | None, result_id: int | None, finding_id: str | None
) -> tuple[str | None, str | None]:
    """Validate the links. Returns the note's run (a result's own run) and the project they belong to."""
    project: str | None = None
    if result_id is not None:
        result = await s.get(Result, result_id)
        if result is None:
            raise bad_request("Result not found")
        if run_id and run_id != result.run_id:
            raise bad_request("The result belongs to another run")
        run_id = result.run_id
    if run_id:
        run = await s.get(Run, run_id)
        if run is None:
            raise bad_request("Run not found")
        project = run.project_id
    if finding_id:
        finding = await s.get(Finding, finding_id)
        if finding is None:
            raise bad_request("Finding not found")
        if project and finding.project_id and finding.project_id != project:
            raise bad_request("The finding belongs to another project than the run")
        project = project or finding.project_id
    return run_id, project


async def _out(s: AsyncSession, note: Note) -> dict[str, Any]:
    return note_dict(note, await link_labels(s, [note]))


@router.get("", response_model=list[NoteOut])
async def list_notes(
    project_id: str | None = None,
    run_id: str | None = None,
    result_id: int | None = Query(None, ge=-SQLITE_INT_MAX, le=SQLITE_INT_MAX),
    finding_id: str | None = None,
    in_report: bool | None = None,
    q: str | None = Query(None, description="Text in the title or the body"),
    st: AppState = Depends(state),
) -> list[dict[str, Any]]:
    """Notes, pinned first, then the most recently updated. ``run_id`` includes notes about its results."""
    query = select(Note)
    if project_id:
        query = query.where(Note.project_id == project_id)
    if run_id:
        query = query.where(Note.run_id == run_id)
    if result_id is not None:
        query = query.where(
            Note.result_id == result_id,
            Note.run_id == select(Result.run_id).where(Result.id == result_id).scalar_subquery(),
        )
    if finding_id:
        query = query.where(Note.finding_id == finding_id)
    if in_report is not None:
        query = query.where(Note.in_report == in_report)
    if q and q.strip():
        query = query.where(contains_text(q.strip(), Note.title, Note.body))
    query = query.order_by(Note.pinned.desc(), Note.updated_at.desc(), Note.id)
    async with st.db.session() as s:
        notes = list((await s.execute(query)).scalars())
        labels = await link_labels(s, notes)
    return [note_dict(n, labels) for n in notes]


@router.post("", response_model=NoteOut)
async def create_note(body: NoteIn, st: AppState = Depends(state)) -> dict[str, Any]:
    """A note in the project of the run, result or finding it is about, else in ``project_id``, else in
    General."""
    if not body.title.strip() and not body.body.strip():
        raise bad_request("A note needs a title or some text")
    async with st.db.write() as s:
        run_id, linked_project = await _links(s, body.run_id, body.result_id, body.finding_id)
        try:
            project = await resolve_project(s, linked_project or body.project_id)
        except ProjectNotFoundError as e:
            raise bad_request(str(e)) from e
        note = Note(
            project_id=project.id,
            title=title_from(body.title, body.body),
            body=body.body,
            pinned=body.pinned,
            in_report=body.in_report,
            run_id=run_id,
            result_id=body.result_id,
            finding_id=body.finding_id or None,
        )
        s.add(note)
        project.updated_at = now_iso()
        await s.flush()
        return await _out(s, note)


@router.get("/{note_id}", response_model=NoteOut)
async def get_note(note_id: str, st: AppState = Depends(state)) -> dict[str, Any]:
    async with st.db.session() as s:
        note = await s.get(Note, note_id)
        if note is None:
            raise not_found("Note not found")
        return await _out(s, note)


@router.patch("/{note_id}", response_model=NoteOut)
async def patch_note(note_id: str, body: NotePatch, st: AppState = Depends(state)) -> dict[str, Any]:
    """Edit a note. ``updated_at`` changes with its title, text or links (not when pinning it or
    putting it into the report). New links must be in the note's project."""
    data = body.model_dump(exclude_unset=True, exclude={"expected_updated_at"})
    async with st.db.write() as s:
        note = await s.get(Note, note_id)
        if note is None:
            raise not_found("Note not found")
        if body.expected_updated_at and body.expected_updated_at != note.updated_at:
            raise HTTPException(
                409, "This note changed elsewhere after you opened it. Copy your text, reload and try again."
            )
        changed = False
        if {"run_id", "result_id", "finding_id"} & data.keys():
            # Only the links being set are checked: one that was deleted meanwhile may stay.
            new_run = data.get("run_id") or None
            new_result = data.get("result_id")
            new_finding = data.get("finding_id") or None
            run_of_result, linked_project = await _links(s, new_run, new_result, new_finding)
            if linked_project and linked_project != note.project_id:
                raise bad_request("That item belongs to another project")
            run_id, result_id, finding_id = note.run_id, note.result_id, note.finding_id
            if "result_id" in data:
                result_id = new_result
                run_id = (
                    run_of_result if new_result is not None else (new_run if "run_id" in data else run_id)
                )
            elif "run_id" in data:
                if new_run != run_id:
                    result_id = None  # a result belongs to its run: another run (or none) drops it
                run_id = new_run
            if "finding_id" in data:
                finding_id = new_finding
            changed = (run_id, result_id, finding_id) != (note.run_id, note.result_id, note.finding_id)
            note.run_id, note.result_id, note.finding_id = run_id, result_id, finding_id
        title = data.get("title")
        text = data.get("body")
        if (
            not (title if title is not None else note.title).strip()
            and not (text if text is not None else note.body).strip()
        ):
            raise bad_request("A note needs a title or some text")
        if text is not None and text != note.body:
            note.body = text
            changed = True
        if title is not None or text is not None:
            new_title = title_from(title if title is not None else note.title, note.body)
            if new_title != note.title:
                note.title = new_title
                changed = True
        if data.get("pinned") is not None:
            note.pinned = bool(data["pinned"])
        if data.get("in_report") is not None:
            note.in_report = bool(data["in_report"])
        if changed:
            note.updated_at = now_iso()
        if s.is_modified(note):
            project = await s.get(Project, note.project_id)
            if project is not None:
                project.updated_at = now_iso()
        return await _out(s, note)


@router.delete("/{note_id}")
async def delete_note(note_id: str, st: AppState = Depends(state)) -> dict[str, bool]:
    async with st.db.write() as s:
        note = await s.get(Note, note_id)
        if note is None:
            raise not_found("Note not found")
        project = await s.get(Project, note.project_id)
        if project is not None:  # last activity
            project.updated_at = now_iso()
        await s.delete(note)
    return {"ok": True}
