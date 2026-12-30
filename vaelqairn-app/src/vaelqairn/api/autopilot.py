"""Autopilot sessions: start, watch, control and export them."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response, StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from vaelqairn.api.deps import (
    AppState,
    attachment,
    bad_request,
    get_or_404,
    not_found,
    safe_filename,
    sse_event,
    sse_live,
    sse_response,
    state,
)
from vaelqairn.autopilot.journal import account_dict, session_dict, step_dict
from vaelqairn.autopilot.manager import AutopilotError
from vaelqairn.autopilot.schemas import (
    ApplicationIn,
    BrowserOut,
    GuidanceIn,
    PasswordOut,
    ResumeIn,
    SessionDetailOut,
    SessionIn,
    SessionOut,
    StepDetailOut,
)
from vaelqairn.autopilot.session_log import markdown_export
from vaelqairn.browser.available import availability
from vaelqairn.models import (
    AUTOPILOT_ACTIVE,
    AutopilotAccount,
    AutopilotSession,
    AutopilotStep,
    Note,
    Target,
)
from vaelqairn.project_scope import ProjectNotFoundError
from vaelqairn.schemas import DbInt

router = APIRouter(prefix="/autopilot/sessions", tags=["autopilot"])
browser_router = APIRouter(prefix="/autopilot/browser", tags=["autopilot"])


@browser_router.get("", response_model=BrowserOut)
async def browser() -> BrowserOut:
    """Whether a session on a web application can open a browser here, and what is missing if not."""
    can = availability()
    return BrowserOut(available=can.ok, problem=can.problem, browser=can.browser)


async def _session_or_404(s: AsyncSession, session_id: str) -> AutopilotSession:
    return await get_or_404(s, AutopilotSession, session_id, "Autopilot session")


async def _names(s: AsyncSession, sessions: list[AutopilotSession]) -> dict[str, str]:
    ids = {t for session in sessions for t in session.target_ids or []}
    rows = (await s.execute(select(Target.id, Target.name).where(Target.id.in_(ids)))).all()
    return {row.id: row.name for row in rows}


async def _steps(s: AsyncSession, session_id: str, *, full: bool = False) -> list[dict[str, Any]]:
    # Every prompt and reply of a long session is megabytes: a list only says which steps have some.
    known = func.coalesce(func.json_type(AutopilotStep.exchange), "null") != "null"
    query = select(AutopilotStep, known).where(AutopilotStep.session_id == session_id)
    if not full:
        query = query.options(defer(AutopilotStep.exchange))
    rows = (await s.execute(query.order_by(AutopilotStep.seq))).all()
    return [step_dict(step, full=full, has_exchange=bool(has)) for step, has in rows]


async def _accounts(s: AsyncSession, session_id: str) -> list[dict[str, Any]]:
    query = select(AutopilotAccount).where(AutopilotAccount.session_id == session_id)
    rows = (await s.execute(query.order_by(AutopilotAccount.created_at, AutopilotAccount.id))).scalars()
    return [account_dict(a) for a in rows]


async def _detail(st: AppState, session_id: str, *, full: bool = False) -> dict[str, Any]:
    async with st.db.session() as s:
        session = await _session_or_404(s, session_id)
        names = await _names(s, [session])
        known = st.autopilot.passwords.get(session_id, {})
        return {
            **session_dict(session, names, known),
            "accounts": await _accounts(s, session_id),
            "steps": await _steps(s, session_id, full=full),
        }


@router.get("", response_model=list[SessionOut])
async def list_sessions(project_id: str | None = None, st: AppState = Depends(state)) -> list[dict[str, Any]]:
    query = select(AutopilotSession).order_by(AutopilotSession.created_at.desc(), AutopilotSession.id)
    if project_id:
        query = query.where(AutopilotSession.project_id == project_id)
    async with st.db.session() as s:
        sessions = list((await s.execute(query)).scalars())
        names = await _names(s, sessions)
    return [session_dict(session, names) for session in sessions]


@router.post("", response_model=SessionDetailOut)
async def create_session(body: SessionIn, st: AppState = Depends(state)) -> dict[str, Any]:
    """Start a session in ``project_id`` (empty: General). It works in the background; watch ``events``."""
    try:
        session = await st.autopilot.create(body)
    except (AutopilotError, ProjectNotFoundError) as e:
        raise bad_request(str(e)) from e
    return await _detail(st, session.id)


@router.get("/{session_id}", response_model=SessionDetailOut)
async def get_session(session_id: str, st: AppState = Depends(state)) -> dict[str, Any]:
    return await _detail(st, session_id)


@router.get("/{session_id}/steps/{step_id}", response_model=StepDetailOut)
async def get_step(session_id: str, step_id: DbInt, st: AppState = Depends(state)) -> dict[str, Any]:
    """A step with the planner's prompt and replies."""
    async with st.db.session() as s:
        step = await s.get(AutopilotStep, step_id)
        if step is None or step.session_id != session_id:
            raise not_found("Step not found")
        return step_dict(step, full=True)


@router.get("/{session_id}/steps/{step_id}/screenshot")
async def get_screenshot(session_id: str, step_id: DbInt, st: AppState = Depends(state)) -> Response:
    """What the browser showed after the step, as a JPEG."""
    async with st.db.session() as s:
        query = select(AutopilotStep.screenshot).where(
            AutopilotStep.id == step_id, AutopilotStep.session_id == session_id
        )
        image = (await s.execute(query)).scalar_one_or_none()
    if image is None:
        raise not_found("This step has no screenshot")
    # A step's picture never changes.
    return Response(
        image, media_type="image/jpeg", headers={"Cache-Control": "private, max-age=31536000, immutable"}
    )


def _ended(event: dict[str, Any]) -> bool:
    """Whether the event says that the session is over."""
    return event["type"] == "session" and event["session"]["status"] not in AUTOPILOT_ACTIVE


@router.get("/{session_id}/events")
async def session_events(
    session_id: str, request: Request, st: AppState = Depends(state)
) -> StreamingResponse:
    """The session live: a ``snapshot`` first, then every new or changed ``step`` and ``session``."""

    async def gen() -> AsyncIterator[str]:
        queue = st.autopilot.hub.subscribe(
            session_id
        )  # before the snapshot, so that nothing falls in between
        try:
            try:
                snapshot = await _detail(st, session_id)
            except HTTPException as e:
                yield sse_event({"type": "error", "message": str(e.detail)})
                return
            yield sse_event({"type": "snapshot", "session": snapshot})
            if snapshot["status"] not in AUTOPILOT_ACTIVE:
                return
            async for line in sse_live(request, queue, _ended):
                yield line
        finally:
            st.autopilot.hub.unsubscribe(session_id, queue)

    return sse_response(gen())


@router.post("/{session_id}/resume", response_model=SessionDetailOut)
async def resume_session(
    session_id: str, body: ResumeIn | None = None, st: AppState = Depends(state)
) -> dict[str, Any]:
    """Go on after a pause, or where an interrupted session was cut off. The latter needs the passwords of its
    logins again (``missing_passwords``)."""
    async with st.db.session() as s:
        await _session_or_404(s, session_id)
    try:
        await st.autopilot.resume(session_id, body.passwords if body else None)
    except AutopilotError as e:
        raise HTTPException(status_code=409, detail=str(e)) from e
    return await _detail(st, session_id)


@router.get("/{session_id}/accounts/{account_id}/password", response_model=PasswordOut)
async def account_password(session_id: str, account_id: str, st: AppState = Depends(state)) -> dict[str, str]:
    """The password of an account the session created, to log in to it yourself."""
    async with st.db.session() as s:
        account = await s.get(AutopilotAccount, account_id)
        if account is None or account.session_id != session_id or not account.password:
            raise not_found("No password is stored for this account")
        return {"password": account.password}


@router.post("/{session_id}/clean-up", response_model=SessionDetailOut)
async def clean_up_session(
    session_id: str, account_id: str | None = None, st: AppState = Depends(state)
) -> dict[str, Any]:
    """Delete the accounts the session created in the application (``account_id``: only this one). Each result is
    a step of the session."""
    async with st.db.session() as s:
        await _session_or_404(s, session_id)
    try:
        await st.autopilot.clean_up(session_id, account_id)
    except AutopilotError as e:
        raise HTTPException(status_code=409, detail=str(e)) from e
    return await _detail(st, session_id)


@router.post("/{session_id}/accounts/{account_id}/mark-deleted", response_model=SessionDetailOut)
async def mark_account_deleted(
    session_id: str, account_id: str, st: AppState = Depends(state)
) -> dict[str, Any]:
    """Note that an account Clean Up could not delete is gone from the application. Discards its password."""
    async with st.db.session() as s:
        await _session_or_404(s, session_id)
    try:
        await st.autopilot.mark_deleted(session_id, account_id)
    except AutopilotError as e:
        raise HTTPException(status_code=409, detail=str(e)) from e
    return await _detail(st, session_id)


@router.post("/{session_id}/{action}", response_model=SessionDetailOut)
async def control_session(
    session_id: str, action: Literal["pause", "stop"], st: AppState = Depends(state)
) -> dict[str, Any]:
    """Pause after the current step, or end the session (its test log is written either way)."""
    async with st.db.session() as s:
        await _session_or_404(s, session_id)
    try:
        await getattr(st.autopilot, action)(session_id)
    except AutopilotError as e:
        raise HTTPException(status_code=409, detail=str(e)) from e
    return await _detail(st, session_id)


@router.put("/{session_id}/guidance", response_model=SessionDetailOut)
async def guide_session(session_id: str, body: GuidanceIn, st: AppState = Depends(state)) -> dict[str, Any]:
    """Tell the planner something it takes into account in every later decision."""
    async with st.db.session() as s:
        await _session_or_404(s, session_id)
    if not body.text.strip():
        raise bad_request("The guidance is empty")
    try:
        await st.autopilot.guide(session_id, body.text)
    except AutopilotError as e:
        raise HTTPException(status_code=409, detail=str(e)) from e
    return await _detail(st, session_id)


@router.patch("/{session_id}/application", response_model=SessionDetailOut)
async def describe_application(
    session_id: str, body: ApplicationIn, st: AppState = Depends(state)
) -> dict[str, Any]:
    """Correct what the session takes the application to be, or leave it out of the project's report."""
    async with st.db.session() as s:
        await _session_or_404(s, session_id)
    try:
        model = body.application.model_dump() if body.application else None
        await st.autopilot.describe(session_id, model, body.in_report)
    except AutopilotError as e:
        raise HTTPException(status_code=409, detail=str(e)) from e
    return await _detail(st, session_id)


@router.delete("/{session_id}")
async def delete_session(session_id: str, st: AppState = Depends(state)) -> dict[str, bool]:
    """Delete the session's record. Its runs, chats and test log stay in the project."""
    async with st.db.write() as s:
        session = await _session_or_404(s, session_id)
        if session.status in AUTOPILOT_ACTIVE or session_id in st.autopilot.cleaning:
            raise HTTPException(status_code=409, detail="Stop the session first")
        await s.delete(session)
    return {"ok": True}


@router.get("/{session_id}/export")
async def export_session(
    session_id: str,
    fmt: Literal["md", "json"] = Query("md", alias="format"),
    st: AppState = Depends(state),
) -> Response:
    """The complete journal: as Markdown, or as JSON with the planner's prompts and replies."""
    data = await _detail(st, session_id, full=fmt == "json")
    name = f"{safe_filename(data['name'], 'autopilot')}.{fmt}"
    if fmt == "json":
        text = json.dumps({"vaelqairn_autopilot": 1, **data}, ensure_ascii=False, indent=2)
        return Response(text, media_type="application/json", headers=attachment(name))
    async with st.db.session() as s:
        note = await s.get(Note, data["note_id"]) if data["note_id"] else None
    text = markdown_export(data, data["steps"], note.body if note else "")
    return Response(text, media_type="text/markdown", headers=attachment(name))
