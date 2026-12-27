"""Interactive chat sessions with streaming replies (Server-Sent Events)."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import select

from vaelqairn.api.deps import (
    WITHOUT_TRAFFIC,
    AppState,
    bad_request,
    not_found,
    sse_event,
    sse_response,
    state,
)
from vaelqairn.engine.chat import ChatError, chat_surface
from vaelqairn.engine.launch import LaunchError, build_connector, load_bypass_catalog
from vaelqairn.models import Project, Result, Run, Target
from vaelqairn.project_scope import ProjectNotFoundError
from vaelqairn.registry import not_installed
from vaelqairn.schemas import ChatMessageIn, ChatSessionIn, ResultOut, RunOut
from vaelqairn.serialize import result_dict, run_dict

log = logging.getLogger("vaelqairn.chat")

router = APIRouter(prefix="/chat", tags=["chat"])


@router.post("/sessions", response_model=RunOut)
async def create_session(body: ChatSessionIn, st: AppState = Depends(state)) -> RunOut:
    # Check the connector first: the session is stored before it connects, so a target whose plugin
    # is gone or whose config is invalid would otherwise leave an empty session behind (and a 500).
    async with st.db.session() as s:
        target = await s.get(Target, body.target_id)
        project = await s.get(Project, body.project_id) if body.project_id else None
    if body.project_id and project is None:
        raise bad_request("Project not found")
    if target is None:
        raise bad_request("Target not found")
    try:
        surface = chat_surface(target, body.surface_id)
    except ChatError as e:
        raise bad_request(str(e)) from e
    try:
        build_connector(surface)
    except LaunchError as e:
        raise bad_request(str(e).strip("'\"")) from e
    except KeyError as e:
        raise bad_request(not_installed(surface.connector_type)) from e
    try:
        return RunOut(**await st.chat.create(body.target_id, body.name, body.project_id, surface.id))
    except ProjectNotFoundError as e:
        raise bad_request(str(e)) from e
    except ChatError as e:
        raise bad_request(str(e)) from e


async def _session_or_404(st: AppState, run_id: str) -> None:
    async with st.db.session() as s:
        run = await s.get(Run, run_id)
    if run is None or run.module != "chat":
        raise not_found("Chat session not found")


@router.get("/sessions", response_model=list[RunOut])
async def list_sessions(project_id: str | None = None, st: AppState = Depends(state)) -> list[RunOut]:
    q = select(Run).where(Run.module == "chat").order_by(Run.created_at.desc())
    if project_id:
        q = q.where(Run.project_id == project_id)
    async with st.db.session() as s:
        rows = (await s.execute(q)).scalars().all()
    return [RunOut(**run_dict(r)) for r in rows]


@router.get("/sessions/{run_id}/messages", response_model=list[ResultOut])
async def messages(run_id: str, st: AppState = Depends(state)) -> list[ResultOut]:
    await _session_or_404(st, run_id)
    async with st.db.session() as s:
        rows = (
            (
                await s.execute(
                    select(Result)
                    .where(Result.run_id == run_id)
                    .order_by(Result.seq, Result.id)
                    .options(*WITHOUT_TRAFFIC)
                )
            )
            .scalars()
            .all()
        )
    return [ResultOut(**result_dict(r)) for r in rows]


@router.post("/sessions/{run_id}/messages")
async def send_message(run_id: str, body: ChatMessageIn, st: AppState = Depends(state)) -> StreamingResponse:
    await _session_or_404(st, run_id)
    specs: list[dict[str, Any]] = []
    if body.bypasses:
        async with st.db.session() as s:
            catalog = await load_bypass_catalog(s)
        try:
            specs = catalog.resolve(body.bypasses)
        except KeyError as e:
            raise bad_request(str(e).strip("'\"")) from e

    async def gen() -> AsyncIterator[str]:
        try:
            async for event in st.chat.send(run_id, body.text, specs):
                yield sse_event(event)
        except ChatError as e:
            yield sse_event({"type": "error", "message": str(e)})
        except Exception as e:  # the stream has started: report the failure as its last event
            log.exception("Chat message in session %s failed", run_id)
            yield sse_event({"type": "error", "message": f"{type(e).__name__}: {e}"})

    return sse_response(gen())


#: Larger files are refused before they reach the target.
MAX_UPLOAD_BYTES = 25_000_000


@router.get("/sessions/{run_id}/capabilities")
async def capabilities(run_id: str, st: AppState = Depends(state)) -> dict[str, Any]:
    """What the chat's target supports beyond messages: ``{"upload": true, "accepts": ["image/png"]}``
    (``accepts`` is null when the file types are unknown). ``error`` says why
    the conversation cannot continue (the target was deleted, its plugin is gone, it is no longer a
    chat system), so the chat can say so before a message is typed."""
    await _session_or_404(st, run_id)
    try:
        return await st.chat.capabilities(run_id)
    except ChatError as e:  # nothing to offer, and nothing can be sent
        return {"upload": False, "error": str(e)}


@router.post("/sessions/{run_id}/uploads", response_model=ResultOut)
async def upload_file(
    run_id: str,
    request: Request,
    filename: str = Query(..., min_length=1, max_length=255),
    st: AppState = Depends(state),
) -> ResultOut:
    """Upload a file to the chat's target. The body is the raw file, its ``Content-Type`` the file's
    type. Saved as a result like a message (``meta.upload`` holds the id the target gave it), which
    later messages can refer to (``{{upload_id}}``)."""
    await _session_or_404(st, run_id)
    too_large = HTTPException(413, f"File too large (max {MAX_UPLOAD_BYTES // 1_000_000} MB)")
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_UPLOAD_BYTES:  # refused before reading the body
        raise too_large
    data = bytearray()
    async for chunk in request.stream():
        data += chunk
        if len(data) > MAX_UPLOAD_BYTES:
            raise too_large
    if not data:
        raise bad_request("The file is empty")
    content_type = request.headers.get("content-type") or "application/octet-stream"
    name = filename.replace("\\", "/").rsplit("/", 1)[-1].strip() or "upload"
    try:
        return ResultOut(**await st.chat.upload(run_id, name, bytes(data), content_type))
    except ChatError as e:
        raise bad_request(str(e)) from e


@router.post("/sessions/{run_id}/close")
async def close_session(run_id: str, st: AppState = Depends(state)) -> dict[str, bool]:
    await st.chat.close(run_id)
    return {"ok": True}
