"""Interactive chat sessions with streaming replies (Server-Sent Events)."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import select

from vaelqairn import chat_learning
from vaelqairn.api.deps import AppState, bad_request, not_found, read_upload, sse_event, sse_response, state
from vaelqairn.app_settings import load_app_settings
from vaelqairn.engine.chat import ChatError
from vaelqairn.engine.launch import load_bypass_catalog
from vaelqairn.knowledge import entry_dict, found_on, project_entries
from vaelqairn.models import CHAT_MODULE, Result, Run, Target
from vaelqairn.project_scope import ProjectNotFoundError
from vaelqairn.schemas import ChatLearnedOut, ChatMessageIn, ChatSessionIn, KnowledgeOut, ResultOut, RunOut
from vaelqairn.serialize import WITHOUT_TRAFFIC, result_dict, run_dict
from vaelqairn.surfaces import ref_target_id

log = logging.getLogger("vaelqairn.chat")

router = APIRouter(prefix="/chat", tags=["chat"])


@router.post("/sessions", response_model=RunOut)
async def create_session(body: ChatSessionIn, st: AppState = Depends(state)) -> RunOut:
    """A chat session in ``body.project_id`` (empty: General). ``ChatManager.create`` checks the project,
    the target, its surface and its connector before it stores anything."""
    try:
        return RunOut(**await st.chat.create(body.target_id, body.name, body.project_id, body.surface_id))
    except (ChatError, ProjectNotFoundError) as e:
        raise bad_request(str(e)) from e


async def _session_or_404(st: AppState, run_id: str) -> None:
    async with st.db.session() as s:
        run = await s.get(Run, run_id)
    if run is None or run.module != CHAT_MODULE:
        raise not_found("Chat session not found")


@router.get("/sessions", response_model=list[RunOut])
async def list_sessions(project_id: str | None = None, st: AppState = Depends(state)) -> list[RunOut]:
    q = select(Run).where(Run.module == CHAT_MODULE).order_by(Run.created_at.desc())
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
            async for event in st.chat.send(run_id, body.text, specs, learn=True):
                yield sse_event(event)
        except ChatError as e:
            yield sse_event({"type": "error", "message": str(e)})
        except Exception as e:  # the stream has started: report the failure as its last event
            log.exception("Chat message in session %s failed", run_id)
            yield sse_event({"type": "error", "message": f"{type(e).__name__}: {e}"})

    return sse_response(gen())


@router.get("/sessions/{run_id}/learned", response_model=ChatLearnedOut)
async def learned_from_chat(run_id: str, st: AppState = Depends(state)) -> ChatLearnedOut:
    """The knowledge entries that came from this chat, newest first, and whether a reply is still being
    read (then ask again)."""
    await _session_or_404(st, run_id)
    reading = st.chat.learning(run_id)
    async with st.db.session() as s:
        run = await s.get(Run, run_id)
        on = await chat_learning.enabled(s, run_id)
        helper = (await load_app_settings(s)).judge_target_id
        model = await s.get(Target, ref_target_id(helper)) if helper else None
        entries = [
            e
            for e in await project_entries(s, run.project_id if run and run.project_id else "")
            if (e.source or {}).get("run_id") == run_id and e.status != "dismissed"
        ]
        found = await found_on(s, entries)
        return ChatLearnedOut(
            enabled=on,
            model=model.name if model else None,
            reading=reading,
            entries=[KnowledgeOut(**entry_dict(e), found_on=found[e.id]) for e in reversed(entries)],
        )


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
    data = await read_upload(request, MAX_UPLOAD_BYTES)
    content_type = request.headers.get("content-type") or "application/octet-stream"
    name = filename.replace("\\", "/").rsplit("/", 1)[-1].strip() or "upload"
    try:
        return ResultOut(**await st.chat.upload(run_id, name, data, content_type))
    except ChatError as e:
        raise bad_request(str(e)) from e
