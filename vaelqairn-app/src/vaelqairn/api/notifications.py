"""The notifications in the sidebar (``vaelqairn.notifications``)."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, func, select, update

from vaelqairn.api.deps import AppState, state
from vaelqairn.models import Notification, Run
from vaelqairn.schemas import DbInt

router = APIRouter(prefix="/notifications", tags=["notifications"])

SHOWN = 50


class NotificationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    #: ``run``, ``assessment``, ``autopilot`` or ``benchmark``.
    kind: str
    tone: str
    title: str
    body: str
    project_id: str | None
    #: The run or Autopilot session it is about.
    ref: str | None
    read: bool
    created_at: str


class NotificationList(BaseModel):
    #: The newest first.
    items: list[NotificationOut]
    unread: int


class ReadIn(BaseModel):
    #: Empty: all of them.
    ids: list[DbInt] | None = Field(default=None, max_length=1000)


@router.get("", response_model=NotificationList)
async def list_notifications(st: AppState = Depends(state)) -> NotificationList:
    async with st.db.session() as s:
        rows = (await s.execute(select(Notification).order_by(Notification.id.desc()).limit(SHOWN))).scalars()
        items = [NotificationOut.model_validate(n) for n in rows]
        unread = await s.scalar(select(func.count()).where(Notification.read.is_(False)))
        # A run may have moved to another project since.
        ids = [n.ref for n in items if n.kind == "run" and n.ref]
        found = await s.execute(select(Run.id, Run.project_id).where(Run.id.in_(ids)))
        homes = {r.id: r.project_id for r in found}
    for n in items:
        if n.kind == "run" and n.ref:
            n.project_id = homes.get(n.ref)
            n.ref = n.ref if n.ref in homes else None  # deleted: nothing to open
    return NotificationList(items=items, unread=unread or 0)


@router.post("/read", response_model=NotificationList)
async def mark_read(body: ReadIn, st: AppState = Depends(state)) -> NotificationList:
    query = update(Notification).values(read=True)
    async with st.db.write() as s:
        await s.execute(query if body.ids is None else query.where(Notification.id.in_(body.ids)))
    return await list_notifications(st)


@router.delete("", response_model=NotificationList)
async def clear_notifications(st: AppState = Depends(state)) -> NotificationList:
    async with st.db.write() as s:
        await s.execute(delete(Notification))
    return await list_notifications(st)
