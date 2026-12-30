"""Storing one response, the only way a result row is written (for runs and chat sessions alike), and deleting
what runs recorded."""

from __future__ import annotations

import asyncio
from typing import Any

from sqlalchemy import Select, delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn import canaries, detection, learned
from vaelqairn.db import rowcount
from vaelqairn.detection import signatures_of
from vaelqairn.detection_settings import settings_of
from vaelqairn.models import (
    BeaconAgent,
    BeaconHit,
    BeaconMcpServer,
    BeaconPage,
    BeaconToken,
    Project,
    Result,
    Run,
    Target,
)
from vaelqairn.util import jsonable


async def insert_result(s: AsyncSession, run_id: str, row: dict[str, Any]) -> Result:
    """Write one result row: the one way results are stored (``DbRecorder.save`` for runs, the chat
    engine for chat sessions). The row is checked for the project's planted canaries
    (``canaries.mark_row``, then ``canaries.drop_typed_earlier``) and its detection
    (``detection.mark_row``: the target's block signatures, secret scan, patterns) first; knowledge
    suggestions for new detected values and for the documents the system's retrieval reported follow the
    insert.
    ``row`` is updated in place (storable values, the checks' additions).

    The settings of all three checks come from one query per row (read live, not cached: a canary
    planted or a pattern added during a run applies to the next response). Reading the row (a reply can
    be megabytes) is done in a worker thread, so the app keeps answering meanwhile; the caller's write
    session stays open, which keeps the settings and the insert one step for every other writer."""
    # A module may have added to the row (extra, variables): keep everything storable.
    row.update({k: jsonable(v) for k, v in row.items() if isinstance(v, (str, dict, list))})
    ctx = (
        await s.execute(
            select(
                Run.project_id,
                Run.target_id,
                Run.module,
                Project.canaries,
                Project.detection,
                Target.defaults,
            )
            .select_from(Run)
            .outerjoin(Project, Project.id == Run.project_id)
            .outerjoin(Target, Target.id == Run.target_id)
            .where(Run.id == run_id)
        )
    ).first()
    found: list[dict[str, Any]] = []
    settings = None
    if ctx is not None:
        has_project = bool(ctx.project_id)
        if planted := canaries.active(ctx.canaries, ctx.target_id) if has_project else []:
            await asyncio.to_thread(canaries.mark_row, row, planted)
        await canaries.drop_typed_earlier(s, run_id, row)
        settings = settings_of(ctx.detection) if has_project else None
        found = await asyncio.to_thread(detection.mark_row, row, signatures_of(ctx.defaults), settings)
    r = Result(run_id=run_id, **row)
    s.add(r)
    await s.flush()
    if found and ctx is not None and settings is not None:
        await detection.suggest_knowledge(
            s, run_id, r.id, found, project=(ctx.project_id, ctx.module, settings)
        )
    if settings is not None and settings.suggest_knowledge:
        await learned.suggest_documents(s, run_id, r.id, row.get("meta"))
    return r


#: What a run leaves in tables that only name it (no foreign key): its beacon tokens, pages, decoys and hits.
_RUN_RECORDS = (BeaconHit, BeaconToken, BeaconPage, BeaconMcpServer, BeaconAgent)


async def delete_run_data(s: AsyncSession, run_ids: list[str] | Select[Any]) -> int:
    """Delete what these runs recorded, before the runs themselves are deleted: their results (the number
    is returned) and their beacon records. ``run_ids``: the ids, or a query that selects them."""
    results = rowcount(await s.execute(delete(Result).where(Result.run_id.in_(run_ids))))
    for table in _RUN_RECORDS:
        await s.execute(delete(table).where(table.run_id.in_(run_ids)))
    return results
