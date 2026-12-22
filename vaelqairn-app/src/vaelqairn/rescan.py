"""Re-check recorded responses after a project's planted canaries or detection settings changed, and refresh
the summaries this affects. What counts as a hit is decided in ``canaries`` and ``detection``.
"""

from __future__ import annotations

import asyncio
from typing import Any

from sqlalchemy import select

from vaelqairn import canaries, detection
from vaelqairn.db import SCAN_BATCH, Database
from vaelqairn.models import Result, Run
from vaelqairn.util import jsonable


async def rescan_canaries(db: Database, runs: Any, project_id: str, moved: list[str] | None = None) -> None:
    """Check the project's responses against its canaries. ``runs`` is the ``RunManager``.

    ``moved``: only these runs, which just came from another project. They were checked against that project
    when they were recorded, so this one's detection settings are applied as well."""
    changed = await canaries.rescan(db, project_id, moved)
    if moved is not None:
        changed |= await detection.rescan(db, project_id, moved)
    await _refresh(db, runs, changed)


async def rescan_detections(db: Database, runs: Any, project_id: str, *, value: str | None = None) -> None:
    """Check the project's responses against its detection settings (``value``: only those holding it)."""
    await _refresh(db, runs, await detection.rescan(db, project_id, value=value))


async def _refresh(db: Database, runs: Any, changed: set[str]) -> None:
    for run_id in changed:
        if runs.is_active(run_id):
            runs.mark_stale(run_id)  # summarised when it ends; its summary may already be built
        else:
            await refresh_run_summary(db, run_id)
            runs.hub.publish(run_id, {"type": "summary"})


async def refresh_run_summary(db: Database, run_id: str) -> None:
    """Replace a finished run's planted-canary and detection suggestions after a rescan (no full
    recompute: that would re-run post-processing such as LLM judges). Both come from the stored
    ``extra`` alone, so refreshing the kind a rescan did not touch changes nothing."""
    async with db.write() as s:
        run = await s.get(Run, run_id)
        if run is None:
            return
        results: list[dict[str, Any]] = []
        stmt = select(Result.id, Result.extra).where(Result.run_id == run_id)
        async for part in (await s.stream(stmt.execution_options(yield_per=SCAN_BATCH))).partitions():
            results += [{"id": rid, "extra": extra or {}} for rid, extra in part]
            await asyncio.sleep(0)

        def refreshed(summary: dict[str, Any]) -> Any:
            summary = detection.refresh_summary(canaries.refresh_summary(summary, results), results)
            return jsonable(summary)

        run.summary = await asyncio.to_thread(refreshed, dict(run.summary or {}))
