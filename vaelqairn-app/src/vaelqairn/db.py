"""Async SQLite engine and session handling."""

from __future__ import annotations

import asyncio
import os
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

from sqlalchemy import CursorResult, Result, event, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from vaelqairn import migrations
from vaelqairn.models import ACTIVE_STATUSES, INTERRUPTED_ERROR, Base, ProjectRun, Run
from vaelqairn.models import Result as ResultRow
from vaelqairn.util import now_iso

#: Ids per ``IN (...)`` query: SQLite limits the number of bound parameters of one statement.
SQL_CHUNK = 500
#: Results read per step of a pass over a whole run (a rescan).
SCAN_BATCH = 500


async def run_result_batches(
    db: Database, run_id: str, *columns: Any, where: Any = None
) -> AsyncIterator[Sequence[Any]]:
    """``(id, *columns)`` rows of a run's results (only those matching ``where``), :data:`SCAN_BATCH` at a
    time by id: a large run is never held in memory or decoded in one go, and no read transaction stays
    open between steps."""
    last = 0
    while True:
        stmt = (
            select(ResultRow.id, *columns)
            .where(ResultRow.run_id == run_id, ResultRow.id > last)
            .order_by(ResultRow.id)
            .limit(SCAN_BATCH)
        )
        if where is not None:
            stmt = stmt.where(where)
        async with db.session() as s:
            rows = (await s.execute(stmt)).all()
        if not rows:
            return
        yield rows
        last = rows[-1][0]


def rowcount(result: Result[Any]) -> int:
    """The number of rows an ``UPDATE`` / ``DELETE`` statement matched (``0`` when unknown)."""
    return cast("CursorResult[Any]", result).rowcount or 0


def _plus_ms(iso: str | None, ms: float | None) -> str | None:
    """An ISO timestamp (as ``now_iso`` writes it) plus ``ms`` milliseconds; ``None`` if unreadable."""
    try:
        moment = datetime.fromisoformat(str(iso)) + timedelta(milliseconds=ms or 0)
    except ValueError:
        return None
    return (
        (moment if moment.tzinfo else moment.replace(tzinfo=UTC))
        .astimezone(UTC)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _casefold(value: object) -> object:
    """The SQL function ``casefold(x)``: Unicode case folding for text, anything else unchanged."""
    return value.casefold() if isinstance(value, str) else value


def create_private(path: Path) -> None:
    """Create an empty file only its owner can read (on Windows, the folder's permissions apply), for SQLite to
    fill: the database holds API keys. SQLite gives its ``-wal`` and ``-shm`` files the same permissions. A file
    that exists stays as it is."""
    with suppress(OSError):  # it exists, or cannot be written, which SQLite reports
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))


class Database:
    """The SQLite database: an async engine, plain sessions for reads and serialized write sessions."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        create_private(self.path)
        self.engine = create_async_engine(
            f"sqlite+aiosqlite:///{self.path.as_posix()}", connect_args={"timeout": 30}
        )

        @event.listens_for(self.engine.sync_engine, "connect")
        def _pragmas(dbapi_conn: Any, _record: object) -> None:  # pragma: no cover - trivial
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA busy_timeout=30000")
            cur.execute("PRAGMA synchronous=NORMAL")
            # Deleted and replaced values (API keys) are overwritten, so file copies don't keep them.
            cur.execute("PRAGMA secure_delete=ON")
            cur.close()
            # SQLite's lower() and LIKE fold ASCII only; text search (api.deps.contains_text) needs Unicode.
            dbapi_conn.create_function("casefold", 1, _casefold, deterministic=True)

        self.sessionmaker = async_sessionmaker(self.engine, expire_on_commit=False)
        # SQLite has a single writer; serializing writes in-process avoids lock contention.
        self.write_lock = asyncio.Lock()

    async def init(self) -> None:
        async with self.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            await conn.run_sync(migrations.upgrade)

    async def mark_stale_runs(self) -> list[str]:
        """Runs that were active when the process died can never finish: they become ``interrupted`` and,
        like a failed or canceled run, start out of their project's report (the user can tick them
        back). Returns their ids (``RunManager.summarize_interrupted`` summarizes what they recorded)."""
        stale = select(Run.id, Run.started_at, Run.created_at).where(Run.status.in_(ACTIVE_STATUSES))
        async with self.write() as s:
            rows = (await s.execute(stale)).all()
            ids = [row.id for row in rows]
            await s.execute(update(ProjectRun).where(ProjectRun.run_id.in_(ids)).values(in_report=False))
            for row in rows:
                # When it last did something, not now: its duration must not include the downtime.
                last = (
                    await s.execute(
                        select(ResultRow.started_at, ResultRow.latency_ms)
                        .where(ResultRow.run_id == row.id)
                        .order_by(ResultRow.started_at.desc())
                        .limit(1)
                    )
                ).first()
                finished = _plus_ms(last.started_at, last.latency_ms) if last else None
                await s.execute(
                    update(Run)
                    .where(Run.id == row.id)
                    .values(
                        status="interrupted",
                        finished_at=finished or row.started_at or row.created_at or now_iso(),
                        error=INTERRUPTED_ERROR,
                    )
                )
        return ids

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        async with self.sessionmaker() as s:
            yield s

    @asynccontextmanager
    async def write(self) -> AsyncIterator[AsyncSession]:
        """Session for writes: serialized and committed on exit."""
        async with self.write_lock, self.sessionmaker() as s:
            yield s
            await s.commit()

    async def dispose(self) -> None:
        await self.engine.dispose()
