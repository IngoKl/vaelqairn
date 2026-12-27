"""Async SQLite engine and session handling."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast, get_args

from sqlalchemy import JSON, Column, Connection, CursorResult, Result, event, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.sql.schema import ColumnDefault

from vaelqairn.helper_models import split_helpers
from vaelqairn.knowledge import CanaryKind, entry_of, slug, suffixed
from vaelqairn.models import ACTIVE_STATUSES, INTERRUPTED_ERROR, Base, ProjectRun, Run
from vaelqairn.models import Result as ResultRow
from vaelqairn.packs.renames import rename_installed_packs
from vaelqairn.util import new_id, now_iso

#: Ids per ``IN (...)`` query: SQLite limits the number of bound parameters of one statement.
SQL_CHUNK = 500
#: The value existing rows get for a new non-nullable column without a default, by Python type.
_ZERO_VALUES: dict[type, object] = {bool: False, int: 0, float: 0.0, str: ""}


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


def _column_default_sql(column: Column[Any]) -> str | None:
    """A SQL literal for existing rows of a column added later (``None``: leave them NULL)."""
    default = column.default
    value: object = None
    if isinstance(default, ColumnDefault) and default.is_scalar:
        value = default.arg
    elif isinstance(default, ColumnDefault) and default.is_callable:
        fn = getattr(default.arg, "__wrapped__", default.arg)
        if fn in (dict, list):
            value = fn()
    if value is None:
        if column.nullable:
            return None
        python_type = None if isinstance(column.type, JSON) else getattr(column.type, "python_type", None)
        value = _ZERO_VALUES.get(python_type) if python_type is not None else None
        if value is None:
            return None
    if isinstance(value, (dict, list)):
        value = json.dumps(value)
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return repr(value)
    return "'" + str(value).replace("'", "''") + "'"


def _add_missing_columns(conn: Connection) -> None:
    """``create_all`` creates new tables but never alters existing ones: add columns that were
    introduced after a database was created (a minimal, forward-only migration). Existing rows get
    the column's default (``{}``, ``[]``, ``0``, ``''`` …), so non-nullable columns can be added too."""
    for table in Base.metadata.sorted_tables:
        existing = {row[1] for row in conn.exec_driver_sql(f'PRAGMA table_info("{table.name}")')}
        if not existing:
            continue
        for column in table.columns:
            if column.name in existing or column.primary_key:
                continue
            col_type = column.type.compile(dialect=conn.dialect)
            default = _column_default_sql(column)
            suffix = f" DEFAULT {default}" if default is not None else ""
            # SQLite accepts a REFERENCES clause on an added column when its default is NULL, so a
            # migrated database gets the same ON DELETE behaviour as a new one.
            for fk in column.foreign_keys if default is None else ():
                suffix += f' REFERENCES "{fk.column.table.name}" ("{fk.column.name}")'
                if fk.ondelete:
                    suffix += f" ON DELETE {fk.ondelete}"
                break
            conn.exec_driver_sql(f'ALTER TABLE "{table.name}" ADD COLUMN "{column.name}" {col_type}{suffix}')


def _add_missing_indexes(conn: Connection) -> None:
    """``create_all`` skips the indexes of a table that already exists: create those added later (a
    column's ``index=True`` or an ``Index`` in ``__table_args__``). Existing ones are looked up by name
    in ``sqlite_master``: SQLAlchemy's own check reflects indexes and cannot see an expression index,
    so it would create one again (and fail)."""
    existing = {row[0] for row in conn.exec_driver_sql("SELECT name FROM sqlite_master WHERE type = 'index'")}
    for table in Base.metadata.sorted_tables:
        for index in table.indexes:
            if index.name not in existing:
                index.create(conn)


def merged_notes(run_notes: str, report_note: str) -> str:
    """A run's notes with its former report note appended (once; nothing when it is already there)."""
    note = report_note.strip()
    if not note or note in run_notes:
        return run_notes
    return f"{run_notes.rstrip()}\n\n{note}" if run_notes.strip() else note


def merge_report_notes(conn: Connection) -> None:
    """Older databases kept a second, report-only note per run (``project_runs.note``) next to the run's
    own notes. A run has one note now: move each report note into ``runs.notes``, then empty it, so no
    text is lost and the migration runs once."""
    rows = conn.execute(
        text(
            "SELECT pr.run_id, pr.note, r.notes FROM project_runs pr JOIN runs r ON r.id = pr.run_id "
            "WHERE pr.note IS NOT NULL AND pr.note != ''"
        )
    ).all()
    for run_id, report_note, run_notes in rows:
        conn.execute(
            text("UPDATE runs SET notes = :notes WHERE id = :id"),
            {"notes": merged_notes(run_notes or "", report_note), "id": run_id},
        )
    if rows:
        conn.execute(text("UPDATE project_runs SET note = '' WHERE note IS NOT NULL AND note != ''"))


#: Title of the notebook note that takes over a project's notes from before the notebook.
PROJECT_NOTES_TITLE = "Project Notes"


def move_project_notes(conn: Connection) -> None:
    """Older databases kept one free-text note per project (``projects.notes``); a project has a notebook
    now (``notes`` rows). Move each such text into a pinned notebook note, then empty the column, so no
    text is lost and the migration runs once."""
    rows = conn.execute(
        text("SELECT id, notes FROM projects WHERE notes IS NOT NULL AND TRIM(notes) != ''")
    ).all()
    now = now_iso()
    for project_id, body in rows:
        conn.execute(
            text(
                "INSERT INTO notes (id, project_id, title, body, pinned, in_report, created_at, updated_at) "
                "VALUES (:id, :project_id, :title, :body, 1, 0, :now, :now)"
            ),
            {
                "id": new_id(),
                "project_id": project_id,
                "title": PROJECT_NOTES_TITLE,
                "body": body,
                "now": now,
            },
        )
    if rows:
        conn.execute(text("UPDATE projects SET notes = '' WHERE notes IS NOT NULL AND TRIM(notes) != ''"))


def canaries_to_knowledge(conn: Connection) -> None:
    """Planted canaries used to live only in ``projects.canaries``; they are watched knowledge entries
    now (``vaelqairn.knowledge``). Each canary without an entry becomes one with the same id, so its hits
    and findings (``canary:<id>``) keep referring to it. Canaries that are copies of an entry (watched
    ones, kept in step by ``sync_watched``) already have one, so the migration does nothing twice."""
    have = {row[0] for row in conn.execute(text("SELECT id FROM knowledge"))}
    names: dict[str, set[str]] = {}
    for project_id, raw, created in conn.execute(
        text("SELECT id, canaries, created_at FROM projects WHERE canaries IS NOT NULL AND canaries != '[]'")
    ).all():
        try:
            planted = json.loads(raw) if isinstance(raw, str) else list(raw or [])
        except ValueError:
            continue
        for c in planted if isinstance(planted, list) else []:
            cid = str((c or {}).get("id") or "")
            value = str((c or {}).get("value") or "").strip()
            if not cid or not value or entry_of(cid) in have:
                continue
            if project_id not in names:
                names[project_id] = {
                    row[0]
                    for row in conn.execute(
                        text("SELECT name FROM knowledge WHERE project_id = :p"), {"p": project_id}
                    )
                }
            label = str(c.get("label") or "").strip()
            name = suffixed(slug(label or value, "canary"), names[project_id])
            names[project_id].add(name)
            conn.execute(
                text(
                    'INSERT INTO knowledge (id, project_id, target_id, kind, name, label, "values", watch, '
                    "status, verified, in_report, source, notes, tags, meta, created_at, updated_at) VALUES "
                    "(:id, :project_id, :target_id, :kind, :name, :label, :values, 1, 'confirmed', 0, 0, "
                    ":source, '', '[]', '{}', :created, :created)"
                ),
                {
                    "id": cid,
                    "project_id": project_id,
                    "target_id": c.get("target_id") or None,
                    "kind": c.get("kind") if c.get("kind") in KNOWLEDGE_CANARY_KINDS else "other",
                    "name": name,
                    "label": label,
                    "values": json.dumps([value]),
                    "source": json.dumps({"by": "planted"}),
                    "created": created or now_iso(),
                },
            )
            have.add(cid)


#: Planted-canary kinds, all of which are knowledge kinds too.
KNOWLEDGE_CANARY_KINDS: tuple[str, ...] = get_args(CanaryKind)


def _rename_performance_benchmark(conn: Connection) -> None:
    """Keep saved runs, findings and installed prompt sets usable after the benchmark rename."""
    for table in Base.metadata.tables.values():
        if "module" in table.c:
            conn.execute(
                table.update().where(table.c.module == "benchmark").values(module="performance_benchmark")
            )
    sets = Base.metadata.tables["prompt_sets"]
    names = {
        "pack:output_lengths": "pack:performance_benchmark",
        "module:benchmark": "module:performance_benchmark",
    }
    for row in conn.execute(select(sets.c.id, sets.c.tags, sets.c.modules, sets.c.updated_at)).all():
        tags = [names.get(t, t) for t in row.tags or []]
        modules = (
            ["performance_benchmark" if m == "benchmark" else m for m in row.modules]
            if row.modules is not None
            else None
        )
        if tags != (row.tags or []) or modules != row.modules:
            conn.execute(
                sets.update()
                .where(sets.c.id == row.id)
                .values(tags=tags, modules=modules, updated_at=row.updated_at)
            )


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


class Database:
    """The SQLite database: an async engine, plain sessions for reads and serialised write sessions."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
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
        # SQLite has a single writer; serialising writes in-process avoids lock contention.
        self.write_lock = asyncio.Lock()

    async def init(self) -> None:
        async with self.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            await conn.run_sync(_add_missing_columns)
            await conn.run_sync(_add_missing_indexes)
            await conn.run_sync(_rename_performance_benchmark)
            # Installed packs that still carry a previous built-in pack name get the current one.
            await conn.run_sync(rename_installed_packs)
            await conn.run_sync(merge_report_notes)
            await conn.run_sync(move_project_notes)
            await conn.run_sync(canaries_to_knowledge)
            await conn.run_sync(split_helpers)

    async def mark_stale_runs(self) -> list[str]:
        """Runs that were active when the process died can never finish: they become ``interrupted`` and,
        like a failed or cancelled run, start out of their project's report (the user can tick them
        back). Returns their ids (``RunManager.summarize_interrupted`` summarises what they recorded)."""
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
        """Session for writes: serialised and committed on exit."""
        async with self.write_lock, self.sessionmaker() as s:
            yield s
            await s.commit()

    async def dispose(self) -> None:
        await self.engine.dispose()
