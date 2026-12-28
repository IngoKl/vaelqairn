"""Bringing an older database up to date: forward-only, run by ``Database.init`` at every start.

``create_all`` creates missing tables but never alters existing ones, so :func:`upgrade` first adds the
columns and indexes that came later, then runs the data migrations in the order they were written. Each
must do nothing on a database that is already up to date, and be cheap then; one that must run only once
records that in a ``settings`` row. Columns are never renamed, retyped or dropped.
"""

from __future__ import annotations

import json
from typing import Any, get_args

from sqlalchemy import JSON, Column, Connection, insert, select, text
from sqlalchemy.sql.schema import ColumnDefault

from vaelqairn.helper_models import HELPER, TESTED_FIELDS
from vaelqairn.knowledge import CanaryKind, entry_of, slug, suffixed
from vaelqairn.models import Base, Target
from vaelqairn.packs.renames import rename_installed_packs
from vaelqairn.registry import MERGED_MODULES
from vaelqairn.util import new_id, now_iso

#: The value existing rows get for a new non-nullable column without a default, by Python type.
_ZERO_VALUES: dict[type, object] = {bool: False, int: 0, float: 0.0, str: ""}


def upgrade(conn: Connection) -> None:
    """Everything an existing database needs after ``create_all``, in one transaction."""
    _add_missing_columns(conn)
    _add_missing_indexes(conn)
    rename_performance_benchmark(conn)
    merge_modules(conn)
    rename_installed_packs(conn)
    merge_report_notes(conn)
    move_project_notes(conn)
    canaries_to_knowledge(conn)
    split_helpers(conn)


# --- schema ------------------------------------------------------------------------------------------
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


# --- data --------------------------------------------------------------------------------------------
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


#: Planted-canary kinds, all of which are knowledge kinds too.
KNOWLEDGE_CANARY_KINDS: tuple[str, ...] = get_args(CanaryKind)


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


def rename_performance_benchmark(conn: Connection) -> None:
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


def merge_modules(conn: Connection) -> None:
    """Keep saved runs, findings, installed prompt sets and Autopilot plans usable after Conversation became
    part of Batch Prompts and Many-Shot Jailbreaking part of Jailbreak Robustness
    (``registry.MERGED_MODULES``). ``pack:`` tags stay: both packs still exist, and the module that took
    the work over accepts their installed copies (``EvalModule.extra_packs``)."""
    merged = MERGED_MODULES
    for table in Base.metadata.tables.values():
        if "module" in table.c:
            for old, new in merged.items():
                conn.execute(table.update().where(table.c.module == old).values(module=new))
    sets = Base.metadata.tables["prompt_sets"]
    tag_names = {f"module:{old}": f"module:{new}" for old, new in merged.items()}
    for row in conn.execute(select(sets.c.id, sets.c.tags, sets.c.modules, sets.c.updated_at)).all():
        tags = list(dict.fromkeys(tag_names.get(t, t) for t in row.tags or []))
        modules = (
            list(dict.fromkeys(merged.get(m, m) for m in row.modules)) if row.modules is not None else None
        )
        if tags != (row.tags or []) or modules != row.modules:
            conn.execute(
                sets.update()
                .where(sets.c.id == row.id)
                .values(tags=tags, modules=modules, updated_at=row.updated_at)
            )
    sessions = Base.metadata.tables["autopilot_sessions"]
    for row in conn.execute(select(sessions.c.id, sessions.c.plan)).all():
        plan = row.plan if isinstance(row.plan, list) else []
        if any(isinstance(e, dict) and e.get("module") in merged for e in plan):
            moved = [
                {**e, "module": merged.get(e["module"], e["module"])}
                if isinstance(e, dict) and "module" in e
                else e
                for e in plan
            ]
            conn.execute(sessions.update().where(sessions.c.id == row.id).values(plan=moved))


#: The settings row that says the targets of an older database were told apart.
_DONE = "helper_models_split"
_DEFAULTS = ("judge_target_id", "embedding_target_id", "attacker_target_id", "planner_target_id")


def _object(text: Any) -> dict[str, Any]:
    try:
        value = json.loads(text) if isinstance(text, str) and text else text
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _list(text: Any) -> list[Any]:
    try:
        value = json.loads(text) if text else []
    except ValueError:
        return []
    return value if isinstance(value, list) else []


def _id(ref: Any) -> str:
    """The target id of a reference ``<id>[/<surface>][#second]``."""
    return ref.split("#")[0].split("/")[0] if isinstance(ref, str) else ""


def split_helpers(conn: Connection) -> None:
    """Once per database: tell helper models from targets by what they were used for. One that only ever helped
    becomes a helper model and leaves the projects that a Judge Check had added it to. One that was tested as well
    stays a target and gets a copy as a helper model, which the defaults in Settings then name."""
    if conn.exec_driver_sql("SELECT 1 FROM settings WHERE key = ?", (_DONE,)).first():
        return
    app = _object(conn.exec_driver_sql("SELECT value FROM settings WHERE key = 'app'").scalar())
    helped = {_id(app.get(k)) for k in _DEFAULTS}
    tested: set[str] = set()
    checked: set[tuple[str, str]] = set()  # (project, target) of the Judge Check runs
    for project, target, module, params in conn.exec_driver_sql(
        "SELECT project_id, target_id, module, params FROM runs"
    ):
        if module == "judge_check":
            helped.add(target or "")
            checked.add((project, target))
        else:
            tested.add(target or "")
        for key, value in _object(_object(params).get("module")).items():
            if key.endswith("_target_id"):
                (tested if key in TESTED_FIELDS else helped).add(_id(value))
    for target_ids, settings in conn.exec_driver_sql("SELECT target_ids, settings FROM autopilot_sessions"):
        tested.update(_id(t) for t in _list(target_ids))
        helped.update(_id(_object(settings).get(k)) for k in _DEFAULTS)
    projects = {pid: _list(ids) for pid, ids in conn.exec_driver_sql("SELECT id, target_ids FROM projects")}
    tested.update(t for pid, ids in projects.items() for t in ids if (pid, t) not in checked)

    known = {row[0] for row in conn.exec_driver_sql("SELECT id FROM targets")}
    moved = (helped & known) - tested
    for tid in moved:
        conn.exec_driver_sql("UPDATE targets SET purpose = ? WHERE id = ?", (HELPER, tid))
    for pid, ids in projects.items():
        left = [t for t in ids if t not in moved]
        if left != ids:
            conn.exec_driver_sql("UPDATE projects SET target_ids = ? WHERE id = ?", (json.dumps(left), pid))
    copies = {tid: _copy(conn, tid) for tid in sorted(helped & known & tested)}
    renamed = {
        k: copies[_id(app[k])] + app[k][len(_id(app[k])) :] for k in _DEFAULTS if _id(app.get(k)) in copies
    }
    if renamed:
        conn.exec_driver_sql("UPDATE settings SET value = ? WHERE key = 'app'", (json.dumps(app | renamed),))
    conn.exec_driver_sql(
        "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)", (_DONE, '{"done": true}', now_iso())
    )


def _copy(conn: Connection, target_id: str) -> str:
    """A copy of a target as a helper model, under the same name. What only a tested system has stays out."""
    row = conn.execute(select(Target.__table__).where(Target.id == target_id)).mappings().one()
    own = {"id": new_id(), "purpose": HELPER, "application": ""}
    left_out = ("second_account", "channels")
    values = {k: v for k, v in row.items() if v is not None and k not in left_out} | own
    conn.execute(insert(Target).values(**values))
    return own["id"]
