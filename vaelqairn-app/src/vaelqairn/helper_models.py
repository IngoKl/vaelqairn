"""Helper models: the models Vaelqairn uses itself (judge, attacker, planner, prompt writer, embeddings), as opposed
to the targets it tests.

Both are rows of ``targets``, as both are reached through a connector; ``purpose`` keeps them apart. A project lists
targets only, and a run tests a helper model only with a module made for that (``EvalModule.tests_helper``)."""

from __future__ import annotations

import json
from typing import Any, Literal

from sqlalchemy import Connection, insert, select

from vaelqairn.models import Target
from vaelqairn.util import new_id, now_iso

Purpose = Literal["tested", "helper"]
TESTED: Purpose = "tested"
HELPER: Purpose = "helper"

#: The settings row that says the targets of an older database were told apart.
_DONE = "helper_models_split"
_DEFAULTS = ("judge_target_id", "embedding_target_id", "attacker_target_id", "planner_target_id")
#: Parameters that name another system under test, not a helper model.
TESTED_FIELDS = ("observer_target_id", "privileged_target_id")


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
