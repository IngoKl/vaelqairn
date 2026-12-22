"""Requests and tokens a project spent, per target.

Two sources, which never overlap:

* **recorded** — every exchange stored as a result (runs and chats): ``attempts`` (HTTP requests,
  retries included), ``tokens_in`` / ``tokens_out`` and whether they were estimated. Available for
  every run, old ones too.
* **unrecorded** — calls that are not stored as results (LLM judge, attacker, embeddings), counted
  per session (``UsageLedger``) and accumulated in ``runs.usage`` (runs before this existed have none).

A target counts as **tested** when it is in the project or a run of the project was launched
against it; any other target (a judge, an attacker model, an embeddings endpoint) is a **helper**.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import case, func, select

from vaelqairn.db import Database
from vaelqairn.models import Project, Result, Run, Target

FIELDS = ("requests", "exchanges", "tokens_in", "tokens_out", "estimated")


def _zero() -> dict[str, int]:
    return dict.fromkeys(FIELDS, 0)


def _add(into: dict[str, int], counts: dict[str, Any]) -> None:
    for k in FIELDS:
        into[k] += int(counts.get(k) or 0)


async def project_usage(db: Database, project_id: str) -> dict[str, Any] | None:
    """``{total, tested, helper, targets: [{target_id, name, role, recorded, unrecorded, total}]}``
    (``None`` if the project does not exist)."""
    async with db.session() as s:
        project = await s.get(Project, project_id)
        if project is None:
            return None
        recorded = (
            await s.execute(
                select(
                    Result.run_id,
                    func.count(),
                    func.coalesce(func.sum(Result.attempts), 0),
                    func.coalesce(func.sum(Result.tokens_in), 0),
                    func.coalesce(func.sum(Result.tokens_out), 0),
                    func.coalesce(func.sum(case((Result.tokens_estimated, 1), else_=0)), 0),
                )
                .where(Result.run_id.in_(select(Run.id).where(Run.project_id == project_id)))
                .group_by(Result.run_id)
            )
        ).all()
        runs = (
            await s.execute(
                select(
                    Run.id, Run.target_id, func.json_extract(Run.target_snapshot, "$.name"), Run.usage
                ).where(Run.project_id == project_id)
            )
        ).all()
        names = dict((await s.execute(select(Target.id, Target.name))).all())

    run_targets = {run_id: (tid, name) for run_id, tid, name, _ in runs}
    tested = {*(project.target_ids or []), *(tid for tid, _ in run_targets.values() if tid)}
    rows: dict[str, dict[str, Any]] = {}

    def row(tid: str | None, name: str | None) -> dict[str, Any]:
        key = tid or ""
        if key not in rows:
            rows[key] = {
                "target_id": tid,
                "name": names.get(tid or "") or name or "Deleted target",
                "role": "tested" if tid in tested else "helper",
                "recorded": _zero(),
                "unrecorded": _zero(),
            }
        return rows[key]

    for run_id, exchanges, requests, tokens_in, tokens_out, estimated in recorded:
        tid, name = run_targets[run_id]
        _add(
            row(tid, name)["recorded"],
            {
                "requests": requests,
                "exchanges": exchanges,
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "estimated": estimated,
            },
        )
    for *_, usage in runs:
        for tid, counts in ((usage or {}).get("unrecorded") or {}).items():
            _add(row(tid, counts.get("name"))["unrecorded"], counts)

    out_rows = []
    totals = {"total": _zero(), "tested": _zero(), "helper": _zero()}
    for r in rows.values():
        r["total"] = _zero()
        _add(r["total"], r["recorded"])
        _add(r["total"], r["unrecorded"])
        _add(totals["total"], r["total"])
        _add(totals[r["role"]], r["total"])
        out_rows.append(r)
    out_rows.sort(key=lambda r: (r["role"] != "tested", -r["total"]["requests"], r["name"]))
    return {**totals, "targets": out_rows}
