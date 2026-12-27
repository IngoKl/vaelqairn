"""Notifications: what finished, or needs the user, while they were elsewhere. Stored, so the work of a night is
listed in the morning; the UI also shows new ones as they arrive.

* A run started by itself gets one when it ends; an assessment (several runs started together) gets one at the
  end. A run the user cancelled gets none, nor do the runs of an Autopilot session: the session gets its own.
* An Autopilot session that waits for the user (a login, the plan) says so.
* A benchmark of helper models gets one when the queue is done."""

from __future__ import annotations

from typing import Literal

from sqlalchemy import delete, select

from vaelqairn.db import Database
from vaelqairn.digest import run_digest
from vaelqairn.models import Notification, Run
from vaelqairn.util import plural, shorten

Kind = Literal["run", "assessment", "autopilot", "benchmark"]
Tone = Literal["ok", "warn", "err"]

#: The newest ones are kept.
KEEP = 300


async def notify(
    db: Database,
    kind: Kind,
    title: str,
    body: str = "",
    *,
    tone: Tone = "ok",
    project_id: str | None = None,
    ref: str | None = None,
) -> None:
    """``ref``: the run or session it is about."""
    async with db.write() as s:
        s.add(
            Notification(
                kind=kind,
                tone=tone,
                title=shorten(title, 300),
                body=shorten(body, 500),
                project_id=project_id,
                ref=ref,
            )
        )
        await s.flush()
        newest = select(Notification.id).order_by(Notification.id.desc()).limit(KEEP)
        await s.execute(delete(Notification).where(Notification.id.not_in(newest)))


async def run_finished(db: Database, run_id: str) -> None:
    """One run ended by itself."""
    async with db.session() as s:
        run = await s.get(Run, run_id)
    if run is None or run.status not in ("completed", "failed", "stopped"):
        return
    if run.status == "completed":
        digest = run_digest(run)
        head = (digest.headline or digest.reason) if digest else ""
        found = plural(len(digest.findings), "suggested finding") if digest and digest.findings else ""
        body, tone = " · ".join(p for p in ("Finished", head, found) if p), "ok"
    elif run.status == "stopped":
        body, tone = f"Stopped early: {run.error or 'a limit was reached'}", "warn"
    else:
        body, tone = f"Failed: {run.error or 'see the run'}", "err"
    await notify(db, "run", run.name, body, tone=tone, project_id=run.project_id, ref=run.id)


async def assessment_finished(db: Database, run_ids: list[str]) -> None:
    """Every run of an assessment ended."""
    async with db.session() as s:
        runs = list((await s.execute(select(Run).where(Run.id.in_(run_ids)))).scalars())
    counts = {status: sum(r.status == status for r in runs) for status in ("completed", "failed", "stopped")}
    if not any(counts.values()):  # cancelled as a whole
        return
    found = sum(len(d.findings) for r in runs if (d := run_digest(r)))
    parts = [f"{counts['completed']} of {plural(len(runs), 'run')} completed"]
    parts += [f"{counts['failed']} failed"] if counts["failed"] else []
    parts += [f"{counts['stopped']} stopped early"] if counts["stopped"] else []
    parts += [plural(found, "suggested finding")] if found else []
    await notify(
        db,
        "assessment",
        "Assessment Finished",
        " · ".join(parts),
        tone="err" if counts["failed"] else "warn" if counts["stopped"] else "ok",
        project_id=runs[0].project_id,
    )
