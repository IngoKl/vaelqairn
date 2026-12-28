"""Every run, chat session and finding belongs to exactly one project.

The helpers here keep that invariant: the "General" fallback project (for API callers that name no
project), and placing and moving runs. Targets and prompt sets stay app-wide.
"""

from __future__ import annotations

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.helper_models import HELPER
from vaelqairn.models import (
    CHAT_MODULE,
    Finding,
    Note,
    Project,
    ProjectRun,
    Run,
    Setting,
    Target,
)
from vaelqairn.scope import Scope, scope_of
from vaelqairn.util import now_iso

GENERAL_NAME = "General"
GENERAL_DESCRIPTION = "Runs and findings not assigned to another project."
#: Settings row with project bookkeeping: ``general_id`` (so renaming "General" changes nothing).
SETTINGS_KEY = "projects"


class ProjectNotFoundError(LookupError):
    """A project id that doesn't exist (named in a request body, the API answers 400)."""


def in_report_default(module: str) -> bool:
    """New runs appear in their project's report; chat sessions don't until they are added."""
    return module != CHAT_MODULE


def dedupe(ids: list[str]) -> list[str]:
    return [i for i in dict.fromkeys(i.strip() for i in ids) if i]


# --- async helpers (API and engine) -----------------------------------------------------------------
async def general_project(s: AsyncSession) -> Project:
    """The fallback project, created on first use."""
    row = await s.get(Setting, SETTINGS_KEY)
    meta = dict(row.value or {}) if row is not None else {}
    pid = meta.get("general_id")
    if pid:
        project = await s.get(Project, pid)
        if project is not None:
            return project
    project = Project(name=GENERAL_NAME, description=GENERAL_DESCRIPTION, target_ids=[])
    s.add(project)
    await s.flush()
    meta["general_id"] = project.id
    if row is None:
        s.add(Setting(key=SETTINGS_KEY, value=meta))
    else:
        row.value = meta
    return project


async def general_project_id(s: AsyncSession) -> str | None:
    """The fallback project's id, without creating it (``None`` before its first use)."""
    row = await s.get(Setting, SETTINGS_KEY)
    return (row.value or {}).get("general_id") if row is not None else None


async def scope_limit(s: AsyncSession, project_id: str | None) -> Scope | None:
    """The hosts the project (``None``: General) may test; ``None``: it sets no scope."""
    pid = project_id or await general_project_id(s)
    project = await s.get(Project, pid) if pid else None
    return scope_of(project.scope).limit() if project is not None else None


async def resolve_project(s: AsyncSession, project_id: str | None) -> Project:
    """The named project (``ProjectNotFoundError`` if it doesn't exist), or General when none is named."""
    if not project_id:
        return await general_project(s)
    project = await s.get(Project, project_id)
    if project is None:
        raise ProjectNotFoundError("Project not found")
    return project


async def _next_position(s: AsyncSession, project_id: str) -> int:
    pos = (
        await s.execute(select(func.max(ProjectRun.position)).where(ProjectRun.project_id == project_id))
    ).scalar()
    return int(pos or 0) + 1


def add_target(project: Project, target_id: str | None) -> bool:
    """Add a library target to the project's targets (a run used it). ``True`` if it was new."""
    current = list(project.target_ids or [])
    if not target_id or target_id in current:
        return False
    project.target_ids = [*current, target_id]
    return True


async def _join_target(s: AsyncSession, project: Project, target_id: str | None) -> None:
    """The target of a run joins its project; a helper model that was checked is no system the project looks at."""
    target = await s.get(Target, target_id) if target_id else None
    if target is None or target.purpose != HELPER:
        add_target(project, target_id)


async def forget_target(s: AsyncSession, target_id: str) -> None:
    """A deleted library target leaves every project's target list."""
    for project in (await s.execute(select(Project))).scalars():
        if target_id in (project.target_ids or []):
            project.target_ids = [t for t in project.target_ids if t != target_id]


async def place_run(s: AsyncSession, run: Run, project: Project) -> None:
    """Put a new run into its project: ``project_id``, its report membership at the end of the
    report order (chat sessions start outside the report), and its target among the project's."""
    run.project_id = project.id
    s.add(run)
    await s.flush()  # the membership's foreign key needs the run row
    s.add(
        ProjectRun(
            project_id=project.id,
            run_id=run.id,
            position=await _next_position(s, project.id),
            in_report=in_report_default(run.module),
        )
    )
    await _join_target(s, project, run.target_id)
    project.updated_at = now_iso()


async def move_run(s: AsyncSession, run: Run, project: Project) -> bool:
    """Move a run to another project with its report membership (placed at the end, keeping its report
    flag), its findings and the notes about it. ``False`` when it already is there.

    Its findings are those recorded for this run alone (``Finding.run_id``) that are still in the project
    the run leaves: one that was moved to another project by hand stays where it was put, and one whose
    evidence spans several runs (it names no run) belongs to no single run and stays as well."""
    if run.project_id == project.id:
        return False
    left = run.project_id
    old = (await s.execute(select(ProjectRun).where(ProjectRun.run_id == run.id))).scalars().all()
    home = next((pr for pr in old if pr.project_id == run.project_id), old[0] if old else None)
    in_report = bool(home.in_report) if home is not None else in_report_default(run.module)
    await s.execute(delete(ProjectRun).where(ProjectRun.run_id == run.id))
    run.project_id = project.id
    await s.flush()
    s.add(
        ProjectRun(
            project_id=project.id,
            run_id=run.id,
            position=await _next_position(s, project.id),
            in_report=in_report,
        )
    )
    its = (Finding.run_id == run.id) & (Finding.project_id == left)
    # Notes about the run, its results or the findings that move go with it (before the findings do:
    # they are told by the project they leave).
    await s.execute(
        update(Note)
        .where((Note.run_id == run.id) | Note.finding_id.in_(select(Finding.id).where(its)))
        .values(project_id=project.id)
    )
    await s.execute(update(Finding).where(its).values(project_id=project.id))
    await _join_target(s, project, run.target_id)
    project.updated_at = now_iso()
    return True
