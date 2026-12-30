"""Running a run again as it was: the same snapshots, module and parameters, in the same project unless another
is named."""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.engine.errors import LaunchError, NotFoundError
from vaelqairn.engine.launch import PlannedRun, add_run, plan_rerun, rerun_request
from vaelqairn.engine.replay_launch import start_replay
from vaelqairn.engine.runner import RunManager
from vaelqairn.models import CHAT_MODULE, Run, Target
from vaelqairn.project_scope import resolve_project
from vaelqairn.schemas import RUN_NAME_MAX, RunCreate


async def _run_to_repeat(s: AsyncSession, run_id: str) -> Run:
    old = await s.get(Run, run_id)
    if old is None:
        raise NotFoundError("Run not found")
    if old.module == CHAT_MODULE:
        raise LaunchError("Chat sessions cannot be re-run")
    if not old.target_id or await s.get(Target, old.target_id) is None:
        name = (old.target_snapshot or {}).get("name") or old.target_id or "its target"
        # A replay has no Edit & Re-Run: it is one recorded exchange of one target.
        replayed = (old.params or {}).get("replay_of")
        remedy = "" if replayed else " Use Edit & Re-Run to choose another target."
        raise LaunchError(
            f"The target of this run ({name}) was deleted, so it cannot be re-run as it was.{remedy}"
        )
    return old


def _repeat_identity(old: Run, label: str, tag: str | None) -> tuple[str, list[str]]:
    """The name and tags of a run that repeats ``old``."""
    name = f"{old.name[: RUN_NAME_MAX - len(label) - 3]} ({label})"
    return name, list(dict.fromkeys([*(old.tags or []), *([tag] if tag else [])]))


async def plan_repeat(
    s: AsyncSession,
    run_id: str,
    *,
    project_id: str | None = None,
    label: str = "re-run",
    tag: str | None = None,
) -> tuple[PlannedRun, RunCreate]:
    """The plan and request that run a (non-replay) run again with the same snapshots. ``NotFoundError``: no
    such run; ``LaunchError``: it cannot be run as it was."""
    old = await _run_to_repeat(s, run_id)  # refuses a run without a target
    name, tags = _repeat_identity(old, label, tag)
    create = rerun_request(
        old, name=name, tags=tags, project_id=project_id or old.project_id, notes=old.notes or ""
    )
    return await plan_rerun(s, old, create), create


async def repeat_run(
    runs: RunManager,
    run_id: str,
    *,
    project_id: str | None = None,
    label: str = "re-run",
    tag: str | None = None,
) -> Run:
    """Start the run again with the same snapshots and return the new one (errors: :func:`plan_repeat`,
    and ``ProjectNotFoundError``)."""
    async with runs.db.session() as s:
        old = await _run_to_repeat(s, run_id)
        if info := (old.params or {}).get("replay_of"):  # the same turns again, not the module's whole test
            name, tags = _repeat_identity(old, label, tag)
            return await start_replay(
                runs, old, info, project_id=project_id or old.project_id, name=name, tags=tags
            )
    async with runs.db.write() as s:
        plan, create = await plan_repeat(s, run_id, project_id=project_id, label=label, tag=tag)
        run = await add_run(s, plan, create, await resolve_project(s, create.project_id))
    runs.launch(run.id)
    return run
