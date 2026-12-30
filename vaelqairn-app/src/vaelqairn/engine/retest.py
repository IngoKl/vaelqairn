"""Retesting findings: which runs have to be repeated to check them, what that would send, and starting it."""

from __future__ import annotations

import asyncio
from typing import Any

from vaelqairn import suggestions
from vaelqairn.engine.errors import LaunchError, NotFoundError
from vaelqairn.engine.launch import add_run
from vaelqairn.engine.repeat import plan_repeat
from vaelqairn.engine.runner import RunManager
from vaelqairn.models import Finding
from vaelqairn.project_scope import resolve_project
from vaelqairn.registry import module_label
from vaelqairn.schemas import RetestPlan, RetestRunPlan, RetestSkipped
from vaelqairn.serialize import project_findings

#: Two retests started at once would each find none running and send everything twice.
_STARTING = asyncio.Lock()


async def plan_retest(runs: RunManager, project_id: str, finding_ids: list[str]) -> RetestPlan:
    """What retesting these findings would send, and which of them cannot be retested and why.
    ``LaunchError``: one of them is not of this project."""
    return await _retest(runs, project_id, finding_ids, start=False)


async def start_retest(runs: RunManager, project_id: str, finding_ids: list[str]) -> RetestPlan:
    """:func:`plan_retest`, and start what it plans."""
    async with _STARTING:
        return await _retest(runs, project_id, finding_ids, start=True)


async def _retest(runs: RunManager, project_id: str, finding_ids: list[str], *, start: bool) -> RetestPlan:
    """Plan one retest run per run behind the findings and (``start``) launch them one after another.
    Everything is planned before anything is created, so the runs and their record appear together."""
    async with runs.db.session() as s:
        by_id = {f["id"]: f for f in await project_findings(s, project_id)}
        if unknown := [i for i in finding_ids if i not in by_id]:
            raise LaunchError(f"Unknown finding(s) of this project: {', '.join(unknown)}")
        found = [by_id[i] for i in dict.fromkeys(finding_ids)]
        await suggestions.add_retests(s, found)
        behind = await suggestions.retest_runs(s, found)
        skipped: list[RetestSkipped] = []
        wanted: dict[str, list[str]] = {}
        for f in found:
            reason = ""
            if f["retest"] is None or not f["retest"]["rerun_ids"]:
                reason = suggestions.not_retestable(f, behind)
            elif suggestions.still_running(f["retest"]):
                reason = "a retest of it is still running"
            elif gone := f["retest"]["unrepeated"]:
                reason = (
                    f"no recorded exchange of {', '.join(gone)} is left to repeat, so that stays unchecked"
                )
            if reason:
                skipped.append(RetestSkipped(finding_id=f["id"], title=f["title"], reason=reason))
            if f["retest"] and not suggestions.still_running(f["retest"]):
                for run_id in f["retest"]["rerun_ids"]:
                    wanted.setdefault(run_id, []).append(f["id"])
        # One system after the other, each in the order it was first tested.
        order = sorted(
            wanted, key=lambda i: (suggestions.scope_of(behind[i]), str(behind[i]["created_at"]), i)
        )
        planned: list[RetestRunPlan] = []
        failed: dict[str, str] = {}
        for run_id in order:
            old = behind[run_id]
            try:
                plan, _ = await plan_repeat(s, run_id, project_id=project_id, label="retest", tag="retest")
            except (LaunchError, NotFoundError) as e:
                failed[run_id] = str(e)
                continue
            planned.append(
                RetestRunPlan(
                    of_run_id=run_id,
                    name=old["name"],
                    module=module_label(old["module"]),
                    target_name=old["target_name"] or "",
                    requests=plan.requests,
                    findings=len(wanted[run_id]),
                    warnings=plan.warnings,
                )
            )
    for f in found:
        mine = [i for i in wanted if f["id"] in wanted[i] and i in failed]
        if mine:
            reason = "; ".join(dict.fromkeys(failed[i] for i in mine))
            skipped.append(RetestSkipped(finding_id=f["id"], title=f["title"], reason=reason))
    covered = {i for p in planned for i in wanted[p.of_run_id]}
    out = RetestPlan(
        runs=planned, requests=sum(p.requests for p in planned), findings=len(covered), skipped=skipped
    )
    if not start or not planned:
        return out
    async with runs.db.write() as s:
        made: list[str] = []
        entries: dict[str, list[dict[str, Any]]] = {}
        for p in planned:
            plan, create = await plan_repeat(
                s, p.of_run_id, project_id=project_id, label="retest", tag="retest"
            )
            run = await add_run(s, plan, create, await resolve_project(s, project_id))
            made.append(run.id)
            for finding_id in wanted[p.of_run_id]:
                entry = {"run_id": run.id, "of_run_id": p.of_run_id, "at": run.created_at}
                entries.setdefault(finding_id, []).append(entry)
        for finding_id, new in entries.items():
            if f := await s.get(Finding, finding_id):
                f.retests = [*(f.retests or []), *new]
    runs.launch_in_order(made)
    return out
