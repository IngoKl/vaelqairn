"""One assessment: several modules against one target or the same modules against several, planned together
and started as a chain (or side by side)."""

from __future__ import annotations

import secrets
from typing import Any

from vaelqairn import canaries, registry
from vaelqairn.engine.errors import LaunchError, NotFoundError
from vaelqairn.engine.launch import PlannedRun, add_run, plan_run
from vaelqairn.engine.runner import RunManager
from vaelqairn.jsonschema import form_schema
from vaelqairn.models import Project, Target
from vaelqairn.schemas import AssessmentIn, RunCreate
from vaelqairn.target_matrix import group_tag, new_group_id


async def start_assessment(runs: RunManager, project_id: str, body: AssessmentIn) -> None:
    """Plan every module for every target first (nothing starts if one is invalid), create the runs in
    the project, then run them one after another (or all at once with ``sequential=false``).
    ``LaunchError``: the request or one of its runs is invalid; ``NotFoundError``: no such project."""
    for name, given in (
        ("params", body.params),
        ("prompt_sets", body.prompt_sets),
        ("surfaces", body.surfaces),
        ("module_options", body.module_options),
    ):
        if stray := [m for m in given if m not in body.modules]:
            raise LaunchError(f"{name} names {', '.join(stray)}, which is not among the modules to run")
    targets = body.target_ids or [str(body.target_id)]
    for name, per_target in (("skip", body.skip), ("target_surfaces", body.target_surfaces)):
        if stray := [t for t in per_target if t not in targets]:
            raise LaunchError(f"{name} names {', '.join(stray)}, which is not among the targets")
    modules = list(dict.fromkeys(body.modules))
    several = len(targets) > 1
    group = new_group_id() if several else None
    async with runs.db.write() as s:
        p = await s.get(Project, project_id)
        if p is None:
            raise NotFoundError("Project not found")
        names = {t: getattr(await s.get(Target, t), "name", None) for t in targets} if several else {}
        seeds = {m: _shared_seeds(m, body.params.get(m, {})) for m in modules} if several else {}
        planned: list[list[tuple[PlannedRun, RunCreate]]] = []
        skipped: dict[str, dict[str, str]] = {}
        for target_id in targets:
            chain: list[tuple[PlannedRun, RunCreate]] = []
            planned.append(chain)
            planted = canaries.active(p.canaries, target_id)
            surfaces = body.target_surfaces.get(target_id, body.surfaces)
            left_out = set(body.skip.get(target_id, []))
            for module_id in modules:
                # Fields that take planted canaries start with the project's (explicit params win).
                module_cls = registry.MODULES.get(module_id)
                filled = canaries.prefill(form_schema(module_cls.Params), planted) if module_cls else {}
                create = RunCreate(
                    module=module_id,
                    target_id=target_id,
                    surface_id=surfaces.get(module_id),
                    prompt_set_id=body.prompt_sets.get(module_id),
                    params={**filled, **seeds.get(module_id, {}), **body.params.get(module_id, {})},
                    options=body.module_options.get(module_id, body.options),
                    tags=[*body.tags, group_tag(group)] if group else body.tags,
                    project_id=project_id,
                )
                try:
                    plan = await plan_run(s, create)
                except LaunchError as e:
                    if module_id in left_out:
                        skipped.setdefault(target_id, {})[module_id] = str(e)
                        continue
                    where = f"{names[target_id] or target_id} · " if several else ""
                    raise LaunchError(f"{where}{module_id}: {e}") from e
                if module_id in left_out:
                    skipped.setdefault(target_id, {})[module_id] = "Left out at launch."
                else:
                    chain.append((plan, create))
            if not chain:
                raise LaunchError(f"No module is left to run against {names.get(target_id) or target_id}")
        chains = [[await add_run(s, plan, create, p) for plan, create in chain] for chain in planned]
        if group:
            comparison = {
                "id": group,
                "targets": [{"id": t, "name": names[t]} for t in targets],
                "modules": modules,
                "skipped": skipped,
            }
            for run in (r for chain in chains for r in chain):
                run.params = {**run.params, "comparison": comparison}
    # One chain for everything, or (side by side) one per target.
    if not body.parallel_targets:
        chains = [[r for chain in chains for r in chain]]
    for chain_runs in chains:
        runs.launch_in_order([run.id for run in chain_runs], sequential=body.sequential)


def _shared_seeds(module_id: str, given: dict[str, Any]) -> dict[str, int]:
    """A seed for each of the module's seeds left empty: unseeded, every target would be asked a
    different sample and carry different markers."""
    module_cls = registry.MODULES.get(module_id)
    fields = module_cls.Params.model_fields if module_cls else {}
    return {
        name: secrets.randbelow(2**31)
        for name in ("seed", "shuffle_seed")
        if name in fields and fields[name].default is None and given.get(name) is None
    }
