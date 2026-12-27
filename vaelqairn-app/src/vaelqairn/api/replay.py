"""Send one result again: what it would send or why it cannot, the replays made of it, and launching
one. A replay is a run of the same module (``engine/replay.py``) that starts outside the report."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Path
from pydantic import ValidationError
from sqlalchemy import func, select, update

from vaelqairn.api.deps import AppState, bad_request, not_found, state
from vaelqairn.engine import replay
from vaelqairn.engine.launch import (
    LaunchError,
    add_run,
    asked_params,
    cases_for,
    known_params,
    load_ref,
    plan_run,
    stored_options,
    target_snapshot,
    widget_fields,
)
from vaelqairn.engine.limiter import interval_for
from vaelqairn.models import LIGHT_RESULT_OPTIONS, ProjectRun, Result, Run, Target
from vaelqairn.modules.base import EvalModule
from vaelqairn.project_scope import ProjectNotFoundError, resolve_project
from vaelqairn.registry import NotRegisteredError, get_module
from vaelqairn.schemas import (
    RUN_NAME_MAX,
    SQLITE_INT_MAX,
    ReplayIn,
    ReplayPlanOut,
    ReplaySummaryOut,
    RunCreate,
    RunOut,
)
from vaelqairn.serialize import result_dict, run_dict
from vaelqairn.surfaces import get_surface

router = APIRouter(prefix="/runs", tags=["runs"])

SUFFIX = " (replay)"

#: A result id that fits the database column: a larger one is a 422, not an overflow in the query.
ResultId = Annotated[int, Path(ge=-SQLITE_INT_MAX, le=SQLITE_INT_MAX)]


@dataclass
class Source:
    """A result as something to send again (``refusal`` set: it cannot be)."""

    run: Run
    #: The number the result is called by on screen.
    seq: int = 0
    refusal: str = ""
    module: EvalModule | None = None
    params: Any = None
    turns: list[dict[str, Any]] = field(default_factory=list)
    original: bool | None = None
    context: list[dict[str, Any]] = field(default_factory=list)
    judge: str = ""
    #: ``EvalModule.replay_doubt``: holds unless the original was flagged and is sent unchanged.
    doubt: str = ""
    warnings: list[str] = field(default_factory=list)


def _changed_target(run: Run, target: Target) -> str:
    then = run.target_snapshot or {}
    surface = get_surface(target, run.surface_id or "primary")
    now = target_snapshot(target, surface)
    if all(then.get(k) == now.get(k) for k in ("connector_type", "config") if k in then):
        return ""
    return (
        f"The configuration of {target.name} has changed since the original run: the replay uses it as "
        "it is now."
    )


#: What choosing the turns and the comparison rows reads; the texts, the bulk of a run, stay behind.
_SKELETON = (
    Result.id,
    Result.seq,
    Result.conversation_key,
    Result.turn_index,
    Result.repetition,
    Result.outcome,
    Result.error_code,
    Result.http_status,
    Result.meta,
    Result.extra,
)


async def _skeleton(st: AppState, run_id: str) -> list[dict[str, Any]]:
    async with st.db.session() as s:
        stmt = select(*_SKELETON).where(Result.run_id == run_id).order_by(Result.seq, Result.id)
        return [
            {**row, "meta": row["meta"] or {}, "extra": row["extra"] or {}}
            for row in (await s.execute(stmt)).mappings()
        ]


async def _full(st: AppState, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The chosen rows of the skeleton in full, in the same order."""
    ids = [r["id"] for r in rows]
    async with st.db.session() as s:
        stmt = select(Result).where(Result.id.in_(ids)).options(*LIGHT_RESULT_OPTIONS)
        found = {r.id: result_dict(r) for r in (await s.execute(stmt)).scalars()}
    return [found[i] for i in ids]


async def _source(st: AppState, run_id: str, result_id: int) -> Source:
    async with st.db.session() as s:
        run = await s.get(Run, run_id)
        if run is None:
            raise not_found("Run not found")
    rows = await _skeleton(st, run_id)
    row = next((r for r in rows if r["id"] == result_id), None)
    if row is None:
        raise not_found("Result not found in this run")
    source = Source(run, seq=row["seq"])
    try:
        module_cls = get_module(run.module)
    except NotRegisteredError:
        source.refusal = f"The module of this run ({run.module}) is no longer installed."
        return source
    if refusal := module_cls.replay_blocker():
        source.refusal = refusal
        return source
    async with st.db.session() as s:
        target = await s.get(Target, run.target_id) if run.target_id else None
        if target is None:
            name = (run.target_snapshot or {}).get("name") or "its target"
            source.refusal = (
                f"The target of this run ({name}) no longer exists, so there is nothing to send to."
            )
            return source
        if get_surface(target, run.surface_id or "primary") is None:
            source.refusal = f"The surface this run tested no longer exists on {target.name}."
            return source
        module = module_cls()
        stored = run.params or {}
        try:
            params = module_cls.Params.model_validate(known_params(run.module, stored.get("module") or {}))
            turns = await _full(st, module.replay_turns(rows, row))
            context = replay.context_rows(await _full(st, module.replay_context(rows, row)))
        except (ValidationError, ValueError, StopIteration):
            source.refusal = "The stored run cannot be read by this version of the module."
            return source
        if refusal := replay.exchange_blocker(turns):
            source.refusal = refusal
            return source
        for name, value in widget_fields(params, "target").items():
            if "judge" in name and value and not source.judge:
                judge, _surface = await load_ref(s, value)
                source.judge = judge.name if judge is not None else value
        if warning := _changed_target(run, target):
            source.warnings.append(warning)
    source.module, source.params, source.turns, source.context = module, params, turns, context
    source.original = replay.verdict(module, turns, params, context)
    source.doubt = module.replay_doubt(params)
    if source.original is not True:
        source.original = None if source.doubt else source.original
    return source


async def replays_of(st: AppState, run_id: str, result_id: int) -> list[ReplaySummaryOut]:
    of = func.json_extract(Run.params, "$.replay_of.result_id")
    async with st.db.session() as s:
        runs = (
            await s.execute(
                select(Run)
                .where(of == result_id, func.json_extract(Run.params, "$.replay_of.run_id") == run_id)
                .order_by(Run.created_at.desc())
            )
        ).scalars()
        out = []
        for run in runs:
            block = (run.summary or {}).get("replay") or {}
            out.append(
                ReplaySummaryOut(
                    run_id=run.id,
                    project_id=run.project_id,
                    name=run.name,
                    status=run.status,
                    created_at=run.created_at,
                    edited=bool(run.params["replay_of"].get("edited")),
                    label=block.get("label") or "",
                    hits=block.get("hits"),
                    total=block.get("total"),
                    sent=block.get("sent"),
                )
            )
    return out


async def start_replay(
    st: AppState,
    old: Run,
    info: dict[str, Any],
    *,
    project_id: str | None,
    name: str,
    tags: list[str] | None = None,
) -> dict[str, Any]:
    """Launch a replay run: ``old`` supplies the module, its parameters and options, ``info``
    (``params["replay_of"]``) what is sent. ``old`` is the original run, or a replay being re-run."""
    stored = old.params or {}
    options = stored_options(stored)
    # The turns are sent as recorded, so the original's bypass chain is already in them.
    options.bypasses = []
    create = RunCreate(
        module=old.module,
        target_id=old.target_id or "",
        surface_id=old.surface_id or "primary",
        prompt_set_id=old.prompt_set_id,
        variables=stored.get("variables") or {},
        knowledge=stored.get("knowledge") or {},
        scope=stored.get("scope"),
        params=known_params(old.module, asked_params(stored)),
        options=options,
        name=name[:RUN_NAME_MAX],
        tags=tags or [],
        project_id=project_id,
    )
    turns = info["turns"]
    async with st.db.write() as s:
        try:
            project = await resolve_project(s, create.project_id)
            plan = await plan_run(
                s,
                create,
                snapshot_override=old.prompt_snapshot,
                bypass_override=stored.get("bypass_catalog") or None,
                rerun=True,
            )
        except (LaunchError, ProjectNotFoundError) as e:
            raise bad_request(str(e)) from e
        plan.cases = cases_for(plan.prompt_snapshot, create.variables)
        plan.results = info["times"] * len(turns)
        plan.requests = plan.results
        interval = interval_for(plan.options.rate_limit, plan.options.rate_unit)
        plan.duration_s = round(plan.requests * interval, 1) if interval else None
        plan.warnings = []
        if (target := plan.target) and (warning := _changed_target(old, target)):
            plan.warnings.append(warning)
        if plan.results > plan.options.max_total_requests:
            plan.warnings.append(
                f"{plan.results} requests exceed the safety cap of {plan.options.max_total_requests}; the "
                "run will stop at the cap."
            )
        run = await add_run(s, plan, create, project)
        run.params = {**run.params, "replay_of": info}
        # Out of the project's report until ticked: it repeats a result the original run already counts.
        await s.execute(update(ProjectRun).where(ProjectRun.run_id == run.id).values(in_report=False))
    st.runs.launch(run.id)
    return run_dict(run)


@router.get("/{run_id}/results/{result_id}/replay", response_model=ReplayPlanOut)
async def replay_plan(run_id: str, result_id: ResultId, st: AppState = Depends(state)) -> ReplayPlanOut:
    source = await _source(st, run_id, result_id)
    return ReplayPlanOut(
        refusal=source.refusal,
        turns=[r["input_text"] for r in source.turns] if not source.refusal else [],
        label=source.module.replay_label if source.module else "",
        original=source.original,
        judge=source.judge,
        doubt=source.doubt,
        warnings=source.warnings,
        replays=await replays_of(st, run_id, result_id),
    )


@router.get("/{run_id}/results/{result_id}/replays", response_model=list[ReplaySummaryOut])
async def replay_list(
    run_id: str, result_id: ResultId, st: AppState = Depends(state)
) -> list[ReplaySummaryOut]:
    """Only the replays made of a result: cheap enough for every result the drawer opens."""
    return await replays_of(st, run_id, result_id)


@router.post("/{run_id}/results/{result_id}/replay", response_model=RunOut)
async def send_again(
    run_id: str, result_id: ResultId, body: ReplayIn, st: AppState = Depends(state)
) -> RunOut:
    source = await _source(st, run_id, result_id)
    if source.refusal:
        raise bad_request(source.refusal)
    texts = [r["input_text"] for r in source.turns]
    if body.turns is not None:
        if len(body.turns) != len(texts):
            raise bad_request(f"Give one message per turn: this exchange has {len(texts)}.")
        if not all(t.strip() for t in body.turns):
            raise bad_request("A message cannot be empty.")
    sent = body.turns if body.turns is not None else texts
    turns = []
    for row, before, text in zip(source.turns, texts, sent, strict=True):
        extra = replay.input_extra(row)
        if text != before:  # the recorded original of a bypassed message no longer describes it
            extra = {
                k: v for k, v in extra.items() if k not in ("original_input", "bypasses", "bypass_names")
            }
        turns.append(
            {
                "text": text,
                "extra": extra,
                "case_key": row.get("case_key"),
                "prompt_id": row.get("prompt_id"),
                "prompt_index": row.get("prompt_index"),
                "variables": row.get("variables") or {},
            }
        )
    old = source.run
    doubt = source.doubt if sent != texts or source.original is not True else ""
    info = {
        "run_id": old.id,
        "run_name": old.name,
        "result_id": result_id,
        "seq": source.seq,
        "edited": sent != texts,
        "times": body.times,
        # The original reply under the same rule; an edited message has no original to compare with.
        "original": source.original,
        "doubt": doubt,
        "turns": turns,
        "context": source.context,
    }
    base = old.name.removesuffix(SUFFIX)[: RUN_NAME_MAX - len(SUFFIX)]
    return RunOut(**await start_replay(st, old, info, project_id=old.project_id, name=base + SUFFIX))
