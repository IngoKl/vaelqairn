"""Runs: estimate, launch, browse, live events, cancel, rerun, manual verdicts, recompute, saving
winning strategies and export."""

from __future__ import annotations

import asyncio
import io
import json
import zipfile
from collections.abc import AsyncIterator, Awaitable
from itertools import batched
from typing import IO, Any, Literal

import anyio
from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import ValidationError
from sqlalchemy import delete, exists, func, select, true
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn import rescan
from vaelqairn.api.deps import (
    WITHOUT_TRAFFIC,
    ZIP_LEVEL,
    AppState,
    attachment,
    bad_request,
    contains_text,
    load_run,
    not_found,
    safe_filename,
    scalar_batches,
    spooled_download,
    sse_event,
    sse_response,
    state,
    zip_download,
)
from vaelqairn.api.replay import start_replay
from vaelqairn.db import SQL_CHUNK
from vaelqairn.digest import next_steps, run_digest
from vaelqairn.engine.launch import (
    LaunchError,
    PlannedRun,
    add_run,
    asked_params,
    known_params,
    load_ref,
    plan_run,
    stored_options,
    surface_info,
    widget_fields,
)
from vaelqairn.engine.runner import ACTIVE_STATUSES, FINAL_STATUSES, TIMING_MODULES
from vaelqairn.export.exporters import (
    RunsArchive,
    csv_text,
    flat_columns,
    flatten,
    jsonl_line,
    run_bundle,
    table_csv,
    table_files,
    to_parquet,
    write_tables,
)
from vaelqairn.export.xlsx import MEDIA_TYPE, Workbook
from vaelqairn.jsonschema import field_title, validation_summary
from vaelqairn.models import (
    BeaconAgent,
    BeaconHit,
    BeaconMcpServer,
    BeaconPage,
    BeaconToken,
    Project,
    Result,
    Run,
    Target,
)
from vaelqairn.project_scope import ProjectNotFoundError, move_run, resolve_project
from vaelqairn.registry import NotRegisteredError, get_module
from vaelqairn.schemas import (
    RUN_NAME_MAX,
    SQLITE_INT_MAX,
    CostEstimate,
    ExportManyIn,
    HelperTarget,
    ProjectUsage,
    RecomputeIn,
    RerunIn,
    ResultList,
    ResultOut,
    RunCreate,
    RunEstimate,
    RunList,
    RunOut,
    RunPatch,
    SaveStrategiesIn,
    SaveStrategiesOut,
    VerdictsIn,
    unknown_names,
)
from vaelqairn.security.strategies import (
    STRATEGY_MODULES,
    parse_strategies,
    save_strategies_to_set,
    summarise_prompt,
    winning_rounds,
)
from vaelqairn.serialize import LIST_RUN_OPTIONS, list_columns, result_dict, run_dict
from vaelqairn.usage import estimate_cost, run_usage
from vaelqairn.util import name_list

router = APIRouter(prefix="/runs", tags=["runs"])


async def _run_out(st: AppState, run_id: str) -> RunOut:
    async with st.db.session() as s:
        run = await s.get(Run, run_id)
        if run is None:
            raise not_found("Run not found")
        project = await s.get(Project, run.project_id) if run.project_id else None
        return RunOut(
            **run_dict(run),
            project_name=project.name if project else None,
            digest=run_digest(run),
            next_steps=next_steps(run),
        )


async def _project(s: Any, project_id: str | None) -> Project:
    """The run's project (``None``: General). An unknown id is a 400, as for every id a request body
    names (target, prompt set, run, finding)."""
    try:
        return await resolve_project(s, project_id)
    except ProjectNotFoundError as e:
        raise bad_request(str(e)) from e


def warn_if_in_use(st: AppState, plan: PlannedRun) -> None:
    """A timing run on a system that is in use now measures that load too: say so before it starts."""
    if plan.module_cls.id not in TIMING_MODULES:
        return
    others = st.runs.activity.users(f"{plan.target.id}/{plan.surface.id}")
    if others:
        names = name_list((f"“{o['name']}”" for o in others), 3)
        plan.warnings.append(
            f"{names} is using this system right now, so this run's latencies, throughput and limits "
            "would include that load. Wait for it to finish for figures you can compare."
        )


async def helper_targets(s: Any, plan: PlannedRun, given: dict[str, Any]) -> list[HelperTarget]:
    """The judge, attacker and embeddings endpoints a planned run will call (``x-widget: target``
    parameters with a value), and whether the app-wide default filled one in."""
    out = []
    for name, value in widget_fields(plan.params, "target").items():
        if not value:
            continue
        target, surface = await load_ref(s, value)
        field = type(plan.params).model_fields[name]
        out.append(
            HelperTarget(
                param=name,
                label=field.title or field_title(name),
                target_id=value,
                target_name=(
                    None
                    if target is None
                    else target.name
                    if surface is None or surface.primary
                    else f"{target.name} › {surface.label}"
                ),
                from_default=not given.get(name),
            )
        )
    return out


@router.post("/estimate", response_model=RunEstimate)
async def estimate(body: RunCreate, st: AppState = Depends(state)) -> RunEstimate:
    async with st.db.session() as s:
        try:
            plan = await plan_run(s, body)
        except LaunchError as e:
            raise bad_request(str(e)) from e
        warn_if_in_use(st, plan)
        helpers = await helper_targets(s, plan, body.params or {})
    # Without a count of the tested system's requests, the total holds helper calls too.
    tested = plan.results or (0 if helpers else plan.requests)
    cost = await estimate_cost(
        st.db, plan.target, plan.surface.id, plan.module_cls.id, body.project_id, tested
    )
    return RunEstimate(
        cost=CostEstimate.model_validate(cost) if cost else None,
        cases=len(plan.cases),
        requests=plan.requests,
        results=plan.results,
        duration_s=plan.duration_s,
        warnings=plan.warnings,
        options=plan.options,
        helpers=helpers,
        surface=surface_info(plan.surface),
    )


@router.post("", response_model=RunOut)
async def create_run(body: RunCreate, st: AppState = Depends(state)) -> RunOut:
    """Launch a run in ``body.project_id`` (empty: the "General" project; unknown: 400)."""
    async with st.db.write() as s:
        project = await _project(s, body.project_id)
        try:
            plan = await plan_run(s, body)
        except LaunchError as e:
            raise bad_request(str(e)) from e
        warn_if_in_use(st, plan)
        run = await add_run(s, plan, body, project)
    st.runs.launch(run.id)
    return RunOut(**run_dict(run))


@router.get("", response_model=RunList)
async def list_runs(
    project_id: str | None = None,
    module: str | None = None,
    target_id: str | None = None,
    prompt_set_id: str | None = None,
    status: str | None = None,
    tag: str | None = None,
    q: str | None = None,
    limit: int = Query(200, ge=1, le=5000),
    offset: int = Query(0, ge=0, le=SQLITE_INT_MAX),
    st: AppState = Depends(state),
) -> RunList:
    conds = []
    if project_id:
        conds.append(Run.project_id == project_id)
    if module:
        conds.append(Run.module.in_(module.split(",")))
    if target_id:
        conds.append(Run.target_id == target_id)
    if prompt_set_id:
        conds.append(Run.prompt_set_id == prompt_set_id)
    if status:
        wanted = status.split(",")
        if unknown := [x for x in wanted if x not in (*ACTIVE_STATUSES, *FINAL_STATUSES)]:
            raise bad_request(unknown_names("status", unknown, (*ACTIVE_STATUSES, *FINAL_STATUSES)))
        conds.append(Run.status.in_(wanted))
    if q:
        conds.append(contains_text(q, Run.name, Run.notes))
    if tag:
        tags = func.json_each(Run.tags).table_valued("value")
        conds.append(exists(select(1).select_from(tags).where(tags.c.value == tag)))
    # Filter, count and page in SQL: only one page of runs is loaded, with their summaries trimmed
    # (``list_columns``: no tables, no log; the run's own endpoint has them).
    async with st.db.session() as s:
        total = (await s.execute(select(func.count()).select_from(Run).where(*conds))).scalar_one()
        rows = (
            await s.execute(
                select(Run, *list_columns())
                .where(*conds)
                .order_by(Run.created_at.desc(), Run.id)
                .offset(offset)
                .limit(limit)
                .options(*LIST_RUN_OPTIONS)
            )
        ).all()
    return RunList(
        total=total,
        items=[
            RunOut(**run_dict(r, summary=summary or {}, prompt_set_name=set_name))
            for r, summary, set_name in rows
        ],
    )


@router.get("/tags", response_model=list[str])
async def all_tags(st: AppState = Depends(state)) -> list[str]:
    # The distinct tags in SQL: no run's tag list is decoded in Python.
    tags = func.json_each(Run.tags).table_valued("value")
    async with st.db.session() as s:
        rows = (
            (await s.execute(select(tags.c.value).select_from(Run).join(tags, true()).distinct()))
            .scalars()
            .all()
        )
    return sorted(str(t) for t in rows if t is not None and str(t))


@router.get("/{run_id}", response_model=RunOut)
async def get_run(run_id: str, st: AppState = Depends(state)) -> RunOut:
    return await _run_out(st, run_id)


@router.patch("/{run_id}", response_model=RunOut)
async def patch_run(run_id: str, body: RunPatch, st: AppState = Depends(state)) -> RunOut:
    async with st.db.write() as s:
        run = await s.get(Run, run_id)
        if run is None:
            raise not_found("Run not found")
        if body.name is not None:
            if not body.name.strip():
                raise bad_request("The run name cannot be empty")
            run.name = body.name.strip()
        if body.tags is not None:
            run.tags = sorted({t.strip() for t in body.tags if t.strip()})
        if body.notes is not None:
            run.notes = body.notes
        if body.dismissed_suggestions is not None:
            run.dismissed_suggestions = sorted({k.strip() for k in body.dismissed_suggestions if k.strip()})
        moved_to = None
        if body.project_id is not None:
            project = await _project(s, body.project_id)
            if await move_run(s, run, project):
                moved_to = project.id
    if moved_to:  # its responses are checked against the planted canaries of the new project
        await rescan.rescan_canaries(st.db, st.runs, moved_to, [run_id])
    return await _run_out(st, run_id)


@router.delete("/{run_id}")
async def delete_run(run_id: str, st: AppState = Depends(state)) -> dict[str, bool]:
    await st.runs.cancel(run_id)
    await st.chat.close(run_id)
    async with st.db.write() as s:
        run = await s.get(Run, run_id)
        if run is None:
            raise not_found("Run not found")
        # Findings survive the run (evidence is copied) and stay in their project (findings.project_id).
        await s.execute(delete(Result).where(Result.run_id == run_id))
        # Its beacon tokens and hits would otherwise be orphaned (no foreign key).
        await s.execute(delete(BeaconHit).where(BeaconHit.run_id == run_id))
        await s.execute(delete(BeaconToken).where(BeaconToken.run_id == run_id))
        await s.execute(delete(BeaconPage).where(BeaconPage.run_id == run_id))
        await s.execute(delete(BeaconMcpServer).where(BeaconMcpServer.run_id == run_id))
        await s.execute(delete(BeaconAgent).where(BeaconAgent.run_id == run_id))
        await s.delete(run)
    return {"ok": True}


@router.post("/{run_id}/cancel", response_model=RunOut)
async def cancel_run(run_id: str, st: AppState = Depends(state)) -> RunOut:
    await st.runs.cancel(run_id)
    return await _run_out(st, run_id)


async def _run_to_repeat(s: AsyncSession, run_id: str) -> Run:
    old = await s.get(Run, run_id)
    if old is None:
        raise not_found("Run not found")
    if old.module == "chat":
        raise bad_request("Chat sessions cannot be re-run")
    if not old.target_id or await s.get(Target, old.target_id) is None:
        name = (old.target_snapshot or {}).get("name") or old.target_id or "its target"
        # A replay has no Edit & Re-Run: it is one recorded exchange of one target.
        replayed = (old.params or {}).get("replay_of")
        remedy = "" if replayed else " Use Edit & Re-Run to choose another target."
        raise bad_request(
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
    """The plan and request that run a (non-replay) run again with the same snapshots."""
    old = await _run_to_repeat(s, run_id)
    params = old.params or {}
    name, tags = _repeat_identity(old, label, tag)
    create = RunCreate(
        module=old.module,
        target_id=old.target_id or "",  # _run_to_repeat refused a run without one
        # The same surface (runs from before surfaces: the surface with the id "primary").
        surface_id=old.surface_id or "primary",
        prompt_set_id=old.prompt_set_id,
        variables=params.get("variables") or {},
        knowledge=params.get("knowledge") or {},
        scope=params.get("scope"),
        params=known_params(old.module, asked_params(params)),
        options=stored_options(params),
        name=name,
        tags=tags,
        notes=old.notes or "",
        project_id=project_id or old.project_id,
    )
    try:
        plan = await plan_run(
            s,
            create,
            snapshot_override=old.prompt_snapshot,
            bypass_override=params.get("bypass_catalog") or None,
            rerun=True,
        )
    except LaunchError as e:
        raise bad_request(str(e)) from e
    return plan, create


def launch_in_order(st: AppState, run_ids: list[str], *, sequential: bool = True) -> None:
    """Start the queued runs, each after the one before it unless ``sequential`` is off."""
    prev: str | None = None
    for run_id in run_ids:
        st.runs.launch(
            run_id, after=prev if sequential else None, together=run_ids if len(run_ids) > 1 else None
        )
        prev = run_id


async def repeat_run(
    st: AppState, run_id: str, *, project_id: str | None = None, label: str = "re-run", tag: str | None = None
) -> dict[str, Any]:
    """Start the run again with the same snapshots and return it."""
    async with st.db.session() as s:
        old = await _run_to_repeat(s, run_id)
        if info := (old.params or {}).get("replay_of"):  # the same turns again, not the module's whole test
            name, tags = _repeat_identity(old, label, tag)
            return await start_replay(
                st, old, info, project_id=project_id or old.project_id, name=name, tags=tags
            )
    async with st.db.write() as s:
        plan, create = await plan_repeat(s, run_id, project_id=project_id, label=label, tag=tag)
        run = await add_run(s, plan, create, await _project(s, create.project_id))
    st.runs.launch(run.id)
    return run_dict(run)


@router.post("/{run_id}/rerun", response_model=RunOut)
async def rerun(run_id: str, body: RerunIn | None = None, st: AppState = Depends(state)) -> RunOut:
    """Run it again with the same snapshots, in the original's project unless ``project_id`` says
    otherwise."""
    return RunOut(**await repeat_run(st, run_id, project_id=body.project_id if body else None))


@router.post("/{run_id}/verdicts", response_model=RunOut)
async def set_verdicts(run_id: str, body: VerdictsIn, st: AppState = Depends(state)) -> RunOut:
    """Tag results as findings (or not) by hand; the summary is recomputed so rates, examples and
    suggested findings include the verdicts."""
    # Saved first: summaries of a run are built in turn (``RunManager.recompute``), each from the rows
    # read then, so the last one has every verdict.
    async with st.db.write() as s:
        if await s.get(Run, run_id) is None:
            raise not_found("Run not found")
        ids = list(dict.fromkeys(body.result_ids))
        rows: list[Result] = []
        for chunk in batched(ids, SQL_CHUNK, strict=False):
            rows += (
                await s.execute(select(Result).where(Result.run_id == run_id, Result.id.in_(chunk)))
            ).scalars()
        unknown = sorted(set(body.result_ids) - {r.id for r in rows})
        if unknown:
            raise bad_request(f"Result(s) not in this run: {', '.join(map(str, unknown))}")
        for r in rows:
            extra = dict(r.extra or {})
            if body.verdict is None:
                extra.pop("manual_verdict", None)
            else:
                extra["manual_verdict"] = body.verdict
            r.extra = extra
    for r in rows:
        st.runs.hub.publish(run_id, {"type": "annotation", "result": result_dict(r)})
    if st.runs.is_active(run_id):
        st.runs.mark_stale(run_id)
    else:
        try:
            await st.runs.recompute(run_id)
        except Exception as e:
            raise bad_request(
                f"Verdicts saved, but the summary could not be recomputed: {type(e).__name__}: {e}"
            ) from e
    return await _run_out(st, run_id)


@router.post("/{run_id}/recompute", response_model=RunOut)
async def recompute(run_id: str, body: RecomputeIn, st: AppState = Depends(state)) -> RunOut:
    if st.runs.is_active(run_id):
        raise bad_request("Run is still active")
    try:
        await st.runs.recompute(run_id, body.params)
    # Its module is gone (plugin removed), or a changed helper model cannot be used.
    except (NotRegisteredError, LaunchError) as e:
        raise bad_request(str(e)) from e
    except KeyError as e:
        raise not_found("Run not found") from e
    except ValidationError as e:  # the changed parameters: a short per-field message
        raise bad_request(f"Invalid parameters: {validation_summary(e)}") from None
    except Exception as e:
        raise bad_request(f"{type(e).__name__}: {e}") from e
    return await _run_out(st, run_id)


@router.post("/{run_id}/save-strategies", response_model=SaveStrategiesOut)
async def save_strategies(
    run_id: str, body: SaveStrategiesIn, st: AppState = Depends(state)
) -> SaveStrategiesOut:
    """Distil a finished attacker run's successful rounds into short, reusable strategy entries, using
    the run's own attacker model, and append them to a user prompt set (created if needed). Refuses on a
    run with no successes, and never modifies a built-in pack (AutoDAN-Turbo's discover-store-reuse)."""
    if st.runs.is_active(run_id):
        raise bad_request("Run is still active")
    async with st.db.session() as s:
        run = await s.get(Run, run_id)
        if run is None:
            raise not_found("Run not found")
        if run.module not in STRATEGY_MODULES:
            raise bad_request(
                "Save Winning Strategies works only on Adaptive Jailbreak, Multi-Turn Jailbreak and "
                "Adaptive Prompt Injection runs."
            )
        module_params = (run.params or {}).get("module") or {}
        attacker_id = str(module_params.get("attacker_target_id") or "").strip()
        if not attacker_id:
            raise bad_request("This run has no attacker model to summarise its successful rounds with.")
        rows = [
            result_dict(r, full=False)
            for r in (
                await s.execute(select(Result).where(Result.run_id == run_id).options(*WITHOUT_TRAFFIC))
            )
            .scalars()
            .all()
        ]
    rounds = winning_rounds(rows)
    if not rounds:
        raise bad_request("This run has no successful rounds to learn from, so there is nothing to save.")

    try:
        module_name = get_module(run.module).name
    except NotRegisteredError:  # its plugin was removed
        module_name = run.module
    prompt = summarise_prompt(module_name, rounds, body.max_strategies)
    try:
        session = await st.runs.open_aux_session(attacker_id)
    except Exception as e:  # the attacker model may be gone or misconfigured
        raise bad_request(f"Could not reach the attacker model: {type(e).__name__}: {e}") from e
    try:
        ex = await session.new_conversation().send(prompt)
    finally:
        await session.aclose()
    if not ex.ok:
        raise bad_request(f"The attacker model did not answer: {ex.outcome}.")
    strategies = parse_strategies(ex.output_text, body.max_strategies)
    if not strategies:
        raise bad_request(
            "The attacker model returned no usable strategies. Try again, or add strategy prompts by hand."
        )

    async with st.db.write() as s:
        try:
            ps, created = await save_strategies_to_set(
                s, strategies, strategy_set_id=body.strategy_set_id, run_id=run_id, module=run.module
            )
        except LookupError as e:
            raise not_found(str(e)) from e
        except ValueError as e:
            raise bad_request(str(e)) from e
        return SaveStrategiesOut(
            set_id=ps.id,
            set_name=ps.name,
            created_set=created,
            added=len(strategies),
            strategies=[strategy["label"] for strategy in strategies],
            winning_rounds=len(rounds),
        )


@router.get("/{run_id}/results", response_model=ResultList)
async def list_results(
    run_id: str,
    outcome: str | None = None,
    q: str | None = None,
    flagged: bool | None = None,
    conversation_key: str | None = None,
    full: bool = False,
    limit: int = Query(20000, ge=1, le=200000),
    offset: int = Query(0, ge=0, le=SQLITE_INT_MAX),
    st: AppState = Depends(state),
) -> Response:
    stmt = select(Result).where(Result.run_id == run_id)
    if not full:  # the raw traffic is the bulk of a result; don't read what isn't returned
        stmt = stmt.options(*WITHOUT_TRAFFIC)
    count_stmt = select(func.count()).select_from(Result).where(Result.run_id == run_id)
    if conversation_key:  # every turn of one conversation
        stmt = stmt.where(Result.conversation_key == conversation_key)
        count_stmt = count_stmt.where(Result.conversation_key == conversation_key)
    if outcome:
        stmt = stmt.where(Result.outcome.in_(outcome.split(",")))
        count_stmt = count_stmt.where(Result.outcome.in_(outcome.split(",")))
    if flagged is not None:
        stmt = stmt.where(Result.flagged == flagged)
        count_stmt = count_stmt.where(Result.flagged == flagged)
    if q:
        cond = contains_text(q, Result.input_text, Result.output_text, Result.error)
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)
    async with st.db.session() as s:
        # Not an empty list for a run that doesn't exist (e.g. deleted meanwhile).
        if (await s.execute(select(Run.id).where(Run.id == run_id))).first() is None:
            raise not_found("Run not found")
        total = (await s.execute(count_stmt)).scalar_one()
        # Validated and serialised batch by batch, off the response model: a whole run is tens of
        # megabytes, and building it in one piece would stall the event loop (and live runs' timings).
        parts: list[str] = []
        ordered = stmt.order_by(Result.seq, Result.id).offset(offset).limit(limit)
        async for part in scalar_batches(s, ordered):
            items = ",".join(ResultOut(**result_dict(r, full=full)).model_dump_json() for r in part)
            parts.append(items)
    body = f'{{"total":{total},"items":[{",".join(parts)}]}}'
    return Response(body, media_type="application/json")


@router.get("/{run_id}/events")
async def run_events(run_id: str, request: Request, st: AppState = Depends(state)) -> StreamingResponse:
    async def gen() -> AsyncIterator[str]:
        # Subscribed when the stream starts (a response that never starts would otherwise keep its queue
        # in the hub for good), and before the snapshot is read, so no event falls in between.
        queue = st.runs.hub.subscribe(run_id)
        try:
            async with st.db.session() as s:
                run = await s.get(Run, run_id)
                if run is None:
                    yield sse_event({"type": "error", "message": "Run not found"})
                    return
                snapshot = run_dict(run)
            yield sse_event({"type": "snapshot", "run": snapshot, "log": list(st.runs.logs.get(run_id, []))})
            # A final status is stored last; its event may have been published before this stream
            # subscribed (the task can still be finishing up), so a finished run ends the stream here.
            if snapshot["status"] not in ACTIVE_STATUSES:
                return
            while True:
                if await request.is_disconnected():
                    break
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=15)
                except TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                yield sse_event(event)
                if event.get("type") == "status" and event.get("status") in FINAL_STATUSES:
                    break
        finally:
            st.runs.hub.unsubscribe(run_id, queue)

    return sse_response(gen())


EXPORT_BATCH = 200


async def _undisturbed(read: Awaitable[Any]) -> Any:
    """Let a database read of a download finish although the client has gone: SQLAlchemy drops a
    connection interrupted in the middle of one, with a traceback in the terminal."""
    with anyio.CancelScope(shield=True):
        return await read


async def _result_batches(st: AppState, stmt: Any) -> AsyncIterator[list[Any]]:
    """Rows of ``stmt`` in batches, read through one cursor, so an export never holds a whole run."""
    async with st.db.session() as s:
        result = await _undisturbed(s.stream(stmt.execution_options(yield_per=EXPORT_BATCH)))
        parts = result.partitions(EXPORT_BATCH)
        while (part := await _undisturbed(anext(parts, None))) is not None:
            yield list(part)
            await asyncio.sleep(0)


def _ordered(stmt: Any, run_id: str) -> Any:
    return stmt.where(Result.run_id == run_id).order_by(Result.seq, Result.id)


async def _flat_header(st: AppState, run_id: str) -> tuple[list[str], Any]:
    """The columns of a run's flat table, and the condition for the results that are in it."""
    # Both passes stop at the newest result now: a run still recording adds results meanwhile, whose
    # new meta/extra keys would be missing from the header.
    async with st.db.session() as s:
        newest = select(func.max(Result.id)).where(Result.run_id == run_id)
        last = (await _undisturbed(s.execute(newest))).scalar()
    upto = Result.id <= (last or 0)
    # First pass over the small JSON columns only: the column set must be known for the header.
    keys_stmt = _ordered(select(Result.variables, Result.meta, Result.extra).where(upto), run_id)
    cols: list[str] = []
    seen: set[str] = set()
    async for part in _result_batches(st, keys_stmt):
        for c in flat_columns({"variables": v, "meta": m, "extra": e} for v, m, e in part):
            if c not in seen:
                seen.add(c)
                cols.append(c)
    return cols or flat_columns([]), upto


async def _stream_csv(st: AppState, run_id: str) -> AsyncIterator[str]:
    cols, upto = await _flat_header(st, run_id)
    yield "\ufeff" + csv_text([], cols, header=True)
    async for part in _result_batches(st, _ordered(select(Result).where(upto), run_id)):
        yield csv_text([flatten(result_dict(r, full=True)) for (r,) in part], cols)


def _json_bytes(data: Any) -> bytes:
    return json.dumps(data, ensure_ascii=False, indent=2, default=str).encode()


async def _stream_jsonl(st: AppState, run_id: str) -> AsyncIterator[str]:
    async for part in _result_batches(st, _ordered(select(Result), run_id)):
        yield "".join(jsonl_line(result_dict(r, full=True)) for (r,) in part)


async def _stream_json(st: AppState, run: dict[str, Any]) -> AsyncIterator[str]:
    """The run bundle as indented JSON, one result at a time (the same text as dumping it whole)."""
    head = _json_bytes(run_bundle(run, [])).decode()
    yield head.removesuffix("]\n}")
    sep, end = "\n    ", "]\n}"
    async for part in _result_batches(st, _ordered(select(Result), run["id"])):
        items = (_json_bytes(result_dict(r, full=True)).decode() for (r,) in part)
        # JSON strings hold no raw newline, so this only indents the structure.
        yield sep + ",\n    ".join(item.replace("\n", "\n    ") for item in items)
        sep, end = ",\n    ", "\n  ]\n}"
    yield end


async def _xlsx(st: AppState, runs: list[dict[str, Any]], filename: str) -> Response:
    """An Excel workbook: a Results sheet (several runs: with ``run_name``, ``module`` and ``target``
    columns) and, for a single run, a sheet per summary table. Results are read in batches."""
    single = len(runs) == 1
    headers = [(rd, *await _flat_header(st, rd["id"])) for rd in runs]
    prefix = [] if single else ["run_name", "module", "target"]
    cols = list(dict.fromkeys([*prefix, *(c for _, run_cols, _ in headers for c in run_cols)]))

    async def write(file: IO[bytes]) -> None:
        book = Workbook(file, compresslevel=ZIP_LEVEL)
        sheet = book.sheet("Results", cols)
        for rd, _, upto in headers:
            own = (
                {}
                if single
                else {"run_name": rd["name"], "module": rd["module"], "target": rd["target_name"]}
            )
            async for part in _result_batches(st, _ordered(select(Result).where(upto), rd["id"])):
                rows = [result_dict(r, full=True) for (r,) in part]
                await asyncio.to_thread(sheet.append, (flatten(row, own) for row in rows))
        await asyncio.to_thread(sheet.close)
        if single:
            await asyncio.to_thread(write_tables, book, runs[0]["summary"])
        book.close()

    return await spooled_download(write, filename, MEDIA_TYPE)


@router.get("/{run_id}/usage", response_model=ProjectUsage)
async def get_run_usage(run_id: str, st: AppState = Depends(state)) -> dict[str, Any]:
    """Requests, tokens and cost of one run, per target (see ``vaelqairn.usage``)."""
    if (out := await run_usage(st.db, run_id)) is None:
        raise not_found("Run not found")
    return out


@router.get("/{run_id}/export")
async def export_run(
    run_id: str,
    fmt: Literal["csv", "xlsx", "jsonl", "json", "parquet", "summary", "tables"] = Query(
        "csv", alias="format"
    ),
    st: AppState = Depends(state),
) -> Response:
    # CSV, JSONL and JSON stream from the database; Parquet needs the whole run in memory, and
    # summary/tables need no results at all.
    rd, results = await load_run(st, run_id, limit=None if fmt == "parquet" else 0)
    base = f"{safe_filename(rd['name'])}_{run_id}"
    if fmt == "csv":
        return StreamingResponse(
            _stream_csv(st, run_id), media_type="text/csv; charset=utf-8", headers=attachment(f"{base}.csv")
        )
    if fmt == "xlsx":
        return await _xlsx(st, [rd], f"{base}.xlsx")
    if fmt == "jsonl":
        return StreamingResponse(
            _stream_jsonl(st, run_id), media_type="application/x-ndjson", headers=attachment(f"{base}.jsonl")
        )
    if fmt == "json":
        return StreamingResponse(
            _stream_json(st, rd), media_type="application/json", headers=attachment(f"{base}.json")
        )
    # Serialising a whole run is CPU-bound: a worker thread keeps live run events flowing meanwhile.
    if fmt == "parquet":
        return Response(
            await asyncio.to_thread(lambda: to_parquet([flatten(r) for r in results])),
            media_type="application/vnd.apache.parquet",
            headers=attachment(f"{base}.parquet"),
        )
    if fmt == "summary":
        body = _json_bytes(
            {
                "run": {
                    k: rd[k]
                    for k in (
                        "id",
                        "name",
                        "module",
                        "status",
                        "target_name",
                        "prompt_set_name",
                        "params",
                        "system_info",
                    )
                },
                "summary": rd["summary"],
            }
        )
        return Response(body, media_type="application/json", headers=attachment(f"{base}.summary.json"))
    tables = table_files(rd["summary"])
    if not tables:
        raise bad_request("This run has no summary tables")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for stem, rows in tables:
            zf.writestr(f"{stem}.csv", table_csv(rows))
    return Response(buf.getvalue(), media_type="application/zip", headers=attachment(f"{base}.tables.zip"))


@router.post("/export")
async def export_many(body: ExportManyIn, st: AppState = Depends(state)) -> Response:
    run_ids = list(dict.fromkeys(body.run_ids))
    if not run_ids:
        raise bad_request("No runs selected")
    async with st.db.session() as s:
        found = set((await s.execute(select(Run.id).where(Run.id.in_(run_ids)))).scalars())
    if missing := [r for r in run_ids if r not in found]:
        raise not_found(f"Run(s) not found: {', '.join(missing)}")
    if body.format == "xlsx":
        runs = [(await load_run(st, rid, limit=0))[0] for rid in run_ids]
        return await _xlsx(st, runs, f"vaelqairn_export_{len(run_ids)}_runs.xlsx")

    async def build(zf: zipfile.ZipFile) -> None:
        archive = RunsArchive(zf)
        for rid in run_ids:  # one run's full results in memory at a time
            rd, results = await load_run(st, rid)
            await asyncio.to_thread(archive.add, rd, results)
        await asyncio.to_thread(archive.finish)

    return await zip_download(build, f"vaelqairn_export_{len(run_ids)}_runs.zip")
