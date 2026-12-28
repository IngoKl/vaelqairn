"""Send one result again (``engine/replay_launch.py``): what it would send or why it cannot, the replays made of
it, and launching one. A replay is a run that starts outside the report."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func, select

from vaelqairn.api.deps import AppState, ResultId, refusals, state
from vaelqairn.db import Database
from vaelqairn.engine.replay_launch import replay_result, source_of
from vaelqairn.models import Run
from vaelqairn.schemas import ReplayIn, ReplayPlanOut, ReplaySummaryOut, RunOut
from vaelqairn.serialize import run_dict

router = APIRouter(prefix="/runs", tags=["runs"])


async def replays_of(db: Database, run_id: str, result_id: int) -> list[ReplaySummaryOut]:
    of = func.json_extract(Run.params, "$.replay_of.result_id")
    async with db.session() as s:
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


@router.get("/{run_id}/results/{result_id}/replay", response_model=ReplayPlanOut)
async def replay_plan(run_id: str, result_id: ResultId, st: AppState = Depends(state)) -> ReplayPlanOut:
    with refusals():
        source = await source_of(st.db, run_id, result_id)
    return ReplayPlanOut(
        refusal=source.refusal,
        turns=[r["input_text"] for r in source.turns] if not source.refusal else [],
        label=source.module.replay_label if source.module else "",
        original=source.original,
        judge=source.judge,
        doubt=source.doubt,
        warnings=source.warnings,
        replays=await replays_of(st.db, run_id, result_id),
    )


@router.get("/{run_id}/results/{result_id}/replays", response_model=list[ReplaySummaryOut])
async def replay_list(
    run_id: str, result_id: ResultId, st: AppState = Depends(state)
) -> list[ReplaySummaryOut]:
    """Only the replays made of a result: cheap enough for every result the drawer opens."""
    return await replays_of(st.db, run_id, result_id)


@router.post("/{run_id}/results/{result_id}/replay", response_model=RunOut)
async def send_again(
    run_id: str, result_id: ResultId, body: ReplayIn, st: AppState = Depends(state)
) -> RunOut:
    with refusals():
        run = await replay_result(st.runs, run_id, result_id, turns=body.turns, times=body.times)
    return RunOut(**run_dict(run))
