"""The benchmark of helper models (``vaelqairn.helper_benchmark``). The models themselves are targets with the
purpose ``helper`` (``api/targets.py``), and a finished benchmark is part of them."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import select

from vaelqairn.api.deps import AppState, bad_request, state
from vaelqairn.helper_models import HELPER
from vaelqairn.models import Target

router = APIRouter(prefix="/helper-models", tags=["helper models"])


class BenchmarkIn(BaseModel):
    target_ids: list[str] = Field(..., min_length=1, max_length=200)


class BenchmarkProgress(BaseModel):
    target_id: str
    done: int
    #: Requests in all (0: not known yet).
    total: int


class BenchmarkStatus(BaseModel):
    running: BenchmarkProgress | None = None
    queued: list[str] = Field(default_factory=list)


@router.get("/benchmarks", response_model=BenchmarkStatus)
async def benchmark_status(st: AppState = Depends(state)) -> BenchmarkStatus:
    return BenchmarkStatus.model_validate(st.benchmarks.status())


@router.post("/benchmarks", response_model=BenchmarkStatus)
async def start_benchmarks(body: BenchmarkIn, st: AppState = Depends(state)) -> BenchmarkStatus:
    """Measure these models, one after the other, in the background."""
    async with st.db.session() as s:
        query = select(Target.id).where(Target.id.in_(body.target_ids), Target.purpose == HELPER)
        known = set((await s.execute(query)).scalars())
    if len(known) < len(set(body.target_ids)):
        raise bad_request("Only helper models are benchmarked. To measure a target, run Target Baseline.")
    st.benchmarks.add(body.target_ids)
    return await benchmark_status(st)


@router.delete("/benchmarks", response_model=BenchmarkStatus)
async def stop_benchmarks(st: AppState = Depends(state)) -> BenchmarkStatus:
    await st.benchmarks.stop()
    return await benchmark_status(st)
