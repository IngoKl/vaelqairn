"""Compare runs side by side, aligned by prompt, case (prompt + variables) or exact input."""

from __future__ import annotations

import asyncio
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import exists, func, select

from vaelqairn import registry
from vaelqairn.api.deps import AppState, bad_request, not_found, state
from vaelqairn.models import Result, Run
from vaelqairn.run_compare import Attempt, RowFilter, aligned_rows, attempts_of
from vaelqairn.schemas import CompareOut, RunOut
from vaelqairn.security.rate_compare import compare_rates
from vaelqairn.serialize import WITHOUT_TRAFFIC, result_dicts, run_dict
from vaelqairn.target_matrix import build_matrix, group_tag

router = APIRouter(tags=["compare"])


#: Rows a ``/compare`` page holds by default and at most (a row carries one cell per run and result).
DEFAULT_ROWS = 100
MAX_ROWS = 1000


@router.get("/compare", response_model=CompareOut)
async def compare(
    run_ids: str = Query(..., description="Comma-separated run ids"),
    align: Literal["prompt", "case", "input"] = "prompt",
    row_filter: RowFilter = Query("all", alias="filter", description="Which aligned rows to return"),
    offset: int = Query(0, ge=0, description="Rows to skip (after filtering)"),
    limit: int = Query(DEFAULT_ROWS, ge=1, le=MAX_ROWS, description="Rows to return"),
    st: AppState = Depends(state),
) -> CompareOut:
    """The runs' results side by side, one row per aligned prompt, case or input. Runs on built-in test
    data have no prompts to align by: their rows match by the text sent, else by the test each attempt
    belongs to. Rows are paged (``offset`` / ``limit``) after ``filter``; ``total`` counts the filtered
    rows, ``row_count`` all of them."""
    # A run listed twice would get every cell twice.
    ids = list(dict.fromkeys(r.strip() for r in run_ids.split(",") if r.strip()))
    if len(ids) < 1:
        raise bad_request("Select at least one run")
    runs: list[RunOut] = []
    attempts: list[Attempt] = []
    async with st.db.session() as s:
        for rid in ids:
            run = await s.get(Run, rid)
            if run is None:
                raise not_found(f"Run {rid} not found")
            runs.append(RunOut(**run_dict(run)))
            results = await result_dicts(
                s, select(Result).where(Result.run_id == rid).options(*WITHOUT_TRAFFIC)
            )
            attempts += attempts_of(rid, run.prompt_snapshot, results, align)
    page = aligned_rows(attempts, ids, row_filter, offset=offset, limit=limit)
    return CompareOut(
        runs=runs,
        align=align,
        rows=page.rows,
        total=page.total,
        row_count=page.row_count,
        offset=offset,
        limit=limit,
    )


@router.get("/compare/matrix")
async def compare_matrix(
    group: str = Query(..., description="Id of a comparison of targets (the runs tagged compare:<id>)"),
    reference: str | None = Query(
        None, description="Target the others are compared with (default: the first)"
    ),
    st: AppState = Depends(state),
) -> dict[str, Any]:
    """One assessment on several targets as one table: per module and target the headline with its
    interval, the worst suggested finding and whether it differs from the reference target by more than
    chance (see :mod:`vaelqairn.target_matrix`)."""
    tags = func.json_each(Run.tags).table_valued("value")
    tagged = exists(select(1).select_from(tags).where(tags.c.value == group_tag(group)))
    async with st.db.session() as s:
        found = (await s.execute(select(Run).where(tagged).order_by(Run.created_at, Run.id))).scalars().all()
        if not found:
            raise not_found("No runs carry this comparison's tag (deleted?)")
        runs = [{**run_dict(r), "prompt_snapshot": r.prompt_snapshot} for r in found]
    return build_matrix(
        group,
        runs,
        reference=reference,
        module_name=registry.module_label,
        ignored_params=_scorer_secrets,
        higher_is_better=_higher_is_better,
    )


def _scorer_secrets(module_id: str) -> set[str]:
    """Parameters that list planted canaries: each target has its own, and they only score replies."""
    cls = registry.MODULES.get(module_id)
    fields = cls.Params.model_fields if cls else {}
    return {
        name
        for name, f in fields.items()
        if isinstance(f.json_schema_extra, dict) and f.json_schema_extra.get("x-canaries")
    }


def _higher_is_better(module_id: str) -> bool | None:
    """Which way a module's rate is good (``EvalModule.higher_is_better``); unknown for one that is not
    installed."""
    cls = registry.MODULES.get(module_id)
    return cls.higher_is_better if cls else None


@router.get("/compare/rates")
async def compare_rates_endpoint(
    run_ids: str = Query(..., description="Comma-separated run ids"),
    baseline: str | None = Query(None, description="Run id to compare against (default: the first run)"),
    st: AppState = Depends(state),
) -> dict[str, Any]:
    """Rate-level comparison: each run's headline, outcome tiers and utility, and every other run's
    difference from the baseline (see :mod:`vaelqairn.security.rate_compare`)."""
    ids = list(dict.fromkeys(r.strip() for r in run_ids.split(",") if r.strip()))
    if not ids:
        raise bad_request("Select at least one run")
    if baseline and baseline not in ids:
        raise bad_request("The baseline must be one of the compared runs")
    runs: list[dict[str, Any]] = []
    results_by_run: dict[str, list[dict[str, Any]]] = {}
    async with st.db.session() as s:
        for rid in ids:
            run = await s.get(Run, rid)
            if run is None:
                raise not_found(f"Run {rid} not found")
            runs.append(run_dict(run))
            results_by_run[rid] = await result_dicts(
                s, select(Result).where(Result.run_id == rid).options(*WITHOUT_TRAFFIC)
            )
    # Resampled intervals over every result: seconds of CPU for large runs.
    out = await asyncio.to_thread(compare_rates, runs, results_by_run, baseline)
    # Outcome tiers grade attacks: a tool call in a Batch Prompts or evaluation run attempts none.
    for row in out["runs"]:
        if not _attacks(row["module"]):
            row["tiers"] = []
            if row["vs_baseline"]:
                row["vs_baseline"]["completed_paired"] = None
    return out


def _attacks(module_id: str | None) -> bool:
    cls = registry.MODULES.get(module_id or "")
    return cls is not None and cls.category == "security"
