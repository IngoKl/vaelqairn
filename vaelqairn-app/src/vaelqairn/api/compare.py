"""Compare runs side by side, aligned by prompt, case (prompt + variables) or exact input."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select

from vaelqairn.api.deps import (
    WITHOUT_TRAFFIC,
    AppState,
    bad_request,
    not_found,
    result_dicts,
    state,
)
from vaelqairn.models import Result, Run
from vaelqairn.schemas import CompareOut, RunOut
from vaelqairn.security.rate_compare import compare_rates
from vaelqairn.serialize import run_dict

router = APIRouter(tags=["compare"])

CELL_FIELDS = (
    "id",
    "output_text",
    "outcome",
    "error",
    "error_code",
    "latency_ms",
    "ttft_ms",
    "repetition",
    "variables",
    "flagged",
    "annotation_label",
    "meta",
)


def _key(r: dict[str, Any], align: str) -> str:
    turn = r.get("turn_index") or 0
    if align == "case":
        base = r.get("case_key") or r.get("input_text") or ""
    elif align == "input":
        base = r.get("input_text") or ""
    else:
        base = r.get("prompt_id") or (
            f"#{r['prompt_index']}" if r.get("prompt_index") is not None else r.get("input_text") or ""
        )
    return f"{base}::{turn}"


#: Rows a ``/compare`` page holds by default and at most (a row carries one cell per run and result).
DEFAULT_ROWS = 100
MAX_ROWS = 1000

RowFilter = Literal["all", "differs", "errors"]


def row_matches(row: dict[str, Any], run_ids: list[str], row_filter: RowFilter) -> bool:
    """Whether an aligned row passes the filter: ``differs`` keeps rows whose successful responses
    differ between cells (or that have a failed cell), ``errors`` rows with a failed cell."""
    if row_filter == "all":
        return True
    cells = [c for rid in run_ids for c in row["cells"].get(rid, [])]
    failed = any(c.get("outcome") != "ok" for c in cells)
    if row_filter == "errors":
        return failed
    return failed or len({c.get("output_text") for c in cells if c.get("outcome") == "ok"}) > 1


@router.get("/compare", response_model=CompareOut)
async def compare(
    run_ids: str = Query(..., description="Comma-separated run ids"),
    align: Literal["prompt", "case", "input"] = "prompt",
    row_filter: RowFilter = Query("all", alias="filter", description="Which aligned rows to return"),
    offset: int = Query(0, ge=0, description="Rows to skip (after filtering)"),
    limit: int = Query(DEFAULT_ROWS, ge=1, le=MAX_ROWS, description="Rows to return"),
    st: AppState = Depends(state),
) -> CompareOut:
    """The runs' results side by side, one row per aligned prompt, case or input. Rows are paged
    (``offset`` / ``limit``) after ``filter``; ``total`` counts the filtered rows, ``row_count`` all of
    them."""
    # A run listed twice would get every cell twice.
    ids = list(dict.fromkeys(r.strip() for r in run_ids.split(",") if r.strip()))
    if len(ids) < 1:
        raise bad_request("Select at least one run")
    runs: list[RunOut] = []
    rows: OrderedDict[str, dict[str, Any]] = OrderedDict()
    inputs: dict[str, set[str]] = {}
    templates: dict[str, str] = {}
    async with st.db.session() as s:
        for rid in ids:
            run = await s.get(Run, rid)
            if run is None:
                raise not_found(f"Run {rid} not found")
            runs.append(RunOut(**run_dict(run)))
            snapshot_prompts = [
                p for p in (run.prompt_snapshot or {}).get("prompts") or [] if isinstance(p, dict)
            ]
            by_id = {pid: p for p in snapshot_prompts if (pid := p.get("id"))}
            results = await result_dicts(
                s, select(Result).where(Result.run_id == rid).options(*WITHOUT_TRAFFIC)
            )
            ordered = sorted(
                results,
                key=lambda r: (
                    r.get("prompt_index") if r.get("prompt_index") is not None else 1_000_000,
                    r.get("turn_index") or 0,
                    r.get("repetition") or 0,
                    r["seq"],
                ),
            )
            for r in ordered:
                key = _key(r, align)
                row = rows.get(key)
                if row is None:
                    row = rows[key] = {
                        "key": key,
                        "input": r.get("input_text"),
                        "prompt_index": r.get("prompt_index"),
                        "turn_index": r.get("turn_index") or 0,
                        "cells": {},
                    }
                row["cells"].setdefault(rid, []).append({k: r.get(k) for k in CELL_FIELDS})
                inputs.setdefault(key, set()).add(r.get("input_text") or "")
                if key not in templates:
                    template = _template(r, by_id, snapshot_prompts)
                    if template is not None:
                        templates[key] = template
    matching = [row for row in rows.values() if row_matches(row, ids, row_filter)]
    page = matching[offset : offset + limit]
    for row in page:
        # A row can mix renderings (variable values, bypasses): showing the first one as "the" input
        # would mislead, so such rows carry the prompt template (with its {{variables}}) when known.
        key = row["key"]
        row["mixed_input"] = len(inputs.get(key, ())) > 1
        if row["mixed_input"] and key in templates:
            row["input"] = templates[key]
    return CompareOut(
        runs=runs,
        align=align,
        rows=page,
        total=len(matching),
        row_count=len(rows),
        offset=offset,
        limit=limit,
    )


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
    return await asyncio.to_thread(compare_rates, runs, results_by_run, baseline)


def _template(
    r: dict[str, Any], by_id: dict[str, dict[str, Any]], prompts: list[dict[str, Any]]
) -> str | None:
    """The unrendered prompt turn a result was sent from, if the run's prompt snapshot has it."""
    prompt_id = r.get("prompt_id")
    prompt = by_id.get(prompt_id) if prompt_id else None
    idx = r.get("prompt_index")
    if not prompt_id and isinstance(idx, int) and 0 <= idx < len(prompts):
        prompt = prompts[idx]
    turns = (prompt or {}).get("turns") or []
    turn = r.get("turn_index") or 0
    if isinstance(turn, int) and 0 <= turn < len(turns) and isinstance(turns[turn], str):
        return turns[turn]
    return None
