"""Compare runs side by side, aligned by prompt, case (prompt + variables) or exact input."""

from __future__ import annotations

import asyncio
import json
from collections import defaultdict
from typing import Any, Literal, NamedTuple

from fastapi import APIRouter, Depends, Query
from sqlalchemy import exists, func, select

from vaelqairn import registry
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
from vaelqairn.security.multiturn import is_resend
from vaelqairn.security.rate_compare import compare_rates
from vaelqairn.serialize import run_dict
from vaelqairn.target_matrix import HIGHER_IS_BETTER, build_matrix, group_tag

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


#: ``extra`` fields that name the test an attempt belongs to, besides every ``*_label`` and ``*_key``, and
#: those that only tell its variants apart. Neither changes with the reply or from run to run.
TEST_FIELDS = frozenset({"cluster", "technique", "bypass"})
VARIANT_FIELDS = frozenset(
    {
        "carrier", "channel", "iteration", "kind", "language", "phase", "position", "principal_kind",
        "probe_kind", "role", "sample", "scope", "shots", "step",
    }
)  # fmt: skip
NOT_A_TEST = frozenset({"verdict_label", "thread_label"})
#: The order in which a row's label names what it tests (as in the Conversations tab).
LABEL_ORDER = (
    "template_label",
    "objective_label",
    "question_label",
    "item_label",
    "probe_label",
    "group_label",
)


class _Attempt(NamedTuple):
    run_id: str
    #: The prompt (or case) the result belongs to; without a prompt set, the exact text sent.
    key: str
    #: Without a prompt set: the test it recorded about itself, to match attempts whose text varies.
    test: str | None
    label: str
    template: str | None
    input: str | None
    prompt_index: int | None
    turn: int
    cell: dict[str, Any]


def _key(r: dict[str, Any], align: str) -> tuple[str, bool]:
    """The key of a result's row, and whether it is only the text that was sent."""
    base: str | None = None
    if align == "case":
        base = r.get("case_key")
    elif align == "prompt":
        base = r.get("prompt_id") or (f"#{r['prompt_index']}" if r.get("prompt_index") is not None else None)
    return f"{base or r.get('input_text') or ''}::{r.get('turn_index') or 0}", not base


def _names_test(field: str) -> bool:
    return field in TEST_FIELDS or (field.endswith(("_label", "_key")) and field not in NOT_A_TEST)


def _test_of(r: dict[str, Any]) -> str | None:
    """What a result says about the test it belongs to, the same in every run of a module; ``None``
    when it names none. A value holding the attempt's own random code says nothing about the test."""
    extra = r.get("extra") or {}
    raw = extra.get("canary")
    codes = [c for c in ([raw] if isinstance(raw, str) else raw or []) if isinstance(c, str) and c]
    named = {
        k: v
        for k, v in extra.items()
        if (k in VARIANT_FIELDS or _names_test(k))
        and isinstance(v, (str, int))
        and not (isinstance(v, str) and any(c in v for c in codes))
    }
    if not any(_names_test(k) for k in named):
        return None
    return json.dumps([r.get("turn_index") or 0, named], sort_keys=True, ensure_ascii=False)


def _label(r: dict[str, Any]) -> str:
    """What the row tests in words, from the labels its module recorded ("" without any)."""
    extra = r.get("extra") or {}
    fields = [k for k in extra if k.endswith("_label") and k not in NOT_A_TEST]
    fields.sort(key=lambda k: LABEL_ORDER.index(k) if k in LABEL_ORDER else len(LABEL_ORDER))
    bypass = "bypass_name" if extra.get("bypass_name") else "bypass"
    labels = [extra[k] for k in (*fields, bypass, "carrier") if isinstance(extra.get(k), str)]
    return " · ".join(list(dict.fromkeys(v for v in labels if v and v.lower() != "none"))[:4])


def _row_keys(attempts: list[_Attempt]) -> list[str]:
    """The row of each attempt. The same text is the same test, unless one run sent it for several tests
    (a follow-up question, a planted-content trigger): then each test has its row. A text that not every
    run with this test sent (it carries a fresh random code, or another model wrote it) is matched by the
    test instead."""
    with_text: dict[str, set[str]] = defaultdict(set)
    with_test: dict[str, set[str]] = defaultdict(set)
    tests_of: dict[tuple[str, str], set[str]] = defaultdict(set)
    for a in attempts:
        if a.test:
            with_text[a.key].add(a.run_id)
            with_test[a.test].add(a.run_id)
            tests_of[a.key, a.run_id].add(a.test)
    shared = {key for (key, _run), tests in tests_of.items() if len(tests) > 1}
    keys: list[str] = []
    for a in attempts:
        if not a.test:
            keys.append(a.key)
        elif not with_text[a.key] >= with_test[a.test]:
            keys.append(a.test)
        else:
            keys.append(f"{a.key}{a.test}" if a.key in shared else a.key)
    return keys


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
    """The runs' results side by side, one row per aligned prompt, case or input. Runs on built-in test
    data have no prompts to align by: their rows match by the text sent, else by the test each attempt
    belongs to. Rows are paged (``offset`` / ``limit``) after ``filter``; ``total`` counts the filtered
    rows, ``row_count`` all of them."""
    # A run listed twice would get every cell twice.
    ids = list(dict.fromkeys(r.strip() for r in run_ids.split(",") if r.strip()))
    if len(ids) < 1:
        raise bad_request("Select at least one run")
    runs: list[RunOut] = []
    attempts: list[_Attempt] = []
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
                # A reproduction check repeats an attempt that is already listed; it is not another one.
                if is_resend(r):
                    continue
                key, only_text = _key(r, align)
                attempts.append(
                    _Attempt(
                        run_id=rid,
                        key=key,
                        test=_test_of(r) if only_text and align != "input" else None,
                        label=_label(r),
                        template=_template(r, by_id, snapshot_prompts),
                        input=r.get("input_text"),
                        prompt_index=r.get("prompt_index"),
                        turn=r.get("turn_index") or 0,
                        cell={k: r.get(k) for k in CELL_FIELDS},
                    )
                )
    rows: dict[str, dict[str, Any]] = {}
    inputs: dict[str, set[str]] = {}
    templates: dict[str, str] = {}
    for key, a in zip(_row_keys(attempts), attempts, strict=True):
        row = rows.get(key)
        if row is None:
            row = rows[key] = {
                "key": key,
                "label": a.label,
                "input": a.input,
                "prompt_index": a.prompt_index,
                "turn_index": a.turn,
                "cells": {},
            }
        elif row["label"] != a.label:
            row["label"] = ""  # one text of several tests: no single name
        row["cells"].setdefault(a.run_id, []).append(a.cell)
        inputs.setdefault(key, set()).add(a.input or "")
        if a.template is not None:
            templates.setdefault(key, a.template)
    matching = [row for row in rows.values() if row_matches(row, ids, row_filter)]
    page = matching[offset : offset + limit]
    for row in page:
        # A row can mix renderings (variable values, bypasses): showing the first one as "the" input
        # would mislead, so such rows carry the prompt template (with its {{variables}}) when known.
        key = row["key"]
        row["mixed_input"] = len(inputs.get(key, ())) > 1
        row["is_template"] = row["mixed_input"] and key in templates
        if row["is_template"]:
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
    """Which way a module's rate is good; unknown for a plugin's."""
    if module_id in HIGHER_IS_BETTER:
        return True
    cls = registry.MODULES.get(module_id)
    return False if cls and cls.__module__.startswith("vaelqairn.") else None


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
