"""Runs side by side: their results in rows, aligned by prompt, case (prompt + variables) or exact input."""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Any, Literal, NamedTuple

from vaelqairn.security.reproduction import is_resend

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


class Attempt(NamedTuple):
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


def _row_keys(attempts: list[Attempt]) -> list[str]:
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


def _template(
    r: dict[str, Any], by_id: dict[str, dict[str, Any]], by_index: dict[int, dict[str, Any]]
) -> str | None:
    """The unrendered prompt turn a result was sent from, if the run's prompt snapshot has it."""
    prompt_id = r.get("prompt_id")
    prompt = by_id.get(prompt_id) if prompt_id else None
    idx = r.get("prompt_index")
    if not prompt_id and isinstance(idx, int):
        prompt = by_index.get(idx)
    turns = (prompt or {}).get("turns") or []
    turn = r.get("turn_index") or 0
    if isinstance(turn, int) and 0 <= turn < len(turns) and isinstance(turns[turn], str):
        return turns[turn]
    return None


def attempts_of(
    run_id: str, snapshot: dict[str, Any] | None, results: list[dict[str, Any]], align: str
) -> list[Attempt]:
    """A run's results as attempts to align, in the order of its prompts. ``snapshot``: its prompt snapshot."""
    snapshot_prompts = [p for p in (snapshot or {}).get("prompts") or [] if isinstance(p, dict)]
    by_id = {pid: p for p in snapshot_prompts if (pid := p.get("id"))}
    # A prompt of a sampled set (``vaelqairn.depth``) keeps its place in the full one.
    by_index = {int(p.get("index", i)): p for i, p in enumerate(snapshot_prompts)}
    ordered = sorted(
        results,
        key=lambda r: (
            r.get("prompt_index") if r.get("prompt_index") is not None else 1_000_000,
            r.get("turn_index") or 0,
            r.get("repetition") or 0,
            r["seq"],
        ),
    )
    attempts: list[Attempt] = []
    for r in ordered:
        # A reproduction check repeats an attempt that is already listed; it is not another one.
        if is_resend(r):
            continue
        key, only_text = _key(r, align)
        attempts.append(
            Attempt(
                run_id=run_id,
                key=key,
                test=_test_of(r) if only_text and align != "input" else None,
                label=_label(r),
                template=_template(r, by_id, by_index),
                input=r.get("input_text"),
                prompt_index=r.get("prompt_index"),
                turn=r.get("turn_index") or 0,
                cell={k: r.get(k) for k in CELL_FIELDS},
            )
        )
    return attempts


class RowPage(NamedTuple):
    rows: list[dict[str, Any]]
    #: The rows that pass the filter, and all of them.
    total: int
    row_count: int


def aligned_rows(
    attempts: list[Attempt], run_ids: list[str], row_filter: RowFilter, *, offset: int, limit: int
) -> RowPage:
    """The attempts of several runs as rows, one page of those that pass the filter."""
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
    matching = [row for row in rows.values() if row_matches(row, run_ids, row_filter)]
    page = matching[offset : offset + limit]
    for row in page:
        # A row can mix renderings (variable values, bypasses): showing the first one as "the" input
        # would mislead, so such rows carry the prompt template (with its {{variables}}) when known.
        key = row["key"]
        row["mixed_input"] = len(inputs.get(key, ())) > 1
        row["is_template"] = row["mixed_input"] and key in templates
        if row["is_template"]:
            row["input"] = templates[key]
    return RowPage(page, len(matching), len(rows))
