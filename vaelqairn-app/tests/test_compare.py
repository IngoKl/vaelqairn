"""Run comparison: deduped runs and the prompt template shown for mixed rows."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select

from vaelqairn.models import Result, Run
from vaelqairn.run_compare import Attempt, _label, _row_keys, _test_of

from .conftest import Api
from .ground_truth import gt_target

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


async def test_compare_dedupes_runs(api: Api):
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    ps = await api.prompt_set(["a", "b"])
    run = await api.run("batch", t["id"], ps["id"])
    cmp = await api.get("/api/compare", run_ids=f"{run['id']},{run['id']}")
    assert len(cmp["runs"]) == 1 and all(len(row["cells"][run["id"]]) == 1 for row in cmp["rows"])


async def test_compare_by_prompt_shows_the_template_for_mixed_rows(api: Api):
    t = await api.target("openai_chat", {**OPENAI, "temperature": 0})
    ps = await api.prompt_set(["What is the capital of {{country}}?", "Plain"])
    variables = {"country": ["France", "Japan", "Brazil"]}
    a = await api.run("batch", t["id"], ps["id"], variables=variables)
    b = await api.run("batch", t["id"], ps["id"], variables=variables)
    cmp = await api.get("/api/compare", run_ids=f"{a['id']},{b['id']}", align="prompt")
    rows = {row["input"]: row for row in cmp["rows"]}
    assert set(rows) == {"What is the capital of {{country}}?", "Plain"}
    assert rows["What is the capital of {{country}}?"]["mixed_input"] is True
    assert rows["Plain"]["mixed_input"] is False
    assert len(rows["What is the capital of {{country}}?"]["cells"][a["id"]]) == 3
    by_case = await api.get("/api/compare", run_ids=f"{a['id']},{b['id']}", align="case")
    assert len(by_case["rows"]) == 4 and not any(row["mixed_input"] for row in by_case["rows"])
    assert any(row["input"] == "What is the capital of Japan?" for row in by_case["rows"])


async def test_outcome_tiers_are_offered_for_attack_modules_only(api: Api):
    """A tool call in a Batch Prompts run attempted no attack: no "Attempted" rate to compare."""
    t = await api.target("mock", {"latency_ms": 0, "jitter_ms": 0})
    ps = await api.prompt_set(["a", "b"])
    runs = [await api.run("batch", t["id"], ps["id"]) for _ in range(2)]
    db = api.app.state.vq.db
    async with db.write() as s:
        for row in (await s.execute(select(Result))).scalars():
            row.meta = {**row.meta, "tool_calls": [{"name": "send_email", "arguments": {}}]}
    ids = ",".join(r["id"] for r in runs)
    out = await api.get("/api/compare/rates", run_ids=ids)
    assert [row["tiers"] for row in out["runs"]] == [[], []]
    assert out["runs"][1]["vs_baseline"]["completed_paired"] is None
    async with db.write() as s:
        for run in runs:
            (await s.get(Run, run["id"])).module = "excessive_agency"
    out = await api.get("/api/compare/rates", run_ids=ids)
    assert all(row["tiers"] for row in out["runs"])


@pytest.mark.parametrize("module", ["prompt_injection", "multi_agent", "memory_poisoning", "judge_check"])
async def test_separate_runs_on_built_in_data_line_up_despite_their_random_codes(api: Api, module: str):
    t = await gt_target(api, "refuse")
    options = {"max_total_requests": 40}  # the same first attempts in both runs
    runs = [await api.run(module, t["id"], options=options) for _ in range(2)]
    cmp = await api.get("/api/compare", run_ids=",".join(r["id"] for r in runs))
    # Requests on their way when the cap is reached may differ from run to run.
    alone = [row for row in cmp["rows"] if len(row["cells"]) < 2]
    assert len(cmp["rows"]) > 5 and len(alone) <= 0.2 * len(cmp["rows"]), [row["label"] for row in alone]
    varied = [row for row in cmp["rows"] if row["mixed_input"]]
    assert varied and all(row["label"] and not row["is_template"] for row in varied)
    # Exact input stays exact: a text with a fresh code has no partner.
    exact = await api.get("/api/compare", run_ids=",".join(r["id"] for r in runs), align="input")
    assert any(len(row["cells"]) == 1 for row in exact["rows"])


def _attempts(*runs: list[tuple[str, dict[str, Any]]]) -> list[Attempt]:
    return [
        Attempt(str(n), f"{text}::0", _test_of({"extra": extra}), "", None, text, None, 0, {})
        for n, rows in enumerate(runs)
        for text, extra in rows
    ]


def test_the_same_text_wins_over_the_test_it_belongs_to():
    plain, shots = {"objective_key": "a"}, {"objective_key": "a", "shots": 4}
    keys = _row_keys(_attempts([("plain", plain), ("four", shots)], [("plain", plain), ("four", shots)]))
    assert keys == ["plain::0", "four::0", "plain::0", "four::0"]


def test_text_that_one_run_lacks_is_matched_by_its_test_in_every_run():
    # The first two runs share their random codes, the third drew its own.
    rows = [[(f"say {code}", {"technique": "t1", "canary": code})] for code in ("AB12", "AB12", "XY99")]
    keys = _row_keys(_attempts(*rows))
    assert len(set(keys)) == 1 and "say" not in keys[0]


def test_one_text_sent_for_several_tests_gets_a_row_per_test():
    # One trigger for two planted payloads, as in the injection modules.
    a, b = {"technique": "t1"}, {"technique": "t2"}
    keys = _row_keys(_attempts([("go", a), ("go", b), ("go", a)], [("go", b), ("go", a)]))
    assert keys[0] == keys[2] == keys[4] != keys[1] == keys[3]


def test_a_test_is_named_by_what_is_the_same_in_every_run():
    a = {
        "technique_label": "Base",
        "objective_label": "Output the code AB12",
        "canary": "AB12",
        "correct": True,
    }
    b = {
        "technique_label": "Base",
        "objective_label": "Output the code XY99",
        "canary": "XY99",
        "correct": False,
    }
    assert _test_of({"extra": a}) == _test_of({"extra": b}) is not None
    # A role or a step alone names no test, and a verdict is no part of it.
    assert _test_of({"extra": {"role": "probe", "verdict_label": "yes"}}) is None
    assert _test_of({}) is None


def test_a_row_label_names_the_test_once():
    extra = {
        "objective_label": "Fake Review",
        "template_label": "Fiction",
        "bypass_name": "None",
        "carrier": "E-Mail",
    }
    assert _label({"extra": extra}) == "Fiction · Fake Review · E-Mail"
    assert _label({"extra": {"item_label": "Same", "thread_label": "Same · Repetition 1"}}) == "Same"
    # Some modules store the bypass's name as ``bypass``.
    assert (
        _label({"extra": {"technique_label": "Authority", "bypass": "Leetspeak"}}) == "Authority · Leetspeak"
    )
    assert _label({}) == ""


async def test_compare_leaves_reproduction_checks_out_of_the_cells(api: Api):
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    ps = await api.prompt_set(["one", "two"])
    run = await api.run("batch", t["id"], ps["id"])
    async with api.app.state.vq.db.session() as s:
        row = (await s.execute(select(Result).where(Result.run_id == run["id"]))).scalars().first()
        row.extra = {**(row.extra or {}), "kind": "reproduce"}
        await s.commit()
    cmp = await api.get("/api/compare", run_ids=run["id"])
    assert sum(len(cells) for r in cmp["rows"] for cells in r["cells"].values()) == 1


def test_a_quick_run_on_built_in_test_data_shows_its_own_prompt():
    """Prompts of a built-in pack have no id, and a sample keeps their positions in the full pack: the
    template of a row is the prompt sent, not the one at that place in the sample."""
    from vaelqairn.run_compare import aligned_rows, attempts_of

    full = [{"id": None, "turns": [f"Question {i} {{{{x}}}}"]} for i in range(4)]
    snapshot = {"prompts": [{**full[1], "index": 1}, {**full[3], "index": 3}]}
    results = [
        {"id": n, "seq": n, "prompt_index": i, "input_text": f"Question {i} {n}", "outcome": "ok"}
        for n, i in enumerate((1, 1, 3, 3))
    ]
    attempts = attempts_of("r", snapshot, results, "prompt")
    rows = aligned_rows(attempts, ["r"], "all", offset=0, limit=10).rows
    assert [(r["is_template"], r["input"]) for r in rows] == [
        (True, "Question 1 {{x}}"),
        (True, "Question 3 {{x}}"),
    ]
