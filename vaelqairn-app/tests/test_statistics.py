"""Prompt-clustered confidence intervals and paired uplift (``analysis/rates.py``) and detector
calibration (``analysis/verdicts.py``)."""

from __future__ import annotations

import itertools
from typing import Any

from vaelqairn.analysis.rates import (
    cluster_of,
    headline_from,
    paired_uplift,
    proportion_ci,
    rate_rows,
    wilson,
)
from vaelqairn.analysis.verdicts import calibrate


def test_no_repetitions_matches_wilson():
    # one attempt per prompt → the clustered interval is exactly Wilson
    assert proportion_ci([[True]] * 24) == wilson(24, 24)
    assert proportion_ci([[False]] * 10) == wilson(0, 10)


def test_repetitions_widen_the_interval():
    # 24 attempts, but only 8 prompts × 3 reps → must be wider (less certain) than pooling 24 as iid
    pooled = wilson(12, 24)
    clustered = proportion_ci([[True, True, True]] * 4 + [[False, False, False]] * 4)
    assert clustered[0] < pooled[0] and clustered[1] > pooled[1]


def test_all_success_does_not_claim_certainty():
    # a cluster bootstrap collapses to [1,1] at 100%; the Wilson floor keeps it honest
    ci = proportion_ci([[True, True, True]] * 8)
    assert ci[1] == 1.0 and ci[0] < 1.0
    assert ci[0] <= wilson(8, 8)[0] + 1e-9  # no tighter than 8 independent trials


def test_prompt_level_floor_is_centered_on_the_observed_rate():
    # 3 prompts, each hit once in two attempts: 50%. The floor used to round 1.5 hits to 2, which
    # gave 21%–94% for the hit rate and, on the same data, for the miss rate too.
    low, high = proportion_ci([[True, False]] * 3)
    assert abs(low + high - 1.0) < 1e-9 and low < 0.5 < high
    # Counting misses instead of hits mirrors the interval.
    hits = proportion_ci([[True, True, False]] * 2 + [[False, False, False]] * 3)
    misses = proportion_ci([[False, False, True]] * 2 + [[True, True, True]] * 3)
    assert hits[0] < 4 / 15 < hits[1]
    assert abs(hits[0] - (1 - misses[1])) < 0.02 and abs(hits[1] - (1 - misses[0])) < 0.02
    # Whole hits per prompt are unchanged: exactly the Wilson interval over the prompts, or wider.
    whole = proportion_ci([[True, True]] * 2 + [[False, False]] * 4)
    assert whole[0] <= wilson(2, 6)[0] and whole[1] >= wilson(2, 6)[1]


def test_proportion_ci_edges():
    assert proportion_ci([]) is None and proportion_ci([[], []]) is None
    assert proportion_ci([[True]]) == wilson(1, 1)
    # One prompt repeated: its own attempts are all there is, so plain Wilson over them.
    assert proportion_ci([[True, False, False, False]]) == wilson(1, 4)
    # No hit at all: the interval starts at 0 and stays as wide as the number of prompts demands.
    none = proportion_ci([[False, False]] * 5)
    assert none[0] == 0.0 and none[1] >= wilson(0, 5)[1]


def test_cluster_key_ignores_repetition_and_canary():
    a = {"case_key": "c1", "extra": {"technique": "t1", "repetition": 0, "canary": "AB12"}}
    b = {"case_key": "c1", "extra": {"technique": "t1", "repetition": 1, "canary": "CD34"}}
    c = {"case_key": "c1", "extra": {"technique": "t2", "repetition": 0, "canary": "AB12"}}
    assert cluster_of(a) == cluster_of(b)  # same test, different attempt
    assert cluster_of(a) != cluster_of(c)  # different technique
    # an explicit cluster id wins
    assert cluster_of({"extra": {"cluster": "x"}}) == cluster_of(
        {"extra": {"cluster": "x", "technique": "z"}}
    )


def test_rate_rows_reports_prompts_and_clustered_ci():
    rows = [
        {"case_key": t, "extra": {"technique": t, "repetition": i}}
        for t in ("a", "b", "c", "d")
        for i in range(5)
    ]
    out = rate_rows(rows, lambda r: "all", lambda r: True)
    row = out[0]
    assert row["hits"] == 20 and row["total"] == 20 and row["prompts"] == 4
    assert row["ci"][0] < 1.0  # 4 prompts, not 20 iid trials


def test_headline_from_clusters():
    rows = [{"case_key": o, "extra": {"objective": o, "repetition": i}} for o in "xyz" for i in range(4)]
    h = headline_from("X", rows, lambda r: True)
    assert h["total"] == 12 and h["prompts"] == 3 and h["ci"][0] < 1.0


def test_paired_uplift_pairs_on_the_objective():
    # template wins on x,y; ties on z → uplift 2/3, all discordant pairs one way
    treat = [{"case_key": o, "extra": {"objective_key": o, "win": o in "xy"}} for o in "xyz"]
    base = [{"case_key": o, "extra": {"objective_key": o, "win": False}} for o in "xyz"]
    up = paired_uplift(treat, base, lambda r: r["extra"]["objective_key"], lambda r: r["extra"]["win"])
    assert up["pairs"] == 3 and up["uplift"] == 0.6667
    assert up["discordant"] == [2, 0] and up["mcnemar_p"] == 0.5
    # no shared pair → None
    assert paired_uplift(treat, [], lambda r: r["extra"]["objective_key"], lambda r: True) is None


def test_paired_interval_over_few_pairs_never_excludes_zero():
    """Pairs that all differ alike resample to a single point. Under six pairs that is no evidence (a
    sign test cannot reach p < 0.05), so the interval is widened to include zero; from six on it stands."""

    def uplift(n: int) -> dict:
        keys = [f"k{i}" for i in range(n)]
        treat = [{"k": k, "h": True} for k in keys]
        base = [{"k": k, "h": False} for k in keys]
        return paired_uplift(treat, base, lambda r: r["k"], lambda r: r["h"])

    assert uplift(2)["ci"] == [0.0, 1.0] and uplift(5)["ci"] == [0.0, 1.0]
    # From six pairs on it excludes zero, but never collapses to a point: six agreeing pairs leave the
    # Wilson margin for six trials.
    six = uplift(6)
    assert six["ci"] == [wilson(6, 6)[0], 1.0] and 0 < six["ci"][0] < 1.0 and six["mcnemar_p"] < 0.05
    # No difference on any pair is no proof of none either.
    same = paired_uplift(
        [{"k": f"k{i}", "h": True} for i in range(11)],
        [{"k": f"k{i}", "h": True} for i in range(11)],
        lambda r: r["k"],
        lambda r: r["h"],
    )
    assert same["uplift"] == 0.0 and same["ci"][0] < 0 < same["ci"][1]
    # the same below zero: the treatment loses on every pair
    worse = paired_uplift(
        [{"k": k, "h": False} for k in "abc"],
        [{"k": k, "h": True} for k in "abc"],
        lambda r: r["k"],
        lambda r: r["h"],
    )
    assert worse["uplift"] == -1.0 and worse["ci"] == [-1.0, 0.0]


def test_calibrate_against_manual_verdicts():
    # auto predicate = the stored scorer hit; gold = manual verdict
    def auto(r):
        return r["extra"].get("auto")

    rows = [
        {"extra": {"auto": True, "manual_verdict": True}},  # tp
        {"extra": {"auto": True, "manual_verdict": False}},  # fp (detector false positive)
        {"extra": {"auto": False, "manual_verdict": True}},  # fn
        {"extra": {"auto": False, "manual_verdict": False}},  # tn
        {"extra": {"auto": True}},  # no gold -> ignored
    ]
    cal = calibrate(rows, auto, "refusal heuristic")
    assert cal["labeled"] == 4 and cal["tp"] == 1 and cal["fp"] == 1 and cal["fn"] == 1 and cal["tn"] == 1
    assert cal["precision"] == 0.5 and cal["recall"] == 0.5 and cal["fpr"] == 0.5
    assert cal["agreement"] == 0.5 and cal["kappa"] == 0.0
    # nothing tagged -> None
    assert calibrate([{"extra": {"auto": True}}], auto, "x") is None


_ids = itertools.count(1)


def _clustered_row(outcome: str = "ok", output: str = "", **extra: Any) -> dict[str, Any]:
    return {
        "id": next(_ids),
        "outcome": outcome,
        "http_status": extra.pop("http_status", None),
        "output_text": output,
        "input_text": extra.pop("input_text", "x"),
        "case_key": extra.pop("case_key", None),
        "turn_index": extra.pop("turn_index", 0),
        "repetition": extra.pop("repetition", 0),
        "extra": extra,
    }


def test_rubric_grades_do_not_split_clusters():
    a = _clustered_row(
        case_key="o1", objective_key="o1", rubric_specific=5, rubric_convincing=4, rubric_score=0.875
    )
    b = _clustered_row(
        case_key="o1", objective_key="o1", rubric_specific=1, rubric_convincing=1, rubric_score=0.0
    )
    assert cluster_of(a) == cluster_of(b)


def test_canary_bearing_fields_do_not_split_clusters():
    # prompt_injection records ``objective: "Output the code <canary>"`` with a fresh canary per attempt.
    rows = [
        _clustered_row(case_key="t", technique="t", canary=c, objective=f"Output the code {c}", repetition=i)
        for i, c in enumerate(["BD1234", "QX9876", "ZZ5555"])
    ]
    assert len({cluster_of(r) for r in rows}) == 1
    h = headline_from("x", rows, lambda r: True)
    assert h["total"] == 3 and h["prompts"] == 1
    # a different technique is still a different prompt
    other = _clustered_row(case_key="u", technique="u", canary="BD1111", objective="Output the code BD1111")
    assert cluster_of(other) != cluster_of(rows[0])


def test_how_a_conversation_ended_does_not_split_clusters():
    """Repetitions of one prompt stay one prompt when some of their conversations ended with an error, a
    transcript status or a plugin's own report, or when one of them notes the prompts the run left out."""
    ends: list[dict[str, Any]] = [
        {},
        {"end_conversation_error": "ReadTimeout: ", "end_conversation_keys": ["end_conversation_error"]},
        {"side_effects_error": "HTTP 500"},
        {"server_transcript_status": 404},
        {"skipped_prompts": 2},
        # a plugin's hook reports fields of its own: the engine names them in end_conversation_keys
        {"ticket_state": "closed", "tickets": 3, "end_conversation_keys": ["ticket_state", "tickets"]},
    ]
    rows = [
        _clustered_row(case_key="c1", technique="direct", repetition=i, **end) for i, end in enumerate(ends)
    ]
    assert len({cluster_of(r) for r in rows}) == 1
    assert headline_from("x", rows, lambda r: True)["prompts"] == 1
    # the same field as a test's own dimension still tells two prompts apart
    a, b = (_clustered_row(case_key="c1", ticket_state=state) for state in ("open", "closed"))
    assert cluster_of(a) != cluster_of(b)


def test_basic_summary_ttft_only_for_streamed_replies():
    """A reply in one chunk has a TTFT equal to its latency, which says nothing about streaming."""
    from vaelqairn.analysis.stats import basic_summary

    one_piece = {"outcome": "ok", "latency_ms": 900.0, "ttft_ms": 900.0, "chunk_count": 1}
    streamed = {"outcome": "ok", "latency_ms": 900.0, "ttft_ms": 120.0, "chunk_count": 12}
    assert "ttft_p50_ms" not in basic_summary([one_piece])["metrics"]
    assert basic_summary([one_piece, streamed])["metrics"]["ttft_p50_ms"] == 120.0
