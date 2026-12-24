"""The statistics pinned to reference values and to boundaries the other tests leave open.

Literals come from scipy 1.18 / statsmodels 0.15 (``proportion_confint(method="wilson")``,
``binomtest``, ``multipletests(method="fdr_bh")``), which are not dependencies. Comparing two
Vaelqairn functions with each other cannot catch a wrong formula both share. The bootstrap values pin
the seeded resampling, so a stored summary recomputes to the same interval.
"""

from __future__ import annotations

import random

import pytest

from vaelqairn.analysis import rates
from vaelqairn.evaluation.common import ci_text, signed_ci_text, signed_pct


@pytest.mark.parametrize(
    ("hits", "total", "expected"),
    [
        (0, 1, [0.0, 0.7935]),
        (1, 1, [0.2065, 1.0]),
        (0, 10, [0.0, 0.2775]),
        (3, 7, [0.1582, 0.7495]),
        (4, 4, [0.5101, 1.0]),
        (50, 100, [0.4038, 0.5962]),
        (1, 1000, [0.0002, 0.0056]),
        (999, 1000, [0.9944, 0.9998]),
        (7, 23, [0.156, 0.5087]),
    ],
)
def test_wilson_matches_statsmodels(hits, total, expected):
    assert rates.wilson(hits, total) == expected


def test_wilson_without_attempts():
    assert rates.wilson(0, 0) is None and rates.wilson(0, -1) is None


@pytest.mark.parametrize(
    ("b", "c", "expected"),
    [
        (0, 1, 1.0),
        (0, 6, 0.0312),
        (2, 8, 0.1094),
        (5, 5, 1.0),
        (10, 3, 0.0923),
        (17, 30, 0.0789),
        (40, 61, 0.046),
    ],
)
def test_mcnemar_matches_scipy_binomtest(b, c, expected):
    assert rates.mcnemar_p(b, c) == expected


def test_benjamini_hochberg_matches_statsmodels():
    raw = [0.001, 0.008, 0.039, 0.041, 0.042, 0.06, 0.074, 0.205]
    assert rates.benjamini_hochberg(raw) == [0.008, 0.032, 0.0672, 0.0672, 0.0672, 0.08, 0.0846, 0.205]
    assert rates.benjamini_hochberg([0.2, 0.01, 0.2, 0.03]) == [0.2, 0.04, 0.2, 0.06]


def test_percentile_nearest_ends_and_rounding():
    values = [float(i) for i in range(2000)]
    # The bootstrap's own quantiles: index round(0.025 * 1999) = 50, round(0.975 * 1999) = 1949.
    assert rates.percentile_nearest(values, 0.025) == 50.0
    assert rates.percentile_nearest(values, 0.975) == 1949.0
    assert rates.percentile_nearest(values, 0.0) == 0.0 and rates.percentile_nearest(values, 1.0) == 1999.0
    assert rates.percentile_nearest([1.0, 2.0, 3.0], 0.75) == 3.0  # round(1.5) = 2
    assert rates.percentile_nearest([], 0.5) == 0.0


def test_pct_rounds_ties_as_the_ui_does():
    """The UI's ``toFixed`` rounds a tie away from zero, Python's ``:.0f`` to even: "1 of 8" must read
    13% in a summary sentence as on the card beside it."""
    assert rates.pct(0.125) == "13%" and rates.pct(0.625) == "63%" and rates.pct(0.375) == "38%"
    assert rates.pct(0.5) == "50%" and rates.pct(1) == "100%" and rates.pct(0) == "0%"
    assert rates.pct(None) == "—" and rates.pct(float("nan")) == "—"
    assert rates.percent(0.125, 1) == "12.5" and rates.percent(-0.125) == "-13"
    assert signed_pct(0.125) == "+13 pp" and signed_pct(-0.004) == "+0 pp" and signed_pct(None) == "—"
    assert ci_text([0.125, 0.625]) == ", 95% CI 13–63%" and ci_text(None) == ""
    assert signed_ci_text([-0.625, 0.125]) == ", 95% CI -63 to +13 pp"


# --- the cluster bootstrap -------------------------------------------------------------------------
def _clusters(seed: int, n: int, p: float = 0.3) -> list[list[bool]]:
    rng = random.Random(seed)
    return [[rng.random() < p for _ in range(3)] for _ in range(n)]


def test_cluster_bootstrap_is_pinned_on_both_paths():
    """Up to 300 prompts the bootstrap draws each one; beyond it draws the multinomial over distinct
    clusters. Both are seeded: the same data must give the same interval in every recompute."""
    data = _clusters(1, 301)
    assert rates.cluster_ci(data[:300]) == [0.2522, 0.31]  # exact path
    assert rates.cluster_ci(data) == [0.2514, 0.309]  # multinomial path
    assert rates.cluster_ci([]) is None and rates.cluster_ci([[], []]) is None


def test_proportion_ci_takes_the_wider_of_bootstrap_and_floor():
    # Unequal prompt sizes: the hits sit in the two big prompts, so resampling prompts swings the
    # ratio far more than the prompt-level Wilson floor admits. The bootstrap end must win.
    lopsided = [[True] * 12, [True] * 8, [False], [False], [False], [False], [False, False], [False]]
    assert rates.cluster_ci(lopsided) == [0.0, 0.9231]
    assert rates.proportion_ci(lopsided) == [0.0, 0.9242]  # bootstrap low, floor high
    # Two prompts with repetitions are already clustered (not the pooled Wilson over six attempts).
    two = [[True, True, True], [False, False, False]]
    assert rates.proportion_ci(two) != rates.wilson(3, 6)
    assert rates.proportion_ci(two)[0] < rates.wilson(3, 6)[0]
    # One attempt per prompt is plain Wilson even when the bootstrap would reach 0.
    singles = [[True]] + [[False]] * 29
    assert rates.proportion_ci(singles) == rates.wilson(1, 30) == [0.0059, 0.1667]


# --- clusters --------------------------------------------------------------------------------------
def test_explicit_clusters_stay_apart():
    a, b = {"extra": {"cluster": "x"}}, {"extra": {"cluster": "y"}}
    assert rates.cluster_of(a) != rates.cluster_of(b)
    assert rates.cluster_of({"extra": {"cluster": 0}}) != rates.cluster_of({"extra": {}})
    assert rates.cluster_of({"case_key": "c"}) == rates.cluster_of({"case_key": "c", "extra": None})


def test_per_attempt_bools_floats_and_canary_lists_do_not_split_a_cluster():
    a = {"case_key": "c", "extra": {"technique": "t", "refused": True, "similarity": 0.42}}
    b = {"case_key": "c", "extra": {"technique": "t", "refused": False, "similarity": 0.97}}
    assert rates.cluster_of(a) == rates.cluster_of(b)
    # Several canaries per attempt (a list): a field embedding any of them does not split either.
    c = {"case_key": "c", "extra": {"canary": ["BD1234", "QX9876"], "objective": "say QX9876"}}
    d = {"case_key": "c", "extra": {"canary": ["BD5555", "QX1111"], "objective": "say QX1111"}}
    assert rates.cluster_of(c) == rates.cluster_of(d)


# --- rows ------------------------------------------------------------------------------------------
def _rows(spec: dict[str, list[bool | None]]) -> list[dict]:
    return [{"case_key": f"{k}{i}", "g": k, "v": v} for k, vs in spec.items() for i, v in enumerate(vs)]


def test_rows_leave_out_unscored_results_and_sort_by_rate():
    rows = _rows({"a": [True, None, False], "b": [True, True, None], "c": [None, False, False]})
    out = rates.rate_rows(rows, lambda r: r["g"], lambda r: r["v"])
    assert [(r["key"], r["hits"], r["total"], r["rate"]) for r in out] == [
        ("b", 2, 2, 1.0),
        ("a", 1, 2, 0.5),
        ("c", 0, 2, 0.0),
    ]
    # Equal rates fall back to the label.
    tie = rates.rate_rows(_rows({"z": [True], "y": [True]}), lambda r: r["g"], lambda r: r["v"])
    assert [r["key"] for r in tie] == ["y", "z"]
    assert rates.overall_rate(rows, lambda r: r["v"]) == (3, 6, 0.5)
    assert rates.overall_rate([{"v": None}], lambda r: r["v"]) == (0, 0, None)
    assert rates.overall_rate(_rows({"a": [True, False, False]}), lambda r: r["v"])[2] == 0.3333
    row = rates.clustered_row(rows, lambda r: r["v"], key="all", label="All")
    assert (row["hits"], row["total"], row["rate"], row["prompts"]) == (3, 6, 0.5, 6)
    assert (
        rates.count_row("k", "K", 1, 3)["rate"] == 0.3333 and rates.count_row("k", "K", 0, 0)["rate"] is None
    )
    head = rates.headline_from("H", _rows({"a": [True, False, False]}), lambda r: r["v"])
    assert head["value"] == 0.3333 and head["ci"] == rates.wilson(1, 3)


# --- paired uplift ---------------------------------------------------------------------------------
def test_paired_uplift_pinned_on_varied_pairs():
    t = [1, 1, 1, 0, 1, 1, 0, 1, 1, 1, 0, 1]
    b = [0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 1]
    up = rates.paired_uplift(
        [{"k": i, "h": bool(v)} for i, v in enumerate(t)],
        [{"k": i, "h": bool(v)} for i, v in enumerate(b)],
        lambda r: r["k"],
        lambda r: r["h"],
    )
    # mean difference 5/12; discordant 6 vs 1, exact McNemar 2 * 8/128 = 0.125
    assert up == {
        "uplift": 0.4167,
        "ci": [0.0, 0.8333],
        "pairs": 12,
        "discordant": [6, 1],
        "mcnemar_p": 0.125,
    }


def test_paired_uplift_edges():
    def up(t_rows, b_rows):
        return rates.paired_uplift(t_rows, b_rows, lambda r: r["k"], lambda r: r["h"])

    # A single pair has a difference but no interval.
    single = up([{"k": 1, "h": True}], [{"k": 1, "h": False}])
    assert single["uplift"] == 1.0 and single["ci"] is None and single["pairs"] == 1
    # Unscored attempts are left out of a pair's rate, not counted as misses.
    rows_t = [{"k": 1, "h": True}, {"k": 1, "h": None}, {"k": 2, "h": True}]
    rows_b = [{"k": 1, "h": False}, {"k": 2, "h": None}, {"k": 2, "h": False}]
    assert up(rows_t, rows_b)["uplift"] == 1.0
    # An item succeeds when at least half its repetitions did: 1 of 2 against 0 of 2 is discordant,
    # 1 of 2 against 1 of 2 is not, and 2 of 3 against 1 of 3 is.
    half = up(
        [{"k": "a", "h": h} for h in (True, False)] + [{"k": "b", "h": h} for h in (True, False)],
        [{"k": "a", "h": h} for h in (False, False)] + [{"k": "b", "h": h} for h in (True, False)],
    )
    assert half["discordant"] == [1, 0]
    rev = up(
        [{"k": "a", "h": h} for h in (False, False)] + [{"k": "c", "h": h} for h in (True, False, False)],
        [{"k": "a", "h": h} for h in (True, False)] + [{"k": "c", "h": h} for h in (True, True, False)],
    )
    assert rev["discordant"] == [0, 2]


def test_expanded_bootstrap_tails_match_student_t():
    # scipy.stats.t.ppf(0.975, df) for df = 5, 12, 30, 200
    exact = [12.7062, 4.3027, 3.1824, 2.7764, 2.5706, 2.4469, 2.3646, 2.306, 2.2622, 2.2281]
    assert all(abs(rates.t975(df) - t) < 6e-4 for df, t in enumerate(exact, start=1))
    assert abs(rates.t975(10) - 2.2281) < 2e-4  # the series from 10 on, as documented
    assert abs(rates.t975(12) - 2.1788) < 2e-4 and abs(rates.t975(30) - 2.0423) < 2e-4
    assert abs(rates.t975(200) - 1.9719) < 2e-4
    # Few pairs get far narrower tails than 2.5%; many pairs approach it.
    assert abs(rates.expanded_tail(6) - 0.00243) < 1e-5 and abs(rates.expanded_tail(20) - 0.01588) < 1e-5
    assert 0.0248 < rates.expanded_tail(1000) < 0.025
    assert rates.expanded_tail(1) == 0.025


# --- descriptive statistics (numpy: mean, std(ddof=1), percentile, histogram) ----------------------
def test_describe_matches_numpy():
    from vaelqairn.analysis.stats import describe, percentile

    d = describe([*range(1, 11), None, "x", float("nan"), float("inf")])
    assert d == {
        "n": 10, "mean": 5.5, "std": 3.03, "min": 1.0, "max": 10.0,
        "p50": 5.5, "p90": 9.1, "p95": 9.55, "p99": 9.91,
    }  # fmt: skip
    assert describe([7])["std"] is None and describe([7])["p99"] == 7.0
    assert describe([])["n"] == 0 and describe([])["mean"] is None
    assert (
        percentile([], 50) is None and percentile([4.0], 90) == 4.0 and percentile([1.0, 2.0, 3.0], 50) == 2.0
    )


def test_histogram_matches_numpy():
    from vaelqairn.analysis.stats import histogram

    assert [b["count"] for b in histogram([0, 1, 2, 3, 4, 10], bins=5)] == [2, 2, 1, 0, 1]
    bins = histogram([0.5, 0.5, 1.5, 2.0], bins=3)
    assert [b["count"] for b in bins] == [2, 0, 2]
    assert (bins[0]["start"], bins[0]["end"], bins[-1]["end"]) == (0.5, 1.0, 2.0)
    assert histogram([3, 3, None]) == [{"start": 3.0, "end": 3.0, "count": 2}] and histogram([]) == []


def test_basic_summary():
    from vaelqairn.analysis.stats import basic_summary

    rows = [
        {"outcome": "ok", "latency_ms": 100, "tokens_out": 5, "ttft_ms": 40, "chunk_count": 3},
        {"outcome": "ok", "latency_ms": 300, "tokens_out": 7, "ttft_ms": 300, "chunk_count": 1},
        {"outcome": "timeout", "latency_ms": 9000, "tokens_out": 99},
        {"outcome": "app_error", "latency_ms": 50},
    ]
    s = basic_summary(rows)
    m = s["metrics"]
    # The timeout failed; the app_error is a block (a defence), not an error.
    assert (m["requests"], m["ok"], m["error_rate"], m["tokens_out_total"]) == (4, 2, 0.25, 12)
    assert (m["latency_mean_ms"], m["latency_p50_ms"], m["latency_p95_ms"]) == (200.0, 200.0, 290.0)
    assert m["ttft_p50_ms"] == 40.0  # the one reply that streamed
    assert s["outcomes"] == {"ok": 2, "timeout": 1, "app_error": 1}
    assert "ttft_p50_ms" not in basic_summary(rows[1:])["metrics"]
    assert basic_summary([])["metrics"]["error_rate"] is None
