"""Property checks of the rate statistics (``analysis/rates.py``): intervals stay in range, move with
the hits, never come out narrower when clustered, never produce NaN on empty input, and don't depend
on the order of the input."""

from __future__ import annotations

import json
import math
import random

import pytest

from vaelqairn.analysis import rates


def _random_clusters(rng: random.Random) -> list[list[bool]]:
    p = rng.random()
    return [[rng.random() < p for _ in range(rng.randint(1, 6))] for _ in range(rng.randint(1, 25))]


def _ok_interval(ci: list[float] | None, lo: float = 0.0, hi: float = 1.0) -> None:
    assert ci is not None
    assert all(isinstance(x, float) and not math.isnan(x) for x in ci)
    assert lo <= ci[0] <= ci[1] <= hi


@pytest.mark.parametrize("n", range(1, 41))
def test_wilson_in_range_and_monotonic_in_hits(n: int) -> None:
    previous = None
    for hits in range(n + 1):
        ci = rates.wilson(hits, n)
        _ok_interval(ci)
        assert ci is not None and ci[0] <= hits / n <= ci[1]
        if previous is not None:
            assert ci[0] >= previous[0] and ci[1] >= previous[1]
        previous = ci


def test_empty_input_gives_none_not_nan() -> None:
    assert rates.wilson(0, 0) is None
    assert rates.proportion_ci([]) is None and rates.proportion_ci([[], []]) is None
    assert rates.cluster_ci([]) is None
    head = rates.headline_from("Rate", [], lambda r: True)
    assert head["value"] is None and head["ci"] is None and head["total"] == 0
    row = rates.count_row("k", "K", 0, 0)
    assert row["rate"] is None and row["ci"] is None
    assert rates.rate_rows([], lambda r: "k", lambda r: True) == []
    assert rates.paired_uplift([], [], lambda r: r, lambda r: True) is None
    assert rates.mcnemar_p(0, 0) is None
    assert rates.benjamini_hochberg([]) == [] and rates.benjamini_hochberg([None]) == [None]
    # All verdicts None: nothing to rate.
    rows = [{"case_key": "a", "extra": {}}]
    assert rates.headline_from("Rate", rows, lambda r: None)["ci"] is None
    json.dumps([head, row], allow_nan=False)


@pytest.mark.parametrize("seed", range(40))
def test_proportion_ci_in_range_covers_rate_and_is_wider_than_unclustered(seed: int) -> None:
    rng = random.Random(seed)
    clusters = _random_clusters(rng)
    flat = [b for c in clusters for b in c]
    ci = rates.proportion_ci(clusters)
    _ok_interval(ci)
    assert ci is not None and ci[0] <= sum(flat) / len(flat) <= ci[1]
    plain = rates.wilson(sum(flat), len(flat))
    assert plain is not None
    # Repeated attempts of a prompt are not independent: clustering never claims more certainty.
    assert ci[1] - ci[0] >= plain[1] - plain[0] - 1e-9


@pytest.mark.parametrize("seed", range(40))
def test_proportion_ci_ignores_order(seed: int) -> None:
    rng = random.Random(seed)
    clusters = _random_clusters(rng)
    shuffled = [rng.sample(c, len(c)) for c in clusters]
    rng.shuffle(shuffled)
    assert rates.proportion_ci(shuffled) == rates.proportion_ci(clusters)


@pytest.mark.parametrize("seed", range(40))
def test_proportion_ci_monotonic_in_hits(seed: int) -> None:
    rng = random.Random(seed)
    clusters = _random_clusters(rng)
    misses = [(i, j) for i, c in enumerate(clusters) for j, b in enumerate(c) if not b]
    if not misses:
        pytest.skip("no miss to turn into a hit")
    before = rates.proportion_ci(clusters)
    i, j = rng.choice(misses)
    more = [list(c) for c in clusters]
    more[i][j] = True
    after = rates.proportion_ci(more)
    assert before is not None and after is not None
    assert after[0] >= before[0] - 1e-9 and after[1] >= before[1] - 1e-9


def _rows(rng: random.Random) -> list[dict[str, object]]:
    rows = []
    for case in range(rng.randint(2, 12)):
        p = rng.random()
        rows.extend(
            {"case_key": f"c{case}", "extra": {"repetition": rep, "hit": rng.random() < p}}
            for rep in range(rng.randint(1, 4))
        )
    return rows


def _hit(r: dict[str, object]) -> bool:
    extra = r["extra"]
    assert isinstance(extra, dict)
    return bool(extra["hit"])


@pytest.mark.parametrize("seed", range(25))
def test_headline_and_rows_ignore_row_order(seed: int) -> None:
    rng = random.Random(seed)
    rows = _rows(rng)
    shuffled = rng.sample(rows, len(rows))
    assert rates.headline_from("R", shuffled, _hit) == rates.headline_from("R", rows, _hit)
    group = lambda r: str(r["case_key"])[-1]  # noqa: E731  a short key for the test
    assert rates.rate_rows(shuffled, group, _hit) == rates.rate_rows(rows, group, _hit)
    head = rates.headline_from("R", rows, _hit)
    # Clustered on the prompt: repetitions don't count as prompts.
    assert head["prompts"] == len({r["case_key"] for r in rows})


@pytest.mark.parametrize("seed", range(40))
def test_paired_uplift_in_range_and_order_free(seed: int) -> None:
    rng = random.Random(seed)
    keys = [f"o{i}" for i in range(rng.randint(1, 15))]
    pt, pb = rng.random(), rng.random()
    treat = [{"k": k, "h": rng.random() < pt} for k in keys for _ in range(rng.randint(1, 3))]
    base = [{"k": k, "h": rng.random() < pb} for k in keys for _ in range(rng.randint(1, 3))]
    up = rates.paired_uplift(treat, base, lambda r: r["k"], lambda r: r["h"])
    assert up is not None
    assert -1.0 <= up["uplift"] <= 1.0
    if up["ci"] is not None:
        _ok_interval(up["ci"], -1.0, 1.0)
        assert up["ci"][0] <= up["uplift"] <= up["ci"][1]
    if len(keys) < rates.MIN_PAIRS_TO_EXCLUDE_ZERO and up["ci"] is not None:
        assert up["ci"][0] <= 0.0 <= up["ci"][1]
    p = up["mcnemar_p"]
    assert p is None or 0.0 <= p <= 1.0
    again = rates.paired_uplift(
        rng.sample(treat, len(treat)), rng.sample(base, len(base)), lambda r: r["k"], lambda r: r["h"]
    )
    assert again == up


@pytest.mark.parametrize("seed", range(20))
def test_benjamini_hochberg_bounds_and_order(seed: int) -> None:
    rng = random.Random(seed)
    ps: list[float | None] = [rng.random() if rng.random() > 0.2 else None for _ in range(rng.randint(1, 12))]
    adj = rates.benjamini_hochberg(ps)
    for raw, a in zip(ps, adj, strict=True):
        assert (raw is None) == (a is None)
        if raw is not None and a is not None:
            assert 0.0 <= a <= 1.0 and a >= round(raw, 4) - 1e-9
    pairs = sorted((raw, a) for raw, a in zip(ps, adj, strict=True) if raw is not None and a is not None)
    assert all(pairs[i][1] <= pairs[i + 1][1] for i in range(len(pairs) - 1))
