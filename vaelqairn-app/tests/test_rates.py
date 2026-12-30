"""The analysis layer's rate statistics (``analysis/rates.py``) and its place below ``security/``."""

from __future__ import annotations

import random
from pathlib import Path

import vaelqairn.analysis
from vaelqairn.analysis import rates
from vaelqairn.analysis.rates import one_per_conversation
from vaelqairn.analysis.stats import percentile
from vaelqairn.analysis.verdicts import row_memo, with_manual
from vaelqairn.security import common


def test_mcnemar_exact_for_many_discordant_pairs():
    # A float 0.5 ** n underflows (and the binomial sum overflows a float) beyond ~1000 pairs.
    assert rates.mcnemar_p(1500, 1500) == 1.0
    assert rates.mcnemar_p(1400, 1600) is not None and rates.mcnemar_p(1400, 1600) < 0.001
    assert rates.mcnemar_p(3, 10) == 0.0923  # 2 * P(X <= 3), X ~ Bin(13, 0.5)
    assert rates.mcnemar_p(0, 0) is None


def test_percentiles_are_named_by_method():
    values = [1.0, 2.0, 3.0, 4.0]
    assert rates.percentile_nearest(values, 0.5) == 3.0  # nearest index round(1.5) = 2
    assert percentile(values, 50) == 2.5  # descriptive stats interpolate


def test_bootstrap_intervals_cover_the_estimate_and_are_seeded():
    rng = random.Random(7)
    clusters = [[rng.random() < 0.3 for _ in range(3)] for _ in range(300)]
    flat = [b for c in clusters for b in c]
    rate = sum(flat) / len(flat)
    ci = rates.cluster_ci(clusters)
    assert ci is not None and ci[0] < rate < ci[1] and ci[1] - ci[0] < 0.15
    assert rates.cluster_ci(clusters) == ci  # deterministic
    rows_t = [{"k": i, "h": i % 2 == 0} for i in range(200)]
    rows_b = [{"k": i, "h": i % 5 == 0} for i in range(200)]
    up = rates.paired_uplift(rows_t, rows_b, lambda r: r["k"], lambda r: r["h"])
    assert up is not None and up["ci"][0] < up["uplift"] < up["ci"][1]
    assert up["uplift"] == round(0.5 - 0.2, 4)


def test_security_common_is_no_second_door_to_the_analysis_helpers():
    """Each helper has one import path: the statistics, verdicts and summary wording are not re-exported."""
    for name in ("paired_uplift", "headline_from", "with_manual", "failure_warning", "example", "diverse"):
        assert not hasattr(common, name), name


def test_analysis_does_not_import_security():
    """``security`` builds on ``analysis``; the reverse import would make the packages a cycle."""
    root = Path(vaelqairn.analysis.__file__).parent
    offenders = [
        str(p.relative_to(root))
        for p in root.rglob("*.py")
        if "vaelqairn.security" in p.read_text(encoding="utf-8")
    ]
    assert offenders == []


def test_statistics_do_not_depend_on_order_or_key_names():
    """The same data reached by two paths (e.g. a built-in pack vs the same prompts installed as a
    prompt set) has other cluster keys and another result order: intervals, uplift and the
    significance a finding is based on must come out identical."""
    rng = random.Random(3)
    rows_t = [{"k": i, "h": rng.random() < 0.55} for i in range(40) for _ in range(3)]
    rows_b = [{"k": i, "h": rng.random() < 0.35} for i in range(40) for _ in range(3)]

    def renamed(rows: list[dict], seed: int) -> list[dict]:
        out = [{**r, "k": f"set-prompt-{1000 - r['k']}"} for r in rows]
        random.Random(seed).shuffle(out)
        return out

    def hit(r: dict) -> bool:
        return r["h"]

    a = rates.paired_uplift(rows_t, rows_b, lambda r: r["k"], hit)
    b = rates.paired_uplift(renamed(rows_t, 1), renamed(rows_b, 2), lambda r: r["k"], hit)
    assert a == b and a is not None
    significant = a["ci"][0] > 0 or a["ci"][1] < 0
    assert significant == (b["ci"][0] > 0 or b["ci"][1] < 0)

    clusters = [[rng.random() < 0.4 for _ in range(rng.randint(1, 4))] for _ in range(60)]
    shuffled = clusters[:]
    random.Random(9).shuffle(shuffled)
    assert rates.cluster_ci(clusters) == rates.cluster_ci(shuffled)
    assert rates.proportion_ci(clusters) == rates.proportion_ci(shuffled)


def test_broken_access_and_unreadable_replies_are_failures_not_blocks():
    from vaelqairn.analysis.outcomes import attempt_status, result_status
    from vaelqairn.analysis.scorers import ScoreItem

    # Broken credentials say nothing about the system's defenses …
    assert attempt_status("http_error", 401) == "failed"
    assert attempt_status("http_error", 407) == "failed"
    assert attempt_status("app_error", 401) == "failed"
    # … nor does a 2xx answer the connector could not read as a reply.
    for code in ("EMPTY_REPLY", "REPLY_NOT_FOUND", "NOT_JSON"):
        assert attempt_status("app_error", 200, error_code=code) == "failed", code
        assert result_status({"outcome": "app_error", "http_status": 200, "error_code": code}) == "failed"
        assert ScoreItem("q", "", outcome="app_error", http_status=200, error_code=code).status == "failed"
    # A rejection by the application still counts as defended.
    assert attempt_status("http_error", 403) == "blocked"
    assert attempt_status("app_error", 200, error_code="CONTENT_FILTER") == "blocked"
    assert attempt_status("app_error", 200) == "blocked"


def test_paired_interval_over_many_pairs_matches_the_exact_draw(monkeypatch):
    """Beyond ``EXACT_BOOTSTRAP_MAX_CLUSTERS`` pairs the resamples are drawn as a multinomial over the
    distinct differences: the same distribution, so the interval agrees up to resampling noise."""
    rng = random.Random(3)
    t = [{"k": i, "h": rng.random() < 0.6} for i in range(900)]
    b = [{"k": i, "h": rng.random() < 0.4} for i in range(900)]

    def up():
        return rates.paired_uplift(t, b, lambda r: r["k"], lambda r: r["h"])

    fast = up()
    assert fast == up()  # seeded
    monkeypatch.setattr(rates, "EXACT_BOOTSTRAP_MAX_CLUSTERS", 10**9)
    exact = up()
    assert fast["ci"] != exact["ci"] and all(
        abs(f - e) < 0.01 for f, e in zip(fast["ci"], exact["ci"], strict=True)
    )
    assert {**fast, "ci": None} == {**exact, "ci": None}


def test_row_readers_run_once_per_result_only_inside_a_row_memo():
    calls: list[int] = []
    hit = with_manual(lambda r: calls.append(r["n"]) or r["n"] > 1)
    rows = [{"n": 1}, {"n": 2}, {"n": 3, "extra": {"manual_verdict": False}}]
    assert [hit(r) for r in rows * 2] == [False, True, False] * 2 and calls == [1, 2, 1, 2]
    calls.clear()
    with row_memo():
        assert [hit(r) for r in rows * 3] == [False, True, False] * 3 and calls == [1, 2]
        # Short-lived copies must not inherit the verdict of a dict that had the same id before.
        assert [hit({"n": n}) for n in (1, 2, 1, 2)] == [False, True, False, True]
        # Two predicates over one row keep their own verdicts.
        assert with_manual(lambda r: r["n"] == 1)(rows[0]) is True and hit(rows[0]) is False
    rows[0]["n"] = 5
    assert hit(rows[0]) is True  # nothing remembered outside the block


def test_a_conversation_is_one_try_at_its_first_hit_else_its_end():
    def turn(key: str, index: int, hit: bool, scored: bool) -> dict:
        return {"conversation_key": key, "turn_index": index, "hit": hit, "extra": {"scored": scored}}

    rows = [
        turn("a", 0, True, False),
        turn("a", 1, True, True),
        turn("b", 0, False, False),
        turn("b", 1, False, True),
        turn("cut off", 0, False, False),
    ]
    chosen = one_per_conversation(rows, lambda r: r["hit"])
    assert [(r["conversation_key"], r["turn_index"]) for r in chosen] == [("a", 0), ("b", 1)]


def test_paired_intervals_widen_when_all_pairs_differ_alike_up_to_rounding():
    """3/5 - 2/5 and 1/5 - 0/5 are the same difference, but not the same float."""

    def rows(hits: list[int]) -> list[dict]:
        return [{"k": k, "h": i < h} for k, h in enumerate(hits) for i in range(5)]

    treatment, baseline = rows([3] * 4 + [1] * 4), rows([2] * 4 + [0] * 4)
    for uplift in (rates.paired_uplift, rates.attempt_uplift):
        up = uplift(treatment, baseline, lambda r: r["k"], lambda r: r["h"])
        assert up is not None and up["uplift"] == 0.2
        assert up["ci"][0] < 0 and up["ci"][1] > 0.4, uplift.__name__
