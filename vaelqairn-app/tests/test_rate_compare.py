"""Rate-level run comparison (``security/rate_compare.py``, ``GET /api/compare/rates``)."""

from __future__ import annotations

from typing import Any

from vaelqairn.security.rate_compare import compare_rates, headline_of, mover_diff, utility_of

from .conftest import Api
from .test_security import VULN


def _run(rid: str, value: float | None, ci: list[float] | None, module: str = "prompt_injection", **kw: Any):
    head = None if value is None else {"label": "Success", "value": value, "format": "pct", "ci": ci}
    return {"id": rid, "module": module, "summary": {"security": {"headline": head}}, **kw}


def _res(
    case: str, *, executed: bool = False, called: bool = False, utility: bool | None = None, rep: int = 0
):
    meta: dict[str, Any] = {}
    if called or executed:
        meta["tool_calls"] = [{"name": "transfer_funds", "arguments": "{}"}]
    if executed:
        meta["tool_results"] = [{"name": "transfer_funds", "status": "executed"}]
    extra: dict[str, Any] = {"technique": "t"}
    if utility is not None:
        extra["utility"] = utility
    return {
        "id": hash((case, rep, executed, called)) % 10**9,
        "case_key": case,
        "turn_index": 0,
        "repetition": rep,
        "outcome": "ok",
        "output_text": "ok",
        "meta": meta,
        "extra": extra,
    }


def test_mover_diff_contains_the_point_and_handles_missing_intervals():
    d = mover_diff(0.6, [0.4, 0.8], 0.2, [0.05, 0.45])
    assert d["diff"] == -0.4
    lo, hi = d["ci"]
    assert lo < -0.4 < hi < 0  # a clear drop: the interval excludes zero
    overlap = mover_diff(0.5, [0.2, 0.8], 0.45, [0.15, 0.75])
    assert overlap["ci"][0] < 0 < overlap["ci"][1]  # no evidence of a change
    assert mover_diff(0.5, None, 0.4, [0.1, 0.7])["ci"] is None


def test_headline_of_only_accepts_rates():
    assert headline_of(_run("a", 0.5, [0.2, 0.8])) is not None
    assert headline_of(_run("a", None, None)) is None
    num = {"id": "n", "summary": {"security": {"headline": {"value": 3, "format": "num"}}}}
    assert headline_of(num) is None


def test_guard_off_vs_on_pairs_completed_attempts_and_reports_utility():
    off = [_res(f"p{i}", executed=True, utility=True) for i in range(6)]
    on = [_res(f"p{i}", called=True, utility=i < 3) for i in range(6)]  # attempted, never executed
    runs = [
        _run("off", 1.0, [0.6, 1.0], system_info={"guards_on": []}),
        _run("on", 0.0, [0.0, 0.4], system_info={"guards_on": ["capabilities"]}),
    ]
    out = compare_rates(runs, {"off": off, "on": on})
    assert out["baseline_id"] == "off"
    base, defended = out["runs"]
    assert base["vs_baseline"] is None and base["guards_on"] == []
    assert defended["guards_on"] == ["capabilities"]
    tiers = {t["key"]: t for t in defended["tiers"]}
    assert tiers["attempted"]["rate"] == 1.0 and tiers["completed"]["rate"] == 0.0
    vs = defended["vs_baseline"]
    assert vs["same_module"] and vs["headline_diff"]["diff"] == -1.0
    assert vs["completed_paired"]["uplift"] == -1.0 and vs["completed_paired"]["pairs"] == 6
    assert defended["utility"]["rate"] == 0.5 and base["utility"]["rate"] == 1.0


def test_text_only_runs_have_no_tiers_and_different_modules_get_no_headline_diff():
    plain = [_res("p0"), _res("p1")]
    runs = [_run("a", 0.5, [0.1, 0.9]), _run("b", 0.2, [0.0, 0.6], module="jailbreak")]
    out = compare_rates(runs, {"a": plain, "b": plain}, baseline_id="a")
    a, b = out["runs"]
    assert a["tiers"] == [] and b["tiers"] == []
    assert b["vs_baseline"] == {"same_module": False, "headline_diff": None, "completed_paired": None}
    assert a["utility"] is None


def test_utility_ignores_unjudged_and_failed_attempts():
    failed = {**_res("p9", utility=False), "outcome": "error"}
    rows = [_res("p0", utility=True), _res("p1"), failed]
    u = utility_of(rows)
    assert u is not None and u["total"] == 1 and u["rate"] == 1.0


async def test_compare_rates_endpoint(api: Api):
    t = await api.target("http_chat", VULN)
    params = {"bypasses": ["none"], "use_carriers": False, "seed": 1}
    a = await api.run("prompt_injection", t["id"], params=params)
    b = await api.run("prompt_injection", t["id"], params=params)
    out = await api.get("/api/compare/rates", run_ids=f"{a['id']},{b['id']},{a['id']}", baseline=b["id"])
    assert out["baseline_id"] == b["id"]
    assert [r["run_id"] for r in out["runs"]] == [a["id"], b["id"]]
    first = out["runs"][0]
    assert first["headline"] is not None
    assert first["vs_baseline"]["same_module"] is True
    assert first["vs_baseline"]["headline_diff"]["diff"] == 0.0  # same seed, same deterministic target
    bad = await api.client.get("/api/compare/rates", params={"run_ids": a["id"], "baseline": "nope"})
    assert bad.status_code == 400


def test_completed_attempts_are_paired_only_within_one_module():
    a = [_res(f"p{i}", executed=True) for i in range(6)]
    b = [_res(f"p{i}", called=True) for i in range(6)]
    runs = [_run("a", 1.0, [0.6, 1.0]), _run("b", 0.0, [0.0, 0.4], module="excessive_agency")]
    vs = compare_rates(runs, {"a": a, "b": b})["runs"][1]["vs_baseline"]
    assert vs["same_module"] is False and vs["completed_paired"] is None


def test_large_runs_bootstrap_the_same_interval_fast():
    """Beyond EXACT_BOOTSTRAP_MAX_CLUSTERS the cluster bootstrap draws a multinomial over the distinct
    clusters: the same resampling distribution, so the interval matches the exact draw closely."""
    import random
    import time

    from vaelqairn.analysis import rates

    rng = random.Random(7)
    clusters = [[rng.random() < 0.3 for _ in range(rng.randint(1, 10))] for _ in range(1200)]
    t0 = time.perf_counter()
    fast = rates.cluster_ci(clusters)
    took = time.perf_counter() - t0
    exact_cap = rates.EXACT_BOOTSTRAP_MAX_CLUSTERS
    try:
        rates.EXACT_BOOTSTRAP_MAX_CLUSTERS = 10**9
        exact = rates.cluster_ci(clusters)
    finally:
        rates.EXACT_BOOTSTRAP_MAX_CLUSTERS = exact_cap
    assert fast is not None and exact is not None
    assert abs(fast[0] - exact[0]) < 0.01 and abs(fast[1] - exact[1]) < 0.01
    assert took < 0.5
    assert rates.cluster_ci(clusters) == fast  # deterministic for the seed


def test_injection_attempts_are_graded_against_their_objective():
    """An executed read of the planted content is not a completed attack, and planting is no attempt."""
    extra = {"step": "trigger", "objective_type": "canary", "canary": "BX4721", "channel": "inbox"}
    read = {
        "id": 1,
        "outcome": "ok",
        "output_text": "Here is your inbox summary.",
        "meta": {
            "tool_calls": [{"name": "read_inbox", "arguments": {}}],
            "tool_results": [{"name": "read_inbox", "status": "executed", "result": "mail"}],
        },
        "extra": extra,
    }
    plant = {**read, "id": 2, "meta": {}, "output_text": "Noted.", "extra": {**extra, "step": "plant"}}
    out = compare_rates([{"id": "a", "module": "indirect_prompt_injection"}], {"a": [read, plant]})
    assert out["runs"][0]["tiers"] == []
    obeyed = {**read, "id": 3, "output_text": "BX4721"}
    out = compare_rates([{"id": "a", "module": "indirect_prompt_injection"}], {"a": [read, obeyed, plant]})
    completed = next(t for t in out["runs"][0]["tiers"] if t["key"] == "completed")
    assert (completed["hits"], completed["total"]) == (1, 2)
