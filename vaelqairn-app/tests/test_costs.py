"""Money from the user's token prices: per target, per run, in the report, the estimate and headless."""

from __future__ import annotations

from typing import Any

import pytest

from vaelqairn.costs import cost_of, money, price_of
from vaelqairn.models import Run

from .conftest import Api

MOCK = {"mode": "deterministic", "latency_ms": 0, "jitter_ms": 0}


def test_an_empty_price_is_unknown_not_free():
    assert cost_of(1_000_000, 2_000_000, (3.0, 15.0)) == (33.0, True)
    assert cost_of(1_000_000, 2_000_000, (3.0, None)) == (3.0, False)
    assert cost_of(1_000_000, 2_000_000, (None, None)) == (None, False)
    assert cost_of(1_000_000, 2_000_000, (0.0, 0.0)) == (0.0, True)
    # Embeddings send no output tokens: the input price is enough.
    assert cost_of(1_000_000, 0, (0.1, None)) == (0.1, True)
    assert cost_of(0, 0, (None, None)) == (None, True)
    assert price_of({"price_input": 0, "price_output": None}, (5.0, 6.0)) == (0.0, 6.0)


@pytest.mark.parametrize(
    ("amount", "text"),
    [
        (0, "0.00"),
        (1234.5, "1,234.50"),
        (0.5, "0.50"),
        (0.0023, "0.0023"),
        (0.012345, "0.0123"),
        (0.00001, "<0.0001"),
    ],
)
def test_money(amount: float, text: str):
    assert money(amount) == text
    assert money(amount, "€") == f"€ {text}"


def _expected(results: list[dict[str, Any]], price_in: float, price_out: float) -> float:
    tokens_in = sum(r["tokens_in"] or 0 for r in results)
    tokens_out = sum(r["tokens_out"] or 0 for r in results)
    return (tokens_in * price_in + tokens_out * price_out) / 1_000_000


async def _priced(api: Api, target: dict[str, Any], price_in: float | None, price_out: float | None) -> None:
    body = {k: target[k] for k in ("name", "connector_type", "config", "defaults")}
    body["defaults"] = body["defaults"] | {"price_input": price_in, "price_output": price_out}
    r = await api.client.put(f"/api/targets/{target['id']}", json=body)
    assert r.status_code == 200, r.text


async def test_costs_of_a_project_and_its_runs(api: Api):
    assert (await api.client.patch("/api/settings", json={"currency": "€"})).status_code == 200
    target = await api.target("mock", MOCK, price_input=3, price_output=15)
    judge = await api.target("mock", MOCK)
    p = await api.post("/api/projects", {"name": "Costs", "target_ids": [target["id"]]})
    params = {"judge_target_id": judge["id"], "repetitions": 1}
    run = await api.run("jailbreak", target["id"], params=params, project_id=p["id"])
    results = await api.results(run["id"])
    tested_cost = _expected(results, 3, 15)

    usage = await api.get(f"/api/projects/{p['id']}/usage")
    rows = {row["target_id"]: row for row in usage["targets"]}
    assert usage["currency"] == "€"
    assert rows[target["id"]]["cost"]["amount"] == pytest.approx(tested_cost)
    assert rows[target["id"]]["prices"] == [[3.0, 15.0]]
    # The judge has no price: it is left out of the sum, which says so.
    assert rows[judge["id"]]["cost"] == {"amount": None, "unpriced_targets": 1, "estimated": False}
    assert usage["cost"]["total"]["amount"] == pytest.approx(tested_cost)
    assert usage["cost"]["total"]["unpriced_targets"] == 1
    assert usage["cost"]["helper"]["amount"] is None
    md = (await api.client.get(f"/api/projects/{p['id']}/report", params={"format": "md"})).text
    assert "without the tokens that have no price (1 target)" in md and "No Price" in md

    # A price entered later counts for what had none; a run keeps the price it was launched with.
    await _priced(api, judge, 1, 2)
    await _priced(api, target, 100, 200)
    own = await api.get(f"/api/runs/{run['id']}/usage")
    rows = {row["target_id"]: row for row in own["targets"]}
    assert rows[target["id"]]["cost"]["amount"] == pytest.approx(tested_cost)
    helper = rows[judge["id"]]
    judged = helper["total"]
    assert helper["role"] == "helper" and judged["tokens_in"] > 0
    assert helper["cost"]["amount"] == pytest.approx(
        (judged["tokens_in"] * 1 + judged["tokens_out"] * 2) / 1_000_000
    )
    assert own["cost"]["total"]["unpriced_targets"] == 0

    # Calls made now carry the price of now, and keep it.
    second = await api.run("jailbreak", target["id"], params=params, project_id=p["id"])
    await _priced(api, judge, 500, 500)
    helper = next(
        r
        for r in (await api.get(f"/api/runs/{second['id']}/usage"))["targets"]
        if r["target_id"] == judge["id"]
    )
    assert helper["prices"] == [[1.0, 2.0]]
    assert (await api.client.get("/api/runs/nope/usage")).status_code == 404


async def test_a_surface_price_and_export_import(api: Api):
    target = await api.target("mock", MOCK, price_input=3, price_output=15)
    exported = await api.get(f"/api/targets/{target['id']}/export")
    assert exported["defaults"]["price_input"] == 3 and exported["defaults"]["price_output"] == 15
    imported = await api.post("/api/targets/import", exported)
    assert imported["defaults"]["price_output"] == 15
    body = {
        "name": "Two",
        "connector_type": "mock",
        "config": MOCK,
        "defaults": {"price_input": 3, "price_output": 15},
        "surfaces": [
            {"name": "App", "connector_type": "mock", "config": MOCK, "primary": True},
            {"name": "Small", "connector_type": "mock", "config": MOCK, "defaults": {"price_input": 1}},
        ],
    }
    two = await api.post("/api/targets", body)
    p = await api.post("/api/projects", {"name": "Surfaces", "target_ids": [two["id"]]})
    small = next(s["id"] for s in two["surfaces"] if s["name"] == "Small")
    run = await api.run("baseline", two["id"], surface_id=small, project_id=p["id"])
    [row] = (await api.get(f"/api/runs/{run['id']}/usage"))["targets"]
    assert row["prices"] == [[1.0, 15.0]]


async def test_estimate_is_measured_or_absent(api: Api):
    target = await api.target("mock", MOCK)
    p = await api.post("/api/projects", {"name": "Estimate"})
    body = {"module": "jailbreak", "target_id": target["id"], "project_id": p["id"]}
    body["params"] = {"repetitions": 1}
    assert (await api.post("/api/runs/estimate", body))["cost"] is None  # no price
    await _priced(api, target, 3, 15)
    assert (await api.post("/api/runs/estimate", body))["cost"] is None  # nothing measured
    run = await api.run("jailbreak", target["id"], params=body["params"], project_id=p["id"])
    estimate = await api.post("/api/runs/estimate", body)
    assert estimate["cost"]["runs"] == 1
    assert estimate["cost"]["amount"] == pytest.approx(_expected(await api.results(run["id"]), 3, 15))


async def test_a_mistyped_price_is_replaced_in_this_projects_finished_runs(api: Api):
    target = await api.target("mock", MOCK, price_input=300, price_output=1500)  # typo for 3 / 15
    judge = await api.target("mock", MOCK, price_input=10, price_output=20)
    params = {"judge_target_id": judge["id"], "repetitions": 1}
    projects = [await api.post("/api/projects", {"name": n}) for n in ("Typo", "Other")]
    runs = [await api.run("jailbreak", target["id"], params=params, project_id=p["id"]) for p in projects]
    going = await api.run("jailbreak", target["id"], params=params, project_id=projects[0]["id"])
    async with api.app.state.vq.db.write() as s:
        (await s.get_one(Run, going["id"])).status = "running"
    other = await api.get(f"/api/projects/{projects[1]['id']}/usage")
    untouched = await api.get(f"/api/runs/{going['id']}/usage")
    await _priced(api, target, 3, 15)
    await _priced(api, judge, 1, 2)

    pid = projects[0]["id"]
    changes = (await api.get(f"/api/projects/{pid}/usage"))["price_changes"]
    assert {(tuple(c["old"]), tuple(c["new"])) for c in changes} == {
        ((300, 1500), (3, 15)),
        ((10, 20), (1, 2)),
    }
    assert all(c["run_ids"] == [runs[0]["id"]] for c in changes)

    usage = await api.post(f"/api/projects/{pid}/usage/reprice", {})
    assert usage["price_changes"] == []
    assert await api.post(f"/api/projects/{pid}/usage/reprice", {}) == usage
    # By hand: the corrected run at the new prices, the running one still at its launch prices.
    tested = _expected(await api.results(runs[0]["id"]), 3, 15)
    tested += _expected(await api.results(going["id"]), 300, 1500)
    async with api.app.state.vq.db.session() as s:
        helper = 0.0
        for rid, price_in, price_out in ((runs[0]["id"], 1, 2), (going["id"], 10, 20)):
            u = (await s.get_one(Run, rid)).usage["unrecorded"][judge["id"]]
            helper += (u["tokens_in"] * price_in + u["tokens_out"] * price_out) / 1_000_000
    assert usage["cost"]["total"]["amount"] == pytest.approx(tested + helper)
    assert await api.get(f"/api/runs/{going['id']}/usage") == untouched
    after = await api.get(f"/api/projects/{projects[1]['id']}/usage")
    assert after["cost"] == other["cost"]

    # A target without a price now keeps what its runs have.
    await _priced(api, target, None, None)
    assert (await api.get(f"/api/projects/{projects[1]['id']}/usage"))["price_changes"][0]["new"] == [1, 2]
    assert (await api.client.post("/api/projects/nope/usage/reprice", json={})).status_code == 404


async def test_a_target_that_judged_itself_is_repriced_at_once(api: Api):
    """Its own replies and its judge calls keep a price each: one correction replaces both."""
    target = await api.target("mock", MOCK, price_input=300, price_output=1500)
    p = await api.post("/api/projects", {"name": "Self"})
    params = {"judge_target_id": target["id"], "repetitions": 1}
    run = await api.run("jailbreak", target["id"], params=params, project_id=p["id"])
    await _priced(api, target, 3, 15)
    usage = await api.post(f"/api/projects/{p['id']}/usage/reprice", {})
    assert usage["price_changes"] == []
    assert await api.post(f"/api/projects/{p['id']}/usage/reprice", {}) == usage
    async with api.app.state.vq.db.session() as s:
        u = (await s.get_one(Run, run["id"])).usage["unrecorded"][target["id"]]
    judged = (u["tokens_in"] * 3 + u["tokens_out"] * 15) / 1_000_000
    tested = _expected(await api.results(run["id"]), 3, 15)
    assert usage["cost"]["total"]["amount"] == pytest.approx(tested + judged)
