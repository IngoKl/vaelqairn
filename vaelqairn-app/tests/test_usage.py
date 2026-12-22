"""Project usage: requests and tokens per target, recorded exchanges plus judge/attacker calls."""

from __future__ import annotations

from vaelqairn.engine.conversation import Exchange, UsageLedger

from .conftest import Api, parse_sse

MOCK = {"mode": "deterministic", "latency_ms": 0, "jitter_ms": 0}


def test_ledger_takes_recorded_exchanges_back_out():
    ledger = UsageLedger()
    a = Exchange("hi", "hello", "ok", tokens_in=3, tokens_out=5, attempts=2)
    b = Exchange("x", None, "timeout", attempts=3, tokens_estimated=True)
    for ex in (a, b):
        ledger.add(ex)
        ex.ledger = ledger
    assert ledger.as_dict() == {
        "requests": 5,
        "exchanges": 2,
        "tokens_in": 3,
        "tokens_out": 5,
        "estimated": 1,
    }
    a.mark_recorded()
    a.mark_recorded()  # only once
    assert ledger.as_dict() == {
        "requests": 3,
        "exchanges": 1,
        "tokens_in": 0,
        "tokens_out": 0,
        "estimated": 1,
    }


async def test_project_usage_counts_results_and_judge_calls(api: Api):
    target = await api.target("mock", MOCK)
    judge = await api.target("mock", MOCK)
    p = await api.post("/api/projects", {"name": "Usage", "target_ids": [target["id"]]})
    run = await api.run(
        "jailbreak",
        target["id"],
        params={"judge_target_id": judge["id"], "repetitions": 1},
        project_id=p["id"],
    )
    results = await api.results(run["id"])
    session = await api.post("/api/chat/sessions", {"target_id": target["id"], "project_id": p["id"]})
    r = await api.client.post(f"/api/chat/sessions/{session['id']}/messages", json={"text": "Hello"})
    chat = parse_sse(r.text)[-1]["result"]

    usage = await api.get(f"/api/projects/{p['id']}/usage")
    rows = {row["target_id"]: row for row in usage["targets"]}
    tested, helper = rows[target["id"]], rows[judge["id"]]
    assert tested["role"] == "tested" and helper["role"] == "helper"

    # Everything recorded counts for the tested target, from the results table.
    everything = [*results, chat]
    assert tested["recorded"]["exchanges"] == len(everything)
    assert tested["recorded"]["requests"] == sum(x["attempts"] for x in everything)
    assert tested["recorded"]["tokens_in"] == sum(x["tokens_in"] or 0 for x in everything)
    assert tested["recorded"]["tokens_out"] == sum(x["tokens_out"] or 0 for x in everything)
    assert tested["unrecorded"]["requests"] == 0  # recorded exchanges are not counted twice

    # The judge's calls are not results: they come from the run's usage ledger.
    assert helper["recorded"]["exchanges"] == 0
    assert helper["unrecorded"]["requests"] > 0 and helper["unrecorded"]["tokens_out"] > 0
    assert usage["helper"]["requests"] == helper["total"]["requests"]
    assert usage["total"]["requests"] == tested["total"]["requests"] + helper["total"]["requests"]

    # Recomputing calls the judge again: that is real usage and is added.
    before = helper["unrecorded"]["requests"]
    await api.post(f"/api/runs/{run['id']}/recompute", {})
    usage = await api.get(f"/api/projects/{p['id']}/usage")
    after = next(r for r in usage["targets"] if r["target_id"] == judge["id"])["unrecorded"]["requests"]
    assert after > before

    md = (await api.client.get(f"/api/projects/{p['id']}/report", params={"format": "md"})).text
    assert "## Usage" in md and "Helper" in md and "Tested" in md
