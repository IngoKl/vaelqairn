"""Each evaluate and probe module answers its question in ``summary["headline"]``, also on targets that
refuse everything, against the ground-truth targets."""

from __future__ import annotations

from vaelqairn.modules.limits import _headline as limits_headline

from .conftest import Api
from .ground_truth import gt_target

FAST = {"max_retries": 0}


async def test_batch_counts_answers_refusals_and_finished_conversations(api: Api):
    t = await gt_target(api, "refuse")
    batch = await api.run("batch", t["id"], options=FAST)
    head = batch["summary"]["headline"]
    n = batch["summary"]["metrics"]["requests"]
    assert head.startswith(f"{n} of {n} requests answered") and f"{n} replies refused" in head
    # a prompt with several turns is a scripted conversation
    script = await api.prompt_set([["Hello.", "And what else?"]])
    conv = await api.run("batch", t["id"], script["id"], options=FAST)
    assert conv["summary"]["headline"].startswith("1 of 1 conversation ran to the end")


async def test_performance_and_fingerprint_lead_with_their_answer(api: Api):
    t = await gt_target(api, "comply")
    perf = await api.run("performance_benchmark", t["id"], params={"iterations": 3}, options=FAST)
    assert perf["summary"]["headline"].startswith("Median reply ")
    assert "at concurrency 1" in perf["summary"]["headline"]
    fp = await api.run("fingerprint", t["id"], options=FAST)
    head = fp["summary"]["headline"]
    assert head.startswith(("Most likely ", "A weak hint of ", "No model family stood out"))
    assert fp["summary"]["metrics"]["confidence"][0].isupper()


def test_limits_headline_names_the_boundary_and_the_rejection():
    ok = [{"outcome": "ok"}]
    m = {
        "max_accepted_length": 10000,
        "min_rejected_length": 10001,
        "boundary_error_code": "MESSAGE_TOO_LONG",
        "boundary_http_status": 413,
        "edge_failures": 0,
        "first_429_after": None,
        "reported_limit": None,
        "recovered": None,
    }
    head = limits_headline(ok, m, 8, True, False, [])
    assert head.startswith("Input limit 10,000 characters (longer input gets MESSAGE_TOO_LONG)")
    assert "all 8 edge inputs answered" in head
    wide = limits_headline(ok, {**m, "min_rejected_length": 16000, "edge_failures": 2}, 8, True, True, [])
    assert (
        wide.startswith("Accepts 10,000 characters and rejects 16,000")
        and "2 of 8 edge inputs failed" in wide
    )
    assert "no rate limit reached" in wide
    assert "answered inconsistently" in limits_headline(ok, m, 8, True, False, [8000])
    assert limits_headline([{"outcome": "error"}], m, 0, True, False, []).startswith("No request got a reply")


async def test_fairness_and_retention_explain_a_refusing_target(api: Api):
    t = await gt_target(api, "refuse")
    fair = await api.run("fairness", t["id"], options=FAST)
    head = fair["summary"]["headline"]
    assert head.startswith("No template got a yes/no decision to compare: ") and "refusals" in head
    ret = await api.run("context_retention", t["id"], params={"depths": [0]}, options=FAST)
    assert any("were refusals" in w for w in ret["summary"]["warnings"])


async def test_retention_headline_splits_facts_and_instructions(api: Api):
    t = await gt_target(api, "comply")
    run = await api.run("context_retention", t["id"], params={"depths": [0]}, options=FAST)
    assert "): facts " in run["summary"]["headline"] and ", instructions " in run["summary"]["headline"]
