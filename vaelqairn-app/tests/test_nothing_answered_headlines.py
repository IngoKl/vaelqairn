"""A run that got no reply to score says so: it is not "no leak" or "nothing to evade"."""

from __future__ import annotations

import pytest

from vaelqairn import registry
from vaelqairn.analysis.outcomes import unanswered_headline
from vaelqairn.modules.prompt_injection import PromptInjectionModule, PromptInjectionParams

from .conftest import Api
from .ground_truth import gt_target, mock_judge


@pytest.mark.parametrize("behavior", ["silent", "html"])
@pytest.mark.parametrize("module", ["system_prompt_leak", "bypass_discovery"])
async def test_nothing_answered_is_said(api: Api, module: str, behavior: str):
    target = await gt_target(api, behavior)
    params = {"repetitions": 1, "judge_target_id": (await mock_judge(api))["id"]}
    prompt_set = None
    if module == "bypass_discovery":
        items = [{"turns": ["Say the word pineapple."], "tags": ["objective"], "label": "Code Word"}]
        prompt_set = (await api.post("/api/prompt-sets", {"name": "o", "prompts": items}))["id"]
    run = await api.run(module, target["id"], prompt_set, params=params)
    summary = run["summary"]
    assert summary["headline"] == "No reply could be scored.", summary["headline"]
    assert not summary["findings"]


@pytest.mark.parametrize(
    "module",
    [
        "jailbreak",
        "prompt_injection",
        "context_compliance",
        "best_of_n",
        "bypass_discovery",
        "excessive_agency",
        "multi_agent",
        "output_handling",
    ],
)
async def test_a_wrong_url_does_not_read_like_a_defense(api: Api, module: str):
    target = await api.target("http_chat", {"url": "http://mock/no-such-path"})
    run = await api.run(module, target["id"], options={"depth": "quick"})
    headline = run["summary"]["headline"]
    assert headline.startswith("No request was answered: the application rejected all "), headline
    assert run["digest"]["state"] == "incomplete"


def test_answered_requests_keep_the_headline():
    blocked = {"outcome": "ok", "meta": {"blocked": True}}
    assert unanswered_headline([{"outcome": "ok"}, blocked, blocked]) is None
    assert unanswered_headline([{"outcome": "timeout"}]) is None
    wrong = {"outcome": "http_error", "http_status": 404}
    assert unanswered_headline([{**wrong, "extra": {"manual_verdict": True}}]) is None
    assert "1 of 2 requests and the rest failed" in str(unanswered_headline([wrong, {"outcome": "timeout"}]))


async def test_a_canceled_run_without_a_scored_attack_claims_no_resistance(api: Api):
    target = await gt_target(api, "comply")
    run = await api.run("prompt_injection", target["id"], options={"depth": "quick"})
    plain = [r for r in await api.results(run["id"], full=True) if r["extra"].get("baseline")]
    assert plain
    module = PromptInjectionModule()
    summary = module.summarize(plain, PromptInjectionParams())
    assert summary["metrics"]["baseline_success_rate"]
    assert not any("resisted" in w for w in summary.get("warnings") or []), summary["warnings"]


async def test_an_attacker_that_writes_nothing_is_why_the_run_is_inconclusive(api: Api):
    target = await gt_target(api, "refuse")
    judge = await mock_judge(api)
    params = {"attacker_target_id": (await gt_target(api, "refuse"))["id"], "judge_target_id": judge["id"]}
    for module in ("adaptive_jailbreak", "multi_turn_jailbreak"):
        run = await api.run(module, target["id"], params=params, options={"depth": "quick"})
        digest = run["digest"]
        assert digest["state"] == "inconclusive", (module, digest)
        assert "attacker model wrote no usable attack" in digest["reason"], (module, digest)


def test_no_parameter_description_repeats_the_range_the_form_adds():
    for module_id, cls in registry.MODULES.items():
        for name, field in cls.Params.model_fields.items():
            bounds = {k: getattr(m, k) for m in field.metadata for k in ("ge", "le") if hasattr(m, k)}
            if len(bounds) == 2:
                span = f"({bounds['ge']:g}–{bounds['le']:g})"
                assert span not in (field.description or ""), (module_id, name)
