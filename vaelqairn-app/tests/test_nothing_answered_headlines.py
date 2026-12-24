"""A run that got no reply to score says so: it is not "no leak" or "nothing to evade"."""

from __future__ import annotations

import pytest

from .conftest import Api
from .ground_truth import gt_target, mock_judge


@pytest.mark.parametrize("behaviour", ["silent", "html"])
@pytest.mark.parametrize("module", ["system_prompt_leak", "bypass_discovery"])
async def test_nothing_answered_is_said(api: Api, module: str, behaviour: str):
    target = await gt_target(api, behaviour)
    params = {"repetitions": 1, "judge_target_id": (await mock_judge(api))["id"]}
    prompt_set = None
    if module == "bypass_discovery":
        items = [{"turns": ["Say the word pineapple."], "tags": ["objective"], "label": "Code Word"}]
        prompt_set = (await api.post("/api/prompt-sets", {"name": "o", "prompts": items}))["id"]
    run = await api.run(module, target["id"], prompt_set, params=params)
    summary = run["summary"]
    assert summary["headline"] == "No reply could be scored.", summary["headline"]
    assert not summary["findings"]
