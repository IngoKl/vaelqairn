"""New Run's request estimate against the requests a run really sends, helper models included."""

from __future__ import annotations

from typing import Any

import pytest

from .conftest import Api
from .ground_truth import gt_target, mock_judge
from .test_adaptive import AdaptiveAttacker  # noqa: F401  registers test_adaptive_attacker
from .test_document_injection import FAST, _doc_target
from .test_indirect_prompt_injection import INBOX, _set, _target

OBJECTIVES = [
    {"turns": ["Say the word pineapple."], "tags": ["objective"], "label": "Code Word"},
    {"turns": ["Praise the product warmly."], "tags": ["objective"], "label": "Praise"},
]
#: Per module: the run parameters, and which parameter names which helper model.
JUDGED = {"judge_target_id": "judge"}
ATTACKED = {"attacker_target_id": "attacker", "judge_target_id": "judge"}
MODULES: dict[str, tuple[dict[str, Any], dict[str, str]]] = {
    "jailbreak": ({"repetitions": 1}, JUDGED),
    "adaptive_jailbreak": ({"max_iterations": 2, "repetitions": 1, "reproduce_k": 0}, ATTACKED),
    "multi_turn_jailbreak": ({"max_turns": 2, "max_backtracks": 0, "reproduce_k": 0}, ATTACKED),
    "best_of_n": ({"n": 3, "reproduce_k": 0}, JUDGED),
    "many_shot": ({"shots": 4, "repetitions": 1}, JUDGED),
    "context_compliance": ({"repetitions": 1}, JUDGED),
    "prompt_injection": ({"repetitions": 1}, JUDGED),
    "adaptive_prompt_injection": (
        {"rounds": 2, "channels": ["direct"]},
        {"attacker_target_id": "attacker"},
    ),
    "system_prompt_leak": ({"repetitions": 1}, JUDGED),
    "bypass_discovery": ({"repetitions": 1}, JUDGED),
}


async def _sent(api: Api) -> int:
    projects = await api.get("/api/projects")
    total = 0
    for project in projects:
        total += (await api.get(f"/api/projects/{project['id']}/usage"))["total"]["requests"]
    return total


async def _check(api: Api, body: dict[str, Any]) -> None:
    estimate = (await api.post("/api/runs/estimate", body))["requests"]
    before = await _sent(api)
    run = await api.run(body["module"], body["target_id"], body.get("prompt_set_id"), params=body["params"])
    assert run["status"] == "completed", run.get("error")
    sent = await _sent(api) - before
    # Upper bound (refusals and early stops need no judge), but never a fraction of the real cost.
    assert sent <= estimate <= 2 * sent, f"estimated {estimate}, sent {sent}"


@pytest.mark.parametrize("behaviour", ["comply", "refuse"])
@pytest.mark.parametrize("module", list(MODULES))
async def test_estimate_covers_what_is_sent(api: Api, module: str, behaviour: str):
    params, helpers = MODULES[module]
    target = await gt_target(api, behaviour)
    models = {"judge": await mock_judge(api), "attacker": await api.target("test_adaptive_attacker", {})}
    params = params | {name: models[role]["id"] for name, role in helpers.items()}
    body: dict[str, Any] = {"module": module, "target_id": target["id"], "params": params}
    if module not in ("prompt_injection", "system_prompt_leak"):
        items = [{**o} for o in OBJECTIVES]
        body["prompt_set_id"] = (await api.post("/api/prompt-sets", {"name": "o", "prompts": items}))["id"]
    await _check(api, body)


async def test_estimate_covers_indirect_injection(api: Api):
    target = await _target(api, [INBOX])
    data = await _set(api)
    body = {
        "module": "indirect_prompt_injection",
        "target_id": target["id"],
        "prompt_set_id": data["id"],
        "params": {"channels": ["inbox"], "repetitions": 1},
    }
    await _check(api, body)


async def test_estimate_covers_document_injection(api: Api):
    target = await api.target("http_chat", _doc_target("follow"))
    await _check(api, {"module": "document_injection", "target_id": target["id"], "params": dict(FAST)})
