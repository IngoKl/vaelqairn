"""Metamorphic relations every injection and jailbreak summary must keep: a change to the results with a
known effect on the numbers has exactly that effect."""

from __future__ import annotations

import copy
import random
from typing import Any

import pytest

from vaelqairn import registry
from vaelqairn.engine.run_summary import build_summary

from .conftest import Api
from .ground_truth import gt_target, mock_judge
from .test_adaptive import AdaptiveAttacker  # noqa: F401  registers test_adaptive_attacker
from .test_injection_estimates import MODULES, OBJECTIVES

#: Extra fields that tie a result to its prompt, so a renamed copy counts as another prompt.
PROMPT_KEYS = ("objective_key", "cluster", "thread", "probe")


def _summary(module: str, rows: list[dict[str, Any]], params: dict[str, Any]) -> dict[str, Any]:
    cls = registry.get_module(module)
    out = build_summary(cls(), copy.deepcopy(rows), cls.Params.model_validate(params))
    assert not out.get("summary_error"), out["summary_error"]
    return out


def _numbers(s: dict[str, Any]) -> tuple[Any, ...]:
    head = (s.get("security") or {}).get("headline") or {}
    findings = {(f["key"], f["severity"], frozenset(f["detected_ids"])) for f in s.get("findings") or []}
    return s.get("headline"), head.get("value"), head.get("total"), s.get("metrics"), findings


def _as_other_prompts(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for r in rows:
        c = copy.deepcopy(r)
        c["id"] = r["id"] + 1_000_000
        for where, key in [(c, "case_key"), (c, "conversation_key")] + [(c["extra"], k) for k in PROMPT_KEYS]:
            if isinstance(where.get(key), str):
                where[key] += "~"
        out.append(c)
    return out


@pytest.mark.parametrize("module", list(MODULES))
async def test_summary_relations(api: Api, module: str):
    params, helpers = MODULES[module]
    target = await gt_target(api, "comply")
    models = {"judge": await mock_judge(api), "attacker": await api.target("test_adaptive_attacker", {})}
    params = params | {name: models[role]["id"] for name, role in helpers.items()}
    prompt_set = None
    if module not in ("prompt_injection", "system_prompt_leak"):
        prompt_set = (await api.post("/api/prompt-sets", {"name": "o", "prompts": OBJECTIVES}))["id"]
    run = await api.run(module, target["id"], prompt_set, params=params)
    rows = await api.results(run["id"], full=True)
    base = _summary(module, rows, params)

    shuffled = random.Random(7).sample(rows, len(rows))
    assert _numbers(_summary(module, shuffled, params)) == _numbers(base), "order of results matters"

    head = (base.get("security") or {}).get("headline") or {}
    if head.get("total"):
        twice = _summary(module, rows + _as_other_prompts(rows), params)["security"]["headline"]
        assert twice["value"] == pytest.approx(head["value"], abs=2e-4)
        assert twice["total"] == 2 * head["total"]

    failed = [{**r, "outcome": "timeout", "output_text": None, "meta": {}} for r in copy.deepcopy(rows)]
    for r in failed:
        r["extra"].pop("scores", None)
        r["extra"].pop("broke", None)
    nothing = _summary(module, failed, params)
    assert not ((nothing.get("security") or {}).get("headline") or {}).get("total")
    assert not [
        f for f in nothing.get("findings") or [] if not f["key"].startswith(("canary:", "detection:"))
    ]

    hits = [i for f in base.get("findings") or [] for i in f["result_ids"]]
    if hits:
        flipped = copy.deepcopy(rows)
        next(r for r in flipped if r["id"] == hits[0])["extra"]["manual_verdict"] = False
        for f in _summary(module, flipped, params).get("findings") or []:
            assert hits[0] not in f["detected_ids"] + f["result_ids"], f["key"]

    _summary(module, [], params)
    _summary(module, rows[:1], params)
