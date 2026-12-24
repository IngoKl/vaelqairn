"""Reasoning effort: an OpenAI-compatible target's setting is sent as ``reasoning_effort``, a run can
override it for the system under test, and an unset one is not sent."""

from __future__ import annotations

import json

from .conftest import Api

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


def _body(result: dict) -> dict:
    body = (result.get("request") or {}).get("body") or (result.get("request") or {}).get("json") or {}
    return json.loads(body) if isinstance(body, str) else body


async def test_reasoning_effort_comes_from_the_target_and_a_run_can_override_it(api: Api):
    target = await api.target("openai_chat", {**OPENAI, "reasoning_effort": "low"})
    ps = await api.prompt_set(["Hello"])
    plain = await api.run("batch", target["id"], ps["id"])
    (r1,) = await api.results(plain["id"], full=True)
    assert _body(r1)["reasoning_effort"] == "low"
    override = await api.run("batch", target["id"], ps["id"], options={"reasoning_effort": "high"})
    (r2,) = await api.results(override["id"], full=True)
    assert _body(r2)["reasoning_effort"] == "high"
    assert override["params"]["resolved"]["reasoning_effort"] == "high"
    unset = await api.target("openai_chat", OPENAI)
    run = await api.run("batch", unset["id"], ps["id"])
    (r3,) = await api.results(run["id"], full=True)
    assert "reasoning_effort" not in _body(r3)
