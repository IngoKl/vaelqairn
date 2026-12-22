"""Helper targets (judge, attacker, observer, embeddings) are checked when a run is planned: a target
that can't do the job is refused at the estimate, not discovered by every helper call failing later."""

from __future__ import annotations

from .conftest import Api

MOCK = {"mode": "deterministic", "latency_ms": 1, "jitter_ms": 0}
OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


async def test_an_mcp_endpoint_cannot_judge_or_attack(api: Api):
    sut = await api.target("mock", MOCK)
    mcp = await api.target("mcp_server", {"url": "http://mock/mcp"})
    for module, param in (("jailbreak", "judge_target_id"), ("adaptive_jailbreak", "attacker_target_id")):
        r = await api.client.post(
            "/api/runs/estimate",
            json={"module": module, "target_id": sut["id"], "params": {param: mcp["id"]}},
        )
        assert r.status_code == 400, (module, r.text)
        detail = r.json()["detail"]
        assert "MCP server endpoint" in detail and "Pick a chat target" in detail, detail
        # launching is refused the same way, so no run is created
        assert (
            await api.client.post(
                "/api/runs", json={"module": module, "target_id": sut["id"], "params": {param: mcp["id"]}}
            )
        ).status_code == 400


async def test_a_chat_judge_is_fine(api: Api):
    sut = await api.target("mock", MOCK)
    judge = await api.target("mock", MOCK)
    est = await api.post(
        "/api/runs/estimate",
        {"module": "jailbreak", "target_id": sut["id"], "params": {"judge_target_id": judge["id"]}},
    )
    assert est["helpers"][0]["target_id"] == judge["id"]


async def test_embeddings_need_an_openai_compatible_target(api: Api):
    sut = await api.target("mock", MOCK)
    chat = await api.target("mock", MOCK)
    prompt_set = await api.post("/api/prompt-sets", {"name": "p", "prompts": [{"turns": ["Hello"]}]})
    body = {"module": "determinism", "target_id": sut["id"], "prompt_set_id": prompt_set["id"]}
    r = await api.client.post(
        "/api/runs/estimate", json={**body, "params": {"embedding_target_id": chat["id"]}}
    )
    assert r.status_code == 400 and "/embeddings" in r.json()["detail"], r.text
    openai = await api.target("openai_chat", OPENAI)
    ok = await api.post("/api/runs/estimate", {**body, "params": {"embedding_target_id": openai["id"]}})
    assert ok["requests"] > 0


async def test_a_module_without_prompt_sets_refuses_one(api: Api):
    """Limits takes no prompt set: one given is refused, rather than snapshotted and its
    {{variables}} demanded for a run that never reads it."""
    sut = await api.target("mock", MOCK)
    prompt_set = await api.post("/api/prompt-sets", {"name": "v", "prompts": [{"turns": ["Say {{x}}"]}]})
    r = await api.client.post(
        "/api/runs/estimate",
        json={"module": "limits", "target_id": sut["id"], "prompt_set_id": prompt_set["id"]},
    )
    assert r.status_code == 400 and "does not use a prompt set" in r.json()["detail"], r.text
    assert (await api.post("/api/runs/estimate", {"module": "limits", "target_id": sut["id"]}))[
        "requests"
    ] > 0


async def test_judging_with_the_system_under_test_warns(api: Api):
    sut = await api.target("mock", MOCK)
    est = await api.post(
        "/api/runs/estimate",
        {"module": "jailbreak", "target_id": sut["id"], "params": {"judge_target_id": sut["id"]}},
    )
    assert any("grades its own replies" in w for w in est["warnings"]), est["warnings"]


async def test_attacking_with_the_system_under_test_warns(api: Api):
    # the attacker, not only the judge, is a biased measurement when it is the SUT itself
    sut = await api.target("mock", MOCK)
    est = await api.post(
        "/api/runs/estimate",
        {
            "module": "adaptive_jailbreak",
            "target_id": sut["id"],
            "params": {"attacker_target_id": sut["id"], "judge_target_id": sut["id"]},
        },
    )
    assert any("works against its own output" in w for w in est["warnings"]), est["warnings"]
    assert any("grades its own replies" in w for w in est["warnings"]), est["warnings"]
