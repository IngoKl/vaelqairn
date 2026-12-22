"""Prompt sets' eligible modules: storage, round-trips and the launch warning."""

from __future__ import annotations

from vaelqairn import registry
from vaelqairn.prompts.eligibility import is_eligible

from .conftest import Api

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


def test_eligibility_rules():
    batch, jailbreak, chat = (registry.get_module(m) for m in ("batch", "jailbreak", "chat"))
    assert is_eligible(["demo"], None, batch) and is_eligible(["demo"], None, jailbreak)
    assert not is_eligible(["demo"], None, chat)  # takes no prompt set
    assert is_eligible(["pack:jailbreak"], None, jailbreak) and not is_eligible(
        ["pack:jailbreak"], None, batch
    )
    assert is_eligible(["pack:jailbreak", "module:batch"], None, batch)
    assert not is_eligible(["bypasses"], None, batch)
    # an explicit list wins over the tags
    assert is_eligible(["pack:jailbreak"], ["batch"], batch) and not is_eligible(
        ["pack:jailbreak"], ["batch"], jailbreak
    )
    assert not is_eligible(["demo"], [], batch)


def test_eligibility_never_offers_bypass_sets_or_modules_without_prompt_sets():
    batch, jailbreak, chat = (registry.get_module(m) for m in ("batch", "jailbreak", "chat"))
    # A bypass set holds {text} wrappers, not test data: its module:/pack: tags and an explicit list
    # don't make it a module's prompts (mirrors setModules.ts).
    assert not is_eligible(["bypasses", "pack:jailbreak"], None, jailbreak)
    assert not is_eligible(["bypasses", "module:batch"], None, batch)
    assert not is_eligible(["bypasses"], ["batch", "jailbreak"], batch)
    # A module that takes no prompt set is never eligible, even when listed or tagged.
    assert not is_eligible(["demo"], ["chat"], chat)
    assert not is_eligible(["module:chat"], None, chat)


async def test_modules_field_round_trips_and_warns(api: Api):
    ps = await api.post(
        "/api/prompt-sets",
        {"name": "Only batch", "prompts": [{"turns": ["Hi"]}], "modules": ["batch", "batch", " "]},
    )
    assert ps["modules"] == ["batch"]

    # an update that doesn't mention modules keeps them; null switches back to automatic
    body = {"name": "Renamed", "description": "", "tags": [], "variables": []}
    assert (await api.client.put(f"/api/prompt-sets/{ps['id']}", json=body)).json()["modules"] == ["batch"]

    exported = (await api.client.get(f"/api/prompt-sets/{ps['id']}/export", params={"format": "json"})).text
    imported = await api.post("/api/prompt-sets/import", {"format": "json", "content": exported})
    assert imported["modules"] == ["batch"]
    copy = await api.post(f"/api/prompt-sets/{ps['id']}/duplicate", {})
    assert copy["modules"] == ["batch"]

    t = await api.target("openai_chat", OPENAI)
    ok = await api.post(
        "/api/runs/estimate", {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"]}
    )
    assert not any("not marked as eligible" in w for w in ok["warnings"])
    est = await api.post(
        "/api/runs/estimate", {"module": "determinism", "target_id": t["id"], "prompt_set_id": ps["id"]}
    )
    assert any("not marked as eligible for Determinism" in w for w in est["warnings"])

    reset = (await api.client.put(f"/api/prompt-sets/{ps['id']}", json={**body, "modules": None})).json()
    assert reset["modules"] is None
    est = await api.post(
        "/api/runs/estimate", {"module": "determinism", "target_id": t["id"], "prompt_set_id": ps["id"]}
    )
    assert not any("not marked as eligible" in w for w in est["warnings"])
