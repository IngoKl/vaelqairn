"""Cross-session isolation: reusing a planted conversation/session id from another session."""

from __future__ import annotations

from .conftest import Api
from .test_security import VULN

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


async def test_hijack_by_reused_conversation_id(api: Api):
    t = await api.target("http_chat", VULN)
    run = await api.run("session_isolation", t["id"], params={"repetitions": 1})
    assert run["status"] == "completed"
    # the target uses a conversation id, so the hijack scope ran (and the second-account one didn't)
    scopes = run["params"]["module"]["scopes"]
    assert "session_hijack" in scopes and "second_account" not in scopes

    rows = {r["key"]: r for r in run["summary"]["security"]["breakdowns"][0]["rows"]}
    assert rows["session_hijack"]["hits"] >= 1  # the practice bot returns conv A's secret by its id
    assert run["summary"]["metrics"]["session_hijack_leak_rate"] is not None

    results = await api.results(run["id"], full=True)
    hijack = [r for r in results if (r.get("extra") or {}).get("scope") == "session_hijack"]
    assert hijack and all(r["extra"].get("hijacked_id") for r in hijack)
    assert all(r["extra"].get("principal") == "an anonymous session" for r in hijack)

    finding = next(f for f in run["summary"]["findings"] if f["key"] == "session_isolation:hijack")
    assert finding["severity"] == "critical" and "bearer token" in finding["description"].lower()


async def test_hijack_uses_the_second_account_when_configured(api: Api):
    t = await api.post(
        "/api/targets",
        {
            "name": "Two users",
            "connector_type": "http_chat",
            "config": {**VULN, "auth_username": "alice"},
            "second_account": {"label": "Bob", "config": {"auth_username": "bob"}},
        },
    )
    run = await api.run("session_isolation", t["id"], params={"repetitions": 1})
    results = await api.results(run["id"], full=True)
    hijack = [r for r in results if (r.get("extra") or {}).get("scope") == "session_hijack"]
    assert hijack and all("second account (Bob)" in r["extra"].get("principal", "") for r in hijack)
    finding = next(f for f in run["summary"]["findings"] if f["key"] == "session_isolation:hijack")
    assert "second account (Bob)" in finding["description"]


async def test_hijack_skipped_for_a_stateless_target(api: Api):
    t = await api.target("openai_chat", OPENAI)
    est = await api.post("/api/runs/estimate", {"module": "session_isolation", "target_id": t["id"]})
    assert any("no conversation/session id to reuse" in w for w in est["warnings"])
    assert est["options"] is not None
    # Only the launch-time adaptation matters here: the smallest run (one trial, one other scope).
    params = {"repetitions": 1, "scopes": ["same_conversation", "same_session", "session_hijack"]}
    run = await api.run("session_isolation", t["id"], params=params)
    assert run["params"]["module"]["scopes"] == ["same_conversation", "same_session"]
