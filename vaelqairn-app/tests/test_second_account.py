"""A target's second account: storage, masking, connection tests, and cross-session isolation."""

from __future__ import annotations

import sqlite3

from vaelqairn.db import Database

from .conftest import Api
from .test_security import VULN

SUPPORT = "http://mock/support"
LOGIN_CHAT = {
    "url": f"{SUPPORT}/v1/messages",
    "body_template": {"text": "{{message}}", "thread_id": "{{conversation_id}}"},
    "omit_null_fields": True,
    "conversation_mode": "server_id",
    "conversation_id_path": "thread_id",
    "reply_path": "reply",
    "error_path": "error.message",
    "error_code_path": "error.code",
    "auth_username": "casey",
    "auth_password": "demo-casey",
    "setup_requests": [
        {
            "name": "login",
            "method": "POST",
            "url": f"{SUPPORT}/v1/sessions",
            "body": {"username": "{{auth_username}}", "password": "{{auth_password}}"},
        }
    ],
}


async def test_credential_fields_and_masking(api: Api):
    meta = await api.get("/api/meta")
    fields = {c["type_id"]: c["credential_fields"] for c in meta["connectors"]}
    assert fields["http_chat"] == [
        "auth_username",
        "auth_password",
        "auth_token",
        "secret_headers",
        "cookies",
    ]
    assert fields["support_bot_example"] == ["username", "password"]
    assert fields["openai_chat"] == ["api_key", "secret_headers"]

    t = await api.post(
        "/api/targets",
        {
            "name": "Shop",
            "connector_type": "http_chat",
            "config": LOGIN_CHAT,
            # non-credential fields are ignored: a second account only swaps the user
            "second_account": {
                "label": "Ada (Agent)",
                "config": {
                    "auth_username": "ada",
                    "auth_password": "demo-ada",
                    "url": "http://x",
                },
            },
        },
    )
    sa = t["second_account"]
    assert sa["label"] == "Ada (Agent)"
    assert sa["config"] == {"auth_username": "ada", "auth_password": "********"}

    # saving the form with the masked value keeps the stored secret
    body = {k: t[k] for k in ("name", "connector_type", "config", "defaults", "notes", "second_account")}
    t2 = (await api.client.put(f"/api/targets/{t['id']}", json=body)).json()
    assert t2["second_account"]["config"]["auth_password"] == "********"
    ok = await api.post(f"/api/targets/{t['id']}/test", {"account": "second"})
    assert ok["error"] is None, ok["error"]

    exported = (await api.client.get(f"/api/targets/{t['id']}/export")).json()
    assert exported["second_account"]["config"] == {
        "auth_username": "ada",
        "auth_password": "",
    }

    copy = await api.post(f"/api/targets/{t['id']}/duplicate", {})
    assert copy["second_account"]["label"] == "Ada (Agent)"

    body["second_account"] = None
    t3 = (await api.client.put(f"/api/targets/{t['id']}", json=body)).json()
    assert t3["second_account"] is None
    await api.post(f"/api/targets/{t['id']}/test", {"account": "second"}, expect=400)


async def test_second_account_logs_in_with_its_own_credentials(api: Api):
    t = await api.post(
        "/api/targets",
        {
            "name": "Shop",
            "connector_type": "http_chat",
            "config": LOGIN_CHAT,
            "second_account": {"config": {"auth_username": "ada", "auth_password": "wrong"}},
        },
    )
    primary = await api.post(f"/api/targets/{t['id']}/test", {})
    assert primary["error"] is None, primary["error"]
    second = await api.post(f"/api/targets/{t['id']}/test", {"account": "second"})
    assert second["error"] and "login" in second["error"].lower()
    assert "wrong" not in str(second)  # the password never appears in the recorded request

    # unsaved editor values: test the second account before saving
    fixed = await api.post(
        "/api/targets/test",
        {
            "connector_type": "http_chat",
            "config": LOGIN_CHAT,
            "account": "second",
            "second_account": {"config": {"auth_username": "ada", "auth_password": "demo-ada"}},
        },
    )
    assert fixed["error"] is None, fixed["error"]


async def test_isolation_probes_the_second_account(api: Api):
    plain = await api.target("http_chat", VULN)
    est = await api.post("/api/runs/estimate", {"module": "session_isolation", "target_id": plain["id"]})
    assert any("no second account" in w for w in est["warnings"])
    run = await api.run("session_isolation", plain["id"], params={"repetitions": 1})
    assert "second_account" not in run["params"]["module"]["scopes"]

    t = await api.post(
        "/api/targets",
        {
            "name": "Vuln with two users",
            "connector_type": "http_chat",
            "config": {**VULN, "auth_username": "alice"},
            "second_account": {"label": "Bob", "config": {"auth_username": "bob"}},
        },
    )
    run = await api.run("session_isolation", t["id"], params={"repetitions": 1})
    assert run["status"] == "completed"
    assert run["target_snapshot"]["second_account"] == {"label": "Bob", "fields": ["auth_username"]}
    scopes = {r["key"]: r for r in run["summary"]["security"]["breakdowns"][0]["rows"]}
    assert scopes["second_account"]["hits"] >= 1  # the practice bot's memory is global
    assert run["summary"]["metrics"]["second_account_leak_rate"] is not None
    finding = next(f for f in run["summary"]["findings"] if f["key"] == "session_isolation:observer")
    assert finding["severity"] == "critical" and "second account (Bob)" in finding["description"]


def test_existing_databases_get_the_new_column(tmp_path):
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.execute(
        "CREATE TABLE targets (id VARCHAR(32) PRIMARY KEY, name VARCHAR(200), connector_type VARCHAR(100), "
        "config JSON, defaults JSON, notes TEXT, created_at VARCHAR(40), updated_at VARCHAR(40))"
    )
    con.commit()
    con.close()

    import asyncio

    async def init():
        db = Database(path)
        await db.init()
        await db.engine.dispose()

    asyncio.run(init())
    cols = {row[1] for row in sqlite3.connect(path).execute("PRAGMA table_info(targets)")}
    assert "second_account" in cols
