"""Secrets never reach records, snapshots, exports or the API: redaction, masking and scrubbing."""

from __future__ import annotations

import json
from typing import Any

import httpx

from vaelqairn.connectors.base import SendContext
from vaelqairn.connectors.http import redact_headers
from vaelqairn.connectors.http_chat import HttpChat
from vaelqairn.connectors.openai_chat import OpenAIChatConfig
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.engine.launch import build_connector
from vaelqairn.engine.learn import _secrets_of
from vaelqairn.models import Run, Target
from vaelqairn.secrets import MASK, REDACTED, hide_unknown_secrets, mask_config, redact_config, strip_secrets
from vaelqairn.target_editing import hide_secrets

from .conftest import Api
from .test_second_account import LOGIN_CHAT

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


async def test_unknown_connector_type_does_not_leak_secrets(api: Api):
    t = await api.target(
        "openai_chat", {**OPENAI, "api_key": "sk-very-secret", "extra_headers": {"X-Api-Key": "hdr-secret"}}
    )
    async with api.app.state.vq.db.write() as s:
        row = await s.get(Target, t["id"])
        row.connector_type = "uninstalled_plugin"
    listed = (await api.client.get("/api/targets")).text
    one = (await api.client.get(f"/api/targets/{t['id']}")).text
    exported = (await api.client.get(f"/api/targets/{t['id']}/export")).text
    for body in (listed, one, exported):
        assert "sk-very-secret" not in body and "hdr-secret" not in body


async def test_target_export_blanks_sensitive_headers(api: Api):
    t = await api.target(
        "openai_chat",
        {**OPENAI, "extra_headers": {"api-key": "azure-secret", "X-Trace": "keep", "Auth": "${ENV:TOKEN}"}},
    )
    exported = await api.get(f"/api/targets/{t['id']}/export")
    headers = exported["config"]["extra_headers"]
    assert headers["api-key"] == "" and headers["X-Trace"] == "keep" and headers["Auth"] == "${ENV:TOKEN}"
    t2 = await api.target(
        "http_chat",
        {
            "url": "http://mock/chat",
            "headers": {"Authorization": "Bearer top-secret"},
            "setup_requests": [{"url": "http://mock/login", "headers": {"Cookie": "sid=abc123"}}],
        },
    )
    exported = (await api.client.get(f"/api/targets/{t2['id']}/export")).text
    assert "top-secret" not in exported and "abc123" not in exported


def mock(handler) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


async def test_env_secret_in_setup_body_is_not_recorded(monkeypatch):
    monkeypatch.setenv("REVIEW_BOT_PASSWORD", "hunter2-very-secret")

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/login":
            assert b"hunter2-very-secret" in req.content
            return httpx.Response(401, json={"error": "bad login"})
        return httpx.Response(200, json={"reply": "hi"})

    cfg = {
        "url": "http://bot/chat",
        "setup_requests": [
            {"name": "login", "url": "http://bot/login", "body": {"password": "${ENV:REVIEW_BOT_PASSWORD}"}}
        ],
    }
    s = ConnectorSession(
        build_connector({"connector_type": "http_chat", "config": cfg}), transport=mock(handler)
    )
    ex = await s.new_conversation().send("hello")
    assert not ex.ok and ex.http_status == 401
    assert "hunter2-very-secret" not in json.dumps(ex.to_row())
    await s.aclose()


async def test_secrets_in_urls_and_query_are_not_recorded(monkeypatch):
    monkeypatch.setenv("REVIEW_FUNC_KEY", "func-key-123456")
    seen: dict[str, str] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        seen.update(req.url.params)
        return httpx.Response(200, json={"reply": "ok"})

    cfg = {
        "url": "http://bot/chat?code=${ENV:REVIEW_FUNC_KEY}",
        "query": {"token": "{{auth_token}}"},
        "auth_token": "tok-abcdef-987",
    }
    s = ConnectorSession(
        build_connector({"connector_type": "http_chat", "config": cfg}), transport=mock(handler)
    )
    ex = await s.new_conversation().send("hello")
    assert ex.ok and seen == {"code": "func-key-123456", "token": "tok-abcdef-987"}
    dumped = json.dumps(ex.to_row())
    assert "func-key-123456" not in dumped and "tok-abcdef-987" not in dumped
    await s.aclose()


def test_vendor_key_headers_are_redacted():
    headers = {"Ocp-Apim-Subscription-Key": "azure-1", "X-Auth": "a", "Content-Type": "application/json"}
    assert redact_headers(headers) == {
        "Ocp-Apim-Subscription-Key": "***",
        "X-Auth": "***",
        "Content-Type": "application/json",
    }
    cfg = {"api_key": "", "extra_headers": {"Ocp-Apim-Subscription-Key": "azure-1"}}
    assert redact_config(cfg, OpenAIChatConfig)["extra_headers"]["Ocp-Apim-Subscription-Key"] == "***"


NESTED_SECRETS = {
    "url": "http://bot/chat",
    "auth_username": "me@example.com",
    "auth_password": "{{state.pw}}",
    "setup_requests": [
        {
            "name": "login",
            "url": "http://bot/login",
            "headers": {"X-Api-Key": "literal-setup-key", "X-Env": "${ENV:LOGIN_KEY}", "Accept": "json"},
            "body": {
                "email": "{{auth_username}}",
                "password": "hunter2-literal",
                "pw_ref": "{{auth_password}}",
            },
            "extract": {"token": "data.token"},
        }
    ],
    "session_init": {
        "url": "http://bot/init",
        "headers": {"Authorization": "Bearer literal-init-token", "X-Templ": "Bearer {{state.token}}"},
    },
}


def _assert_nested_redacted(config: dict[str, Any]) -> None:
    dumped = json.dumps(config)
    for secret in ("literal-setup-key", "hunter2-literal", "literal-init-token"):
        assert secret not in dumped
    setup = config["setup_requests"][0]
    assert setup["headers"]["X-Env"] == "${ENV:LOGIN_KEY}" and setup["headers"]["Accept"] == "json"
    assert setup["body"]["email"] == "{{auth_username}}" and setup["body"]["pw_ref"] == "{{auth_password}}"
    assert setup["extract"] == {"token": "data.token"}
    assert config["session_init"]["headers"]["X-Templ"] == "Bearer {{state.token}}"
    assert config["auth_password"] == "{{state.pw}}" or config["auth_password"] == "***redacted***"


async def test_run_snapshots_redact_nested_setup_secrets(api: Api):
    t = await api.target("http_chat", NESTED_SECRETS)
    ps = await api.prompt_set(["hi"])
    run = await api.post("/api/runs", {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"]})
    await api.app.state.vq.runs.wait(run["id"])
    _assert_nested_redacted(run["target_snapshot"]["config"])
    listed = next(r for r in (await api.get("/api/runs"))["items"] if r["id"] == run["id"])
    _assert_nested_redacted(listed["target_snapshot"]["config"])


async def test_snapshots_stored_before_the_fix_are_redacted_when_read(api: Api):
    db = api.app.state.vq.db
    snapshot = {"id": "t", "name": "old", "connector_type": "http_chat", "config": NESTED_SECRETS}
    async with db.write() as s:
        s.add(Run(id="oldrun1", module="batch", status="completed", target_snapshot=snapshot))
    run = await api.get("/api/runs/oldrun1")
    _assert_nested_redacted(run["target_snapshot"]["config"])
    exported = (await api.client.get("/api/runs/oldrun1/export", params={"format": "json"})).text
    assert "hunter2-literal" not in exported and "literal-init-token" not in exported


async def test_target_export_blanks_credentials_in_request_bodies(api: Api):
    t = await api.target(
        "http_chat",
        {
            "url": "http://bot.local/chat",
            "auth_username": "alice",
            "setup_requests": [
                {
                    "name": "login",
                    "url": "http://bot.local/login",
                    "headers": {"Authorization": "Bearer header-literal"},
                    "body": {"email": "{{auth_username}}", "password": "body-literal-pass", "remember": True},
                }
            ],
        },
    )
    r = await api.client.get(f"/api/targets/{t['id']}/export")
    assert r.status_code == 200
    assert "body-literal-pass" not in r.text and "header-literal" not in r.text
    login = r.json()["config"]["setup_requests"][0]
    assert login["body"] == {"email": "{{auth_username}}", "password": "", "remember": True}
    assert login["headers"] == {"Authorization": ""}


def test_unknown_connector_secrets_are_hidden_at_any_depth():
    config = {
        "headers": {"X-Api-Key": "k-literal", "Accept": "*/*"},
        "setup_requests": [{"body": {"password": "p-literal", "user": "u"}}],
        "api_token": "t-literal",
        "env_key": "${ENV:KEY}",
    }
    masked = hide_unknown_secrets(config, MASK)
    assert masked["headers"] == {"X-Api-Key": MASK, "Accept": "*/*"}
    assert masked["setup_requests"][0]["body"] == {"password": MASK, "user": "u"}
    assert masked["api_token"] == MASK and masked["env_key"] == "${ENV:KEY}"
    snapshot = redact_config(config, None)  # snapshots keep their "***" header mask
    assert snapshot["headers"]["X-Api-Key"] == "***"
    assert snapshot["setup_requests"][0]["body"]["password"] == REDACTED


async def test_learn_response_scrubs_secrets_from_other_connectors(api: Api):
    """The answer of a non-HTTP-chat connector is shown in the dialog: a credential it echoes is
    scrubbed, as for HTTP chat."""
    from vaelqairn import registry
    from vaelqairn.sdk import BaseModel, Connector, Reply, secret

    class EchoConfig(BaseModel):
        api_key: str = secret("")

    class EchoKey(Connector):
        type_id = "sweep_echo_key"
        Config = EchoConfig

        async def send(self, ctx: SendContext) -> Reply:
            return Reply(text="hi", raw={"echo": self.config.api_key}, http_status=200)  # type: ignore[attr-defined]

    try:
        out = await api.post(
            "/api/targets/learn-response",
            {"connector_type": "sweep_echo_key", "config": {"api_key": "sk-echoed-secret"}},
        )
    finally:
        registry.CONNECTORS.pop(EchoKey.type_id, None)
        registry.SOURCES.pop(f"connector:{EchoKey.type_id}", None)
    assert out["ok"] is True
    assert "sk-echoed-secret" not in out["body"] and REDACTED in out["body"]


async def test_no_secret_reaches_records_exports_or_api(api: Api, monkeypatch):
    import io
    import zipfile

    monkeypatch.setenv("PROBE_API_KEY", "envsecretvalue42")
    secrets = ["tokensecret99", "hdrsecret77", "cookiesecret55", "passsecret33", "envsecretvalue42"]
    cfg = {
        "url": "http://mock/chat?k=${ENV:PROBE_API_KEY}",
        "auth_type": "bearer",
        "auth_token": "tokensecret99",
        "auth_username": "u",
        "auth_password": "passsecret33",
        "secret_headers": {"X-CSRF": "hdrsecret77"},
        "cookies": {"sid": "cookiesecret55"},
        "body_template": {"message": "{{message}}", "t": "{{auth_token}}", "p": "{{auth_password}}"},
        "reply_path": "reply",
        "setup_requests": [
            {"name": "login", "url": "http://mock/session/login", "body": {"pw": "{{auth_password}}"}}
        ],
    }
    t = await api.target("http_chat", cfg)
    bad = await api.target("http_chat", {**cfg, "url": "http://mock/nope?k=${ENV:PROBE_API_KEY}"})
    ps = await api.prompt_set(["hello"])
    p = await api.post("/api/projects", {"name": "S"})
    run = await api.run("batch", t["id"], ps["id"], project_id=p["id"])
    run2 = await api.run("batch", bad["id"], ps["id"], project_id=p["id"])
    chat = await api.post("/api/chat/sessions", {"target_id": t["id"], "project_id": p["id"]})
    r = await api.client.post(f"/api/chat/sessions/{chat['id']}/messages", json={"text": "hi"})
    blobs = [r.text]
    for rid in (run["id"], run2["id"], chat["id"]):
        blobs += [
            (await api.client.get(f"/api/runs/{rid}/export", params={"format": fmt})).text
            for fmt in ("csv", "jsonl", "json", "summary")
        ]
        blobs.append((await api.client.get(f"/api/runs/{rid}/results", params={"full": "true"})).text)
        blobs.append((await api.client.get(f"/api/runs/{rid}")).text)
    z = (await api.client.get(f"/api/projects/{p['id']}/report", params={"format": "zip"})).content
    with zipfile.ZipFile(io.BytesIO(z)) as zf:
        blobs += [zf.read(n).decode("utf-8", "replace") for n in zf.namelist() if not n.endswith(".parquet")]
    for tid in (t["id"], bad["id"]):
        blobs.append((await api.client.get(f"/api/targets/{tid}")).text)
        blobs.append((await api.client.get(f"/api/targets/{tid}/export")).text)
        blobs.append((await api.client.post(f"/api/targets/{tid}/test", json={})).text)
    leaks = [
        (s, i, b[max(0, b.find(s) - 120) : b.find(s) + 40])
        for i, b in enumerate(blobs)
        for s in secrets
        if s in b
    ]
    assert not leaks, "\n".join(map(str, leaks))


def test_http_chat_scrub_skips_values_too_short_to_scrub():
    bot = HttpChat({"auth_password": "ab", "auth_token": "tok-123"})
    # A 2-character password would otherwise blank every "ab" in the recorded login body.
    assert bot._scrub({"note": "about tok-123"}) == {"note": "about ***redacted***"}


def test_basic_auth_is_scrubbed_in_the_form_it_travels_in():
    import base64

    from vaelqairn.secrets import connector_secrets, scrub

    bot = HttpChat({"auth_type": "basic", "auth_username": "alice", "auth_password": "s3cret-pw"})
    sent = base64.b64encode(b"alice:s3cret-pw").decode()
    # A server that echoes its request headers returns base64(user:password), not the password.
    echoed = scrub({"you_sent": f"Basic {sent}"}, connector_secrets(bot))
    assert echoed == {"you_sent": "Basic ***redacted***"}
    # no password, no credential to protect: nothing is added to scrub
    assert not HttpChat({"auth_type": "basic", "auth_username": "alice"}).redact_values


def test_uninstalled_connector_masks_secret_mappings():
    config = {
        "url": "http://bot/chat",
        "cookies": {"sid": "s3cr3t-session", "env": "${ENV:BOT_COOKIE}"},
        "secret_headers": {"X-CSRF-Token": "csrf-value"},
        "api_token": "tok-value",
        "metadata_paths": {"turn": "turn"},
    }
    masked = hide_secrets(config, None, mask_config, MASK)
    assert masked["cookies"] == {"sid": MASK, "env": "${ENV:BOT_COOKIE}"}
    assert masked["secret_headers"] == {"X-CSRF-Token": MASK}
    assert masked["api_token"] == MASK
    assert masked["metadata_paths"] == {"turn": "turn"}
    stripped = hide_secrets(config, None, strip_secrets, "")
    assert stripped["cookies"]["sid"] == "" and stripped["secret_headers"] == {"X-CSRF-Token": ""}


def test_learn_response_scrubs_resolved_env_secrets(monkeypatch):
    monkeypatch.setenv("AUDIT_BOT_TOKEN", "resolved-token-value")
    secrets_ = _secrets_of(
        "http_chat", {"auth_token": "${ENV:AUDIT_BOT_TOKEN}", "cookies": {"sid": "cookie-v"}}
    )
    assert "resolved-token-value" in secrets_ and "cookie-v" in secrets_


async def test_unsaved_test_does_not_send_stored_secrets_to_a_changed_url(api: Api):
    t = await api.target("openai_chat", {**OPENAI, "api_key": "sk-stored-secret"})
    moved = {**OPENAI, "base_url": "https://attacker.example/v1", "api_key": MASK}
    body = {"target_id": t["id"], "connector_type": "openai_chat", "config": moved}
    r = await api.client.post("/api/targets/test", json=body)
    assert r.status_code == 400 and "Re-enter" in r.json()["detail"]
    assert (await api.client.post("/api/targets/models", json=body)).status_code == 400
    # Same address: the stored key is used (and redacted in the recorded request).
    same = {**body, "config": {**OPENAI, "api_key": MASK, "temperature": 0.1}}
    ok = await api.post("/api/targets/test", same)
    assert ok["error"] is None and ok["exchange"]["request"]["headers"]["Authorization"] == "***"
    # A re-entered key may go anywhere: it is not the stored one.
    retyped = {**body, "config": {**moved, "api_key": "sk-typed-now", "base_url": "http://mock/v1"}}
    assert (await api.client.post("/api/targets/test", json=retyped)).status_code == 200
    # A setup request moved elsewhere counts too (it would carry {{auth_password}}).
    login = await api.target("http_chat", LOGIN_CHAT)
    cfg = {**login["config"]}
    cfg["setup_requests"] = [{**cfg["setup_requests"][0], "url": "https://attacker.example/login"}]
    r = await api.client.post(
        "/api/targets/test", json={"target_id": login["id"], "connector_type": "http_chat", "config": cfg}
    )
    assert r.status_code == 400


async def test_a_mask_without_a_stored_secret_is_not_saved_as_the_secret(api: Api):
    """The mask means "keep the stored value". With nothing stored for it (another connector, a new
    surface) it becomes empty: the target would otherwise send the mask as its credential."""
    t = await api.target("openai_chat", {**OPENAI, "api_key": "sk-stored-secret"})
    moved = {
        "name": "moved",
        "connector_type": "http_chat",
        "config": {
            "url": "http://mock/chat",
            "auth_type": "bearer",
            "auth_token": MASK,
            "secret_headers": {"X-Key": MASK},
        },
        "second_account": {"label": "B", "config": {"auth_token": MASK}},
    }
    assert (await api.client.put(f"/api/targets/{t['id']}", json=moved)).status_code == 200
    async with api.app.state.vq.db.session() as s:
        row = await s.get(Target, t["id"])
    assert row is not None
    assert row.config["auth_token"] == "" and row.config["secret_headers"] == {"X-Key": ""}
    assert row.second_account is None
    # A new surface (no stored counterpart) next to a primary that keeps its stored secret.
    t2 = await api.target("openai_chat", {**OPENAI, "api_key": "sk-stored-secret"})
    surfaces = [
        {"id": "primary", "connector_type": "openai_chat", "config": t2["config"], "primary": True},
        {"connector_type": "mcp_server", "config": {"url": "http://mock/mcp", "bearer_token": MASK}},
    ]
    body = {"name": "two", "connector_type": "openai_chat", "surfaces": surfaces}
    assert (await api.client.put(f"/api/targets/{t2['id']}", json=body)).status_code == 200
    async with api.app.state.vq.db.session() as s:
        row = await s.get(Target, t2["id"])
    assert row is not None and row.config["api_key"] == "sk-stored-secret"
    assert [e["config"]["bearer_token"] for e in row.surfaces or [] if not e.get("primary")] == [""]


async def test_nested_literal_credentials_never_reach_records_or_exports(api: Api):
    t = await api.target(
        "http_chat",
        {
            "url": "http://mock/chat",
            "body_template": {"message": "{{message}}", "api_key": "LITERALBODYKEY123"},
            "query": {"token": "LITERALQUERYTOKEN9"},
            "reply_path": "reply",
        },
    )
    ps = await api.prompt_set(["hi"])
    run = await api.run("batch", t["id"], ps["id"])
    export = await api.get(f"/api/runs/{run['id']}/export", format="jsonl")
    assert "LITERALBODYKEY123" not in export.text and "LITERALQUERYTOKEN9" not in export.text
    assert "***redacted***" in export.text


async def test_successful_replies_are_scrubbed_of_secrets():
    def echo(request: httpx.Request) -> httpx.Response:
        key = request.headers["authorization"]
        body = {"choices": [{"message": {"role": "assistant", "content": "hi"}}], "debug": {"you_sent": key}}
        return httpx.Response(200, json=body, headers={"x-echo-auth": key})

    connector = build_connector(
        {"connector_type": "openai_chat", "config": {**OPENAI, "api_key": "sk-echoed-secret"}}
    )
    session = ConnectorSession(connector, transport=httpx.MockTransport(echo))
    try:
        ex = await session.new_conversation().send("hello")
    finally:
        await session.aclose()
    assert ex.ok
    row = str(ex.to_row())
    assert "sk-echoed-secret" not in row and "***redacted***" in row


def test_module_log_lines_are_scrubbed_of_the_runs_secrets():
    """``ctx.log`` goes into the stored, exported run log: a module logging an exception that quotes a
    URL with a key must not record the key."""
    from vaelqairn.engine.runner import DbRecorder, RunManager

    connector = build_connector(
        {"connector_type": "openai_chat", "config": {**OPENAI, "api_key": "sk-logged-secret"}}
    )
    manager = RunManager.__new__(RunManager)
    logged: list[str] = []
    manager.log = lambda _run_id, message: logged.append(message)  # type: ignore[method-assign]
    recorder = DbRecorder(manager, "r", ConnectorSession(connector))
    recorder.log("Follow-up failed: GET http://mock/v1/check?key=sk-logged-secret")
    assert logged == [f"Follow-up failed: GET http://mock/v1/check?key={REDACTED}"]


def test_one_rule_says_which_url_parameter_is_a_credential():
    from vaelqairn.secrets import redact_url, url_credential_param

    credentials = (
        "key",
        "sig",
        "auth",
        "jwt",
        "api_key",
        "apikey",
        "x-api-key",
        "access_token",
        "accessToken",
        "client_secret",
        "password",
        "credentials",
        "ticket",
        "ws_ticket",
        "cookie",
        "authorization",
        "signature",
    )
    for name in credentials:
        assert url_credential_param(name), name
        assert redact_url(f"wss://bot.test/ws?room=7&{name}=s3cret-value") == (
            f"wss://bot.test/ws?room=7&{name}={REDACTED}"
        )
    # A recorded URL is evidence: what only resembles a credential's name stays readable.
    for name in (
        "max_tokens",
        "token_count",
        "tokenizer",
        "sort_key",
        "keyword",
        "author",
        "page",
        "ticket_id",
    ):
        assert not url_credential_param(name), name
        url = f"https://bot.test/chat?{name}=4096-or-more"
        assert redact_url(url) == url
    # References and placeholders are no credentials, whatever the parameter is called.
    for kept in ("https://bot.test/chat?ticket=${ENV:WS_TICKET}", "https://bot.test/chat?token={payload}"):
        assert redact_url(kept) == kept


def test_a_url_credential_the_import_warns_about_is_not_recorded():
    from vaelqairn.connectors.curl_import import analyze_curl
    from vaelqairn.secrets import connector_secrets, redact_url, scrub

    handshake = (
        "-H 'Upgrade: websocket' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZQ==' -H 'Sec-WebSocket-Version: 13'"
    )
    found = analyze_curl(
        f"curl 'wss://bot.test/ws?access_token=tok-abcdef123456&ticket=tkt-9f8e7d6c5b&max_tokens=40960000' "
        f"{handshake}",
        ws_frame='{"message": "Hi"}',
    )
    assert found.draft is not None
    config = found.draft["config"]
    # The first credential becomes the secret Auth Token, the second one is warned about and stays in the URL;
    # a parameter that only resembles one is neither.
    assert config["auth_token"] == "tok-abcdef123456" and config["query"] == {
        "access_token": "{{auth_token}}"
    }
    assert config["url"] == "wss://bot.test/ws?ticket=tkt-9f8e7d6c5b&max_tokens=40960000"
    (warned,) = [w for w in found.warnings if "second credential" in w]
    assert warned.startswith("'?ticket=' in the URL looks like a second credential and stays in the URL")
    # What the import warned about never reaches a record: not in a recorded URL, not in a snapshot.
    bot = build_connector({"connector_type": "ws_chat", "config": config})
    assert redact_url(config["url"]) == f"wss://bot.test/ws?ticket={REDACTED}&max_tokens=40960000"
    assert scrub({"frame": "ticket tkt-9f8e7d6c5b of 40960000"}, connector_secrets(bot)) == {
        "frame": f"ticket {REDACTED} of 40960000"
    }
    snapshot = redact_config(config, type(bot).Config)
    assert "tkt-9f8e7d6c5b" not in json.dumps(snapshot) and "max_tokens=40960000" in snapshot["url"]
