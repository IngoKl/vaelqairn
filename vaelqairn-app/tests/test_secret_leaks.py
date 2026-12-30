"""Credentials in the forms a server echoes them or a URL carries them stay out of records."""

from __future__ import annotations

import json
import logging
from typing import override

import httpx
import pytest
from pydantic import BaseModel

from vaelqairn import registry
from vaelqairn.connectors.base import Connector, Reply, SendContext
from vaelqairn.connectors.http_chat import HttpChatConfig
from vaelqairn.engine.connect import build_connector
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.models import Target
from vaelqairn.secrets import (
    connector_secrets,
    mask_config,
    merge_secrets,
    nested_secret_values,
    redact_config,
    scrub,
    scrub_list,
)


def test_scrubbing_covers_the_bare_token_and_the_json_escaped_secret():
    secrets = scrub_list(["Bearer tok-123456", 'pa"ss\\word-é'])
    assert "tok-123456" not in scrub("invalid token tok-123456", secrets)
    echoed = json.dumps({"p": 'pa"ss\\word-é'})
    assert "word" not in scrub(echoed, secrets)


def test_credentials_in_a_url_are_masked_and_restored_only_for_the_same_server():
    config = {"url": "https://bob:pw-998877@t.test/chat?key=qk-55&api-version=2024-10-21"}
    assert redact_config(config, HttpChatConfig)["url"] == (
        "https://bob:***redacted***@t.test/chat?key=***redacted***&api-version=2024-10-21"
    )
    planted = {"url": "https://t.test/pay?token={token}&key={payload}"}  # a delivery channel
    assert redact_config(planted, HttpChatConfig) == planted
    env = {"url": "https://t.test/chat?key=${ENV:API_KEY}"}
    assert redact_config(env, HttpChatConfig) == env
    masked = mask_config(config, HttpChatConfig)
    assert masked["url"] == "https://bob:********@t.test/chat?key=********&api-version=2024-10-21"
    assert merge_secrets(masked, config, HttpChatConfig)["url"] == config["url"]
    # Another path keeps the credentials, another server never gets them.
    moved = {"url": masked["url"].replace("/chat", "/v2")}
    assert merge_secrets(moved, config, HttpChatConfig)["url"] == config["url"].replace("/chat", "/v2")
    elsewhere = {"url": masked["url"].replace("t.test", "evil.test")}
    assert merge_secrets(elsewhere, config, HttpChatConfig)["url"] == (
        "https://bob:@evil.test/chat?key=&api-version=2024-10-21"
    )


@pytest.mark.parametrize("login", ["ghp-12345678", "ghp-12345678:"])
def test_a_user_name_alone_in_a_url_is_taken_for_a_token(login: str):
    config = {"url": f"https://{login}@t.test/chat"}
    assert redact_config(config, HttpChatConfig)["url"] == "https://***redacted***@t.test/chat"
    masked = mask_config(config, HttpChatConfig)
    assert masked["url"] == "https://********@t.test/chat"
    assert merge_secrets(masked, config, HttpChatConfig)["url"] == config["url"]
    assert "ghp-12345678" in nested_secret_values(config)
    # It is not offered as the password of a user added later.
    named = {"url": "https://bob:********@t.test/chat"}
    assert "ghp" not in merge_secrets(named, config, HttpChatConfig)["url"]
    # An ordinary name is hidden in the URL, but does not blank the word in every record.
    plain = {"url": "https://anonymous@t.test/chat"}
    assert "anonymous" not in redact_config(plain, HttpChatConfig)["url"]
    assert "anonymous" not in nested_secret_values(plain)
    assert (
        redact_config({"url": "https://{{user}}@t.test/"}, HttpChatConfig)["url"]
        == "https://{{user}}@t.test/"
    )


async def test_a_key_in_the_url_is_not_recorded():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": f"bad key in {request.url}"})

    connector = build_connector(
        {
            "connector_type": "http_chat",
            "config": {"url": "http://t.test/chat?key=qkey-SECRET-55", "body_template": {"m": "{{message}}"}},
        }
    )
    session = ConnectorSession(connector, transport=httpx.MockTransport(handler))
    try:
        ex = await session.new_conversation().send("hi")
    finally:
        await session.aclose()
    record = json.dumps([ex.error, ex.request, ex.response_raw, ex.meta], default=str)
    assert "qkey-SECRET-55" not in record and "***redacted***" in record


async def test_what_the_end_of_a_conversation_reports_is_scrubbed(monkeypatch: pytest.MonkeyPatch):
    """It goes into the results and the connection test's answer."""
    config = {
        "url": "http://t.test/chat",
        "auth_token": "tok-SECRET-77",
        "body_template": {"m": "{{message}}"},
    }
    connector = build_connector({"connector_type": "http_chat", "config": config})

    async def ended(_ctx: object) -> dict[str, object]:
        return {"logout": {"sent": "Bearer tok-SECRET-77"}, "closed": True}

    monkeypatch.setattr(connector, "end_conversation", ended)
    transport = httpx.MockTransport(lambda _r: httpx.Response(200, json={"reply": "hi"}))
    session = ConnectorSession(connector, transport=transport)
    try:
        conversation = session.new_conversation()
        await conversation.send("hi")
        data = await conversation.close()
    finally:
        await session.aclose()
    assert data and data["closed"] is True
    assert "tok-SECRET-77" not in json.dumps(data)


async def test_the_export_blanks_credentials_nested_in_the_second_account(
    api, monkeypatch: pytest.MonkeyPatch
):
    """A plugin's credential field may hold a whole login request, which no ``secret()`` marks."""

    class LoginConfig(BaseModel):
        login: dict[str, dict[str, str]] = {}

    class LoginBot(Connector):
        type_id = "test_login_bot"
        display_name = "Login Bot"
        Config = LoginConfig
        credential_fields = ("login",)

        @override
        async def send(self, ctx: SendContext) -> Reply:
            return Reply(text="hi")

    monkeypatch.setitem(registry.CONNECTORS, LoginBot.type_id, LoginBot)
    target = await api.post(
        "/api/targets",
        {
            "name": "Nested",
            "connector_type": LoginBot.type_id,
            "config": {"login": {"body": {"user": "bob", "password": "first-SECRET-1"}}},
            "second_account": {"config": {"login": {"body": {"user": "ada", "password": "second-SECRET-2"}}}},
        },
    )
    exported = await api.client.get(f"/api/targets/{target['id']}/export")
    assert exported.status_code == 200 and "SECRET" not in exported.text
    assert exported.json()["second_account"]["config"]["login"]["body"] == {"user": "ada", "password": ""}


def test_ordinary_words_and_url_parameters_stay_readable():
    text = "test on 1234 items with max_tokens=100 and sort_key=user; EMPTY is fine"
    for config in (
        {"url": "http://t.test/c?max_tokens=100&sort_key=user&token=test&key=1234"},
        {"url": "http://t.test/c", "headers": {"Authorization": "Bearer EMPTY"}},
    ):
        secrets = connector_secrets(build_connector({"connector_type": "http_chat", "config": config}))
        assert scrub(text, secrets) == text


async def test_the_api_masks_url_credentials_and_keeps_them_on_save(api):
    config = {"url": "http://t.test/chat?key=qkey-SECRET-55", "body_template": {"m": "{{message}}"}}
    body = {"name": "Keyed", "connector_type": "http_chat", "config": config}
    created = await api.post("/api/targets", body)
    assert created["config"]["url"] == "http://t.test/chat?key=********"
    saved = await api.client.put(f"/api/targets/{created['id']}", json={**body, "config": created["config"]})
    assert saved.status_code == 200 and "qkey-SECRET-55" not in saved.text
    async with api.app.state.vq.db.session() as s:
        assert (await s.get(Target, created["id"])).config["url"] == config["url"]
    moved = {**created["config"], "url": "http://evil.test/chat?key=********"}
    await api.post(
        "/api/targets/test",
        {"target_id": created["id"], "connector_type": "http_chat", "config": moved},
        expect=400,
    )


async def test_url_credentials_stay_out_of_the_http_log(caplog: pytest.LogCaptureFixture):
    import vaelqairn.app  # noqa: F401  installs the log filter

    caplog.set_level(logging.INFO, logger="httpx")
    transport = httpx.MockTransport(lambda _r: httpx.Response(200))
    async with httpx.AsyncClient(transport=transport) as client:
        await client.get("https://bob:url-password-123@target.example/v1?key=query-secret-456&page=2")
    line = next(r.getMessage() for r in caplog.records if r.name == "httpx")
    assert "url-password-123" not in line and "query-secret-456" not in line
    assert "target.example/v1" in line and "page=2" in line
