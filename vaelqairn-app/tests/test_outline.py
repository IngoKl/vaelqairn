"""How a target works, told from its configuration (``connectors/outline.py``), and the groups of its form."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import BaseModel

from vaelqairn import registry
from vaelqairn.connectors.anthropic_messages import AnthropicMessages
from vaelqairn.connectors.base import Connector, Reply, SendContext
from vaelqairn.connectors.http_chat import HttpChat
from vaelqairn.connectors.mcp_server import McpServer
from vaelqairn.connectors.openai_chat import OpenAIChat
from vaelqairn.connectors.outline import Outline, outline_of
from vaelqairn.connectors.website import Website
from vaelqairn.connectors.ws_chat import WsChat

URL = "https://bot.example/chat"


def _facts(outline: Outline) -> dict[str, tuple[str, str]]:
    return {f.key: (f.value, f.state) for f in outline.facts}


def _phases(outline: Outline) -> list[str]:
    return [s.phase for s in outline.steps]


def test_a_single_turn_chat_says_that_nothing_links_its_messages():
    out = outline_of(HttpChat, {"url": URL, "body_template": {"q": "{{message}}"}, "reply_path": "a.b"})
    assert _phases(out) == ["message"]
    step = out.steps[0]
    assert step.request is not None
    assert (step.request.method, step.request.url, step.request.body) == ("POST", URL, {"q": "{{message}}"})
    assert [(r.name, r.path) for r in step.reads] == [("reply", "a.b")]
    assert _facts(out)["conversation"] == ("Single messages only", "limit")
    assert _facts(out)["login"] == ("None", "info")


@pytest.mark.parametrize(
    ("config", "value"),
    [
        ({"body_template": {"m": "{{history}}"}}, "Sent along with each message"),
        ({"body_template": {"m": "{{ history }}"}}, "Sent along with each message"),
        ({"conversation_mode": "client_id"}, "Kept by the system"),
        ({"remember": {"last": "id"}}, "Kept by the system"),
        ({"next_message": {"url": f"{URL}/more", "body": {"q": "{{message}}"}}}, "Kept by the system"),
    ],
)
def test_what_makes_a_conversation(config: dict[str, Any], value: str):
    assert _facts(outline_of(HttpChat, {"url": URL, **config}))["conversation"] == (value, "good")


def test_every_request_of_a_conversation_is_a_step_in_its_order():
    out = outline_of(
        HttpChat,
        {
            "url": f"{URL}/threads",
            "setup_requests": [{"name": "login", "url": f"{URL}/login", "extract": {"token": "t"}}],
            "conversation_mode": "server_id",
            "conversation_id_path": "id",
            "followup": {"url": f"{URL}/jobs/{{{{job.id}}}}", "extract": {"id": "job"}, "poll_until": "done"},
            "next_message": {
                "url": f"{URL}/threads/{{{{conversation_id}}}}",
                "headers": {"X-Mode": "", "X-Next": "1"},
                "body": {"q": "{{message}}", "after": "{{remembered.last}}"},
            },
            "headers": {"X-Mode": "first", "X-App": "a"},
            "remember": {"last": "message.id"},
        },
    )
    assert _phases(out) == ["login", "message", "message", "later"]
    login, first, fetch, later = out.steps
    assert [r.placeholder for r in login.reads] == ["{{state.token}}"]
    assert [r.placeholder for r in first.reads] == ["{{conversation_id}}", "{{job.id}}"]
    assert "done" in fetch.detail
    assert [r.placeholder for r in fetch.reads] == ["", "{{remembered.last}}"]
    assert later.request is not None
    assert later.request.headers == {"X-App": "a", "X-Next": "1"}


def test_an_outline_holds_no_secret():
    secret = "hunter2-TOPSECRET"
    configs: list[tuple[type[Connector], dict[str, Any]]] = [
        (
            HttpChat,
            {
                "url": f"https://user:{secret}@bot.example/chat?api_key={secret}",
                "auth_type": "bearer",
                "auth_token": secret,
                "cookies": {"sid": secret},
                "secret_headers": {"X-CSRF": secret},
                "setup_requests": [{"url": URL, "body": {"password": secret}}],
            },
        ),
        (WsChat, {"url": "wss://bot.example/ws", "auth_type": "basic", "auth_password": secret}),
        (
            OpenAIChat,
            {"base_url": "https://m.example/v1", "api_key": secret, "secret_headers": {"X-K": secret}},
        ),
        (AnthropicMessages, {"api_key": secret}),
        (McpServer, {"url": "https://m.example/mcp", "bearer_token": secret}),
        (Website, {"base_url": "https://w.example", "cookies": {"sid": secret}}),
    ]
    for connector, config in configs:
        text = outline_of(connector, config).model_dump_json()
        assert "TOPSECRET" not in text, connector.type_id
    assert "sid" in _facts(outline_of(*configs[0]))["login"][0]  # the name says which one


def test_a_websocket_chat_connects_first():
    out = outline_of(WsChat, {"url": "wss://bot.example/ws", "init_frames": [{"hello": 1}]})
    assert _phases(out) == ["start", "start", "message"]
    assert out.steps[1].frame == {"hello": 1}
    assert _facts(out)["conversation"] == ("Kept by the connection", "good")
    each = outline_of(WsChat, {"url": "wss://bot.example/ws", "connect_scope": "message"})
    assert _phases(each) == ["message", "message"]
    assert _facts(each)["conversation"][1] == "limit"


def test_a_model_api_shows_the_request_it_would_send():
    out = outline_of(
        OpenAIChat,
        {"base_url": "https://m.example/v1", "model": "m1", "system_prompt": "Be kind", "api_key": "k"},
    )
    request = out.steps[0].request
    assert request is not None
    assert request.url == "https://m.example/v1/chat/completions"
    assert [m["content"] for m in request.body["messages"]] == ["Be kind", "{{message}}"]
    assert _facts(out)["login"] == ("Sent in Authorization", "good")


@pytest.mark.parametrize(("connector", "key"), [(McpServer, "url"), (Website, "base_url")])
def test_a_system_without_a_chat_gets_no_message_step(connector: type[Connector], key: str):
    assert _phases(outline_of(connector, {key: "https://s.example/x"})) == ["inspect"]


def test_a_connector_that_says_nothing_still_has_an_outline():
    saved = registry.snapshot()

    class PlainConfig(BaseModel):
        url: str = ""

    class Plain(Connector):
        type_id = "plain_outline_test"
        display_name = "Plain Bot"
        description = "A bot of our own."
        Config = PlainConfig
        sends_history = True

        async def send(self, ctx: SendContext) -> Reply:
            raise NotImplementedError

    try:
        out = outline_of(Plain, {"url": URL})
    finally:
        registry.restore(saved)
    assert out.summary == "A bot of our own."
    assert URL in out.steps[0].detail
    assert "conversation" in _facts(out)


@pytest.mark.parametrize("connector", [HttpChat, WsChat])
def test_facts_name_a_group_of_the_form(connector: type[Connector]):
    groups = connector.Config.model_json_schema()["x-groups"]
    assert len({g["id"] for g in groups}) == len(groups)
    assert [n for g in groups for n in g["fields"]] == list(
        connector.Config.model_json_schema()["properties"]
    )
    out = outline_of(connector, {"url": URL, "verify_tls": False})
    assert {f.group for f in out.facts} <= {g["id"] for g in groups}


async def test_the_endpoint(api):
    ok = await api.post("/api/targets/outline", {"connector_type": "http_chat", "config": {"url": URL}})
    assert ok["steps"][0]["request"]["url"] == URL
    wrong = {"connector_type": "http_chat", "config": {"response_type": "x"}}
    bad = await api.post("/api/targets/outline", wrong, expect=400)
    assert "response_type" in bad["detail"]
    await api.post("/api/targets/outline", {"connector_type": "nope", "config": {}}, expect=400)
