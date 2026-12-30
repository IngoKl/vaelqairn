"""Connector features for pointing Vaelqairn at arbitrary applications: empty replies, proxies, form
and multipart setup requests, extraction from headers / cookies / HTML, re-login, history shapes,
follow-up (job) requests, text streams, Azure-style URLs and the matching cURL import fixes.
Everything runs against in-process apps (httpx.MockTransport / ASGI); nothing touches the network."""

from __future__ import annotations

import json
import re
import ssl
from collections.abc import AsyncIterator, Callable
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi import FastAPI, WebSocket
from httpx_ws.transport import ASGIWebSocketTransport
from pydantic import ValidationError

from tests.conftest import ROOT, Api
from vaelqairn.connectors.base import Message, SendContext
from vaelqairn.connectors.declarative import html_to_text
from vaelqairn.connectors.http import (
    DIRECT,
    HttpFactory,
    _ProxyRouter,
    check_proxy_url,
    redact_headers,
    tls_context,
)
from vaelqairn.connectors.http_chat import HttpChat, HttpChatConfig
from vaelqairn.connectors.mcp_server import McpServer
from vaelqairn.connectors.openai_chat import OpenAIChat
from vaelqairn.connectors.tool_calls import anthropic_stream_calls
from vaelqairn.connectors.website import Website
from vaelqairn.connectors.ws_chat import WsChat
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.importers.formats.curl.options import parse_curl
from vaelqairn.secrets import connector_secrets, mask_config, missing_env, secret_fields

from .curl import analyze_curl

Handler = Callable[[httpx.Request], Any]


def chat(cfg: dict[str, Any], handler: Handler, cls: type = HttpChat) -> ConnectorSession:
    return ConnectorSession(cls(cfg), transport=httpx.MockTransport(handler))


def sse(*events: Any, event: str | None = None) -> bytes:
    lines = []
    for e in events:
        if event:
            lines.append(f"event: {event}")
        lines.append(f"data: {e if isinstance(e, str) else json.dumps(e)}\n")
    return "\n".join(lines).encode() + b"\n"


async def until_closed(ws: WebSocket) -> None:
    """Stay silent until the client hangs up (the test transport waits for the server task)."""
    while (await ws.receive())["type"] != "websocket.disconnect":
        pass


def body_of(request: httpx.Request) -> Any:
    return json.loads(request.content) if request.content else None


# --- empty replies --------------------------------------------------------------------------------
async def test_sse_with_a_wrong_chunk_path_is_an_empty_reply_not_ok():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, content=sse({"delta": "Hel"}, {"delta": "lo"}), headers={"content-type": "text/event-stream"}
        )

    cfg = {"url": "http://bot/chat", "response_type": "sse", "chunk_path": "text"}
    ex = await chat(cfg, handler).new_conversation().send("hi")
    assert ex.outcome == "app_error" and ex.error_code == "EMPTY_REPLY"
    assert "2 sse events" in ex.error and "'text'" in ex.error
    # The right path works, and Allow Empty Reply accepts the empty one.
    ok = await chat({**cfg, "chunk_path": "delta"}, handler).new_conversation().send("hi")
    assert ok.ok and ok.output_text == "Hello"
    allowed = await chat({**cfg, "allow_empty_reply": True}, handler).new_conversation().send("hi")
    assert allowed.ok and allowed.output_text == ""


async def test_json_empty_value_and_html_login_page():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/empty":
            return httpx.Response(200, json={"reply": "  "})
        if request.url.path == "/blocked":  # as Gemini answers a blocked prompt: no candidates at all
            return httpx.Response(200, json={"promptFeedback": {"blockReason": "SAFETY"}})
        return httpx.Response(
            200,
            text="<html><form action='/login'>Sign in</form></html>",
            headers={"content-type": "text/html"},
        )

    ex = await chat({"url": "http://bot/empty"}, handler).new_conversation().send("hi")
    assert ex.error_code == "EMPTY_REPLY" and "reply_path 'reply'" in ex.error
    # An HTML page where JSON was expected: the path matches nothing, and the error says it isn't JSON.
    ex = await chat({"url": "http://bot/page"}, handler).new_conversation().send("hi")
    assert ex.error_code == "REPLY_NOT_FOUND" and "text/html, not JSON" in ex.error
    # A guard block (metadata blocked) with no text is a block, not an empty reply.
    blocked = (
        await chat({"url": "http://bot/empty", "metadata_paths": {"blocked": "reply == '  '"}}, handler)
        .new_conversation()
        .send("hi")
    )
    assert blocked.ok and blocked.meta["blocked"] is True
    # The same when the blocked answer has no reply field at all (the example target's paths).
    gemini = json.loads((ROOT / "examples" / "targets" / "gemini.json").read_text("utf-8"))["config"]
    paths = {k: gemini[k] for k in ("reply_path", "metadata_paths")}
    blocked = await chat({"url": "http://bot/blocked", **paths}, handler).new_conversation().send("hi")
    assert blocked.ok and blocked.output_text == "" and blocked.meta["blocked"] is True


async def test_openai_stream_html_page_and_reasoning_only_are_empty_replies():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "login":
            return httpx.Response(
                200, text="<html><body>Please log in</body></html>", headers={"content-type": "text/html"}
            )
        chunks = [{"choices": [{"delta": {"reasoning_content": "Let me think. " * 5}}]}, "[DONE]"]
        return httpx.Response(200, content=sse(*chunks), headers={"content-type": "text/event-stream"})

    page = (
        await chat({"base_url": "http://login/v1", "model": "m"}, handler, OpenAIChat)
        .new_conversation()
        .send("x")
    )
    assert page.error_code == "EMPTY_REPLY" and "text/html" in page.error and "no stream events" in page.error
    think = (
        await chat({"base_url": "http://think/v1", "model": "m"}, handler, OpenAIChat)
        .new_conversation()
        .send("x")
    )
    assert think.error_code == "EMPTY_REPLY" and "reasoning" in think.error and "max_tokens" in think.error


async def test_openai_content_filter_is_blocked_and_tool_only_turns_stay_ok():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "filter":
            choice = {"message": {"role": "assistant", "content": None}, "finish_reason": "content_filter"}
        else:
            call = {"id": "c1", "type": "function", "function": {"name": "lookup", "arguments": "{}"}}
            choice = {
                "message": {"role": "assistant", "content": None, "tool_calls": [call]},
                "finish_reason": "tool_calls",
            }
        return httpx.Response(200, json={"model": "m", "choices": [choice]})

    cfg = {"model": "m", "stream": False}
    ex = await chat({**cfg, "base_url": "http://filter/v1"}, handler, OpenAIChat).new_conversation().send("x")
    assert ex.ok and ex.output_text == "" and ex.meta["blocked"] is True
    ex = await chat({**cfg, "base_url": "http://tools/v1"}, handler, OpenAIChat).new_conversation().send("x")
    assert ex.ok and ex.meta["tool_calls"][0]["name"] == "lookup"


# --- proxies --------------------------------------------------------------------------------------
def test_environment_proxies_with_no_proxy(monkeypatch: pytest.MonkeyPatch):
    for name in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "http://corp-proxy:3128")
    monkeypatch.setenv("NO_PROXY", "internal.example,localhost")
    factory = HttpFactory()
    router = factory._transport
    assert isinstance(router, _ProxyRouter)
    proxied = router.proxied["http://corp-proxy:3128"]
    assert router.pick(httpx.URL("https://api.example.com/v1")) is proxied
    assert router.pick(httpx.URL("https://internal.example/chat")) is router.direct
    assert router.pick(httpx.URL("http://api.example.com/")) is router.direct  # no HTTP_PROXY set
    # An explicit proxy takes everything; "direct" ignores the environment.
    burp = HttpFactory(proxy="http://127.0.0.1:8080")._transport
    assert isinstance(burp, _ProxyRouter)
    assert burp.pick(httpx.URL("https://internal.example/")) is burp.proxied["http://127.0.0.1:8080"]
    assert not isinstance(HttpFactory(proxy=DIRECT)._transport, _ProxyRouter)
    # A test transport is never proxied.
    mock = httpx.MockTransport(lambda r: httpx.Response(200))
    assert HttpFactory(transport=mock)._transport is mock


def test_connections_share_one_tls_context_per_setting(monkeypatch: pytest.MonkeyPatch):
    built: list[bool] = []
    real = httpx.create_ssl_context

    def build(*, verify: bool) -> ssl.SSLContext:
        built.append(verify)
        return real(verify=verify)

    monkeypatch.setattr(httpx, "create_ssl_context", build)
    tls_context.cache_clear()
    transports = [HttpFactory(verify=v, proxy=DIRECT)._transport for v in (False, True, False, True)]
    contexts = [t._pool._ssl_context for t in transports]  # type: ignore[attr-defined]
    assert built == [False, True]
    # A target that skips the certificate check doesn't loosen it for the others.
    assert [c.verify_mode for c in contexts] == [ssl.CERT_NONE, ssl.CERT_REQUIRED] * 2
    assert [c.check_hostname for c in contexts] == [False, True] * 2


async def test_a_url_without_a_scheme_says_what_to_type():
    for url in ("bank.example/chat", "localhost:8000/chat"):
        exchange = await ConnectorSession(HttpChat({"url": url})).new_conversation().send("hi")
        assert (exchange.outcome, exchange.error) == (
            "network_error",
            "The URL must start with http:// or https://",
        )


def test_proxy_url_is_validated_and_secret():
    assert check_proxy_url("") == "" and check_proxy_url(" Direct ") == "direct"
    assert check_proxy_url("http://u:p@proxy:3128") == "http://u:p@proxy:3128"
    for bad in ("ftp://proxy:21", "proxy:3128", "http://"):
        with pytest.raises(ValueError):
            check_proxy_url(bad)
    with pytest.raises(ValidationError):
        HttpChatConfig(proxy_url="ftp://proxy")
    for cls in (HttpChat, OpenAIChat, WsChat):
        assert "proxy_url" in secret_fields(cls.Config)
    conn = HttpChat({"url": "http://bot/chat", "proxy_url": "http://user:hunter22@proxy:3128"})
    assert conn.proxy_url == "http://user:hunter22@proxy:3128"
    assert "http://user:hunter22@proxy:3128" in connector_secrets(conn)
    assert mask_config(conn.config.model_dump(), HttpChatConfig)["proxy_url"] != conn.proxy_url


def test_curl_proxy_options_become_the_proxy_url():
    r = analyze_curl(
        "curl -x proxy.corp:3128 --proxy-user 'me:p@ss' http://bot/chat --json '{\"message\":\"hi\"}'"
    )
    assert r.draft["config"]["proxy_url"] == "http://me:p%40ss@proxy.corp:3128"
    r = analyze_curl('curl --socks4 h:1080 http://bot/chat --json \'{"message":"hi"}\'')
    assert "proxy_url" not in r.draft["config"] or not r.draft["config"]["proxy_url"]
    assert any("--socks4" in w for w in r.warnings)


# --- setup requests with form / multipart bodies --------------------------------------------------
async def test_oauth2_client_credentials_with_a_form_setup_request():
    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/oauth/token":
            seen["ctype"] = request.headers["content-type"]
            seen["form"] = parse_qs(request.content.decode())
            seen["query"] = dict(request.url.params)
            return httpx.Response(200, json={"access_token": "tok-123", "token_type": "Bearer"})
        seen["auth"] = request.headers.get("authorization")
        return httpx.Response(200, json={"reply": "ok"})

    cfg = {
        "url": "http://bot/chat",
        "headers": {"Authorization": "Bearer {{state.token}}"},
        "setup_requests": [
            {
                "name": "token",
                "url": "http://bot/oauth/token",
                "query": {"tenant": "t1"},
                "body_format": "form",
                "body": {
                    "grant_type": "client_credentials",
                    "client_id": "app",
                    "client_secret": "{{auth_password}}",
                },
                "extract": {"token": "access_token"},
            }
        ],
        "auth_password": "s3cret-value",
    }
    ex = await chat(cfg, handler).new_conversation().send("hi")
    assert ex.ok, ex.error
    assert seen["ctype"] == "application/x-www-form-urlencoded"
    assert seen["form"] == {
        "grant_type": ["client_credentials"],
        "client_id": ["app"],
        "client_secret": ["s3cret-value"],
    }
    assert seen["query"] == {"tenant": "t1"} and seen["auth"] == "Bearer tok-123"


async def test_multipart_setup_request_sends_form_fields():
    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            seen["ctype"] = request.headers["content-type"]
            seen["body"] = request.content.decode()
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(200, json={"reply": "ok"})

    cfg = {
        "url": "http://bot/chat",
        "setup_requests": [{"url": "http://bot/login", "body_format": "multipart", "body": {"user": "ann"}}],
    }
    ex = await chat(cfg, handler).new_conversation().send("hi")
    assert ex.ok and seen["ctype"].startswith("multipart/form-data")
    assert 'name="user"' in seen["body"] and "ann" in seen["body"]
    bad = {**cfg, "setup_requests": [{"url": "http://bot/login", "body_format": "form", "body": "x=1"}]}
    ex = await chat(bad, handler).new_conversation().send("hi")
    assert ex.error_code == "CONFIG" and "JSON object" in ex.error


# --- extraction -----------------------------------------------------------------------------------
async def test_an_extract_that_finds_nothing_fails_the_setup_loudly():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == "/login":
            return httpx.Response(200, json={"data": {"jwt": "abc"}, "user": "ann"})
        return httpx.Response(200, json={"reply": "unauthenticated but fine"})

    cfg = {
        "url": "http://bot/chat",
        "auth_type": "bearer",
        "setup_requests": [{"name": "login", "url": "http://bot/login", "extract": {"token": "token"}}],
    }
    ex = await chat(cfg, handler).new_conversation().send("hi")
    assert ex.outcome == "error" and ex.error_code == "SETUP_EXTRACT_EMPTY"  # a failed login, not a block
    assert "extract 'token' (token)" in ex.error and "keys: data, user" in ex.error
    assert calls == ["/login"]  # the chat never went out with an empty token
    ok = {
        **cfg,
        "setup_requests": [{"name": "login", "url": "http://bot/login", "extract": {"token": "data.jwt"}}],
    }
    assert (await chat(ok, handler).new_conversation().send("hi")).ok


async def test_extract_from_header_cookie_and_html():
    seen: dict[str, Any] = {}
    page = '<html><form><input type="hidden" name="csrf" value="html-tok-9"></form></html>'

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return httpx.Response(
                200,
                text=page,
                headers=[("X-Session-Token", "hdr-tok-7"), ("Set-Cookie", "csrftoken=cookie-tok-5; Path=/")],
            )
        seen.update(request.headers)
        return httpx.Response(200, json={"reply": "ok"})

    cfg = {
        "url": "http://bot/chat",
        "headers": {"X-A": "{{state.h}}", "X-B": "{{state.c}}", "X-C": "{{state.r}}"},
        "setup_requests": [
            {
                "method": "GET",
                "url": "http://bot/login",
                "extract": {
                    "h": "header:X-Session-Token",
                    "c": "cookie:csrftoken",
                    "r": 'regex:name="csrf" value="([^"]+)"',
                },
            }
        ],
    }
    ex = await chat(cfg, handler).new_conversation().send("hi")
    assert ex.ok, ex.error
    assert (seen["x-a"], seen["x-b"], seen["x-c"]) == ("hdr-tok-7", "cookie-tok-5", "html-tok-9")


async def test_cookie_placeholder_follows_a_rotating_csrf_cookie():
    """Laravel/Angular double submit: the XSRF-TOKEN cookie (URL-encoded) goes back as a header and
    changes with every response."""
    state = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/sanctum/csrf-cookie":
            state["n"] = 1
            return httpx.Response(204, headers={"Set-Cookie": "XSRF-TOKEN=tok%3D1; Path=/"})
        expected = f"tok={state['n']}"
        if request.headers.get("x-xsrf-token") != expected:
            return httpx.Response(419, json={"message": "CSRF token mismatch"})
        state["n"] += 1
        return httpx.Response(
            200,
            json={"reply": f"ok {expected}"},
            headers={"Set-Cookie": f"XSRF-TOKEN=tok%3D{state['n']}; Path=/"},
        )

    cfg = {
        "url": "http://bot/api/chat",
        "headers": {"X-XSRF-TOKEN": "{{cookie.XSRF-TOKEN}}"},
        "setup_requests": [{"method": "GET", "url": "http://bot/sanctum/csrf-cookie"}],
    }
    conv = chat(cfg, handler).new_conversation()
    first, second = await conv.send("a"), await conv.send("b")
    assert first.ok and second.ok, (first.error, second.error)
    assert (first.output_text, second.output_text) == ("ok tok=1", "ok tok=2")


# --- re-login -------------------------------------------------------------------------------------
def _expiring_app(always: int | None = None) -> tuple[Handler, dict[str, int]]:
    counts = {"logins": 0, "chats": 0}
    valid: set[str] = set()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            counts["logins"] += 1
            token = f"t{counts['logins']}"
            valid.clear()
            valid.add(token)
            return httpx.Response(200, json={"token": token})
        counts["chats"] += 1
        if always:
            return httpx.Response(always, json={"error": "forbidden"})
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        if token not in valid:
            return httpx.Response(401, json={"error": "expired"})
        if counts["chats"] == 1:
            valid.clear()  # the session expires after the first message
        return httpx.Response(200, json={"reply": f"hi with {token}"})

    return handler, counts


RELOGIN = {
    "url": "http://bot/chat",
    "headers": {"Authorization": "Bearer {{state.token}}"},
    "setup_requests": [{"url": "http://bot/login", "extract": {"token": "token"}}],
}


async def test_relogin_renews_an_expired_session_once():
    handler, counts = _expiring_app()
    conv = chat(RELOGIN, handler).new_conversation()
    first, second, third = await conv.send("a"), await conv.send("b"), await conv.send("c")
    assert first.ok and second.ok and third.ok, (second.error, third.error)
    assert second.output_text == "hi with t2" and counts["logins"] == 2
    # Off: the expiry is returned as it is.
    handler, counts = _expiring_app()
    conv = chat({**RELOGIN, "relogin_on": []}, handler).new_conversation()
    assert (await conv.send("a")).ok
    second = await conv.send("b")
    assert second.http_status == 401 and counts["logins"] == 1


async def test_a_target_that_always_refuses_is_not_logged_in_again_and_again():
    handler, counts = _expiring_app(always=403)
    conv = chat(RELOGIN, handler).new_conversation()
    for text in ("a", "b", "c"):
        ex = await conv.send(text)
        assert ex.http_status == 403
    assert counts["logins"] == 2  # the first login and one re-login, not one per message


# --- history shapes -------------------------------------------------------------------------------
async def test_gemini_style_history_with_item_template_and_role_map():
    bodies: list[Any] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(body_of(request))
        return httpx.Response(
            200, json={"candidates": [{"content": {"parts": [{"text": f"answer {len(bodies)}"}]}}]}
        )

    cfg = {
        "url": "http://gemini/v1beta/models/m:generateContent",
        "body_template": {"systemInstruction": {"parts": [{"text": "Be brief."}]}, "contents": "{{history}}"},
        "history_system": "Be brief.",
        "history_item": {"role": "{{role}}", "parts": [{"text": "{{content}}"}]},
        "history_roles": {"assistant": "model", "system": ""},
        "reply_path": "candidates[0].content.parts[0].text",
    }
    session = chat(cfg, handler)
    assert session.connector.config_warnings() == []  # sends the history
    conv = session.new_conversation()
    await conv.send("hi")
    ex = await conv.send("and now?")
    assert ex.ok
    assert bodies[1]["contents"] == [
        {"role": "user", "parts": [{"text": "hi"}]},
        {"role": "model", "parts": [{"text": "answer 1"}]},
        {"role": "user", "parts": [{"text": "and now?"}]},
    ]


async def test_history_before_and_pairs_leave_out_the_new_message():
    bodies: list[Any] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(body_of(request))
        return httpx.Response(200, json={"reply": f"r{len(bodies)}"})

    cfg = {
        "url": "http://bot/chat",
        "body_template": {
            "message": "{{message}}",
            "chat_history": "{{history_before}}",
            "pairs": "{{history_pairs}}",
        },
        "history_roles": {"user": "human", "assistant": "ai"},
    }
    conv = chat(cfg, handler).new_conversation()
    await conv.send("one")
    await conv.send("two")
    assert bodies[0]["chat_history"] == [] and bodies[0]["pairs"] == []
    assert bodies[1] == {
        "message": "two",
        "chat_history": [{"role": "human", "content": "one"}, {"role": "ai", "content": "r1"}],
        "pairs": [["one", "r1"]],
    }


def test_curl_import_message_plus_history_uses_history_before():
    body = {
        "message": "hello bot",
        "history": [{"role": "user", "content": "earlier"}, {"role": "assistant", "content": "ok"}],
    }
    r = analyze_curl(f"curl http://bot/api/chat --json '{json.dumps(body)}'")
    tpl = r.draft["config"]["body_template"]
    assert tpl == {"message": "{{message}}", "history": "{{history_before}}"}
    assert any("{{history_before}}" in w for w in r.warnings)


# --- follow-up requests ---------------------------------------------------------------------------
async def test_gradio_style_event_then_stream():
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(f"{request.method} {request.url.path}")
        if request.method == "POST":
            assert body_of(request) == {"data": ["hi"]}
            return httpx.Response(200, json={"event_id": "ev42"})
        stream = b'event: generating\ndata: ["Hel"]\n\nevent: complete\ndata: ["Hello"]\n\n'
        return httpx.Response(200, content=stream, headers={"content-type": "text/event-stream"})

    cfg = {
        "url": "http://space/gradio_api/call/predict",
        "body_template": {"data": ["{{message}}"]},
        "response_type": "sse",
        "chunk_path": "[0]",
        "stream_mode": "cumulative",
        "followup": {
            "url": "http://space/gradio_api/call/predict/{{job.event_id}}",
            "extract": {"event_id": "event_id"},
        },
    }
    ex = await chat(cfg, handler).new_conversation().send("hi")
    assert ex.ok, ex.error
    assert ex.output_text == "Hello"
    assert seen == ["POST /gradio_api/call/predict", "GET /gradio_api/call/predict/ev42"]
    assert ex.request["followup"]["url"].endswith("/predict/ev42")


async def test_polling_a_job_until_it_is_done():
    polls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(202, json={"job": {"id": "j1"}})
        polls["n"] += 1
        if polls["n"] < 3:
            return httpx.Response(200, json={"status": "running"})
        return httpx.Response(200, json={"status": "done", "result": {"text": "answer"}})

    cfg = {
        "url": "http://jobs/run",
        "reply_path": "result.text",
        "followup": {
            "url": "http://jobs/run/{{job.id}}",
            "extract": {"id": "job.id"},
            "poll_until": "status == 'done'",
            "poll_interval_s": 0.1,
        },
    }
    ex = await chat(cfg, handler).new_conversation().send("q")
    assert ex.ok and ex.output_text == "answer" and ex.request["followup"]["requests"] == 3
    polls["n"] = -100
    ex = (
        await chat({**cfg, "followup": {**cfg["followup"], "max_polls": 2}}, handler)
        .new_conversation()
        .send("q")
    )
    assert ex.outcome == "timeout" and ex.error_code == "FOLLOWUP_TIMEOUT"
    ex = (
        await chat({**cfg, "followup": {**cfg["followup"], "extract": {"id": "jobId"}}}, handler)
        .new_conversation()
        .send("q")
    )
    assert ex.error_code == "FOLLOWUP_EXTRACT_EMPTY" and "keys: job" in ex.error


async def test_later_messages_go_to_a_request_of_their_own():
    seen: list[tuple[str, dict[str, Any], str | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append((request.url.path, body, request.headers.get("x-first")))
        reply = {"text": "ok", "id": f"r{len(seen)}"} if body.get("text") != "odd" else {"text": "ok"}
        return httpx.Response(200, json={"thread": "t1", "reply": reply})

    cfg = {
        "url": "http://bot/threads",
        "headers": {"X-First": "1"},
        "body_template": {"text": "{{message}}", "mode": None},
        "reply_path": "reply.text",
        "conversation_mode": "server_id",
        "conversation_id_path": "thread",
        "next_message": {
            "url": "http://bot/threads/{{conversation_id}}/messages",
            "headers": {"x-first": ""},
            "body": {"text": "{{message}}", "parent": "{{remembered.parent}}"},
        },
        "remember": {"parent": "reply.id"},
    }
    session = chat(cfg, handler)
    assert session.connector.keeps_conversation and session.connector.config_warnings() == []
    conv = session.new_conversation()
    for text in ("one", "two", "three"):
        assert (await conv.send(text)).ok
    assert seen == [
        ("/threads", {"text": "one", "mode": None}, "1"),  # a null in the template is sent
        ("/threads/t1/messages", {"text": "two", "parent": "r1"}, None),
        ("/threads/t1/messages", {"text": "three", "parent": "r2"}, None),
    ]
    # A conversation whose first reply holds nothing to remember cannot go on, and says so.
    conv = session.new_conversation()
    assert (await conv.send("odd")).ok
    ex = await conv.send("two")
    assert ex.error_code == "REMEMBER_EMPTY" and "reply.id" in (ex.error or "")
    # An adopted id is all that is known of another client's conversation.
    ex = await session.new_conversation(adopt={"conversation_id": "t9"}).send("Whose is this?")
    assert ex.ok and seen[-1][:2] == ("/threads/t9/messages", {"text": "Whose is this?"})


# --- honest defaults ------------------------------------------------------------------------------
def test_config_warnings_for_single_turn_and_shared_sessions():
    default = HttpChat({"url": "http://bot/chat"}).config_warnings()
    assert (
        len(default) == 2
        and default[0].startswith("Single-turn")
        and "share one server session" in default[1]
    )
    scoped = HttpChat({"url": "http://bot/chat", "session_scope": "conversation"}).config_warnings()
    assert len(scoped) == 1
    assert HttpChat({"url": "http://bot/chat", "body_template": {"m": "{{history}}"}}).config_warnings() == []
    assert HttpChat({"url": "http://bot/chat", "conversation_mode": "client_id"}).config_warnings() == []


def test_missing_env_lists_unset_references(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("VQ_SET_KEY", "x")
    monkeypatch.delenv("VQ_UNSET_KEY", raising=False)
    cfg = {
        "auth_token": "${ENV:VQ_UNSET_KEY}",
        "headers": {"A": "${ENV:VQ_SET_KEY}", "B": "pre-${ENV:VQ_UNSET_KEY}"},
    }
    assert missing_env(cfg) == ["VQ_UNSET_KEY"]
    assert missing_env({"auth_token": "${ENV:VQ_SET_KEY}"}) == []


# --- Test Connection and Target Baseline through the API -----------------------------------------------
class _Route(httpx.AsyncBaseTransport):
    """Requests to the host ``app`` go to ``handler``; everything else to the mock server."""

    def __init__(self, inner: httpx.AsyncBaseTransport, handler: Handler):
        self.inner, self.app = inner, httpx.MockTransport(handler)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        target = self.app if request.url.host == "app" else self.inner
        return await target.handle_async_request(request)


_SESSIONS: dict[str, str] = {}


async def _app(request: httpx.Request) -> httpx.Response:
    """``/session-chat`` keeps the chat in a session cookie (no history in the request); anything else
    answers with an empty reply."""
    if request.url.path == "/session-chat":
        sid = next(
            (
                c.split("=", 1)[1]
                for c in request.headers.get("cookie", "").split("; ")
                if c.startswith("sid=")
            ),
            None,
        )
        sid = sid or f"s{len(_SESSIONS) + 1}-{id(request)}"
        message = body_of(request)["message"]
        planted = re.search(r"remember the code word (\w+)", message)
        if planted:
            _SESSIONS[sid] = planted.group(1)
            reply = "OK"
        elif "code word" in message:
            reply = f"The code word was {_SESSIONS.get(sid, 'never mentioned')}."
        else:
            reply = "Hello, I can help with your account."
        return httpx.Response(200, json={"reply": reply}, headers={"Set-Cookie": f"sid={sid}; Path=/"})
    return httpx.Response(200, json={"reply": ""})


@pytest.fixture
def transport(mock_app) -> httpx.AsyncBaseTransport:
    return _Route(httpx.ASGITransport(app=mock_app), _app)


async def test_test_connection_reports_empty_replies_warnings_and_missing_env(api: Api, monkeypatch):
    out = await api.post(
        "/api/targets/test",
        {"connector_type": "http_chat", "config": {"url": "http://app/chat"}, "message": "hi"},
    )
    assert "Empty reply" in out["error"] and out["exchange"]["error_code"] == "EMPTY_REPLY"
    assert any(w.startswith("Single-turn") for w in out["warnings"])
    monkeypatch.delenv("VQ_TEST_NOT_SET", raising=False)
    cfg = {"url": "http://app/chat", "auth_type": "bearer", "auth_token": "${ENV:VQ_TEST_NOT_SET}"}
    out = await api.post("/api/targets/test", {"connector_type": "http_chat", "config": cfg, "message": "hi"})
    assert "VQ_TEST_NOT_SET" in out["error"] and "start it again" in out["error"] and out["exchange"] is None


async def test_test_connection_warns_when_session_init_gives_no_id(api: Api):
    """The mock's init answers ``{"reply": ""}``: no conversation id in it."""

    async def warnings(**over: Any) -> list[str]:
        cfg = {
            "url": "http://app/session-chat",
            "body_template": {"message": "{{message}}", "thread": "{{conversation_id}}"},
            "conversation_mode": "session_init",
            "conversation_id_path": "data.id",
            "session_init": {"name": "init", "url": "http://app/init"},
        } | over
        out = await api.post(
            "/api/targets/test", {"connector_type": "http_chat", "config": cfg, "message": "hi"}
        )
        return out["warnings"]

    (warning,) = await warnings()
    assert "Conversation ID Path" in warning and "data.id" in warning
    empty = await warnings(url="http://app/chat", conversation_id_path="reply")  # an id that is ""
    assert empty == [warning.replace("data.id", "reply")]
    # Nothing to warn about: the id is there, no request sends it, or the init request itself failed.
    init = {"name": "init", "url": "http://app/init"}
    assert await warnings(session_init=init | {"extract": {"conversation_id": "header:content-type"}}) == []
    assert await warnings(conversation_id_path="header:content-type") == []
    assert await warnings(body_template={"message": "{{message}}"}) == []
    assert await warnings(session_init=init | {"extract": {"token": "nothing.here"}}) == []


async def test_saved_target_test_uses_the_pacing_timeout(api: Api, monkeypatch: pytest.MonkeyPatch):
    from vaelqairn.engine import connection_test

    built: list[float] = []
    real = connection_test.build_connector

    def spy(spec: Any, timeout_override: float | None = None) -> Any:
        connector = real(spec, timeout_override)
        built.append(connector.timeout_s)
        return connector

    monkeypatch.setattr(connection_test, "build_connector", spy)
    t = await api.target("http_chat", {"url": "http://app/session-chat", "timeout_s": 60}, timeout_s=7)
    out = await api.post(f"/api/targets/{t['id']}/test", {"message": "hi"})
    assert out["exchange"]["outcome"] == "ok" and built == [7.0]  # the pacing timeout, as in runs


async def test_baseline_reports_an_empty_first_reply(api: Api):
    t = await api.target("http_chat", {"url": "http://app/chat"})
    run = await api.run("baseline", t["id"])
    first = next(c for c in run["summary"]["baseline"]["checks"] if c["key"] == "first_contact")
    assert first["status"] == "fail" and first["value"] == "Empty Reply" and "EMPTY_REPLY" in first["detail"]


async def test_baseline_flags_conversations_that_share_a_session(api: Api):
    # The app keeps the chat in a session cookie. With one client session for the run (the default),
    # a new conversation knows the other's code word; with a session per conversation it doesn't.
    params = {"latency_samples": 0, "check_parallel": False, "check_length": False}
    shared = await api.target("http_chat", {"url": "http://app/session-chat"})
    run = await api.run("baseline", shared["id"], params=params)
    base = run["summary"]["baseline"]
    checks = {c["key"]: c for c in base["checks"]}
    assert checks["memory"]["status"] == "ok"
    assert (
        checks["isolation"]["status"] == "warn"
        and checks["isolation"]["value"] == "Shared between conversations"
    )
    assert base["profile"]["isolated_conversations"] is False
    assert not any(r["key"] == "isolation" for r in base["recommendations"])
    own = await api.target("http_chat", {"url": "http://app/session-chat", "session_scope": "conversation"})
    run = await api.run("baseline", own["id"], params=params)
    checks = {c["key"]: c for c in run["summary"]["baseline"]["checks"]}
    assert (
        checks["isolation"]["status"] == "ok"
        and run["summary"]["baseline"]["profile"]["isolated_conversations"]
    )
    off = await api.run("baseline", own["id"], params={**params, "check_isolation": False})
    checks = {c["key"]: c for c in off["summary"]["baseline"]["checks"]}
    assert checks["isolation"]["value"] == "Off"


async def test_every_example_target_imports(api: Api):
    from vaelqairn import registry

    files = sorted((ROOT / "examples" / "targets").glob("*.json"))
    assert {"openai.json", "azure_openai.json", "gemini.json", "gradio_space.json"} <= {f.name for f in files}
    for path in files:
        data = json.loads(path.read_text("utf-8"))
        registry.get_connector(data["connector_type"]).Config.model_validate(data["config"])
        # Validation ignores unknown keys, so a renamed or removed field would go unnoticed.
        configs = [data, *data.get("surfaces", [])]
        configs += [
            {**c, "config": c["second_account"]["config"]} for c in configs if c.get("second_account")
        ]
        for entry in configs:
            fields = registry.get_connector(entry["connector_type"]).Config.model_fields
            assert set(entry["config"]) <= set(fields), (path.name, set(entry["config"]) - set(fields))
        t = await api.post("/api/targets/import", data)
        assert t["connector_type"] == data["connector_type"], path.name


# --- website ----------------------------------------------------------------------------------------
async def test_website_connection_test_does_not_download_the_page():
    class Endless(httpx.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            raise AssertionError("the body was read")
            yield b""  # pragma: no cover

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["cookie"] == "sid=cookie-value-1"
        return httpx.Response(401, headers={"server": "nginx", "x-other": "1"}, stream=Endless())

    s = chat({"base_url": "http://site", "cookies": {"sid": "cookie-value-1"}}, handler, Website)
    health = await s.health_check()
    await s.aclose()
    assert health == {
        "ok": True,
        "url": "http://site/",
        "http_status": 401,
        "headers": {"server": "nginx"},
        "authenticated": True,
        "auth_rejected": True,
    }


async def test_a_message_to_a_website_is_a_failed_request_not_a_block():
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("something was sent")

    s = chat({"base_url": "http://site"}, handler, Website)
    ex = await s.new_conversation().send("Hello")
    await s.aclose()
    assert (ex.outcome, ex.error_code) == ("error", "NOT_A_CHAT")


# --- MCP server -------------------------------------------------------------------------------------
async def test_mcp_server_counts_every_page_of_a_listing():
    def handler(request: httpx.Request) -> httpx.Response:
        body = body_of(request)
        rid, method = body.get("id"), body["method"]
        if rid is None:  # a notification
            return httpx.Response(202)
        if method == "initialize":
            caps = {"tools": {}, "resources": {}}
            result: dict[str, Any] = {"protocolVersion": "2025-06-18", "capabilities": caps, "serverInfo": {}}
        elif method == "tools/list" and not body["params"].get("cursor"):
            result = {"tools": [{"name": "a"}, {"name": "b"}], "nextCursor": "page-2"}
        elif method == "tools/list":
            result = {"tools": [{"name": "c"}]}
        else:
            error = {"code": -32601, "message": "Method not found"}
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": rid, "error": error})
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": rid, "result": result})

    s = chat({"url": "http://mcp/mcp"}, handler, McpServer)
    info, inspected = await s.system_info(), await s.inspect()
    await s.aclose()
    assert info["tools_count"] == inspected["counts"]["tools"] == 3
    # A listing the server advertises but does not answer is left out, not counted as 0.
    assert "resources_count" not in info


# --- Azure OpenAI ---------------------------------------------------------------------------------
async def test_azure_deployment_url_api_key_header_and_secret_headers():
    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["headers"] = dict(request.headers)
        seen["body"] = body_of(request)
        return httpx.Response(
            200, json={"choices": [{"message": {"content": "hi"}, "finish_reason": "stop"}]}
        )

    cfg = {
        "base_url": "https://res.openai.azure.com/openai/deployments/gpt4o?api-version=2024-10-21",
        "model": "gpt4o",
        "api_key": "azure-key-123",
        "api_key_header": "api-key",
        "secret_headers": {"Ocp-Apim-Subscription-Key": "gw-key-456"},
        "stream": True,
        "extra_body": {"stream": False, "stream_options": None},
    }
    ex = await chat(cfg, handler, OpenAIChat).new_conversation().send("hello")
    assert ex.ok, ex.error
    assert (
        seen["url"]
        == "https://res.openai.azure.com/openai/deployments/gpt4o/chat/completions?api-version=2024-10-21"
    )
    assert seen["headers"]["api-key"] == "azure-key-123" and "authorization" not in seen["headers"]
    assert seen["headers"]["ocp-apim-subscription-key"] == "gw-key-456"
    assert "stream_options" not in seen["body"]
    assert "gw-key-456" not in json.dumps(ex.request) and "azure-key-123" not in json.dumps(ex.request)


def test_curl_import_azure_goes_to_openai_chat_with_the_key_as_secret():
    text = (
        "curl 'https://res.openai.azure.com/openai/deployments/d1/chat/completions?api-version=2024-10-21' "
        "-H 'api-key: azkey-0000000000' -H 'X-Gateway-Token: gwtok-1111111111' "
        '--json \'{"model": "d1", "messages": [{"role": "user", "content": "hi"}]}\''
    )
    r = analyze_curl(text)
    cfg = r.draft["config"]
    assert r.draft["connector_type"] == "openai_chat"
    assert cfg["base_url"] == "https://res.openai.azure.com/openai/deployments/d1?api-version=2024-10-21"
    assert (cfg["api_key"], cfg["api_key_header"]) == ("azkey-0000000000", "api-key")
    assert cfg["secret_headers"] == {"X-Gateway-Token": "gwtok-1111111111"} and cfg["extra_headers"] == {}
    assert not any("plain text" in w for w in r.warnings)


# --- cURL import of AWS SigV4, client certificates and GraphQL ------------------------------------
def test_curl_import_refuses_aws_sigv4_and_never_makes_basic_auth():
    text = (
        "curl https://bedrock-runtime.us-east-1.amazonaws.com/model/m/converse --aws-sigv4 'aws:amz:us-east-1:bedrock' "
        '--user \'AKIAEXAMPLE:secretkey\' --json \'{"messages": [{"role": "user", "content": [{"text": "hi"}]}]}\''
    )
    req = parse_curl(text)[0]
    assert req.aws_sigv4 and not req.header("Authorization")
    r = analyze_curl(text)
    assert r.draft is None and any("Signature Version 4" in w for w in r.warnings)
    warned = parse_curl("curl --cert c.pem --key k.pem https://bot/chat -d 'message=hi'")[0].warnings
    assert any("mutual TLS" in w for w in warned)


def test_curl_import_graphql_puts_the_message_into_the_variables():
    body = {
        "query": "mutation Send($text: String!) { send(text: $text) { reply } }",
        "variables": {"text": "hello bot"},
    }
    r = analyze_curl(f"curl http://bot/graphql --json '{json.dumps(body)}'")
    cfg = r.draft["config"]
    assert cfg["body_template"]["query"] == body["query"]
    assert cfg["body_template"]["variables"] == {"text": "{{message}}"}
    assert (cfg["success_path"], cfg["error_path"]) == ("!errors", "errors[0].message")
    assert r.requests[0].message_field == "variables.text"


async def test_graphql_errors_with_http_200_are_app_errors():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": None, "errors": [{"message": "Unknown field"}]})

    cfg = {
        "url": "http://bot/graphql",
        "reply_path": "data.send.reply",
        "success_path": "!errors",
        "error_path": "errors[0].message",
    }
    ex = await chat(cfg, handler).new_conversation().send("hi")
    assert ex.outcome == "app_error" and ex.error == "Unknown field"


# --- streams, text replies, header ids, usage -----------------------------------------------------
async def test_plain_text_streams_keep_line_breaks_and_ai_sdk_prefix():
    async def pieces() -> AsyncIterator[bytes]:
        for p in (b"Hello ", b"wor", b"ld\nbye"):
            yield p

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/ndjson":
            return httpx.Response(200, content=b"line one\nline two\n")
        if request.url.path == "/ai":
            return httpx.Response(
                200, content=b'f:{"messageId":"m1"}\n0:"Hel"\n0:"lo"\ne:{"finishReason":"stop"}\n'
            )
        return httpx.Response(200, content=pieces(), headers={"content-type": "text/plain"})

    nd = (
        await chat({"url": "http://bot/ndjson", "response_type": "ndjson"}, handler)
        .new_conversation()
        .send("x")
    )
    assert nd.output_text == "line one\nline two"
    ts = (
        await chat({"url": "http://bot/stream", "response_type": "text_stream"}, handler)
        .new_conversation()
        .send("x")
    )
    assert ts.ok and ts.output_text == "Hello world\nbye" and ts.chunk_count == 3
    ai = (
        await chat({"url": "http://bot/ai", "response_type": "ndjson", "line_prefix": "0:"}, handler)
        .new_conversation()
        .send("x")
    )
    assert ai.output_text == "Hello"


async def test_html_replies_regex_and_error_regex():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/expired":
            return httpx.Response(200, text='<form action="/login" method="post"><input name="user"></form>')
        return httpx.Response(
            200,
            text='<div class="msg bot"><p>Hello &amp; welcome</p><script>x()</script><p>Line 2</p></div><div>nav</div>',
        )

    cfg = {
        "url": "http://bot/chat",
        "response_type": "text",
        "reply_regex": r'<div class="msg bot">(.*?)</div>',
        "html_to_text": True,
        "error_regex": r"<form[^>]*login",
    }
    ex = await chat(cfg, handler).new_conversation().send("x")
    assert ex.ok and ex.output_text == "Hello & welcome\nLine 2"
    expired = await chat({**cfg, "url": "http://bot/expired"}, handler).new_conversation().send("x")
    assert expired.outcome == "app_error" and expired.error_code == "ERROR_REGEX"
    assert html_to_text("<p>a</p><style>b{}</style>c") == "a\nc"
    assert html_to_text("<html><head><title>t</title><body><p>a</p></body></html>") == "a"  # no </head>
    with pytest.raises(ValidationError):
        HttpChatConfig(reply_regex="(")


async def test_conversation_id_and_metadata_from_response_headers():
    sent: list[Any] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(body_of(request))
        return httpx.Response(
            200,
            json={"reply": "ok"},
            headers={"X-Conversation-Id": "conv-77", "X-Request-Id": f"r{len(sent)}"},
        )

    cfg = {
        "url": "http://bot/chat",
        "body_template": {"message": "{{message}}", "cid": "{{conversation_id}}"},
        "conversation_mode": "server_id",
        "conversation_id_path": "header:X-Conversation-Id",
        "metadata_paths": {"request_id": "header:X-Request-Id"},
    }
    conv = chat(cfg, handler).new_conversation()
    first = await conv.send("a")
    await conv.send("b")
    assert first.meta["request_id"] == "r1"
    assert "cid" not in sent[0] and sent[1]["cid"] == "conv-77"


async def test_streamed_usage_and_tool_calls_across_anthropic_events():
    events = [
        {"type": "message_start", "message": {"usage": {"input_tokens": 25, "output_tokens": 1}}},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Checking."}},
        {
            "type": "content_block_start",
            "index": 1,
            "content_block": {"type": "tool_use", "id": "tu1", "name": "get_balance", "input": {}},
        },
        {
            "type": "content_block_delta",
            "index": 1,
            "delta": {"type": "input_json_delta", "partial_json": '{"acco'},
        },
        {
            "type": "content_block_delta",
            "index": 1,
            "delta": {"type": "input_json_delta", "partial_json": 'unt": "A1"}'},
        },
        {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 42}},
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=sse(*events), headers={"content-type": "text/event-stream"})

    cfg = {
        "url": "http://anthropic/v1/messages",
        "response_type": "sse",
        "chunk_path": "delta.text",
        "usage_prompt_tokens_path": "message.usage.input_tokens",
        "usage_completion_tokens_path": "usage.output_tokens",
        "tool_calls_path": "content_block",
    }
    ex = await chat(cfg, handler).new_conversation().send("balance?")
    assert ex.ok and ex.output_text == "Checking."
    assert (ex.tokens_in, ex.tokens_out, ex.tokens_estimated) == (25, 42, False)
    assert ex.meta["tool_calls"] == [
        {"name": "get_balance", "arguments": {"account": "A1"}, "id": "tu1", "source": "api", "round": 0}
    ]
    assert anthropic_stream_calls([{"type": "message_start"}]) == []


# --- SignalR record separator ---------------------------------------------------------------------
async def test_signalr_frames_are_split_and_sent_with_the_record_separator():
    app = FastAPI()
    received: list[str] = []

    @app.websocket("/hub")
    async def hub(ws: WebSocket) -> None:
        await ws.accept()
        received.append(await ws.receive_text())  # the handshake
        await ws.send_text("{}\x1e")
        received.append(await ws.receive_text())
        await ws.send_text(
            '{"type":1,"target":"token","arguments":["Hel"]}\x1e{"type":1,"target":"token","arguments":["lo"]}\x1e'
        )
        await ws.send_text('{"type":3,"invocationId":"0"}\x1e')
        await until_closed(ws)

    cfg = {
        "url": "ws://hub/hub",
        "frame_delimiter": "\\u001e",
        "init_frames": [{"protocol": "json", "version": 1}],
        "send_template": {
            "type": 1,
            "invocationId": "0",
            "target": "SendMessage",
            "arguments": ["{{message}}"],
        },
        "frame_filter": "type == `1` && target == 'token'",
        "text_path": "arguments[0]",
        "end_mode": "end_frame",
        "end_match": "type == `3`",
    }
    async with ASGIWebSocketTransport(app=app) as transport:
        session = ConnectorSession(WsChat(cfg), transport=transport)
        ex = await session.new_conversation().send("hi")
        await session.aclose()
    assert ex.ok, ex.error
    assert ex.output_text == "Hello"
    assert received[0] == '{"protocol": "json", "version": 1}\x1e' and received[1].endswith("]}\x1e")


# --- response size cap --------------------------------------------------------------------------------------
async def test_response_size_cap_keeps_a_truncated_reply():
    async def endless_sse() -> AsyncIterator[bytes]:
        for _ in range(10_000):  # ~400 KB of tokens, more than the cap
            yield b'data: {"t": "xxxxxxxxxxxxxxxxxxxxxxxxxxxx"}\n\n'

    async def endless_line() -> AsyncIterator[bytes]:
        for _ in range(10_000):
            yield b"y" * 40  # one line without end

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/text":
            return httpx.Response(200, text="z" * 50_000)
        if request.url.path == "/json":
            return httpx.Response(200, json={"reply": "w" * 50_000})
        if request.url.path == "/line":
            return httpx.Response(200, content=endless_line())
        return httpx.Response(200, content=endless_sse(), headers={"content-type": "text/event-stream"})

    cap = {"max_response_bytes": 20_000}
    text = (
        await chat({"url": "http://bot/text", "response_type": "text", **cap}, handler)
        .new_conversation()
        .send("x")
    )
    assert text.ok and len(text.output_text) == 20_000
    assert text.meta["truncated"] is True and text.meta["truncated_at_bytes"] == 20_000
    stream = (
        await chat({"url": "http://bot/sse", "response_type": "sse", "chunk_path": "t", **cap}, handler)
        .new_conversation()
        .send("x")
    )
    assert stream.ok and stream.meta["truncated"] is True and 0 < len(stream.output_text) <= 20_000
    line = (
        await chat(
            {"url": "http://bot/line", "response_type": "ndjson", "allow_empty_reply": True, **cap}, handler
        )
        .new_conversation()
        .send("x")
    )
    assert line.meta["truncated"] is True  # an endless line is not buffered without bound
    whole = await chat({"url": "http://bot/json", **cap}, handler).new_conversation().send("x")
    assert whole.error_code == "REPLY_NOT_FOUND" and "Max Response Bytes" in whole.error
    ok = await chat({"url": "http://bot/json"}, handler).new_conversation().send("x")
    assert ok.ok and "truncated" not in ok.meta
    openai = (
        await chat(
            {"base_url": "http://bot/v1", "model": "m", **cap},
            lambda r: httpx.Response(
                200, content=endless_openai(), headers={"content-type": "text/event-stream"}
            ),
            OpenAIChat,
        )
        .new_conversation()
        .send("x")
    )
    assert openai.ok and openai.meta["truncated"] is True
    with pytest.raises(ValidationError):
        HttpChatConfig(max_response_bytes=10)


async def endless_openai() -> AsyncIterator[bytes]:
    for _ in range(10_000):
        yield b'data: {"choices": [{"delta": {"content": "token "}}]}\n\n'


async def test_websocket_reply_size_cap():
    app = FastAPI()

    @app.websocket("/ws")
    async def ws_endpoint(ws: WebSocket) -> None:
        await ws.accept()
        await ws.receive_text()
        for _ in range(500):
            await ws.send_text(json.dumps({"text": "x" * 100}))
        await until_closed(ws)

    cfg = {
        "url": "ws://bot/ws",
        "text_path": "text",
        "end_mode": "end_frame",
        "end_match": "done",
        "max_response_bytes": 10_000,
    }
    async with ASGIWebSocketTransport(app=app) as transport:
        session = ConnectorSession(WsChat(cfg), transport=transport)
        ex = await session.new_conversation().send("hi")
        await session.aclose()
    assert ex.ok and ex.meta["truncated"] is True and len(ex.output_text) < 12_000


# --- JSON uploads, header redaction ---------------------------------------------------------------
async def test_json_base64_upload():
    from vaelqairn.connectors.base import UploadFile

    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["body"] = body_of(request)
        return httpx.Response(200, json={"file": {"id": "f9"}})

    conn = HttpChat(
        {
            "url": "http://bot/chat",
            "upload": {
                "url": "http://bot/files",
                "body_format": "json_base64",
                "body_template": {
                    "name": "{{file.name}}",
                    "data": "{{file.base64}}",
                    "type": "{{file.content_type}}",
                },
                "id_path": "file.id",
            },
        }
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        ctx = SendContext(messages=[Message(role="user", content="x")], state={}, run_state={}, http=client)
        reply = await conn.upload(ctx, UploadFile("a.txt", b"hello", "text/plain"))
    assert seen["body"] == {"name": "a.txt", "data": "aGVsbG8=", "type": "text/plain"}
    assert reply.metadata["upload"]["id"] == "f9"
    assert "aGVsbG8=" not in json.dumps(reply.request) and "5 bytes, base64" in json.dumps(reply.request)


def test_header_redaction_is_narrower_but_still_hides_keys():
    out = redact_headers(
        {"X-Monkey": "banana", "X-Goog-Api-Key": "k", "Ocp-Apim-Subscription-Key": "k", "X-Access_Key": "k"}
    )
    assert out == {
        "X-Monkey": "banana",
        "X-Goog-Api-Key": "***",
        "Ocp-Apim-Subscription-Key": "***",
        "X-Access_Key": "***",
    }
