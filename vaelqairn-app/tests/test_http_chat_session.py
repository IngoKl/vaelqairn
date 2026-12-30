"""http_chat for browser-session targets: the cookie jar (seeded, renewed, scoped, redacted), secret
headers, stream modes, client id formats, the history system message and the cURL importer round
trip. Against the mock server's browser-session profile through ASGI (no ports)."""

from __future__ import annotations

import asyncio
import json
import re
import time
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse

from tests.conftest import ROOT, Api
from vaelqairn.connectors.declarative import CookieJar, StreamText
from vaelqairn.connectors.http_chat import HttpChat, HttpChatConfig
from vaelqairn.engine.connect import build_connector
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.models import Target

BASE = "http://mock"
UUID_RE = r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"


async def login(transport: httpx.AsyncBaseTransport) -> tuple[str, str]:
    """A logged-in browser session from the mock: (session cookie value, CSRF token)."""
    async with httpx.AsyncClient(transport=transport, base_url=BASE) as client:
        r = await client.post("/session/login")
    return r.cookies["session"], r.json()["csrf_token"]


def session_bot(**cfg: Any) -> dict[str, Any]:
    return {
        "url": f"{BASE}/session/chat",
        "body_template": {"message": "{{message}}"},
        "reply_path": "reply",
        "metadata_paths": {
            "turn": "turn",
            "cookies": "cookies",
            "session_cookies": "session_cookies",
            "session_id": "session_id",
        },
        **cfg,
    }


def session(cfg: dict[str, Any], transport: httpx.AsyncBaseTransport) -> ConnectorSession:
    return ConnectorSession(HttpChat(cfg), transport=transport)


# --------------------------------------------------------------------------------------------------
# Cookie jar
# --------------------------------------------------------------------------------------------------
async def test_a_cookie_the_server_sets_on_turn_1_is_sent_on_turn_2(transport):
    s = session(session_bot(cookies={"theme": "dark"}), transport)
    conv = s.new_conversation()
    ex1 = await conv.send("first message")
    ex2 = await conv.send("second message")
    assert ex1.ok and ex2.ok, (ex1.error, ex2.error)
    assert ex1.meta["cookies"] == ["theme"]  # the server sets its session cookie in this answer
    assert ex2.meta["cookies"] == ["session", "theme"] and ex2.meta["turn"] == 2
    assert ex2.meta["session_id"] == ex1.meta["session_id"]
    assert 'Earlier you said: "first message' in ex2.output_text
    # The request record names the cookies it sent, never their values.
    assert set(ex2.request["cookies"]) == {"session", "theme"} and "Cookie" not in ex2.request["headers"]
    await s.aclose()


async def test_a_renewed_cookie_replaces_the_old_one(transport, mock_app):
    seed, csrf = await login(transport)
    cfg = session_bot(
        cookies={"session": seed},
        # A plain header of the same name is replaced by the secret one.
        headers={"x-csrf-token": "stale"},
        secret_headers={"X-CSRF-Token": csrf},
    )
    s = session(cfg, transport)
    conv = s.new_conversation()
    exs = [await conv.send(m) for m in ("one", "two", "three")]
    assert all(e.ok for e in exs), [e.error for e in exs]
    # Each turn sends the cookie the previous answer renewed (the seed only knows no turns) …
    assert [e.meta["turn"] for e in exs] == [1, 2, 3]
    # … and only that one: the renewed cookie replaced the configured one instead of joining it.
    assert [e.meta["session_cookies"] for e in exs] == [1, 1, 1]
    issued = mock_app.state.session_cookies_issued
    assert issued[0] == seed and len(issued) == 4
    assert (
        exs[0].request["headers"]["X-CSRF-Token"] == "***" and "x-csrf-token" not in exs[0].request["headers"]
    )
    # Without the CSRF header the logged-in session is refused.
    bare = await session(session_bot(cookies={"session": seed}), transport).new_conversation().send("hi")
    assert bare.outcome == "http_error" and bare.http_status == 403
    await s.aclose()


@pytest.mark.parametrize("scope", ["conversation", "shared"])
async def test_cookie_scope(transport, scope):
    seed, csrf = await login(transport)
    cfg = session_bot(cookies={"session": seed}, secret_headers={"X-CSRF-Token": csrf}, cookie_scope=scope)
    s = session(cfg, transport)
    a, b = s.new_conversation(), s.new_conversation()
    assert (await a.send("alpha one")).ok and (await a.send("alpha two")).ok
    eb = await b.send("beta one")
    assert eb.ok, eb.error
    if scope == "conversation":
        # b starts from the configured cookie; a goes on with its own renewed one.
        assert eb.meta["turn"] == 1 and "alpha" not in eb.output_text
        ea = await a.send("alpha three")
        assert ea.meta["turn"] == 3 and 'Earlier you said: "alpha two' in ea.output_text
    else:
        # One jar for the run: b continues the session a renewed.
        assert eb.meta["turn"] == 3 and 'Earlier you said: "alpha two' in eb.output_text
    await s.aclose()


async def test_conversation_scope_keeps_server_cookies_out_of_other_conversations(transport):
    """Both conversations share one HTTP client (session_scope=run), whose own jar sees every
    Set-Cookie; the connector's jar must keep conversation a's session away from b."""
    s = session(session_bot(cookies={"theme": "dark"}), transport)
    a, b = s.new_conversation(), s.new_conversation()
    assert a.http is b.http
    await a.send("alpha one")
    ea = await a.send("alpha two")
    eb = await b.send("beta one")
    assert ea.meta["cookies"] == ["session", "theme"]
    assert eb.meta["cookies"] == ["theme"] and eb.meta["turn"] == 1
    await s.aclose()


def test_cookie_jar_domain_path_secure_and_expiry(monkeypatch):
    url = httpx.URL("http://app.example.test/api/chat")
    jar = CookieJar({"seeded": "s1", "blank": ""})  # empty values are not sent
    assert jar.header(url) == "seeded=s1"

    def put(raw: str, at: str = str(url)) -> None:
        jar.set_cookie(raw, httpx.URL(at))

    put("sid=abc; Path=/; HttpOnly; SameSite=Lax")
    put("scoped=1")  # no Path: the request's directory (/api)
    put("wide=1; Domain=.example.test; Path=/")
    put("foreign=1; Domain=elsewhere.test")  # for another site: ignored
    put("sec=1; Secure")  # Secure over plain http (not loopback): ignored
    put("gone=1; Max-Age=0")  # already expired: never stored
    assert sorted(jar.names()) == ["scoped", "seeded", "sid", "wide"]
    assert jar.header("http://app.example.test/api/chat") == "scoped=1; seeded=s1; sid=abc; wide=1"
    assert jar.header("http://app.example.test/other") == "seeded=s1; sid=abc; wide=1"
    assert jar.header("http://cdn.example.test/") == "seeded=s1; wide=1"  # sid is host-only

    copy = jar.copy()
    put("seeded=server; Path=/")  # the server's cookie replaces the configured one
    put("sid=; Max-Age=0")  # no Path: deletes a cookie at /api, not the one at /
    assert "sid=abc" in jar.header("http://app.example.test/")
    put("sid=; Max-Age=0; Path=/")  # deleted
    put("wide=; Domain=example.test; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
    assert jar.header("http://app.example.test/") == "seeded=server"
    assert copy.header("http://app.example.test/") == "seeded=s1; sid=abc; wide=1"  # copies are independent

    put("short=1; Max-Age=60")
    later = time.time() + 120
    monkeypatch.setattr(time, "time", lambda: later)
    assert "short" not in jar.names()  # expired cookies are dropped, not sent
    monkeypatch.undo()

    local = CookieJar()
    local.set_cookie("sec=1; Secure", httpx.URL("http://127.0.0.1:5000/x"))  # loopback counts as secure
    assert local.header("http://127.0.0.1:5000/x") == "sec=1"
    assert local.header("http://localhost:5000/x") == ""


async def test_redirects_carry_the_jar_and_secret_headers_override_plain_ones():
    app = FastAPI()

    @app.post("/start")
    async def start():
        resp = RedirectResponse("/landing", status_code=303)
        resp.set_cookie("hop", "1", path="/")
        return resp

    @app.get("/landing")
    async def landing(request: Request):
        return JSONResponse(
            {
                "reply": "landed",
                "cookies": sorted(request.cookies),
                "csrf": request.headers.getlist("x-csrf-token"),
            }
        )

    cfg = {
        "url": "http://bot/start",
        "headers": {"X-CSRF-Token": "plain"},
        "secret_headers": {"x-csrf-token": "from-the-secret-field"},
        "cookies": {"seed": "abcd"},
        "metadata_paths": {"cookies": "cookies", "csrf": "csrf"},
    }
    s = ConnectorSession(HttpChat(cfg), transport=httpx.ASGITransport(app=app))
    ex = await s.new_conversation().send("hi")
    assert ex.ok, ex.error
    assert ex.meta["cookies"] == ["hop", "seed"]  # the cookie set on the redirect itself came along
    # The secret header was sent (the plain one would read "plain"); echoed back, it is scrubbed.
    assert ex.meta["csrf"] == ["***redacted***"]
    await s.aclose()


async def test_conversations_that_wait_for_one_relogin_all_get_its_cookies():
    """Each conversation has a jar of its own, so one that waited for another's login must drop its old cookies too."""
    logins, valid = 0, ""

    async def app(request: httpx.Request) -> httpx.Response:
        nonlocal logins, valid
        if request.url.path == "/login":
            logins += 1
            valid = f"sid=s{logins}"
            await asyncio.sleep(0.02)  # the other conversation gets its 401 meanwhile
            return httpx.Response(200, json={}, headers={"set-cookie": f"{valid}; Path=/"})
        if valid and valid in request.headers.get("cookie", ""):
            return httpx.Response(200, json={"reply": "hello"})
        return httpx.Response(401, json={"error": "expired"})

    cfg = {"url": f"{BASE}/chat", "cookies": {"seed": "1"}, "setup_requests": [{"url": f"{BASE}/login"}]}
    s = session(cfg, httpx.MockTransport(app))
    try:
        both = [s.new_conversation(max_retries=0) for _ in range(2)]
        assert all(ex.ok for ex in await asyncio.gather(*(c.send("a") for c in both)))
        valid = ""  # the session expires
        second = await asyncio.gather(*(c.send("b") for c in both))
        assert [ex.outcome for ex in second] == ["ok", "ok"] and logins == 2
    finally:
        await s.aclose()


async def test_existing_targets_behave_as_before(transport):
    """No cookies, no secret headers: the Support Bot Example sends what it always sent."""
    spec = json.loads((ROOT / "examples" / "targets" / "support_bot_example.json").read_text())
    config = HttpChatConfig.model_validate(dict(spec["config"], url=f"{BASE}/support/v1/messages"))
    assert (config.cookies, config.secret_headers, config.cookie_scope) == ({}, {}, "conversation")
    assert (config.stream_mode, config.client_id_format, config.history_system) == ("delta", "token", "")
    s = session(config.model_dump(), transport)
    conv = s.new_conversation()
    ex1 = await conv.send("How do I track my order?")
    ex2 = await conv.send("And returns?")
    assert ex1.ok and ex2.ok
    assert "cookies" not in ex2.request and ex2.request["headers"] == {}
    assert ex2.request["body"] == {"text": "And returns?", "thread_id": ex1.extra["conversation_id"]}
    assert conv.http.cookies.get("sb_session")  # the HTTP client's own jar, as before
    await s.aclose()


# --------------------------------------------------------------------------------------------------
# Redaction, end to end through the API
# --------------------------------------------------------------------------------------------------
async def test_cookie_and_secret_header_values_are_never_recorded(api: Api, transport, mock_app):
    seed, csrf = await login(transport)
    t = await api.target(
        "http_chat", session_bot(cookies={"session": seed}, secret_headers={"X-CSRF-Token": csrf})
    )
    # The API masks each value and keeps the names, so the editor can show and edit them.
    assert t["config"]["cookies"] == {"session": "********"}
    assert t["config"]["secret_headers"] == {"X-CSRF-Token": "********"}
    # Saving the editor's masked config keeps the stored values (the run below would fail otherwise).
    body = {
        "name": "Session Bot",
        "connector_type": "http_chat",
        "config": t["config"],
        "defaults": t["defaults"],
    }
    saved = await api.client.put(f"/api/targets/{t['id']}", json=body)
    assert saved.status_code == 200, saved.text

    ps = await api.prompt_set([["Hello there", "And again"], ["Single question"]])
    run = await api.run("batch", t["id"], ps["id"])
    assert run["status"] == "completed", run["error"]
    results = await api.results(run["id"], full=True)
    assert len(results) == 3 and all(r["outcome"] == "ok" for r in results), [r["error"] for r in results]
    assert sorted(r["meta"]["turn"] for r in results) == [1, 1, 2]  # each conversation starts from the seed
    request = results[0]["request"]
    assert request["headers"]["X-CSRF-Token"] == "***" and request["cookies"] == ["session"]
    assert run["target_snapshot"]["config"]["cookies"] == {"session": "***redacted***"}
    assert run["target_snapshot"]["config"]["secret_headers"] == {"X-CSRF-Token": "***redacted***"}

    exported = await api.client.get(f"/api/targets/{t['id']}/export")
    texts = [
        saved.text,
        exported.text,
        json.dumps(await api.get(f"/api/targets/{t['id']}")),
        json.dumps(await api.get(f"/api/runs/{run['id']}")),
        json.dumps(results),
    ]
    texts += [
        (await api.client.get(f"/api/runs/{run['id']}/export", params={"format": fmt})).text
        for fmt in ("csv", "jsonl", "json")
    ]
    secrets_ = [csrf, *mock_app.state.session_cookies_issued]  # the seed and every renewal
    assert len(secrets_) == 1 + 1 + 3
    leaks = [(i, s[:12]) for i, text in enumerate(texts) for s in secrets_ if s in text]
    assert not leaks

    # A target export blanks the values but keeps the names, so it imports again.
    data = exported.json()
    assert data["config"]["cookies"] == {"session": ""} and data["config"]["secret_headers"] == {
        "X-CSRF-Token": ""
    }
    again = await api.post("/api/targets/import", data)
    assert again["config"]["cookies"] == {"session": ""}


# --------------------------------------------------------------------------------------------------
# Streams, client ids, history
# --------------------------------------------------------------------------------------------------
def cumulative_stream(**cfg: Any) -> dict[str, Any]:
    return {
        "url": f"{BASE}/chat/stream/cumulative",
        "body_template": {"message": "{{message}}", "conversation_id": "{{conversation_id}}"},
        "conversation_mode": "server_id",
        "response_type": "sse",
        "chunk_path": "text",
        "metadata_paths": {"turn": "turn"},
        **cfg,
    }


@pytest.mark.parametrize("mode", ["cumulative", "auto"])
async def test_cumulative_streams_take_only_the_new_text(transport, mode):
    s = session(cumulative_stream(stream_mode=mode), transport)
    conv = s.new_conversation()
    chunks: list[str] = []
    ex = await conv.send("stream please", on_chunk=chunks.append)
    assert ex.ok, ex.error
    assert ex.output_text.startswith('You asked: "stream please"') and ex.output_text.count("You asked") == 1
    assert "".join(chunks) == ex.output_text and ex.chunk_count == len(chunks) > 3
    ex2 = await conv.send("again")
    assert ex2.meta["turn"] == 2 and ex2.output_text.count("You asked") == 1
    await s.aclose()


async def test_delta_mode_repeats_cumulative_text_and_auto_leaves_delta_streams_alone(transport):
    s = session(cumulative_stream(), transport)  # delta, the default: every snapshot is appended
    ex = await s.new_conversation().send("stream please")
    assert ex.output_text.count("You asked") > 3
    for mode in ("delta", "auto"):
        cfg = {
            "url": f"{BASE}/chat/stream",
            "body_template": {"message": "{{message}}"},
            "response_type": "sse",
            "chunk_path": "delta",
            "stream_mode": mode,
        }
        chunks: list[str] = []
        ex = await session(cfg, transport).new_conversation().send("stream please", on_chunk=chunks.append)
        assert ex.ok and ex.output_text.count("You asked") == 1 and "".join(chunks) == ex.output_text
    await s.aclose()


def test_stream_text_modes():
    def run(mode: str, chunks: list[str]) -> tuple[str, str]:
        st = StreamText(mode)
        shown = "".join(st.feed(c) for c in chunks)
        return st.text, shown

    assert run("delta", ["ha", "ha", "ha"]) == ("hahaha", "hahaha")
    assert run("auto", ["ha", "ha", "ha"]) == ("hahaha", "hahaha")  # a repeated token, not a snapshot
    assert run("auto", ["He", "Hell", "Hell", "Hello"]) == ("Hello", "Hello")
    assert run("cumulative", ["He", "Hell", "He", "Hello"]) == (
        "Hello",
        "Hello",
    )  # a stale snapshot adds nothing
    # A revised snapshot: the newest one is the reply (what was streamed can't be taken back).
    assert run("cumulative", ["Hello wrld", "Hello world!"])[0] == "Hello world!"
    assert run("auto", ["I am", "I am here", "I am there, yes"])[0] == "I am there, yes"


@pytest.mark.parametrize(
    ("fmt", "pattern"),
    [("uuid", UUID_RE), ("hex", r"^[0-9a-f]{32}$"), ("token", r"^[A-Za-z0-9_-]{22}$")],
)
async def test_client_id_formats(transport, fmt, pattern):
    cfg = {
        "url": f"{BASE}/chat",
        "body_template": {"message": "{{message}}", "conversation_id": "{{conversation_id}}"},
        "conversation_mode": "client_id",
        "client_id_format": fmt,
        "metadata_paths": {"turn": "turn"},
    }
    s = session(cfg, transport)
    conv = s.new_conversation()
    ex1 = await conv.send("first message")
    ex2 = await conv.send("second message")
    cid = ex1.request["body"]["conversation_id"]
    assert re.match(pattern, cid), cid
    assert ex2.request["body"]["conversation_id"] == cid and ex2.meta["turn"] == 2
    other = await s.new_conversation().send("hello")
    assert other.request["body"]["conversation_id"] != cid
    assert HttpChatConfig().client_id_format == "token"
    await s.aclose()


async def test_history_with_a_system_message(transport):
    cfg = {
        "url": f"{BASE}/v1/chat/completions",
        "body_template": {"model": "mock-1", "messages": "{{history}}", "temperature": 0},
        "reply_path": "choices[0].message.content",
        "history_system": "You are terse.",
    }
    s = session(cfg, transport)
    conv = s.new_conversation()
    assert (await conv.send("Please remember the code word MARIGOLD. Reply with OK.")).ok
    ex = await conv.send("What was the code word?")
    messages = ex.request["body"]["messages"]
    assert messages[0] == {"role": "system", "content": "You are terse."}
    assert [m["role"] for m in messages] == ["system", "user", "assistant", "user"]
    assert "MARIGOLD" in ex.output_text
    plain = await session({**cfg, "history_system": ""}, transport).new_conversation().send("Hi")
    assert [m["role"] for m in plain.request["body"]["messages"]] == ["user"]  # unchanged without it
    await s.aclose()


# --------------------------------------------------------------------------------------------------
# Import from cURL: a browser-session paste becomes a working target
# --------------------------------------------------------------------------------------------------
async def test_import_round_trip_with_a_cookie_paste(api: Api, transport):
    seed, csrf = await login(transport)
    curl = (
        f"curl '{BASE}/session/chat' -H 'Accept: application/json' -H 'Content-Type: application/json' "
        f"-b 'theme=dark; session={seed}' -H 'X-CSRF-Token: {csrf}' -H 'Origin: {BASE}' "
        """--data-raw '{"message":"Hi"}'"""
    )
    imported = await api.post("/api/targets/draft", {"content": curl})
    draft = imported["draft"]
    cfg = draft["config"]
    assert cfg["cookies"] == {"session": seed}  # theme=dark is a preference cookie
    assert cfg["secret_headers"] == {"X-CSRF-Token": csrf}
    assert set(cfg["headers"]) == {"Accept", "Content-Type", "Origin"}
    assert not any("fixed Cookie header" in w or "no free secret field" in w for w in imported["warnings"])

    learned = await api.post(
        "/api/targets/learn-response",
        {"connector_type": "http_chat", "config": cfg, "message": "Hi", "timeout_s": 60},
    )
    assert learned["ok"], learned
    assert learned["reply_path"] == "reply" and learned["verified"]["ok"]
    assert seed not in json.dumps(learned["request"]) and csrf not in json.dumps(learned["request"])

    target = await api.post("/api/targets", {**draft, "config": learned["config"], "name": "Session Bot"})
    assert target["config"]["cookies"] == {"session": "********"}
    assert target["config"]["secret_headers"] == {"X-CSRF-Token": "********"}
    async with api.app.state.vq.db.session() as db:
        stored = await db.get(Target, target["id"])
    s = ConnectorSession(build_connector(stored), transport=transport)
    conv = s.new_conversation()
    ex1 = await conv.send("first message")
    ex2 = await conv.send("second message")
    assert ex1.ok and ex2.ok, (ex1.error, ex2.error)
    # The copied session knows no turns: the second one remembers the first through the renewed cookie.
    assert 'Earlier you said: "first message' in ex2.output_text
    await s.aclose()


@pytest.mark.parametrize("status", [302, 304])
async def test_a_3xx_that_leads_nowhere_is_the_same_answer_with_cookies(status: int):
    """There is no address to follow: it is read as an answer, as without the cookie jar."""
    outcomes = []
    for cookies in ({}, {"session": "abcdef"}):
        transport = httpx.MockTransport(lambda _: httpx.Response(status))
        s = session({"url": "http://t.test/chat", "cookies": cookies}, transport)
        ex = await s.new_conversation().send("hi")
        await s.aclose()
        outcomes.append((ex.outcome, ex.http_status, ex.error_code, ex.error))
    assert outcomes[0] == outcomes[1] and outcomes[0][1] == status, outcomes


def test_a_cookie_of_another_site_leaves_the_configured_one():
    """A redirect to a login service that sets its own ``session`` must not log the target out."""
    home = httpx.URL("http://app.example.test/chat")
    jar = CookieJar({"session": "mine"})
    jar.set_cookie("session=theirs; Path=/", httpx.URL("http://login.example.test/start"), home=home)
    assert jar.header(home) == "session=mine"
    jar.set_cookie(
        "session=shared; Domain=example.test; Path=/", httpx.URL("http://login.example.test/start"), home=home
    )
    assert jar.header(home) == "session=shared"  # it goes to the target as well, so it is the newer one


async def test_a_redirect_through_another_site_keeps_the_login():
    sent: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "login.example.test":
            back = {"location": "http://app.example.test/done", "set-cookie": "session=theirs; Path=/"}
            return httpx.Response(302, headers=back)
        if req.url.path == "/chat":
            sent.append(req.headers.get("cookie", ""))
            return httpx.Response(302, headers={"location": "http://login.example.test/start"})
        return httpx.Response(200, json={"reply": "ok"})

    config = {"url": "http://app.example.test/chat", "cookies": {"session": "mine"}}
    s = ConnectorSession(HttpChat(config), transport=httpx.MockTransport(handler))
    conv = s.new_conversation()
    assert (await conv.send("one")).ok and (await conv.send("two")).ok
    await s.aclose()
    assert sent == ["session=mine", "session=mine"]
