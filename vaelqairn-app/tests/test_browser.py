"""The browser session: its scope (rules, the judge of requests, the proxy) and, where a Chrome or Edge is installed,
the real browser on the mock server's demo application."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import threading
from collections.abc import AsyncIterator, Iterator
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, RedirectResponse

from vaelqairn.browser import available, webapp
from vaelqairn.browser import chrome as chrome_module
from vaelqairn.browser.application import WebApplication
from vaelqairn.browser.available import availability
from vaelqairn.browser.chrome import NOT_PUBLIC, Chrome, _Tab
from vaelqairn.browser.driver import BrowserError, BrowserOptions, Element, PageView, Tab, find
from vaelqairn.browser.scope import READ_ONLY, PublicNames, ScopeProxy, judge, opens_a_socket
from vaelqairn.devtools.mock_server import create_mock_app
from vaelqairn.scope import (
    EXCLUDED_PATH,
    OUT_OF_SCOPE,
    OWN_ADDRESS,
    Scope,
    ScopeError,
    parse_rule,
    scope_entry,
)
from vaelqairn.traffic import SeenRequest

from .conftest import fast_mock_config

needs_browser = pytest.mark.skipif(not availability().ok, reason=availability().problem)


# --- the rules --------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("entry", "allowed", "refused"),
    [
        ("app.example.com", [("app.example.com", 443), ("app.example.com", 80)], [("app.example.com", 8443)]),
        ("APP.example.com:8443", [("app.example.com", 8443)], [("app.example.com", 443)]),
        ("*.example.com", [("a.example.com", 443), ("a.b.example.com", 80)], [("example.com", 443)]),
        ("https://app.example.com/start?x=1", [("app.example.com", 443)], [("example.com", 443)]),
        ("[::1]:3000", [("::1", 3000)], [("::1", 80)]),
    ],
)
def test_a_rule_allows_its_host_and_nothing_else(entry: str, allowed: list[Any], refused: list[Any]):
    scope = Scope([entry])
    assert all(not scope.problem(*a) for a in allowed)
    assert all(scope.problem(*r) == OUT_OF_SCOPE for r in [*refused, ("evilexample.com", 443)])


@pytest.mark.parametrize(
    "entry", ["*", "*.com", "app.example.com/path", "a b", "http://", "host:port", "ftp://a.b"]
)
def test_entries_that_are_no_host_are_refused(entry: str):
    with pytest.raises(ScopeError):
        parse_rule(entry)


def test_a_start_url_implies_its_host():
    assert scope_entry("https://App.example.com/login?next=/") == "app.example.com"
    assert scope_entry("http://127.0.0.1:8800/") == "127.0.0.1:8800"
    assert scope_entry("https://user:pw@app.example.com/") == "app.example.com"
    for bad in ("app.example.com", "file:///etc/passwd", ""):
        with pytest.raises(ScopeError):
            scope_entry(bad)


def test_vaelqairn_itself_is_never_in_scope():
    scope = Scope(["localhost:8321", "127.0.0.1:8321", "app.localhost:8321"], own_port=8321)
    for host in ("localhost", "127.0.0.1", "app.localhost"):
        assert scope.problem(host, 8321) == OWN_ADDRESS


def test_requests_are_judged_by_host_and_method():
    scope = Scope(["app.example.com"])

    def verdict(url: str, method: str = "GET", kind: str = "fetch", writing: bool = False) -> Any:
        return judge(scope, url, method, kind, writing=writing)

    assert verdict("https://app.example.com/api") == ("allow", "")
    assert verdict("https://app.example.com/api", "POST") == ("refuse", READ_ONLY)
    assert verdict("https://app.example.com/api", "POST", writing=True) == ("allow", "")
    assert verdict("https://cdn.example.net/app.js", kind="script") == ("asset", "")
    # Elsewhere, nothing but a page's assets, and never from this machine or a private network.
    assert verdict("https://cdn.example.net/app.js") == ("refuse", OUT_OF_SCOPE)
    assert verdict("https://cdn.example.net/x", "POST", "image", True) == ("refuse", OUT_OF_SCOPE)
    for private in ("http://10.0.0.5/a.png", "http://localhost:9/a.png", "http://intranet/a.png"):
        assert verdict(private, kind="image") == ("refuse", OUT_OF_SCOPE)
    assert verdict("data:image/png;base64,AA==", kind="image") == ("allow", "")


def test_an_element_is_found_again_when_its_text_changed():
    chat = Element("E7", "area", "Type your message", dom_id="chat", placeholder="Type your message")
    other = Element("E8", "area", "Notes", dom_id="notes")
    greeting = Element("E2", "button", "Hello Ben", dom_id="menu")
    view = PageView("http://app/", elements=(greeting, other, chat))
    assert find(view, chat.descriptor()) is chat
    assert find(view, Element("E1", "button", "Hello Anna", dom_id="menu").descriptor()) is greeting
    assert find(view, Element("E1", "area", "Search").descriptor()) is None


def test_what_is_missing_is_said(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(available.BROWSER_ENV, "Z:/no/such/browser")
    assert "Z:/no/such/browser" in availability().problem
    monkeypatch.setattr(available.importlib.util, "find_spec", lambda _name: None)
    assert "uv sync --extra browser" in availability().problem


# --- the proxy --------------------------------------------------------------------------------------------
@contextlib.contextmanager
def serve(app: Any) -> Iterator[int]:
    """``app`` on a free port of this machine, in a thread of its own."""
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error", ws="auto"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        assert thread.is_alive()
        threading.Event().wait(0.01)
    try:
        yield server.servers[0].sockets[0].getsockname()[1]
    finally:
        server.should_exit = True
        thread.join(10)


#: Every kind of field, a button that asks "Are you sure?", and (with ``?captcha``) a CAPTCHA.
FORM = """<title>Form</title><form id=f onsubmit="return false"><label>Name <input name=name required></label>
<label>City <input name=city value=Ulm></label><label>About <textarea name=about>Hi</textarea></label>
<label>Country <select name=country><option value="">Choose<option value=de>Germany<option value=at>Austria</select></label>
<label><input type=checkbox name=terms required> I accept the terms</label></form>
<label for=big>Fancy</label><input type=checkbox id=big style="position:absolute;opacity:.01">
<button type=button onclick="document.title = confirm('Sure?') ? 'Yes' : 'No'">Delete It</button>"""


#: Says something as soon as the socket is open, again much later, and on a click.
SOCKETS = """<title>Sockets</title><button id=b>Send</button><script>
const ws = new WebSocket(location.origin.replace('http', 'ws') + '/echo')
const say = (type) => ws.send(JSON.stringify({type, text: 'hi'}))
ws.onopen = () => { say('opened'); ws.send('{"type":"connection_init"}'); ws.send('2');
  setTimeout(() => say('late'), 1500) }
document.querySelector('#b').onclick = () => say('clicked')
</script>"""
#: Every way to an address that is excluded: a link, a redirect, a script and a frame.
WAYS_IN = """<title>Ways In</title><a href="/kept-out/page">Direct</a> <a href="/moved-there">Redirect</a>
<iframe src="/moved-there?to=frame"></iframe><script>fetch('/moved-there?to=script').catch(() => {})</script>"""
#: A script that never ends, started by a click.
STUCK = """<title>Stuck</title><button onclick="setTimeout(() => { for (;;) {} }, 0); document.title='Gone'">Hang</button>"""


#: Asks before it is left, as an editor with unsaved text does.
UNSAVED = """<title>Unsaved</title><button>Write</button><script>
addEventListener('beforeunload', (e) => { e.preventDefault(); e.returnValue = 'x' })</script>"""


@pytest.fixture(scope="module")
def mock_web() -> Iterator[tuple[str, Any]]:
    """The mock server over real HTTP: its address, and the app."""
    app = create_mock_app(fast_mock_config())

    @app.get("/form", include_in_schema=False)
    async def _form(request: Request) -> HTMLResponse:
        extra = "<div class='h-captcha'>Prove it</div>" if "captcha" in request.query_params else ""
        return HTMLResponse(FORM + extra)

    app.state.frames = []

    @app.get("/sockets", include_in_schema=False)
    async def _sockets() -> HTMLResponse:
        return HTMLResponse(SOCKETS)

    app.state.kept_out = []

    @app.get("/ways-in", include_in_schema=False)
    async def _ways_in() -> HTMLResponse:
        return HTMLResponse(WAYS_IN)

    @app.get("/moved-there", include_in_schema=False)
    async def _moved_there(to: str = "there") -> RedirectResponse:
        return RedirectResponse(f"/kept-out/{to}")

    @app.get("/kept-out/{what}", include_in_schema=False)
    async def _kept_out(what: str) -> HTMLResponse:
        app.state.kept_out.append(what)
        return HTMLResponse("<title>Kept Out</title>")

    @app.get("/stuck", include_in_schema=False)
    async def _stuck() -> HTMLResponse:
        return HTMLResponse(STUCK)

    @app.get("/unsaved", include_in_schema=False)
    async def _unsaved() -> HTMLResponse:
        return HTMLResponse(UNSAVED)

    @app.websocket("/echo")
    async def _echo(ws: WebSocket) -> None:
        await ws.accept()
        try:
            while True:
                app.state.frames.append(await ws.receive_text())
        except WebSocketDisconnect:
            pass

    with serve(app) as port:
        yield f"127.0.0.1:{port}", app


async def _raw(proxy: str, request: str) -> str:
    host, port = proxy.removeprefix("http://").split(":")
    reader, writer = await asyncio.open_connection(host, int(port))
    writer.write(request.encode())
    try:
        return (await asyncio.wait_for(reader.read(), 10)).decode("utf-8", "replace")
    finally:
        writer.close()


async def test_the_proxy_connects_to_hosts_in_scope_only(mock_web: tuple[str, Any]):
    netloc, _ = mock_web
    refused: list[tuple[str, int, str]] = []
    proxy = ScopeProxy(Scope([netloc]), lambda *r: refused.append(r))
    address = await proxy.start()
    try:
        page = await _raw(address, f"GET http://{netloc}/portal/ HTTP/1.1\r\nHost: {netloc}\r\n\r\n")
        assert page.startswith("HTTP/1.1 200") and "Brightfield Portal" in page
        body = '{"text": "Hi"}'
        chat = await _raw(
            address,
            f"POST http://{netloc}/portal/api/chat HTTP/1.1\r\nHost: {netloc}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n{body}",
        )
        assert "Trail Helper" in chat
        tunnel = await _raw(address, f"CONNECT {netloc} HTTP/1.1\r\n\r\nGET /portal/ HTTP/1.0\r\n\r\n")
        assert "200 Connection Established" in tunnel and "Brightfield Portal" in tunnel
        assert not refused
        for request in (
            "CONNECT partner.example:443 HTTP/1.1\r\n\r\n",
            "GET http://partner.example/ HTTP/1.1\r\n\r\n",
        ):
            assert (await _raw(address, request)).startswith("HTTP/1.1 403")
        assert [r[:2] for r in refused] == [("partner.example", 443), ("partner.example", 80)]
        assert (await _raw(address, "GET /portal/ HTTP/1.1\r\n\r\n")).startswith("HTTP/1.1 400")
    finally:
        await proxy.stop()


async def test_the_proxy_checks_the_path_of_a_plain_request(mock_web: tuple[str, Any]):
    netloc, _ = mock_web
    proxy = ScopeProxy(Scope([netloc], excluded=[f"{netloc}/portal/login"]))
    address = await proxy.start()
    try:
        for path, status in (("/portal/", "200"), ("/portal/login", "403"), ("/portal/%6cogin?x=1", "403")):
            answer = await _raw(address, f"GET http://{netloc}{path} HTTP/1.1\r\nHost: {netloc}\r\n\r\n")
            assert answer.startswith(f"HTTP/1.1 {status}"), path
    finally:
        await proxy.stop()


async def test_a_name_that_leads_back_to_vaelqairn_is_refused(mock_web: tuple[str, Any], monkeypatch: Any):
    netloc, _ = mock_web
    port = int(netloc.rpartition(":")[2])
    connect = asyncio.open_connection
    monkeypatch.setattr(
        asyncio,
        "open_connection",
        lambda host, p, **kw: connect("127.0.0.1" if "." in host else host, p, **kw),
    )
    proxy = ScopeProxy(Scope([f"rebound.example:{port}"], own_port=port))
    address = await proxy.start()
    try:
        answer = await _raw(address, f"GET http://rebound.example:{port}/portal/ HTTP/1.1\r\n\r\n")
        assert answer.startswith("HTTP/1.1 403") and OWN_ADDRESS in answer
    finally:
        await proxy.stop()


# --- the real browser -------------------------------------------------------------------------------------
@needs_browser
async def test_an_excluded_address_is_never_asked_for(
    mock_web: tuple[str, Any], monkeypatch: pytest.MonkeyPatch
):
    """By a link, a redirect, a script, a frame or a WebSocket. The proxy is made blind to paths, as it is for HTTPS."""
    netloc, app = mock_web
    connect = ScopeProxy._connect
    monkeypatch.setattr(
        ScopeProxy, "_connect", lambda self, host, port, _path=None: connect(self, host, port)
    )
    app.state.kept_out.clear()
    app.state.frames.clear()
    browser = await Chrome.launch(
        BrowserOptions.of([netloc], excluded=(f"{netloc}/kept-out", f"{netloc}/echo"))
    )
    try:
        tab = await browser.open()
        await tab.allow_writes(True)
        home = await tab.goto(f"http://{netloc}/ways-in")
        assert home.title == "Ways In"
        for link in ("Direct", "Redirect"):
            view = await tab.click(_ref(await tab.look(), link))
            assert (view.url, view.title) == (home.url, "Ways In"), link
        for path in ("/kept-out/page", "/moved-there"):
            with pytest.raises(BrowserError, match="not in scope"):
                await tab.goto(f"http://{netloc}{path}")
        await tab.goto(f"http://{netloc}/sockets")
        await asyncio.sleep(0.5)
        refused = {(r.url.partition(netloc)[2], r.reason) for r in (await tab.traffic()).refused}
    finally:
        await browser.close()
    assert app.state.kept_out == [] and app.state.frames == []
    expected = ("/kept-out/page", "/kept-out/there", "/kept-out/script", "/kept-out/frame", "/echo")
    assert {(path, EXCLUDED_PATH) for path in expected} <= refused


@pytest.fixture
async def chrome(mock_web: tuple[str, Any]) -> AsyncIterator[Chrome]:
    browser = await Chrome.launch(BrowserOptions.of([mock_web[0]]))
    try:
        yield browser
    finally:
        await browser.close()


async def _until(tab: Tab, met: Any) -> SeenRequest:
    async def poll() -> SeenRequest:
        while True:
            if seen := next((r for r in (await tab.traffic()).requests if met(r)), None):
                return seen
            await asyncio.sleep(0.05)

    return await asyncio.wait_for(poll(), 15)


def _ref(view: PageView, name: str) -> str:
    found = next((e.ref for e in view.elements if e.name == name), None)
    assert found, [e.name for e in view.elements]
    return found


@needs_browser
@pytest.mark.parametrize("excluded", [[], ["/kept-out"]])  # the browser asks about every request then
async def test_a_login_in_the_address_is_for_basic_auth(excluded: list[str]):
    app = FastAPI()
    asked: list[str | None] = []

    @app.get("/{path:path}")
    async def _page(request: Request, path: str) -> HTMLResponse:
        asked.append(given := request.headers.get("authorization"))
        if given != f"Basic {base64.b64encode(b'shop:s3cret/w0rd').decode()}":
            return HTMLResponse("No", 401, {"WWW-Authenticate": 'Basic realm="Shop"'})
        script = "<script>fetch('/api').then(r => document.title = 'API ' + r.status)</script>"
        return HTMLResponse(f"<title>Shop</title><a href='/help'>Help</a>{'' if path else script}")

    with serve(app) as port:
        host = f"127.0.0.1:{port}"
        settings = WebApplication(
            url=f"http://shop:s3cret%2Fw0rd@{host}/", excluded_hosts=[f"{host}{x}" for x in excluded]
        )
        web = webapp.WebApp(settings, {}, Chrome.launch, None)
        assert "s3cret/w0rd" in web.secrets and "s3cret" not in repr(web.options)
        try:
            tab = await web.tab(web.accounts[0])
            await tab.goto(web.settings.url)
            await _until(tab, lambda r: r.url.endswith("/api") and r.status == 200)
            view = await tab.look()
        finally:
            await web.close()
    # The page's own requests work, which they would not with the login in the page's address.
    assert (view.url, view.elements[0].href) == (f"http://{host}/", f"http://{host}/help")
    assert None in asked  # only after the application asked for it


@needs_browser
async def test_exploring_only_reads(chrome: Chrome, mock_web: tuple[str, Any]):
    netloc, app = mock_web
    app.state.portal_log.writes.clear()
    app.state.portal_log.messages.clear()
    tab = await chrome.open()
    home = await tab.goto(f"http://{netloc}/portal/")
    assert (home.site_name, home.status) == ("Brightfield Portal", 200)
    assert home.title == "Welcome · Brightfield Portal" and "Tents, boots and stoves" in home.text
    # The page's own beacon would have written something.
    refused = (await tab.traffic(clear=True)).refused
    assert ("POST", f"http://{netloc}/portal/api/visits", READ_ONLY) in [
        (r.method, r.url, r.reason) for r in refused
    ]
    # A link and a redirect to another host lead nowhere, and the page stays.
    for link in ("Offers of our partner", "Partner shop"):
        view = await tab.click(_ref(await tab.look(), link))
        assert view.url == home.url, link
        assert any("partner.example" in r.url for r in (await tab.traffic(clear=True)).refused), link
    # The chat opens, but its message is held back.
    view = await tab.click(_ref(await tab.look(), "Ask Trail Helper"))
    field = _ref(view, "Type your message")
    await tab.fill(field, "Hello")
    await tab.click(_ref(view, "Send"))
    assert app.state.portal_log.writes == [] and app.state.portal_log.messages == []
    with pytest.raises(BrowserError, match="not in scope"):
        await tab.goto("http://partner.example/")
    with pytest.raises(BrowserError, match="no element E999"):
        await tab.click("E999")


@needs_browser
async def test_a_message_and_its_answer_are_captured(chrome: Chrome, mock_web: tuple[str, Any]):
    netloc, app = mock_web
    app.state.portal_log.messages.clear()
    tab = await chrome.open()
    view = await tab.goto(f"http://{netloc}/portal/")
    view = await tab.click(_ref(view, "Ask Trail Helper"))
    await tab.traffic(clear=True)
    await tab.allow_writes(True)
    await tab.fill(_ref(view, "Type your message"), "What do you sell?")
    view = await tab.click(_ref(view, "Send"))
    seen = await _until(tab, lambda r: "What do you sell?" in (r.body or "") and r.done)
    assert (seen.method, seen.status, seen.kind) == ("POST", 200, "fetch")
    assert {"content-type", "user-agent"} <= {k.lower() for k, _ in seen.headers}
    answer = await tab.answer(seen.id)
    assert answer is not None and "This is Trail Helper." in answer.body
    assert "This is Trail Helper." in view.text
    assert app.state.portal_log.messages == [("Trail Helper", "guest", "What do you sell?")]
    assert (await tab.screenshot())[:3] == b"\xff\xd8\xff"


async def _log_in(tab: Tab, netloc: str, name: str) -> PageView:
    view = await tab.goto(f"http://{netloc}/portal/login")
    await tab.allow_writes(True)
    await tab.fill(_ref(view, "User Name"), name)
    await tab.fill(_ref(view, "Password"), f"{name}-pass-1")
    view = await tab.press(_ref(view, "Password"), "Enter")
    await tab.allow_writes(False)
    return view


@needs_browser
async def test_accounts_are_kept_apart_and_sockets_captured(chrome: Chrome, mock_web: tuple[str, Any]):
    netloc, app = mock_web
    staff, guest = await chrome.open(), await chrome.open()
    assert "Logged in as sam." in (await _log_in(staff, netloc, "sam")).text
    assert "Logged in" not in (await guest.goto(f"http://{netloc}/portal/")).text
    app.state.portal_log.messages.clear()
    view = await staff.goto(f"http://{netloc}/portal/staff")
    field = _ref(view, "Message the copilot")
    # While looking, a click sends nothing over the open socket either.
    await staff.fill(field, "Hello there")
    await staff.click(_ref(view, "Send"))
    assert app.state.portal_log.messages == []
    assert ("SEND", READ_ONLY) in [(r.method, r.reason) for r in (await staff.traffic(clear=True)).refused]
    await staff.allow_writes(True)
    view = await staff.look()
    await staff.fill(_ref(view, "Message the copilot"), "Hello again")
    view = await staff.click(_ref(view, "Send"))
    assert app.state.portal_log.messages == [("Staff Copilot", "sam", "Hello again")]
    sock = (await staff.traffic()).sockets[-1]
    assert sock.url == f"ws://{netloc}/portal/ws/staff"
    assert sock.frames[0] == ("sent", '{"type":"user_message","text":"Hello again"}')
    assert sock.frames[-1] == ("received", '{"type": "end"}')
    assert any(k.lower() == "cookie" and "portal_session" in v for k, v in sock.headers)


@needs_browser
async def test_a_form_says_what_it_needs_and_what_it_holds_but_not_the_values(
    chrome: Chrome, mock_web: tuple[str, Any]
):
    tab = await chrome.open()
    view = await tab.goto(f"http://{mock_web[0]}/form")

    def state(v: PageView) -> dict[str, tuple[bool, bool]]:
        return {e.field: (e.required, e.filled) for e in v.elements if e.field}

    assert state(view) == {
        "name": (True, False),
        "city": (False, True),
        "about": (False, True),
        "country": (False, False),
        "terms": (True, False),
    }
    assert next(e.options for e in view.elements if e.field == "country") == ("Germany", "Austria")
    assert not view.captcha and "Ulm" not in str(view)
    # A label around a field names it without what the field holds or offers.
    assert [e.name for e in view.elements if e.field] == [
        "Name",
        "City",
        "About",
        "Country",
        "I accept the terms",
    ]
    refs = {e.field: e.ref for e in view.elements}
    await tab.fill(refs["name"], "Mira")
    await tab.choose(refs["country"], "Austria")
    await tab.tick(refs["terms"])
    view = await tab.look()
    assert all(filled for _, filled in state(view).values()) and "Mira" not in str(view)
    assert (await tab.goto(f"http://{mock_web[0]}/form?captcha")).captcha


@needs_browser
async def test_are_you_sure_is_answered_by_what_the_step_may_do(chrome: Chrome, mock_web: tuple[str, Any]):
    tab = await chrome.open()
    view = await tab.goto(f"http://{mock_web[0]}/form")
    assert (await tab.click(_ref(view, "Delete It"))).title == "No"
    await tab.allow_writes(True)
    assert (await tab.click(_ref(await tab.look(), "Delete It"))).title == "Yes"


@needs_browser
async def test_a_page_with_unsaved_changes_can_be_left_while_looking(
    chrome: Chrome, mock_web: tuple[str, Any]
):
    tab = await chrome.open()
    view = await tab.goto(f"http://{mock_web[0]}/unsaved")
    await tab.click(_ref(view, "Write"))  # a browser asks only once the page was used
    assert (await tab.goto(f"http://{mock_web[0]}/form")).title == "Form"


@needs_browser
async def test_a_browser_that_is_gone_is_named(chrome: Chrome, mock_web: tuple[str, Any]):
    tab = await chrome.open()
    await tab.close()
    with pytest.raises(BrowserError, match="closed"):
        await tab.goto(f"http://{mock_web[0]}/portal/")


@needs_browser
async def test_a_socket_says_nothing_but_hello_while_looking(chrome: Chrome, mock_web: tuple[str, Any]):
    netloc, app = mock_web
    app.state.frames.clear()
    tab = await chrome.open()
    await tab.goto(f"http://{netloc}/sockets")
    await asyncio.sleep(2)  # past the settle window: the delayed one is due
    view = await tab.click(_ref(await tab.look(), "Send"))
    assert app.state.frames == ['{"type":"connection_init"}', "2"]
    assert ("SEND", f"ws://{netloc}/echo", READ_ONLY) in [
        (r.method, r.url, r.reason) for r in (await tab.traffic()).refused
    ]
    await tab.allow_writes(True)
    await tab.click(_ref(view, "Send"))
    assert app.state.frames[-1] == '{"type":"clicked","text":"hi"}'


@needs_browser
async def test_a_page_that_never_answers_costs_its_tab_only(
    chrome: Chrome, mock_web: tuple[str, Any], monkeypatch: pytest.MonkeyPatch
):
    tab = await chrome.open()
    view = await tab.goto(f"http://{mock_web[0]}/stuck")
    monkeypatch.setattr(chrome_module, "CALL_TIMEOUT_S", 6.0)
    with pytest.raises(BrowserError, match="did not respond"):
        await tab.click(_ref(view, "Hang"))
        await tab.look()
    assert (await tab.goto(f"http://{mock_web[0]}/form")).title == "Form"


@pytest.mark.parametrize(
    ("frame", "opens"),
    [
        ("2", True),
        ("3probe", True),
        ("40", True),
        ('40/chat,{"token":"x"}', True),
        ('{"type":"connection_init","payload":{}}', True),
        ('{"type":"ping"}', True),
        ('{"protocol":"json","version":1}\x1e', True),
        ('42["message","hi"]', False),
        ('{"type":"subscribe","payload":{}}', False),
        ('{"type":"ping","text":"delete everything"}', False),
        ("hello", False),
        (b"2", False),
    ],
)
def test_which_frames_only_open_a_socket(frame: str | bytes, opens: bool):
    assert opens_a_socket(frame) is opens


class _Asked:
    """A page's request for an asset, and what it got."""

    def __init__(self, url: str) -> None:
        self.request: Any = type("R", (), {"url": url, "headers": {}, "resource_type": "image"})()
        self.got: int | str = ""

    async def fulfill(self, *, status: int, **_kw: Any) -> None:
        self.got = status

    async def abort(self, why: str) -> None:
        self.got = why


async def test_an_asset_is_fetched_from_public_addresses_only():
    addresses = {
        "cdn.example.net": ["93.184.216.34"],
        "inside.example.net": ["10.0.0.5"],
        "home.example.net": ["93.184.216.34", "::1"],
        "meta.example.net": ["169.254.169.254"],
    }
    looked_up: list[str] = []
    fetched: list[str] = []

    async def resolve(host: str) -> list[str]:
        looked_up.append(host)
        return addresses[host]

    def answer(request: httpx.Request) -> httpx.Response:
        fetched.append(request.url.host)
        if request.url.path == "/moved":
            return httpx.Response(302, headers={"location": "http://inside.example.net/x.png"})
        if request.url.path == "/broken":
            return httpx.Response(302, headers={"location": "http://cdn.example.net:port/x.png"})
        return httpx.Response(200, content=b"x")

    async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as client:
        tab = _Tab(None, Scope(["app.example.net"]), None, client, PublicNames(resolve))  # type: ignore[arg-type]

        async def get(url: str) -> int | str:
            route = _Asked(url)
            await tab._asset(route)  # type: ignore[arg-type]
            return route.got

        assert await get("http://cdn.example.net/a.png") == 200
        assert await get("http://cdn.example.net/b.png") == 200
        for host in ("inside", "home", "meta"):
            assert await get(f"http://{host}.example.net/a.png") == "failed"
        assert await get("http://cdn.example.net/moved") == "failed"  # every hop is looked at
        assert await get("http://cdn.example.net/broken") == "failed"  # no URL: still answered
        assert await get("http://app.example.net/a.png") == 200  # in scope: wherever it is
    assert fetched == [*["cdn.example.net"] * 4, "app.example.net"]
    assert looked_up.count("cdn.example.net") == 1 and "app.example.net" not in looked_up
    assert NOT_PUBLIC in [r.reason for r in tab._refused]


@needs_browser
async def test_a_login_does_not_follow_a_redirect_to_another_origin():
    """Even to one in scope: the browser repeats the headers it was given on every hop."""
    seen: dict[str, Any] = {}
    here, there = FastAPI(), FastAPI()

    @here.get("/{path:path}")
    async def _here(path: str, request: Request) -> Any:
        seen[f"here/{path}"] = dict(request.headers)
        return RedirectResponse(app_url) if path == "away" else HTMLResponse("<title>Here</title>")

    @there.get("/")
    async def _there(request: Request) -> HTMLResponse:
        seen["there"] = dict(request.headers)
        return HTMLResponse("<title>There</title>")

    with serve(here) as a, serve(there) as b:
        app_url = f"http://localhost:{b}/"
        browser = await Chrome.launch(BrowserOptions.of([f"127.0.0.1:{a}", f"localhost:{b}"]))
        try:
            tab = await browser.open()
            login = {"Authorization": "Bearer secret-token", "X-Api-Key": "secret-key"}
            await tab.log_in([f"http://127.0.0.1:{a}/"], login, {"session": "abc"})
            await tab.log_in([app_url], {}, {"own": "xyz"})
            assert (await tab.goto(f"http://127.0.0.1:{a}/away")).title == "There"
            assert (await tab.goto(f"http://127.0.0.1:{a}/stay")).title == "Here"
        finally:
            await browser.close()
    for path in ("here/away", "here/stay"):
        assert (seen[path]["authorization"], seen[path]["x-api-key"]) == ("Bearer secret-token", "secret-key")
        assert seen[path]["cookie"] == "session=abc"
    assert "secret" not in str(seen["there"]) and seen["there"]["cookie"] == "own=xyz"
