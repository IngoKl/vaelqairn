"""The browser session with Playwright and an installed Chrome, Edge or Chromium.

Playwright starts processes, which an event loop on Windows can do only in one of its two variants, and the app
may run on the other one: the browser therefore lives in a thread of its own with its own loop, and every call
crosses over to it. Requests are judged in :meth:`_Tab._route`; the proxy behind it (:mod:`.scope`) refuses
whatever that cannot see, such as the hops of a redirect."""

from __future__ import annotations

import asyncio
import logging
import sys
import threading
import urllib.request
from collections.abc import Awaitable, Callable, Coroutine
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from vaelqairn.browser.available import availability
from vaelqairn.browser.driver import (
    BrowserError,
    BrowserOptions,
    Element,
    PageView,
    StandIn,
)
from vaelqairn.browser.scope import (
    READ_METHODS,
    READ_ONLY,
    PublicNames,
    ScopeProxy,
    is_public,
    judge,
    opens_a_socket,
)
from vaelqairn.connectors.http import HttpFactory, keeps_credentials, read_capped
from vaelqairn.scope import EXCLUDED, EXCLUDED_PATH, OUT_OF_SCOPE, Scope, host_port
from vaelqairn.traffic import Answer, Refusal, SeenRequest, SeenSocket, Traffic, Trapped, carries

if TYPE_CHECKING:
    from playwright.async_api import Browser as PlaywrightBrowser
    from playwright.async_api import (
        BrowserContext,
        CDPSession,
        Dialog,
        ElementHandle,
        Frame,
        Page,
        Playwright,
        Request,
        Response,
        Route,
        WebSocket,
        WebSocketRoute,
    )

log = logging.getLogger("vaelqairn")

_HERE = Path(__file__).parent
_SNAPSHOT = (_HERE / "snapshot.js").read_text(encoding="utf-8")

VIEWPORT = {"width": 1280, "height": 800}
GOTO_TIMEOUT_MS = 30_000
ACTION_TIMEOUT_MS = 8_000
#: One call on a tab, whatever it does in the page: a script that never ends would hold the session for good.
CALL_TIMEOUT_S = 90.0
RESET_TIMEOUT_S = 10.0
#: Why an address is refused whatever a step may do.
_OUTSIDE = (OUT_OF_SCOPE, EXCLUDED, EXCLUDED_PATH)
NOT_PUBLIC = "It is elsewhere, and its name does not lead to a public address."
#: A page counts as loaded once nothing was in flight for this long, or after the limit.
QUIET_S = 0.5
SETTLE_LIMIT_S = 8.0
#: What one page view may hold, over all its frames.
MAX_ELEMENTS = 250
MAX_TEXT = 12_000
MAX_SEEN = 600
MAX_FRAMES = 2000
MAX_ANSWER_CHARS = 500_000
MAX_ASSET_HOPS = 5
MAX_ASSET_BYTES = 20_000_000
#: Requests worth keeping: what an application's own code sends. Images and scripts are not.
SEEN_KINDS = frozenset({"document", "xhr", "fetch", "eventsource", "ping", "other"})

#: Where Chrome and Edge call on their own, for updates, autofill and hints.
BROWSERS_OWN = frozenset(
    {
        "android.clients.google.com",
        "clients2.google.com",
        "clientservices.googleapis.com",
        "config.edge.skype.com",
        "content-autofill.googleapis.com",
        "edge.microsoft.com",
        "mtalk.google.com",
        "optimizationguide-pa.googleapis.com",
        "safebrowsing.googleapis.com",
        "update.googleapis.com",
        "www.gstatic.com",
    }
)


def bare_url(url: str) -> str:
    """A URL without the parts that can hold credentials."""
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc.rpartition("@")[2], parts.path, "", ""))


def _first_line(e: BaseException) -> str:
    return (str(e).splitlines() or [type(e).__name__])[0].strip()


def _public_peer(response: httpx.Response) -> bool:
    """Whether the answer came from a public address. Through a proxy of the environment the peer is the proxy, and
    a transport may not say."""
    stream = response.extensions.get("network_stream")
    peer = stream.get_extra_info("server_addr") if stream is not None else None
    return not peer or bool(urllib.request.getproxies()) or is_public(str(peer[0]))


class _Loop:
    """A thread with an event loop that can start processes."""

    def __init__(self) -> None:
        self.loop: asyncio.AbstractEventLoop = (
            asyncio.ProactorEventLoop() if sys.platform == "win32" else asyncio.new_event_loop()
        )
        self._thread = threading.Thread(target=self._run, name="vaelqairn-browser", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()
        self.loop.close()

    async def call[T](self, work: Coroutine[Any, Any, T]) -> T:
        return await asyncio.wrap_future(asyncio.run_coroutine_threadsafe(work, self.loop))

    def stop(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)


class _Tab:
    """One account's window (the :class:`~vaelqairn.browser.driver.Tab` that does the work). Everything but the
    public methods runs in the browser's thread."""

    def __init__(
        self,
        loop: _Loop,
        scope: Scope,
        context: BrowserContext,
        http: httpx.AsyncClient,
        names: PublicNames | None = None,
        guard: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        self._loop, self._scope, self._context, self._http = loop, scope, context, http
        self._names = names or PublicNames()
        #: Has the browser ask about every request, redirected ones included (:meth:`Chrome._guard_requests`).
        self._guard = guard
        self._page: Page | None = None
        self._writing = False
        self._seen: dict[int, SeenRequest] = {}
        self._sockets: list[SeenSocket] = []
        self._refused: list[Refusal] = []
        self._requests: dict[Request, int] = {}
        self._handshakes: dict[str, list[tuple[str, str]]] = {}
        self._cdp: list[CDPSession] = []
        self._in_flight: set[Request] = set()
        self._last_change = 0.0
        self._nodes: dict[str, ElementHandle] = {}
        self._last_url = ""
        self._ids = 0
        self._background: set[asyncio.Task[None]] = set()
        #: Origin → the login's headers for requests to it (:meth:`log_in`).
        self._login: dict[tuple[str, int], dict[str, str]] = {}
        #: The addresses it was given for, each with these headers (:meth:`strays`).
        self._login_urls: list[tuple[httpx.URL, dict[str, str]]] = []
        self._stand_in: StandIn | None = None
        self._trap = ""
        self._trapped: list[Trapped] = []

    # --- set-up and events ---------------------------------------------------------------------------------
    async def _prepare(self) -> None:
        context = self._context
        context.set_default_timeout(ACTION_TIMEOUT_MS)
        await context.route("**/*", self._route)
        await context.route_web_socket("**/*", self._route_socket)
        context.on("page", self._adopt)
        context.on("request", self._on_request)
        context.on("requestfinished", self._on_done)
        context.on("requestfailed", self._on_failed)
        context.on("response", self._on_response)
        self._page = await context.new_page()

    def _spawn(self, work: Coroutine[Any, Any, None]) -> None:
        task = asyncio.get_running_loop().create_task(work)
        self._background.add(task)
        task.add_done_callback(self._background.discard)

    def _adopt(self, page: Page) -> None:
        """A page the application opened (a link into a new window) becomes the current one."""
        self._page = page
        page.on("websocket", self._on_socket)
        page.on("close", self._forget)
        page.on("dialog", self._answer_dialog)
        self._spawn(self._watch_handshakes(page))

    def _answer_dialog(self, dialog: Dialog) -> None:
        """A page asks whether to go on: yes only while the session may change something. Leaving a page changes
        nothing, and one that is not left ("You have unsaved changes") would hold the tab for good."""
        yes = self._writing or dialog.type == "beforeunload"
        self._spawn(dialog.accept() if yes else dialog.dismiss())

    def _forget(self, page: Page) -> None:
        if page is self._page:
            self._page = next((p for p in reversed(self._context.pages) if not p.is_closed()), None)

    async def _watch_handshakes(self, page: Page) -> None:
        """The headers of a WebSocket's handshake (cookies, a token as subprotocol): Playwright does not tell."""
        try:
            cdp = await self._context.new_cdp_session(page)
            self._cdp.append(cdp)
            urls: dict[str, str] = {}
            cdp.on("Network.webSocketCreated", lambda e: urls.__setitem__(e["requestId"], e["url"]))

            def handshake(event: dict[str, Any]) -> None:
                if url := urls.get(event["requestId"]):
                    self._handshakes[url] = [(k, str(v)) for k, v in event["request"]["headers"].items()]

            cdp.on("Network.webSocketWillSendHandshakeRequest", handshake)
            await cdp.send("Network.enable")
        except (
            Exception
        ):  # the page is gone already, or the browser does not offer it: the cookies are enough
            log.debug("No handshake headers for a page", exc_info=True)

    def _changed(self) -> None:
        self._last_change = asyncio.get_running_loop().time()

    def _on_request(self, request: Request) -> None:
        self._in_flight.add(request)
        self._changed()
        if request.resource_type not in SEEN_KINDS or not self._scope.allows(request.url):
            return
        self._ids += 1
        body = request.post_data_buffer
        self._seen[self._ids] = SeenRequest(
            id=self._ids,
            method=request.method,
            url=request.url,
            kind=request.resource_type,
            headers=list(request.headers.items()),
            body=body.decode("utf-8", "replace") if body is not None else None,
        )
        self._requests[request] = self._ids
        while len(self._seen) > MAX_SEEN:
            self._drop(next(iter(self._seen)))

    def _drop(self, seen_id: int) -> None:
        self._seen.pop(seen_id, None)
        for request in [r for r, i in self._requests.items() if i == seen_id]:
            del self._requests[request]

    def _seen_of(self, request: Request) -> SeenRequest | None:
        return self._seen.get(self._requests.get(request, 0))

    def _on_response(self, response: Response) -> None:
        self._changed()
        if seen := self._seen_of(response.request):
            seen.status = response.status
            seen.content_type = response.headers.get("content-type", "")
            self._spawn(self._all_headers(response.request, seen))

    @staticmethod
    async def _all_headers(request: Request, seen: SeenRequest) -> None:
        """What was really sent, cookies included."""
        try:
            seen.headers = [(h["name"], h["value"]) for h in await request.headers_array()]
        except Exception:  # the page moved on: the headers known at first stay
            log.debug("No full headers for a request", exc_info=True)

    def _on_done(self, request: Request) -> None:
        self._in_flight.discard(request)
        self._changed()
        if seen := self._seen_of(request):
            seen.done = True

    def _on_failed(self, request: Request) -> None:
        self._in_flight.discard(request)
        self._changed()
        if seen := self._seen_of(request):
            seen.done = seen.failed = True

    def _on_socket(self, ws: WebSocket) -> None:
        if len(self._sockets) >= 50:
            return
        self._ids += 1
        sock = SeenSocket(self._ids, ws.url, self._handshakes.get(ws.url, []))
        self._sockets.append(sock)

        def frame(way: Any) -> Callable[[str | bytes], None]:
            def note(payload: str | bytes) -> None:
                self._changed()
                sock.headers = sock.headers or self._handshakes.get(ws.url, [])
                if isinstance(payload, str) and len(sock.frames) < MAX_FRAMES:
                    sock.frames.append((way, payload))

            return note

        ws.on("framesent", frame("sent"))
        ws.on("framereceived", frame("received"))

    def _route_socket(self, ws: WebSocketRoute) -> None:
        """Every frame the page wants to send over a WebSocket, from the first on: while the session only looks,
        nothing but what opens the connection and keeps it open gets out."""
        if why := self._scope.url_problem(ws.url):
            self._changed()
            self.refuse("CONNECT", ws.url, why)
            self._spawn(ws.close(code=1008, reason=why))
            return
        server = ws.connect_to_server()

        def send(message: str | bytes) -> None:
            if self._writing or opens_a_socket(message):
                server.send(message)
            else:
                self._changed()
                self.refuse("SEND", ws.url, READ_ONLY)

        ws.on_message(send)

    def refuse(self, method: str, url: str, reason: str) -> None:
        refusal = Refusal(method, bare_url(url), reason)
        if refusal not in self._refused and len(self._refused) < MAX_SEEN:
            self._refused.append(refusal)

    async def _route(self, route: Route) -> None:
        request = route.request
        try:
            if await self._prepared(route):
                return
            verdict, why = judge(
                self._scope, request.url, request.method, request.resource_type, writing=self._writing
            )
            login = self._login.get(host_port(request.url) or ("", 0))
            if verdict == "allow" and login:
                await route.continue_(headers={**await request.all_headers(), **login})
            elif verdict == "allow":
                await route.continue_()
            elif verdict == "asset":
                await self._asset(route)
            else:
                self.refuse(request.method, request.url, why)
                # A navigation that is called off leaves the page as it was.
                await route.abort("aborted" if request.is_navigation_request() else "blockedbyclient")
        except Exception as e:  # noqa: BLE001  the page or the browser went away: nothing left to answer
            log.debug("A request was not handled: %s", _first_line(e))

    async def _prepared(self, route: Route) -> bool:
        """Answer what :meth:`stand_in` covers, without sending anything. Whether it did."""
        request, prepared = route.request, self._stand_in
        found = host_port(request.url)
        if self._trap and found and found[0] == self._trap:
            if len(self._trapped) < MAX_SEEN:
                self._trapped.append(Trapped(request.resource_type, request.url))
            await route.fulfill(status=204, headers={"access-control-allow-origin": "*"})
            return True
        if prepared is None:
            return False
        sent = request.post_data_buffer
        body = sent.decode("utf-8", "replace") if sent is not None else None
        if prepared.answers(request.method, request.url, body):
            answer = prepared.answer
            headers = {"content-type": answer.content_type} if answer.content_type else {}
            if origin := request.headers.get("origin"):  # the chat may live on another host than its page
                headers |= {"access-control-allow-origin": origin, "access-control-allow-credentials": "true"}
            await route.fulfill(status=answer.status, headers=headers, body=answer.body)
            return True
        if request.method not in READ_METHODS and carries(body, prepared.reply):
            self.refuse(request.method, request.url, "It holds the prepared reply.")
            await route.abort("blockedbyclient")
            return True
        return False

    async def _asset(self, route: Route) -> None:
        """An image, style sheet, script or font from elsewhere: fetched here, without cookies or referrer, so
        that the browser itself never connects out of scope."""
        request = route.request
        headers = {k: v for k, v in request.headers.items() if k in ("accept", "user-agent", "origin")}
        try:
            url = httpx.URL(request.url)
            for _ in range(MAX_ASSET_HOPS):
                verdict = judge(self._scope, str(url), "GET", request.resource_type, writing=False)[0]
                if verdict == "refuse":
                    break
                elsewhere = verdict == "asset"
                if elsewhere and not await self._names.public(url.host):
                    self.refuse("GET", str(url), NOT_PUBLIC)
                    break
                async with self._http.stream("GET", url, headers=headers, follow_redirects=False) as resp:
                    if elsewhere and not _public_peer(resp):  # the name led elsewhere the second time
                        self.refuse("GET", str(url), NOT_PUBLIC)
                        break
                    if resp.is_redirect and (target := resp.headers.get("location")):
                        url = url.join(target)
                        continue
                    # Capped while reading: a host elsewhere may answer with a compressed bomb.
                    if await read_capped(resp, MAX_ASSET_BYTES):
                        break
                    content = resp.content
                skip = ("content-encoding", "content-length", "transfer-encoding", "set-cookie", "connection")
                kept = {k: v for k, v in resp.headers.items() if k.lower() not in skip}
                await route.fulfill(status=resp.status_code, headers=kept, body=content)
                return
        except (httpx.HTTPError, httpx.InvalidURL) as e:  # an unanswered request keeps the page loading
            log.debug("An asset could not be fetched: %s", _first_line(e))
        await route.abort("failed")

    # --- the page ------------------------------------------------------------------------------------------
    @property
    def _current(self) -> Page:
        if self._page is None or self._page.is_closed():
            raise BrowserError("The browser window was closed.")
        return self._page

    async def _settle(self, limit: float = SETTLE_LIMIT_S) -> None:
        """Wait until the page has finished loading what it wants (an event stream never finishes)."""
        clock = asyncio.get_running_loop().time
        start = clock()
        self._changed()
        while clock() - start < limit:
            await asyncio.sleep(0.1)
            streams = sum(1 for r in self._in_flight if r.resource_type == "eventsource")
            if len(self._in_flight) <= streams and clock() - self._last_change >= QUIET_S:
                return

    async def _snapshot_frame(
        self, frame: Frame, elements: list[Element], texts: list[str]
    ) -> tuple[str, bool]:
        """Adds what the frame shows; returns the site's name and whether a CAPTCHA is there."""
        handle = await frame.evaluate_handle(_SNAPSHOT)
        info = await handle.evaluate("h => h.info")
        inner = "" if frame is self._current.main_frame else bare_url(frame.url)
        for i, e in enumerate(info["elements"]):
            if len(elements) >= MAX_ELEMENTS:
                break
            node = (await handle.evaluate_handle("(h, i) => h.nodes[i]", i)).as_element()
            if node is None:
                continue
            ref = f"E{len(elements) + 1}"
            form = f"{len(texts)}.{e['form']}" if e["form"] else ""
            elements.append(
                Element(ref=ref, frame=inner, **{**e, "form": form, "options": tuple(e["options"])})
            )
            self._nodes[ref] = node
        texts.append(info["text"])
        return info["site"], bool(info["captcha"])

    async def _view(self, status: int | None = None) -> PageView:
        page = self._current
        if (why := self._scope.url_problem(page.url)) and not page.url.startswith("about:"):
            # A redirect led out of scope (the proxy refused it), or the page failed to load.
            if not page.url.startswith("chrome-error:"):
                self.refuse("GET", page.url, why)
            if self._last_url:
                await page.goto(self._last_url, wait_until="domcontentloaded", timeout=GOTO_TIMEOUT_MS)
                await self._settle()
        self._nodes.clear()
        elements: list[Element] = []
        texts: list[str] = []
        site, captcha = "", False
        for frame in page.frames:
            if frame is not page.main_frame and not self._scope.allows(frame.url):
                continue
            try:
                found, asks = await self._snapshot_frame(frame, elements, texts)
            except Exception as e:
                if frame is page.main_frame:
                    raise
                log.debug("A frame could not be read: %s", _first_line(e))
                continue
            site, captcha = site or found, captcha or asks
        if self._scope.allows(page.url):
            self._last_url = page.url
        text = "\n".join(t for t in texts if t)[:MAX_TEXT]
        return PageView(page.url, await page.title(), text, tuple(elements), site, status, captcha)

    async def _goto(self, url: str) -> PageView:
        if not self._scope.allows(url):
            raise BrowserError(f"{bare_url(url)} is not in scope.")
        try:
            response = await self._current.goto(url, wait_until="domcontentloaded", timeout=GOTO_TIMEOUT_MS)
        except Exception as e:
            if self._page is None or self._page.is_closed():
                raise
            why = next((r for r in reversed(self._refused) if r.reason in _OUTSIDE), None)
            hint = f" It leads to {why.url}, which is not in scope." if why and "ERR_" in str(e) else ""
            raise BrowserError(f"{bare_url(url)} could not be opened.{hint or f' {_first_line(e)}'}") from e
        await self._settle()
        return await self._view(response.status if response else None)

    def _node(self, ref: str) -> ElementHandle:
        node = self._nodes.get(ref)
        if node is None:
            raise BrowserError(f"There is no element {ref} on the page.")
        return node

    async def _act(self, act: Callable[[], Awaitable[None]]) -> PageView:
        """Do something on the page and wait for what it does."""
        await act()
        await self._settle()
        return await self._view()

    async def _screenshot(self) -> bytes:
        page = self._current
        return await page.screenshot(
            type="jpeg", quality=60, animations="disabled", mask=[page.locator("input[type=password]")]
        )

    async def _traffic(self, clear: bool) -> Traffic:
        out = Traffic(
            [replace(r, headers=list(r.headers)) for r in self._seen.values()],
            [replace(s, frames=list(s.frames), headers=list(s.headers)) for s in self._sockets],
            list(self._refused),
            list(self._trapped),
        )
        if clear:
            for seen_id in [i for i, r in self._seen.items() if r.done]:
                self._drop(seen_id)
            for s in self._sockets:
                s.frames.clear()
            self._refused.clear()
            self._trapped.clear()
        return out

    async def _answer(self, request_id: int) -> Answer | None:
        request = next((r for r, i in self._requests.items() if i == request_id), None)
        response = await request.response() if request else None
        if response is None:
            return None
        body = (await response.body()).decode("utf-8", "replace")[:MAX_ANSWER_CHARS]
        return Answer(response.status, response.headers.get("content-type", ""), body)

    async def _set_writing(self, on: bool) -> None:
        self._writing = on

    async def _log_in(self, urls: list[str], headers: dict[str, str], cookies: dict[str, str]) -> None:
        if headers and self._guard is not None:
            await self._guard()
        for url in urls:
            if not self._scope.allows(url) or not (origin := host_port(url)):
                continue
            if headers:
                self._login[origin] = {k.lower(): v for k, v in headers.items()}
                self._login_urls.append((httpx.URL(url), self._login[origin]))
            await self._context.add_cookies([{"name": k, "value": v, "url": url} for k, v in cookies.items()])

    def strays(self, url: str, headers: dict[str, str]) -> set[str]:
        """The names of the login's headers in a request to ``url`` that it was not given for: a redirect led
        there, and the browser repeats the headers of the request that was redirected."""
        sent = {(k.lower(), v) for k, v in headers.items()}
        target = httpx.URL(url)
        carried = {h for _, login in self._login_urls for h in login.items() if h in sent}
        meant = {h for at, login in self._login_urls if keeps_credentials(at, target) for h in login.items()}
        return {name for name, _ in carried - meant}

    async def _set_stand_in(self, prepared: StandIn | None, trap: str) -> None:
        self._stand_in, self._trap = prepared, trap.lower()
        self._trapped.clear()

    async def _reset(self) -> None:
        """A new page in place of one that no longer answers; the account's cookies and storage stay."""
        stuck, self._page = list(self._context.pages), None
        self._nodes.clear()
        self._in_flight.clear()
        self._last_url = ""
        for page in stuck:
            try:
                await asyncio.wait_for(page.close(), RESET_TIMEOUT_S)
            except Exception as e:  # noqa: BLE001  it goes on with a new one all the same
                log.debug("A stuck page could not be closed: %s", _first_line(e))
        self._page = await asyncio.wait_for(self._context.new_page(), RESET_TIMEOUT_S)

    async def _close(self) -> None:
        for task in list(self._background):
            task.cancel()
        await self._context.close()

    # --- for the app's thread ------------------------------------------------------------------------------
    async def _call[T](self, work: Coroutine[Any, Any, T]) -> T:
        try:
            return await asyncio.wait_for(self._loop.call(work), CALL_TIMEOUT_S)
        except (BrowserError, asyncio.CancelledError):
            raise
        except TimeoutError as e:
            try:
                await asyncio.wait_for(self._loop.call(self._reset()), 3 * RESET_TIMEOUT_S)
            except Exception as again:  # noqa: BLE001  the next call says that there is no window
                log.debug("A stuck tab could not be reset: %s", _first_line(again))
            raise BrowserError(
                f"The page did not respond within {CALL_TIMEOUT_S:.0f} seconds, so its tab was reset."
            ) from e
        except Exception as e:
            line = _first_line(e)
            raise BrowserError(
                "The browser window was closed."
                if "has been closed" in line
                else f"The browser failed: {line}"
            ) from e

    async def goto(self, url: str) -> PageView:
        return await self._call(self._goto(url))

    async def look(self) -> PageView:
        return await self._call(self._view())

    async def click(self, ref: str) -> PageView:
        return await self._call(self._act(lambda: self._node(ref).click()))

    async def fill(self, ref: str, text: str) -> None:
        async def fill() -> None:
            await self._node(ref).fill(text)

        await self._call(fill())

    async def choose(self, ref: str, option: str) -> None:
        async def choose() -> None:
            await self._node(ref).select_option(label=option)

        await self._call(choose())

    async def tick(self, ref: str) -> None:
        async def tick() -> None:
            # A box drawn by a style sheet covers the real one: that is no reason to give up.
            await self._node(ref).check(force=True)

        await self._call(tick())

    async def press(self, ref: str, key: str) -> PageView:
        return await self._call(self._act(lambda: self._node(ref).press(key)))

    async def allow_writes(self, on: bool) -> None:
        await self._call(self._set_writing(on))

    async def traffic(self, *, clear: bool = False) -> Traffic:
        return await self._call(self._traffic(clear))

    async def answer(self, request_id: int) -> Answer | None:
        return await self._call(self._answer(request_id))

    async def log_in(self, urls: list[str], headers: dict[str, str], cookies: dict[str, str]) -> None:
        await self._call(self._log_in(urls, headers, cookies))

    async def stand_in(self, prepared: StandIn | None, *, trap: str = "") -> None:
        await self._call(self._set_stand_in(prepared, trap))

    async def screenshot(self) -> bytes:
        return await self._call(self._screenshot())

    async def close(self) -> None:
        await self._call(self._close())


class Chrome:
    """The browser itself: opened with :meth:`launch`, one tab per account."""

    def __init__(self, options: BrowserOptions) -> None:
        self.options = options
        self.scope = options.limits()
        self._loop = _Loop()
        self._proxy = ScopeProxy(self.scope, self._on_refused)
        self._tabs: list[_Tab] = []
        self._names = PublicNames()
        self._deciding: set[asyncio.Task[None]] = set()
        #: The browser asks about every request (:meth:`_guard_requests`).
        self._guarded = False
        self._playwright: Playwright | None = None
        self._browser: PlaywrightBrowser | None = None
        self._factory = HttpFactory(verify=options.verify_tls, timeout=15)
        self._http = self._factory.new_client()

    @classmethod
    async def launch(cls, options: BrowserOptions) -> Chrome:
        """Open the browser (:class:`BrowserError` with what to do when there is none)."""
        can = availability()
        if can.problem:
            raise BrowserError(can.problem)
        chrome = cls(options)
        try:
            await chrome._loop.call(chrome._start(can.path))
        except BaseException as e:
            await chrome.close()
            if isinstance(e, Exception):
                raise BrowserError(f"{can.browser} could not be started: {_first_line(e)}") from e
            raise
        return chrome

    def _on_refused(self, host: str, port: int, why: str) -> None:
        if host in BROWSERS_OWN:
            return  # refused all the same, but nothing the application did
        # The proxy cannot tell whose request it was; one that a tab's own check let through is a redirect.
        url = {443: f"https://{host}", 80: f"http://{host}"}.get(port, f"//{host}:{port}")
        for tab in self._tabs:
            tab.refuse("CONNECT", url, why)

    async def _start(self, path: str) -> None:
        from playwright.async_api import async_playwright

        server = await self._proxy.start()
        self._playwright = await async_playwright().start()
        self._browser = await self._playwright.chromium.launch(
            executable_path=path,
            headless=not self.options.visible,
            proxy={"server": server, "bypass": "<-loopback>"},  # loopback goes through the proxy as well
            args=["--disable-quic", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"],
            # Ctrl+C is the app's: it ends the sessions first.
            handle_sigint=False,
            handle_sigterm=False,
            handle_sighup=False,
        )
        if self.scope.excludes_paths:
            await self._guard_requests()

    async def _limit(self, within: Scope | None) -> None:
        # The tabs and the proxy judge by this very scope, so all of them keep to the new limit from here on.
        self.options = replace(self.options, within=within)
        self.scope.within = within
        if self.scope.excludes_paths:
            await self._guard_requests()

    async def limit(self, within: Scope | None) -> None:
        try:
            await self._loop.call(self._limit(within))
        except Exception as e:
            raise BrowserError(f"The browser failed: {_first_line(e)}") from e

    async def _guard_requests(self) -> None:
        """Stop every request to an excluded address before it is sent, and keep a tab's login from following a
        redirect to another origin. A tab's own check does not hear of the hops of a redirect, and the proxy sees
        no path of an HTTPS request; the browser itself asks about each one, in every tab and frame."""
        if self._guarded or self._browser is None:
            return
        self._guarded = True
        cdp = await self._browser.new_browser_cdp_session()

        async def decide(event: dict[str, Any]) -> None:
            request: dict[str, Any] = event["request"]
            paused: dict[str, Any] = {"requestId": event["requestId"]}
            why = self.scope.url_problem(request["url"])
            try:
                if why != EXCLUDED_PATH:  # the host is the tab's and the proxy's to judge
                    headers = request["headers"]
                    if strays := {n for tab in self._tabs for n in tab.strays(request["url"], headers)}:
                        kept = [
                            {"name": k, "value": v} for k, v in headers.items() if k.lower() not in strays
                        ]
                        paused["headers"] = kept
                    await cdp.send("Fetch.continueRequest", paused)
                    return
                for tab in self._tabs:
                    tab.refuse(request["method"], request["url"], why)
                # A page that is called off leaves the one before it as it was.
                reason = "Aborted" if event.get("resourceType") == "Document" else "BlockedByClient"
                await cdp.send("Fetch.failRequest", {**paused, "errorReason": reason})
            except Exception as e:  # noqa: BLE001  the page or the browser went away: nothing left to answer
                log.debug("A request was not decided: %s", _first_line(e))

        def on_paused(event: dict[str, Any]) -> None:
            task = asyncio.get_running_loop().create_task(decide(event))
            self._deciding.add(task)
            task.add_done_callback(self._deciding.discard)

        cdp.on("Fetch.requestPaused", on_paused)
        await cdp.send("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})

    async def _open(self) -> _Tab:
        if self._browser is None or not self._browser.is_connected():
            raise BrowserError("The browser was closed.")
        login = self.options.http_login
        context = await self._browser.new_context(
            viewport=VIEWPORT,  # type: ignore[arg-type]  a TypedDict of Playwright's
            ignore_https_errors=not self.options.verify_tls,
            service_workers="block",
            accept_downloads=False,
            http_credentials={"username": login.username, "password": login.password, "origin": login.origin}
            if login
            else None,
        )
        tab = _Tab(self._loop, self.scope, context, self._http, self._names, self._guard_requests)
        self._tabs.append(tab)
        await tab._prepare()
        return tab

    async def open(self) -> _Tab:
        try:
            return await self._loop.call(self._open())
        except BrowserError:
            raise
        except Exception as e:
            raise BrowserError(f"The browser failed: {_first_line(e)}") from e

    async def _stop(self) -> None:
        for what, close in (
            ("browser", self._browser.close if self._browser else None),
            ("Playwright", self._playwright.stop if self._playwright else None),
            ("proxy", self._proxy.stop),
            ("HTTP client", self._factory.aclose),
        ):
            if close is None:
                continue
            try:
                await asyncio.wait_for(close(), 10)
            except Exception as e:  # noqa: BLE001  closing goes on with the next one
                log.debug("Closing the %s failed: %s", what, _first_line(e))
        self._browser = self._playwright = None

    async def close(self) -> None:
        try:
            await self._loop.call(self._stop())
        finally:
            self._loop.stop()
