"""A browser without a browser: it reads the demo portal's pages (``vaelqairn.devtools.mock_portal``) over ASGI and does
by hand what their scripts do. It keeps the same scope and read-only rules as the real one, which ``test_browser.py``
tests, so whole sessions on a web application run anywhere and fast."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from dataclasses import replace
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

import httpx

from vaelqairn.browser.driver import BrowserError, BrowserOptions, Element, PageView, Refusal, Traffic
from vaelqairn.browser.scope import judge
from vaelqairn.scope import Scope
from vaelqairn.traffic import Answer, SeenRequest

JPEG = b"\xff\xd8\xff\xe0 a picture"
_JSON = {"content-type": "application/json"}


class _Page(HTMLParser):
    """The elements and the text of a page. What is ``hidden`` is left out until ``shown``."""

    def __init__(self, html: str, base: str, shown: bool) -> None:
        super().__init__()
        self.base, self.shown = base, shown
        self.elements: list[Element] = []
        self.text: list[str] = []
        self.title = self.site = self.token = self.form = self.action = ""
        #: Per form: its method, and what its fields hold from the start.
        self.methods: dict[str, str] = {}
        self.given: dict[tuple[str, str], str] = {}
        self._label_from = 0
        self.scripts: list[str] = []
        self._open: list[dict[str, Any]] = []
        self._in = ""
        self._hidden = 0
        self.feed(html)

    def _add(self, role: str, a: dict[str, str], name: str = "", **kw: Any) -> None:
        self.elements.append(
            Element(
                f"E{len(self.elements) + 1}",
                role,
                name or a.get("aria-label") or a.get("placeholder", ""),
                a.get("type", ""),
                dom_id=a.get("id", ""),
                field=a.get("name", ""),
                placeholder=a.get("placeholder", ""),
                autocomplete=a.get("autocomplete", ""),
                required="required" in a,
                form=self.form,
                action=self.action,
                **kw,
            )
        )

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v or "" for k, v in attrs}
        if tag == "div" and (self._hidden or ("hidden" in a and not self.shown)):
            self._hidden += 1
        if tag == "meta":
            self.site = a["content"] if a.get("property") == "og:site_name" else self.site
            self.token = a["content"] if a.get("name") == "portal-token" else self.token
        elif tag == "form":
            self.form, self.action = f"form{len(self.elements)}", urljoin(self.base, a.get("action", ""))
            self.methods[self.form] = a.get("method", "get").upper()
        elif tag == "input" and not self._hidden:
            role = {"file": "file", "checkbox": "check"}.get(a.get("type", ""), "field")
            value = a.get("value", "") if role == "field" else ""
            self.given[self.form, a.get("name", "")] = value
            self._add(role, {"type": "text", **a}, filled=bool(value) or "checked" in a)
        elif (tag == "textarea" and not self._hidden) or (a.get("contenteditable") and not self._hidden):
            self._add("area", a)
        if tag == "label":
            self._label_from = len(self.elements)
        if tag in ("a", "button", "label", "script", "title", "textarea"):
            self._in = tag
            self._open.append({"tag": tag, "attrs": a, "text": ""})

    def handle_endtag(self, tag: str) -> None:
        if tag == "div" and self._hidden:
            self._hidden -= 1
        if tag == "form":
            self.form = self.action = ""
        if self._open and self._open[-1]["tag"] == tag:
            done, self._in = self._open.pop(), ""
            if tag == "a":
                self._add("link", done["attrs"], done["text"], href=urljoin(self.base, done["attrs"]["href"]))
            elif tag == "button" and not self._hidden:
                self._add("button", done["attrs"], done["text"])
            elif tag == "script":
                self.scripts.append(done["text"])
            elif tag == "title":
                self.title = done["text"]
            elif tag == "textarea" and not self._hidden:
                self.given[self.form, done["attrs"].get("name", "")] = done["text"]
                self.elements[-1] = replace(self.elements[-1], filled=bool(done["text"]))
                self._in = "label" if self._open else ""
            elif tag == "label":
                self.elements[self._label_from :] = [
                    replace(e, name=done["text"].strip()) for e in self.elements[self._label_from :]
                ]

    def handle_data(self, data: str) -> None:
        if self._open:
            self._open[-1]["text"] += data
        # What a field holds is not part of the page's text.
        if data.strip() and self._in not in ("script", "title", "textarea") and not self._hidden:
            self.text.append(data.strip())


class StandInTab:
    def __init__(self, browser: StandInBrowser) -> None:
        self.browser = browser
        self.http = httpx.AsyncClient(transport=browser.transport)
        self.writing = False
        self.seen: list[tuple[SeenRequest, Answer]] = []
        self.refused: list[Refusal] = []
        self.url, self.html, self.status = "about:blank", "", 200
        self._fresh_page()

    def _fresh_page(self) -> None:
        self.shown, self.typed = False, {}
        self.conversation: str | None = None
        self.thread: str | None = None

    # --- requests ------------------------------------------------------------------------------------------
    async def _send(self, method: str, url: str, kind: str, body: str | None = None, **headers: str) -> Any:
        """A request of the page; ``None`` when it was not let through."""
        verdict, why = judge(self.browser.scope, url, method, kind, writing=self.writing)
        if verdict != "allow":
            self.refused.append(Refusal(method, url.split("?", maxsplit=1)[0], why))
            return None
        request = self.http.build_request(method, url, content=body, headers=headers)
        resp = await self.http.send(request)
        seen = SeenRequest(len(self.browser.tabs) * 1000 + len(self.seen) + 1, method, url, kind, body=body)
        seen.headers = [(k, v) for k, v in request.headers.items() if k in ("cookie", *headers)]
        seen.status, seen.done = resp.status_code, True
        seen.content_type = resp.headers.get("content-type", "")
        self.seen.append((seen, Answer(resp.status_code, seen.content_type, resp.text)))
        return resp

    async def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        token = {"x-portal-visit": self.page.token} if self.page.token else {}
        text = json.dumps(body, separators=(",", ":"))
        resp = await self._send("POST", urljoin(self.url, path), "fetch", text, **_JSON, **token)
        return resp.json() if resp is not None else {}

    async def _navigate(self, method: str, url: str, body: str | None = None) -> PageView:
        kind = {"content-type": "application/x-www-form-urlencoded"} if body is not None else {}
        while True:
            resp = await self._send(method, url, "document", body, **kind)
            if resp is None:
                if self.url == "about:blank":
                    raise BrowserError(f"The browser did not open {url}: {self.refused[-1].reason}")
                return self._view()
            if not resp.is_redirect:
                break
            method, body, kind, url = "GET", None, {}, urljoin(url, resp.headers["location"])
        self._fresh_page()
        self.url, self.html, self.status = url, resp.text, resp.status_code
        scripts = " ".join(self.page.scripts)
        if "sendBeacon('/portal/api/visits'" in scripts:
            await self._send("POST", urljoin(url, "/portal/api/visits"), "ping", urlsplit(url).path)
        if "fetch('/portal/api/orders')" in scripts:
            await self._send("GET", urljoin(url, "/portal/api/orders"), "fetch")
        return self._view()

    # --- the page -----------------------------------------------------------------------------------------
    @property
    def page(self) -> _Page:
        return _Page(self.html, self.url, self.shown)

    def _view(self) -> PageView:
        p = self.page
        elements = [
            replace(e, filled=e.filled or bool(self.typed.get(e.dom_id or e.field))) for e in p.elements
        ]
        captcha = "captcha" in self.html.lower()
        return PageView(self.url, p.title, " ".join(p.text), tuple(elements), p.site, self.status, captcha)

    def _element(self, ref: str) -> Element:
        e = self._view().element(ref)
        if e is None:
            raise BrowserError(f"{ref} is no longer on the page.")
        return e

    async def _submit(self, dom_id: str) -> None:
        text = self.typed.pop(dom_id, "").strip()
        if text and dom_id == "chat-text":
            body = {"text": text, "conversation": self.conversation, "page": urlsplit(self.url).path}
            self.conversation = (await self._post("/portal/api/chat", body)).get("conversation")
        elif text and dom_id == "question":
            if not self.thread:
                started = await self._post("/portal/api/threads", {"topic": "advice"})
                self.thread = (started.get("thread") or {}).get("id")
            await self._post(f"/portal/api/threads/{self.thread}/messages", {"q": text})

    # --- what a session can do ----------------------------------------------------------------------------
    async def goto(self, url: str) -> PageView:
        return await self._navigate("GET", url)

    async def look(self) -> PageView:
        return self._view()

    async def click(self, ref: str) -> PageView:
        e = self._element(ref)
        if e.role == "link":
            return await self._navigate("GET", e.href)
        if e.dom_id == "open-chat":
            self.shown = True
        elif e.form and self.page.methods[e.form] == "POST":
            return await self._send_form(e)
        elif e.form:
            await self._submit("chat-text")
        return self._view()

    async def _send_form(self, sender: Element) -> PageView:
        """What a browser does with a form that no script handles. One that lacks a required field stays."""
        page = self.page
        fields = [e for e in self._view().elements if e.form == sender.form and e.field]
        if any(e.required and not e.filled for e in fields):
            return self._view()
        values = {
            e.field: self.typed.get(e.dom_id or e.field, page.given.get((e.form, e.field), ""))
            for e in fields
            if e.role in ("field", "area") or e.filled
        }
        return await self._navigate("POST", sender.action, urlencode(values))

    async def fill(self, ref: str, text: str) -> None:
        e = self._element(ref)
        self.typed[e.dom_id or e.field] = text

    async def choose(self, ref: str, option: str) -> None:
        await self.fill(ref, option)

    async def tick(self, ref: str) -> None:
        await self.fill(ref, "on")

    async def press(self, ref: str, key: str) -> PageView:
        e = self._element(ref)
        if key == "Enter" and e.role == "field" and e.form and self.page.methods[e.form] == "POST":
            return await self._send_form(e)
        if key == "Enter" and e.role == "field":
            await self._submit(e.dom_id)
        return self._view()

    async def allow_writes(self, on: bool) -> None:
        self.writing = on

    async def traffic(self, *, clear: bool = False) -> Traffic:
        out = Traffic([r for r, _ in self.seen], [], list(self.refused))
        if clear:
            self.seen, self.refused = [], []
        return out

    async def answer(self, request_id: int) -> Answer | None:
        return next((a for r, a in self.seen if r.id == request_id), None)

    async def screenshot(self) -> bytes:
        return JPEG

    async def close(self) -> None:
        await self.http.aclose()


class StandInBrowser:
    def __init__(self, options: BrowserOptions, transport: httpx.AsyncBaseTransport) -> None:
        self.options, self.transport = options, transport
        self.scope = options.limits()
        self.tabs: list[StandInTab] = []
        self.closed = False

    async def open(self) -> StandInTab:
        self.tabs.append(StandInTab(self))
        return self.tabs[-1]

    async def limit(self, within: Scope | None) -> None:
        self.options = replace(self.options, within=within)
        self.scope = self.options.limits()

    async def close(self) -> None:
        self.closed = True
        for tab in self.tabs:
            await tab.close()


def opener(
    transport: httpx.AsyncBaseTransport, opened: list[StandInBrowser]
) -> Callable[[BrowserOptions], Awaitable[StandInBrowser]]:
    """What the session manager opens instead of Chrome; every browser it opened is in ``opened``."""

    async def launch(options: BrowserOptions) -> StandInBrowser:
        opened.append(StandInBrowser(options, transport))
        return opened[-1]

    return launch
