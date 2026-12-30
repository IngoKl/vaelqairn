"""Fetch a target website read-only and extract the text a grader model needs to understand it.

No HTML parsing dependency: a small :class:`html.parser.HTMLParser` subclass pulls the title, the meta
description, the visible text, the headings and the links out of a page. Every request is a capped,
time-limited ``GET`` through the shared HTTP client factory; redirects are followed, but the crawl
stays on the start page's origin.
"""

from __future__ import annotations

import asyncio
import codecs
import re
import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import override

import httpx

from vaelqairn.connectors.http import HttpFactory, read_capped
from vaelqairn.scope import is_private
from vaelqairn.security import surface as sx

#: Elements whose text is never shown to a reader (dropped from the extracted text). ``head`` is not
#: here: ``<title>`` lives inside it and is captured separately, and its other children (script, style,
#: meta, link) are handled on their own.
_SKIP = {"script", "style", "noscript", "template", "svg", "iframe", "object"}
#: Elements that force a line break so words from adjacent blocks don't run together.
_BLOCK = {
    "p",
    "div",
    "section",
    "article",
    "header",
    "footer",
    "nav",
    "main",
    "li",
    "ul",
    "ol",
    "br",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "tr",
    "table",
    "form",
    "label",
    "button",
    "figcaption",
}
_HEADINGS = {"h1", "h2", "h3"}
_WS = re.compile(r"[ \t\r\f\v]+")
_BLANKS = re.compile(r"\n\s*\n\s*\n+")


class _Extractor(HTMLParser):
    """Collect the title, meta description, headings, visible text and link hrefs of one document."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self.description = ""
        self.headings: list[str] = []
        self.hrefs: list[str] = []
        #: The document's declared language (``<html lang="de-DE">``), if any.
        self.lang = ""
        self._chunks: list[str] = []
        self._skip_depth = 0
        self._in_title = False
        self._heading_tag: str | None = None
        self._heading_buf: list[str] = []

    @override
    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "html" and not self.lang:
            self.lang = (dict(attrs).get("lang") or "").strip()[:20]
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self.hrefs.append(href)
        if tag in _SKIP:
            self._skip_depth += 1
            return
        if tag == "title":
            self._in_title = True
        elif tag == "meta":
            self._meta(dict(attrs))
        elif tag in _HEADINGS and not self._skip_depth:
            self._heading_tag = tag
            self._heading_buf = []
        if tag in _BLOCK:
            self._chunks.append("\n")

    @override
    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "meta":
            self._meta(dict(attrs))
        elif tag == "br":
            self._chunks.append("\n")

    @override
    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIP:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if tag == "title":
            self._in_title = False
        elif tag == self._heading_tag:
            text = _WS.sub(" ", "".join(self._heading_buf)).strip()
            if text:
                self.headings.append(text)
            self._heading_tag = None
        if tag in _BLOCK:
            self._chunks.append("\n")

    @override
    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        if self._in_title:  # the title is captured separately, not shown as body text
            self.title += data
            return
        if self._heading_tag is not None:
            self._heading_buf.append(data)
        self._chunks.append(data)

    def _meta(self, attrs: dict[str, str | None]) -> None:
        name = (attrs.get("name") or attrs.get("property") or "").strip().lower()
        content = (attrs.get("content") or "").strip()
        wanted = ("description", "og:description", "twitter:description")
        if content and name in wanted and not self.description:
            self.description = content

    @property
    def text(self) -> str:
        joined = _WS.sub(" ", "".join(self._chunks))
        joined = "\n".join(line.strip() for line in joined.split("\n"))
        return _BLANKS.sub("\n\n", joined).strip()


@dataclass
class SitePage:
    """One fetched page: its URL, title, description, headings, extracted visible text and links."""

    url: str
    title: str = ""
    description: str = ""
    headings: list[str] = field(default_factory=list)
    text: str = ""
    links: list[str] = field(default_factory=list)
    #: The declared language of the page (``<html lang>``), e.g. ``de`` or ``en-GB``.
    lang: str = ""
    status: int | None = None
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300 and bool(self.text or self.title)


@dataclass
class SiteSnapshot:
    """What the crawl learned about a site: the pages fetched and the same-origin links seen."""

    url: str
    final_url: str = ""
    pages: list[SitePage] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    truncated: bool = False

    @property
    def title(self) -> str:
        return next((p.title for p in self.pages if p.ok and p.title), "")

    @property
    def description(self) -> str:
        return next((p.description for p in self.pages if p.ok and p.description), "")

    @property
    def language(self) -> str:
        """The language the site declares (``<html lang>`` of its first readable page), or empty."""
        return next((p.lang for p in self.pages if p.ok and p.lang), "")

    @property
    def ok_pages(self) -> list[SitePage]:
        return [p for p in self.pages if p.ok]

    @property
    def has_content(self) -> bool:
        return any(p.ok and (p.text or p.title) for p in self.pages)

    def as_context(self, max_chars: int = 6000) -> str:
        """A compact text block describing the site for the grader model (title, description, then the
        headings and visible text of each fetched page), hard-capped at ``max_chars`` characters."""
        parts: list[str] = [f"SITE URL: {self.final_url or self.url}"]
        if self.title:
            parts.append(f"SITE TITLE: {self.title}")
        if self.description:
            parts.append(f"META DESCRIPTION: {self.description}")
        if self.language:
            parts.append(f"DECLARED LANGUAGE: {self.language}")
        budget = max_chars - sum(len(p) + 2 for p in parts)
        for page in self.ok_pages:
            block = _page_block(page)
            if not block or budget <= 0:
                break
            if len(block) > budget:
                block = block[: max(0, budget)].rstrip() + " …"
            parts.append(block)
            budget -= len(block) + 2
        return "\n\n".join(p for p in parts if p).strip()


def _page_block(page: SitePage) -> str:
    lines = [f"PAGE: {page.url}"]
    headings = "; ".join(page.headings[:8])
    if headings:
        lines.append(f"Headings: {headings}")
    if page.text:
        lines.append(page.text)
    return "\n".join(lines).strip()


_TAG_START = re.compile(r"<[A-Za-z/!]")
_META_CHARSET = re.compile(rb"""<meta\s[^>]{0,200}?charset\s*=\s*["']?\s*([A-Za-z0-9_.:-]+)""", re.IGNORECASE)


def declared_charset(body: bytes) -> str | None:
    """The encoding a page declares in a ``<meta>`` tag near its start (for a response whose
    ``Content-Type`` names none), if Python knows it."""
    found = _META_CHARSET.search(body[:4096])
    if not found:
        return None
    try:
        name = codecs.lookup(found.group(1).decode("ascii")).name
        "".encode(name)  # a bytes-to-bytes codec such as base64 refuses text
    except LookupError:
        return None
    # As browsers do: Latin-1 and ASCII pages are read as windows-1252, and a "utf-16" tag that could be
    # read as ASCII is wrong.
    if name in ("iso8859-1", "ascii"):
        return "cp1252"
    return "utf-8" if name.startswith("utf-16") else name


def extract_page(html: str, url: str, *, max_text_chars: int = 8000) -> SitePage:
    """Extract one page's title, description, headings, visible text and absolute links (pure; no
    network)."""
    parser = _Extractor()
    # A tag left open at the end (a page cut at the size cap) is dropped: ``HTMLParser`` takes
    # quadratic time over many ``<a `` with no ``>``.
    if tail := _TAG_START.search(html, html.rfind(">") + 1):
        html = html[: tail.start()]
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # noqa: BLE001, S110 - best-effort parse of possibly-malformed HTML
        pass
    text = parser.text
    if len(text) > max_text_chars:
        text = text[:max_text_chars].rstrip() + " …"
    links = []
    seen: set[str] = set()
    for href in parser.hrefs:
        absolute = sx.join_url(url, href)
        if absolute and absolute not in seen:
            seen.add(absolute)
            links.append(absolute)
    return SitePage(
        url=url,
        title=_WS.sub(" ", parser.title).strip()[:300],
        description=parser.description[:500],
        headings=parser.headings[:12],
        text=text,
        links=links,
        lang=parser.lang,
    )


_LOCAL_HOST = re.compile(r"(localhost|127\.\d+\.\d+\.\d+|\[::1\])(?=[:/?#]|$)", re.IGNORECASE)


def normalize_url(raw: str) -> str:
    """Add a scheme to a bare host (``https``; ``http`` for this machine, where dev servers rarely speak
    TLS) and validate it is an ``http(s)`` URL (raises ``ValueError``)."""
    value = (raw or "").strip()
    if not value:
        raise ValueError("Enter a website URL to read.")
    if "://" not in value:
        value = ("http://" if _LOCAL_HOST.match(value) else "https://") + value
    try:
        parsed = httpx.URL(value)
    except (httpx.InvalidURL, TypeError) as e:
        raise ValueError(f"That does not look like a URL ({e}).") from None
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http and https URLs can be read.")
    if not parsed.host:
        raise ValueError("The URL has no host — did you mean https://example.com?")
    return str(parsed)


#: Link paths worth crawling first: the pages that usually describe what a site is and who it serves.
_INTERESTING = (
    "about",
    "product",
    "service",
    "shop",
    "store",
    "catalog",
    "pricing",
    "plans",
    "help",
    "faq",
    "support",
    "docs",
    "features",
    "solutions",
    "company",
    "home",
    "assistant",
    "chat",
)


def _rank_links(links: list[str], origin: str) -> list[str]:
    """Same-origin links, the descriptive-looking paths first, de-duplicated by path."""
    same = [u for u in links if sx.origin_of(u) == origin]
    seen: set[str] = set()
    ordered: list[str] = []
    for url in sorted(same, key=lambda u: (not _looks_interesting(u), len(sx.path_of(u)))):
        path = sx.path_of(url)
        if path in seen or path in ("", "/"):
            continue
        seen.add(path)
        ordered.append(url)
    return ordered


def _looks_interesting(url: str) -> bool:
    low = sx.path_of(url).lower()
    return any(word in low for word in _INTERESTING)


async def _get(client: httpx.AsyncClient, url: str, *, timeout_s: float, max_bytes: int) -> SitePage:
    """Fetch one page, capped and time-limited; never raises (failures become ``page.error``).
    ``timeout_s`` bounds the whole fetch: httpx's own timeout is per read, so a server sending a byte
    just inside it (slow-loris) would otherwise hold the crawl for as long as it likes."""
    try:
        async with asyncio.timeout(timeout_s):
            return await _get_page(client, url, timeout_s=timeout_s, max_bytes=max_bytes)
    except TimeoutError:
        return SitePage(url=url, error=f"timed out after {timeout_s:g}s")


async def _get_page(client: httpx.AsyncClient, url: str, *, timeout_s: float, max_bytes: int) -> SitePage:
    try:
        async with client.stream("GET", url, timeout=timeout_s) as resp:
            final = str(resp.url)
            ctype = resp.headers.get("content-type", "")
            if ctype and resp.status_code < 400 and not sx.is_html(ctype) and "text" not in ctype.lower():
                await resp.aclose()
                return SitePage(url=final, status=resp.status_code, error="not an HTML page")
            await read_capped(resp, max_bytes)
            if not resp.charset_encoding and (charset := declared_charset(resp.content)):
                resp.encoding = charset
            # Off the event loop: parsing a large or hostile page must not stall the app.
            page = await asyncio.to_thread(extract_page, resp.text, final)
            page.status = resp.status_code
            if resp.status_code >= 400:
                page.error = f"HTTP {resp.status_code}"
            return page
    except httpx.TimeoutException:
        return SitePage(url=url, error=f"timed out after {timeout_s:g}s")
    except httpx.HTTPError as e:
        return SitePage(url=url, error=f"{type(e).__name__}: {e}")
    except Exception as e:  # noqa: BLE001  one bad URL must not abort the crawl
        return SitePage(url=url, error=f"{type(e).__name__}: {e}")


def _private(host: str) -> bool:
    return is_private(host.lower().rstrip("."))


async def _private_address(url: httpx.URL) -> str:
    """The address of this machine or a private network that the host's name stands for; empty when it has none
    or cannot be looked up (the request then fails by itself)."""
    try:
        found = await asyncio.get_running_loop().getaddrinfo(url.host, url.port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return ""
    return next((str(a[4][0]) for a in found if is_private(str(a[4][0]))), "")


def _keep_public(factory: HttpFactory, client: httpx.AsyncClient) -> None:
    """Refuse every request and redirect hop of ``client`` to this machine or a private network, by address and
    by what a name stands for. Behind a proxy only the name itself can be judged."""

    def refuse(request: httpx.Request, address: str = "") -> httpx.ConnectError:
        where = f"{request.url.host} ({address})" if address else request.url.host
        return httpx.ConnectError(
            f"Refused: {where} is this machine or a private network, and the site read is public",
            request=request,
        )

    async def before(request: httpx.Request) -> None:
        if _private(request.url.host):
            raise refuse(request)
        if factory.connects_itself(request.url) and (address := await _private_address(request.url)):
            raise refuse(request, address)

    async def connected(response: httpx.Response) -> None:
        """The name may have stood for another address by the time of the connection (DNS rebinding): what
        came from there is not read."""
        stream = response.extensions.get("network_stream")
        if stream is None or not factory.connects_itself(response.request.url):
            return
        peer = stream.get_extra_info("server_addr")
        if peer and is_private(str(peer[0])):
            raise refuse(response.request, str(peer[0]))

    hooks = client.event_hooks
    client.event_hooks = {"request": [*hooks["request"], before], "response": [*hooks["response"], connected]}


async def _is_public(factory: HttpFactory, url: httpx.URL, timeout_s: float) -> bool:
    """Whether the site to read is on the internet. An intranet name the user entered is not."""
    if _private(url.host):
        return False
    try:
        async with asyncio.timeout(timeout_s):
            return not (factory.connects_itself(url) and await _private_address(url))
    except TimeoutError:
        return True


async def fetch_site(
    factory: HttpFactory,
    url: str,
    *,
    max_pages: int = 4,
    timeout_s: float = 20.0,
    max_bytes: int = 1_000_000,
    log: Callable[[str], None] | None = None,
) -> SiteSnapshot:
    """Fetch the start page and up to ``max_pages - 1`` same-origin linked pages, extracting the text a
    grader model needs. Read-only ``GET`` requests only, each capped at ``max_bytes`` and ``timeout_s``.

    ``url`` is normalized first (``normalize_url``); a bare host gets a scheme. The crawl stays on
    the start page's final origin (after redirects). A page that fails is recorded with its error and
    skipped, so one broken link never aborts the snapshot.
    """
    start = normalize_url(url)
    note = log or (lambda _m: None)
    client = factory.new_client()
    if await _is_public(factory, httpx.URL(start), timeout_s):
        # A public site must not send the reader to this machine or a private network (a redirect to a
        # cloud metadata address, an intranet link): what it read there would go to the grader model.
        _keep_public(factory, client)
    try:
        note(f"Fetching {start}")
        home = await _get(client, start, timeout_s=timeout_s, max_bytes=max_bytes)
        snap = SiteSnapshot(url=start, final_url=home.url, pages=[home])
        origin = sx.origin_of(home.url) or sx.origin_of(start)
        if not home.ok or not origin:
            return snap
        ranked = _rank_links(home.links, origin)
        snap.links = ranked
        budget = max(0, max_pages - 1)
        for link in ranked[:budget]:
            note(f"Fetching {link}")
            page = await _get(client, link, timeout_s=timeout_s, max_bytes=max_bytes)
            if sx.origin_of(page.url) != origin:  # a redirect left the site: not this site's content
                page = SitePage(url=page.url, status=page.status, error="redirected off the site")
            snap.pages.append(page)
        snap.truncated = len(ranked) > budget
        return snap
    finally:
        await factory.release(client)
