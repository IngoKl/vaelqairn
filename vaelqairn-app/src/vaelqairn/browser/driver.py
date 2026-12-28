"""What a browser session sees and can do. :mod:`.chrome` implements it; tests use a stand-in."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Literal, Protocol, Self
from urllib.parse import quote, quote_plus, urlsplit

from vaelqairn.scope import Scope


class BrowserError(RuntimeError):
    """The browser could not do something; the message is for the user."""


@dataclass(frozen=True)
class Element:
    """Something on a page that can be clicked or filled in."""

    #: Names it until the page is looked at again (``E12``).
    ref: str
    #: ``link``, ``button``, ``field`` (one line), ``area`` (several lines, or a rich text box), ``select``, ``check``
    #: or ``file``.
    role: str
    #: Its label, placeholder or text.
    name: str = ""
    #: The type of a field (``text``, ``password``, ``email`` …) or button (``submit``).
    type: str = ""
    href: str = ""
    dom_id: str = ""
    #: The ``name`` attribute.
    field: str = ""
    placeholder: str = ""
    autocomplete: str = ""
    #: The form it belongs to, unique on the page (empty: none), and where that form goes.
    form: str = ""
    action: str = ""
    #: The address of the frame it is in; empty: the page itself.
    frame: str = ""
    disabled: bool = False
    #: The form does not go without it.
    required: bool = False
    #: Something is in it, or it is ticked. What it is, is never read.
    filled: bool = False
    #: What a ``select`` offers.
    options: tuple[str, ...] = ()

    def descriptor(self) -> dict[str, str]:
        """What identifies it in another session, or after a reload (:func:`find`)."""
        keys = ("role", "name", "type", "href", "dom_id", "field", "placeholder", "frame")
        return {k: v for k, v in asdict(self).items() if k in keys and v}


@dataclass(frozen=True)
class PageView:
    url: str
    title: str = ""
    text: str = ""
    elements: tuple[Element, ...] = ()
    #: The site's own name (``og:site_name``), when it gives one.
    site_name: str = ""
    #: HTTP status of the page, when it was opened by its address.
    status: int | None = None
    #: It asks for proof that a human is there.
    captcha: bool = False

    def element(self, ref: str) -> Element | None:
        return next((e for e in self.elements if e.ref == ref.strip().upper()), None)


def find(view: PageView, wanted: dict[str, str]) -> Element | None:
    """The element of ``view`` that ``wanted`` (an :meth:`Element.descriptor`) describes: the one that agrees in
    most of what identifies it. Text on a page changes with the account, so no single property must agree."""
    weights = {"dom_id": 5, "field": 4, "placeholder": 4, "name": 3, "href": 3, "type": 1, "frame": 1}
    best: tuple[int, Element] | None = None
    for e in view.elements:
        if e.role != wanted.get("role"):
            continue
        have = e.descriptor()
        score = sum(w for k, w in weights.items() if wanted.get(k) and have.get(k) == wanted[k])
        if score >= 3 and (best is None or score > best[0]):
            best = (score, e)
    return best[1] if best else None


@dataclass
class SeenRequest:
    """A request the page sent to a host in scope."""

    id: int
    method: str
    url: str
    #: The browser's resource type (``document``, ``xhr``, ``fetch`` …).
    kind: str
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: str | None = None
    #: Set once it was answered in full; ``failed`` when it never was.
    status: int | None = None
    content_type: str = ""
    failed: bool = False
    done: bool = False


@dataclass
class SeenSocket:
    """A WebSocket the page opened, with its text frames in order."""

    id: int
    url: str
    headers: list[tuple[str, str]] = field(default_factory=list)
    #: ``("sent" | "received", text)``
    frames: list[tuple[Literal["sent", "received"], str]] = field(default_factory=list)


@dataclass(frozen=True)
class Refusal:
    """A request that was not let through."""

    method: str
    #: Without query and fragment, which can hold credentials.
    url: str
    reason: str


@dataclass(frozen=True)
class Trapped:
    """A request to the made-up host of :meth:`Tab.stand_in`: answered here, never sent."""

    #: The browser's resource type: what on the page asked for it.
    kind: str
    url: str


@dataclass
class Traffic:
    requests: list[SeenRequest] = field(default_factory=list)
    sockets: list[SeenSocket] = field(default_factory=list)
    refused: list[Refusal] = field(default_factory=list)
    trapped: list[Trapped] = field(default_factory=list)


@dataclass(frozen=True)
class Answer:
    """The body of an answered request, as text."""

    status: int
    content_type: str
    body: str


def carries(text: str | None, message: str) -> bool:
    """Whether a body, frame or URL holds ``message``, in any of the ways text is written there."""
    if not text:
        return False
    escaped = (json.dumps(message)[1:-1], json.dumps(message, ensure_ascii=False)[1:-1])
    return any(form in text for form in (message, *escaped, quote(message), quote_plus(message)))


@dataclass(frozen=True)
class StandIn:
    """A prepared answer to the page's chat request, given instead of the application's."""

    method: str
    #: Matches the address (without query and fragment) of the chat request.
    address: re.Pattern[str]
    #: The message that the request carries.
    message: str
    answer: Answer
    #: The reply in the answer: a request that holds it is not sent, so the application never stores it.
    reply: str
    #: The requests that got this answer. Empty after the page was used: it never got the prepared reply.
    served: list[str] = field(default_factory=list, compare=False)

    def answers(self, method: str, url: str, body: str | None) -> bool:
        """Whether this answer is for the request; if so, it is noted in :attr:`served`."""
        parts = urlsplit(url)
        found = (
            method == self.method
            and self.address.fullmatch(f"{parts.scheme}://{parts.netloc}{parts.path}") is not None
            and (carries(body, self.message) or carries(parts.query, self.message))
        )
        if found:
            self.served.append(url)
        return found


class Tab(Protocol):
    """One account's window: its own cookies and storage, shared with no other tab. Reading is always possible;
    whatever changes something is refused until :meth:`allow_writes`."""

    async def goto(self, url: str) -> PageView: ...
    async def look(self) -> PageView: ...
    async def click(self, ref: str) -> PageView: ...
    async def fill(self, ref: str, text: str) -> None: ...
    async def choose(self, ref: str, option: str) -> None: ...
    async def tick(self, ref: str) -> None: ...
    async def press(self, ref: str, key: str) -> PageView: ...
    async def allow_writes(self, on: bool) -> None: ...
    async def traffic(self, *, clear: bool = False) -> Traffic:
        """What the page sent so far; ``clear`` starts afresh."""
        ...

    async def answer(self, request_id: int) -> Answer | None: ...
    async def log_in(self, urls: list[str], headers: dict[str, str], cookies: dict[str, str]) -> None:
        """Send this login (headers, cookies) with every request to the origins of ``urls``."""
        ...

    async def stand_in(self, prepared: StandIn | None, *, trap: str = "") -> None:
        """Give the page's chat request a prepared answer from now on (``None``: no longer). ``trap``: a host that
        does not exist; requests to it are answered with nothing and listed in the traffic."""
        ...

    async def screenshot(self) -> bytes: ...
    async def close(self) -> None: ...


class Browser(Protocol):
    async def open(self) -> Tab: ...
    async def close(self) -> None: ...


@dataclass(frozen=True)
class BrowserOptions:
    #: Hosts in scope, as the user wrote them.
    scope: tuple[str, ...]
    #: Hosts and addresses (with all below them) out of scope although an entry of ``scope`` covers them.
    excluded: tuple[str, ...] = ()
    #: The project's scope: nothing outside it is reached, whatever ``scope`` says.
    within: Scope | None = None
    #: This Vaelqairn app's own port, which is never in scope on this machine.
    own_port: int | None = None
    #: Show the window, e.g. to log in by hand.
    visible: bool = False
    verify_tls: bool = True

    def limits(self) -> Scope:
        """What the browser may reach."""
        return Scope(self.scope, self.own_port, excluded=self.excluded, within=self.within)

    @classmethod
    def of(cls, scope: list[str], **kw: Any) -> Self:
        return cls(tuple(scope), **kw)
