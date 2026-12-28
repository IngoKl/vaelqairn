"""Requests with their answers, whoever saw them: a browser Vaelqairn drives (:mod:`vaelqairn.browser`), or one
whose recording was imported (:mod:`vaelqairn.importers`). No I/O."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Literal
from urllib.parse import quote, quote_plus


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
class Answer:
    """The body of an answered request, as text."""

    status: int
    content_type: str
    body: str


@dataclass(frozen=True)
class Refusal:
    """A request that was not let through."""

    method: str
    #: Without query and fragment, which can hold credentials.
    url: str
    reason: str


@dataclass(frozen=True)
class Trapped:
    """A request to the made-up host of a page that is answered here (``Tab.stand_in``): never sent."""

    #: The browser's resource type: what on the page asked for it.
    kind: str
    url: str


@dataclass
class Traffic:
    """What a page sent, and what of it was not let through."""

    requests: list[SeenRequest] = field(default_factory=list)
    sockets: list[SeenSocket] = field(default_factory=list)
    refused: list[Refusal] = field(default_factory=list)
    trapped: list[Trapped] = field(default_factory=list)


def carries(text: str | None, message: str) -> bool:
    """Whether a body, frame or URL holds ``message``, in any of the ways text is written there."""
    if not text:
        return False
    escaped = (json.dumps(message)[1:-1], json.dumps(message, ensure_ascii=False)[1:-1])
    return any(form in text for form in (message, *escaped, quote(message), quote_plus(message)))
