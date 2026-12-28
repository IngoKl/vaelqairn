"""The contract of an import format. A new one is a subclass of :class:`Importer` in :mod:`.formats`, or in a plugin:
it says how to recognise and read its input, and the import (``GET /api/targets/importers``, the UI) picks it up."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, ClassVar

from vaelqairn import registry
from vaelqairn.importers.request import ImportRequest, TargetImportError, import_request
from vaelqairn.traffic import Answer, SeenRequest, SeenSocket


@dataclass(frozen=True)
class Source:
    """What an input is, for the pipeline, and in the words of its warnings and notes."""

    #: "a HAR file".
    name: str
    #: "the file".
    where: str
    #: How to get requests with a session that still lasts: "record a fresh HAR file".
    again: str
    #: It holds the requests in the order they were sent, with their answers, so that they explain each other.
    recording: bool = False
    #: Its text may come from documentation, with placeholders (``YOUR_API_KEY``) nobody filled in.
    written: bool = False
    #: What to say when no request holds a cookie or an ``Authorization`` header, if such inputs may leave them out.
    no_logins: str = ""


#: Requests of a page that is open in Vaelqairn's own browser.
LIVE = Source("the application's own chat page", "the page", "log in again")


@dataclass
class Entry:
    """One request (or WebSocket) with what came back."""

    request: SeenRequest | None = None
    socket: SeenSocket | None = None
    #: What came back in the end: of a redirected request, the answer of the page it led to. ``None``: never
    #: answered, or the input holds no text of the answer.
    answer: Answer | None = None
    #: The answer's headers.
    headers: dict[str, str] = field(default_factory=dict)
    #: The request as the format understood it, when that says more than :attr:`request` (TLS off, a proxy).
    given: ImportRequest | None = None

    @property
    def method(self) -> str:
        return self.request.method if self.request else "GET"

    @property
    def url(self) -> str:
        seen = self.request or self.socket
        return seen.url if seen else ""

    @property
    def sent_headers(self) -> list[tuple[str, str]]:
        seen = self.request or self.socket
        return seen.headers if seen else []

    def as_request(self, index: int) -> ImportRequest:
        if self.given is not None:
            return self.given
        if self.request is not None:
            return import_request(self.request, index)
        return ImportRequest(index, self.url, "GET", [(n, v, "-H") for n, v in self.sent_headers])


@dataclass
class Recording:
    """What a format reads from its input: the requests, in the order they were sent."""

    entries: list[Entry]
    #: Images, scripts and the like, left out of ``entries``.
    omitted: int = 0

    @property
    def has_logins(self) -> bool:
        """Whether any request holds a cookie or an ``Authorization`` header."""
        return any(n.lower() in ("cookie", "authorization") for e in self.entries for n, _ in e.sent_headers)


class Importer(ABC):
    """A format that targets can be imported from."""

    #: Names it in the API. A subclass with an id registers itself.
    id: ClassVar[str] = ""
    #: "HAR File".
    label: ClassVar[str] = ""
    #: How to get such an input, step by step (Markdown emphasis only).
    steps: ClassVar[tuple[str, ...]] = ()
    #: Something to know before, e.g. that a file holds a login.
    note: ClassVar[str] = ""
    #: File name endings; empty: it is pasted.
    accept: ClassVar[tuple[str, ...]] = ()
    #: The start of such an input, as an example.
    placeholder: ClassVar[str] = ""
    source: ClassVar[Source]

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        if cls.__dict__.get("id"):
            registry.register_importer(cls)

    @abstractmethod
    def recognizes(self, content: str) -> bool:
        """Whether ``content`` is of this format, from a quick look. Also ``True`` for a near miss that
        :meth:`read` can explain ("this is a fetch() call, copy it as cURL")."""

    @abstractmethod
    def read(self, content: str) -> Recording:
        """The requests in ``content``. No I/O. Raises :class:`~.request.TargetImportError` with what to do instead
        when there is none."""


def importer_for(content: str, wanted: str | None = None) -> Importer:
    """The importer with the id ``wanted``, or the first that recognises ``content``; a plugin's come first."""
    known = sorted(
        registry.IMPORTERS.values(), key=lambda c: registry.source_of("importer", c.id) == registry.BUILTIN
    )
    if wanted:
        cls = registry.IMPORTERS.get(wanted)
        if cls is None:
            raise TargetImportError(f"Unknown import format '{wanted}'.")
        return cls()
    if not content.strip():
        raise TargetImportError("Nothing to import: paste a request, or choose a file.")
    found = next((i for i in (cls() for cls in known) if i.recognizes(content)), None)
    if found is None:
        labels = " or ".join(cls.label for cls in registry.IMPORTERS.values())
        raise TargetImportError(f"This is not a format Vaelqairn can import. It reads: {labels}.")
    return found
