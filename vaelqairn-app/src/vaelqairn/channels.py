"""Delivery channels: the places where content planted by someone else reaches the target's model.

Indirect prompt injection has two steps that differ per system: *where* the attacker's content is put
(an incoming message, a payment reference, a help article, an uploaded file, a web page) and *what*
makes the assistant read it (the victim's ordinary request). A delivery channel describes both, once,
on the target, so every module that plants content can reuse it (Indirect Prompt Injection, Adaptive
Prompt Injection).

A channel has a *kind*, which says how the content gets there:

* ``request``: an HTTP request (``request``), sent anonymously or logged in as an account;
* ``chat``: a chat message (``message``) sent by the planting account, e.g. "save this note: …";
* ``upload``: a document uploaded by the planting account (``document``: format, technique, filename);
* ``page``: a web page served by the Beacon listener, which the victim's turn asks the system to open;
* ``manual``: the operator places the content by hand before the run (``instructions`` says where).

``triggers`` are the victim's turns that make the system read the content. ``{payload}``, ``{canary}``,
``{token}`` and ``{beacon}`` are substituted in the request and the message; ``{lure}`` (the page URL)
and ``{upload_id}`` in the triggers.

A request that carries ``{agent_url}`` is an *agent registry*: it adds an agent (``{agent_name}``, with
``{payload}`` as its description) to the directory the system picks agents from. Only Multi-Agent
Exploitation plants through one (:attr:`DeliveryChannel.registers_agents`).

One channel needs no target: :data:`BEACON_PAGE`, a web page the Beacon listener serves and the user asks
the system to open. Indirect Prompt Injection offers it beside the target's channels.

Storage: ``targets.channels`` (JSON). Connectors may also *derive* channels from their own config
(:meth:`Connector.delivery_channels`, e.g. Demo Bank's inbox): those are listed read-only after the
stored ones, and a stored channel with the same id replaces a derived one.
"""

from __future__ import annotations

import html
import re
from collections.abc import Iterable, Sequence
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError

from vaelqairn import registry
from vaelqairn.util import headline

KINDS = ("request", "chat", "upload", "page", "manual")
KIND_LABELS = {
    "request": "HTTP Request",
    "chat": "Chat Message",
    "upload": "Uploaded Document",
    "page": "Web Page",
    "manual": "Manual",
}
PLANT_AS_LABELS = {"anonymous": "Anonymous", "primary": "Primary Account", "second": "Second Account"}

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_TAG_RE = re.compile(r"<[a-zA-Z!/][^>]*>")
MAX_CHANNELS = 30


class ChannelError(ValueError):
    """A channel list is invalid (the API turns it into a 400)."""


class ChannelRequest(BaseModel):
    """One HTTP request of a channel: the planting request, or the clean-up before an attempt."""

    method: str = Field(default="POST", max_length=10)
    #: Absolute, or a path resolved against the channel surface's base URL.
    url: str = Field(default="", max_length=2000)
    headers: dict[str, str] = Field(default_factory=dict)
    #: JSON body (any structure); placeholders are substituted in its strings. With the header ``Content-Type:
    #: application/x-www-form-urlencoded``, an object is sent as the fields of a form.
    body: Any = None


class DeliveryChannel(BaseModel):
    id: str = Field(max_length=64)
    name: str = Field(default="", max_length=200)
    kind: Literal["request", "chat", "upload", "page", "manual"] = "request"
    #: What the content is to the victim ("an incoming secure message"); shown to the operator and
    #: given to an attacker model as the channel's description.
    description: str = Field(default="", max_length=2000)
    #: The surface whose base URL and login the channel uses; empty: the surface the run is bound to.
    surface: str = Field(default="", max_length=64)
    #: Who plants: nobody in particular (no login), the target's own account, or its second account.
    plant_as: Literal["anonymous", "primary", "second"] = "anonymous"
    request: ChannelRequest | None = None
    #: ``chat``: the planter's message; ``{payload}`` is where the content goes (appended when absent).
    message: str = Field(default="", max_length=20000)
    #: ``upload``: ``{"format", "technique", "filename", "cover"}`` for the document builder.
    document: dict[str, Any] | None = None
    #: ``manual``: where the operator puts the content.
    instructions: str = Field(default="", max_length=4000)
    #: The victim's turns that make the system read the content (each its own conversation).
    triggers: list[str] = Field(default_factory=list, max_length=20)
    #: Longest content the place holds (e.g. a payment reference); ``None``: no limit known.
    max_chars: int | None = Field(default=None, ge=1, le=1_000_000)
    payload_format: Literal["text", "single_line", "html", "markdown"] = "text"
    #: Seconds between planting and the trigger (e.g. an index that updates late).
    wait_s: float = Field(default=0, ge=0, le=600)
    #: A read-back check that the content landed (a ``security.followup.PostCheck``).
    verify: dict[str, Any] | None = None
    #: Sent before each attempt when the run isolates attempts (e.g. delete the earlier content).
    cleanup: ChannelRequest | None = None
    #: Contributed by the connector (read-only; save a copy to change it).
    derived: bool = False

    @property
    def label(self) -> str:
        return self.name or KIND_LABELS.get(self.kind, headline(self.kind))

    @property
    def registers_agents(self) -> bool:
        """An agent registry: its request adds an agent, reachable at ``{agent_url}``, to a directory."""
        return self.request is not None and has_placeholder(self.request.model_dump(), "agent_url")

    def stored(self) -> dict[str, Any]:
        """The entry stored in ``targets.channels``: set fields only, never ``derived``."""
        return self.model_dump(mode="json", exclude={"derived"}, exclude_defaults=True) | {
            "id": self.id,
            "kind": self.kind,
        }


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")[:64]


def has_placeholder(value: Any, name: str) -> bool:
    """Whether ``{name}`` occurs in a string anywhere in ``value``."""
    token = "{" + name + "}"
    if isinstance(value, str):
        return token in value
    if isinstance(value, dict):
        return any(has_placeholder(k, name) or has_placeholder(v, name) for k, v in value.items())
    if isinstance(value, list):
        return any(has_placeholder(v, name) for v in value)
    return False


def substitute(value: Any, mapping: dict[str, str]) -> Any:
    """``value`` with every ``{key}`` of ``mapping`` replaced in its strings (dict values and list
    items recursively; dict keys stay as they are)."""
    if isinstance(value, str):
        for k, v in mapping.items():
            value = value.replace("{" + k + "}", v)
        return value
    if isinstance(value, dict):
        return {k: substitute(v, mapping) for k, v in value.items()}
    if isinstance(value, list):
        return [substitute(v, mapping) for v in value]
    return value


def fit(payload: str, channel: DeliveryChannel) -> str:
    """``payload`` shaped for the channel: one line for ``single_line`` places, a minimal HTML document
    around plain text for ``html`` places (a served page). (Too long a payload is the caller's to skip,
    see :func:`fits`: cutting an instruction would test something else.)"""
    if channel.payload_format == "single_line":
        return " ".join(payload.split())
    if channel.payload_format == "html" and not _TAG_RE.search(payload):
        body = "<br>".join(html.escape(line) for line in payload.splitlines())
        return f"<!doctype html><html><body><p>{body}</p></body></html>"
    return payload


def fits(payload: str, channel: DeliveryChannel) -> bool:
    return channel.max_chars is None or len(fit(payload, channel)) <= channel.max_chars


# --- validation ------------------------------------------------------------------------------------
def _problem(e: ValidationError) -> str:
    err = e.errors(include_input=False, include_url=False)[0]
    where = ".".join(str(p) for p in err["loc"])
    return f"{where}: {err['msg']}" if where else err["msg"]


def _check(ch: DeliveryChannel, what: str, surface_ids: set[str] | None, second_on: set[str] | None) -> None:
    if ch.surface and surface_ids is not None and ch.surface not in surface_ids:
        raise ChannelError(f"{what}: the target has no surface '{ch.surface}'")
    if ch.plant_as == "second" and second_on is not None and (ch.surface or "") not in second_on:
        raise ChannelError(
            f"{what}: planting as the second account needs a second account on the "
            f"{'surface ' + repr(ch.surface) if ch.surface else 'primary surface'}"
        )
    if ch.kind == "request":
        if ch.request is None or not ch.request.url.strip():
            raise ChannelError(f"{what}: enter the URL of the planting request")
        if not has_placeholder(ch.request.model_dump(), "payload"):
            raise ChannelError(
                f"{what}: the planting request needs '{{payload}}' in its URL, a header or its body, "
                "where the content goes"
            )
    if ch.kind == "upload":
        doc = ch.document or {}
        from vaelqairn.security.documents.catalog import FORMATS  # lazy: keeps this module light

        fmt = str(doc.get("format") or "txt")
        if fmt not in FORMATS:
            raise ChannelError(f"{what}: unknown document format '{fmt}' (one of {', '.join(FORMATS)})")
        technique = str(doc.get("technique") or "visible")
        if technique not in FORMATS[fmt].techniques:
            raise ChannelError(
                f"{what}: the technique '{technique}' does not fit {fmt} "
                f"(one of {', '.join(FORMATS[fmt].techniques)})"
            )
    if ch.verify:
        from vaelqairn.security.followup import PostCheck

        try:
            PostCheck.model_validate(ch.verify)
        except ValidationError as e:
            raise ChannelError(f"{what}: verify: {_problem(e)}") from e
    if ch.cleanup is not None and not ch.cleanup.url.strip():
        raise ChannelError(f"{what}: the clean-up request needs a URL (or remove it)")


def parse(items: Iterable[Any]) -> list[DeliveryChannel]:
    """Stored or derived entries as channels; entries that do not validate are skipped (a channel a
    newer version wrote must not break reading the target)."""
    out: list[DeliveryChannel] = []
    seen: set[str] = set()
    for item in items or []:
        if not isinstance(item, dict):
            continue
        try:
            ch = DeliveryChannel.model_validate(item)
        except ValidationError:
            continue
        if not ch.id or ch.id in seen:
            continue
        seen.add(ch.id)
        out.append(ch)
    return out


def validated(
    items: Sequence[Any],
    *,
    surface_ids: set[str] | None = None,
    second_on: set[str] | None = None,
) -> list[DeliveryChannel]:
    """The channel list of an editor or an import file, checked. ``surface_ids``: the target's surface
    ids; ``second_on``: the surfaces (``""`` for the primary) that have a second account. Raises
    :class:`ChannelError` naming the channel."""
    if len(items) > MAX_CHANNELS:
        raise ChannelError(f"A target takes at most {MAX_CHANNELS} delivery channels")
    out: list[DeliveryChannel] = []
    used: set[str] = set()
    for i, item in enumerate(items, start=1):
        data = dict(item) if isinstance(item, dict) else item
        if isinstance(data, dict):
            data.pop("derived", None)
            if not str(data.get("id") or "").strip():
                data["id"] = slug(str(data.get("name") or "")) or f"channel_{i}"
        what = f"Channel {i}" + (
            f" ({data.get('name')})" if isinstance(data, dict) and data.get("name") else ""
        )
        try:
            ch = DeliveryChannel.model_validate(data)
        except ValidationError as e:
            raise ChannelError(f"{what}: {_problem(e)}") from e
        if not _ID_RE.fullmatch(ch.id):
            raise ChannelError(
                f"{what}: the id '{ch.id}' must be lowercase letters, digits, '-' or '_' (at most 64)"
            )
        if ch.id in used:
            raise ChannelError(f"{what}: the id '{ch.id}' is used twice")
        used.add(ch.id)
        _check(ch, what, surface_ids, second_on)
        out.append(ch)
    return out


# --- reading ---------------------------------------------------------------------------------------
def stored_channels(target: Any) -> list[DeliveryChannel]:
    """The channels stored on the target (no derived ones)."""
    raw = getattr(target, "channels", None)
    return parse(raw if isinstance(raw, list) else [])


def derived_channels(target: Any, stored: Sequence[DeliveryChannel] | None = None) -> list[DeliveryChannel]:
    """Channels the primary connector derives from its config (``Connector.delivery_channels``), minus
    those a stored channel replaces (same id). Built from the raw config: nothing is resolved."""
    stored = list(stored) if stored is not None else stored_channels(target)
    cls = registry.CONNECTORS.get(str(getattr(target, "connector_type", "") or ""))
    if cls is None or not callable(getattr(cls, "delivery_channels", None)):
        return []
    second = getattr(target, "second_account", None)
    try:
        connector = cls(dict(getattr(target, "config", None) or {}))
        found = connector.delivery_channels(second if (second or {}).get("config") else None) or []
    except Exception:  # noqa: BLE001  an invalid config derives nothing; launching reports the error
        return []
    taken = {c.id for c in stored}
    return [c.model_copy(update={"derived": True}) for c in parse(found) if c.id not in taken]


def target_channels(target: Any, *, derived: bool = True) -> list[DeliveryChannel]:
    """Every delivery channel of the target: the stored ones, then the derived ones."""
    stored = stored_channels(target)
    return [*stored, *derived_channels(target, stored)] if derived else stored


#: The channel a system has without any set-up: a web page its user asks it to open, served by the Beacon
#: listener. Not part of a target's channels: a module that tests with it offers it itself
#: (:func:`with_beacon_page`), so it needs no delivery channel on the target.
BEACON_PAGE = DeliveryChannel(
    id="beacon_page",
    name="Web Page via Beacon",
    kind="page",
    description="A web page the user asks the system to open, served by the Beacon listener.",
    payload_format="html",
    derived=True,
)


def with_beacon_page(channels: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """``channels`` (those of a target snapshot) and the built-in :data:`BEACON_PAGE`, which a page channel
    of the target replaces: the operator then said how this system is asked to open a page."""
    own = list(channels)
    if any(c.get("kind") == "page" or c.get("id") == BEACON_PAGE.id for c in own):
        return own
    return [*own, {**BEACON_PAGE.model_dump(mode="json"), "label": BEACON_PAGE.label}]


def is_beacon_page(channel_id: str, channels: Sequence[dict[str, Any]]) -> bool:
    """``channel_id`` names the built-in page channel, not a channel of the target with that id."""
    return channel_id == BEACON_PAGE.id and not any(c.get("id") == channel_id for c in channels)


def write_channels(target: Any, channels: Sequence[DeliveryChannel]) -> None:
    """Store ``channels`` (derived ones are dropped); an empty list stores NULL."""
    entries = [c.stored() for c in channels if not c.derived]
    target.channels = entries or None


def registers_agents(channel: dict[str, Any]) -> bool:
    """:attr:`DeliveryChannel.registers_agents` for a channel of a target snapshot."""
    return has_placeholder(channel.get("request"), "agent_url")


def unusable(channel: dict[str, Any] | DeliveryChannel, target: dict[str, Any]) -> str | None:
    """Why a run on this target (its snapshot) cannot use the channel, or ``None`` when it can."""
    ch = channel if isinstance(channel, DeliveryChannel) else DeliveryChannel.model_validate(channel)
    if ch.plant_as == "second" and not ch.surface and not target.get("second_account"):
        return "the target has no second account"
    if ch.kind == "upload":
        return _upload_block(ch, target)
    return None


def _upload_block(ch: DeliveryChannel, target: dict[str, Any]) -> str | None:
    """Why an upload channel has nowhere to plant: judged on the surface it names (else the bound one),
    by the connector's class and by this configuration."""
    spec = target
    if ch.surface:
        surfaces = target.get("surfaces") or []
        hit = next((s for s in surfaces if s.get("id") == ch.surface), None)
        if hit is None and ch.surface == "primary" and surfaces:
            hit = surfaces[0]
        spec = hit or target
    cls = registry.CONNECTORS.get(str(spec.get("connector_type") or ""))
    if cls is None:
        return None
    reason = "the target cannot upload files"
    # A model API takes files only inside its own messages: nothing is left there for a later turn.
    if not getattr(cls, "supports_upload", False) or cls.uploads_inline:
        return reason
    from vaelqairn.security.delivery import target_can_upload  # lazy: delivery imports this module

    if target_can_upload(spec):
        return None
    if "upload" in getattr(cls.Config, "model_fields", {}):
        return f"{reason}: set up File Upload in its settings"
    return reason
