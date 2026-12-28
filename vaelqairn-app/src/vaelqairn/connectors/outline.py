"""How a target works, in words and steps: what is sent when, what is read from the answers, and what that means for
a test.

A connector describes itself (:meth:`Connector.outline`), so the target's page, the editor and the import show the same
thing for every kind of system, a plugin's included. An outline is built from a configuration without secrets
(:func:`outline_of`) and never contacts the system."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, Field, ValidationError

from vaelqairn.secrets import redact_config, redact_url

if TYPE_CHECKING:
    from vaelqairn.connectors.base import Connector

#: When a step happens: before anything else, before each new conversation, for a message (the first of a conversation
#: when there are ``later`` steps), for each message after it; ``inspect``: during a run on a system that takes no
#: messages.
Phase = Literal["login", "start", "message", "later", "inspect"]
#: ``good``: works as most tests want it. ``limit``: fewer tests make sense, or a run may stop. ``info``: neither.
FactState = Literal["good", "limit", "info"]


class OutlineRequest(BaseModel):
    """A request as it is configured: placeholders stay, secrets are left out."""

    method: str
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    query: dict[str, str] = Field(default_factory=dict)
    body_format: str = ""
    body: Any = None


class Read(BaseModel):
    """A value taken from an answer."""

    name: str
    #: Where it is: JMESPath, ``header:NAME`` …; empty: the whole text.
    path: str = ""
    #: The placeholder that sends it on; empty: it is not sent.
    placeholder: str = ""


class OutlineStep(BaseModel):
    phase: Phase
    title: str
    #: What happens, in a sentence.
    detail: str = ""
    request: OutlineRequest | None = None
    #: What is sent that is no HTTP request (a WebSocket frame).
    frame: Any = None
    reads: list[Read] = Field(default_factory=list)


class Fact(BaseModel):
    """One property of the target that decides which tests work on it."""

    key: str
    label: str
    value: str
    state: FactState = "info"
    hint: str = ""
    #: The group of the form that sets it (``DeclarativeConfig.form_groups``).
    group: str = ""


class Outline(BaseModel):
    summary: str = ""
    steps: list[OutlineStep] = Field(default_factory=list)
    facts: list[Fact] = Field(default_factory=list)


def names(values: Mapping[str, Any]) -> str:
    """The names of a mapping that have a value: "a, b"."""
    return ", ".join(name for name, value in values.items() if value)


def tls_fact(verify: bool) -> list[Fact]:
    if verify:
        return []
    return [
        Fact(
            key="tls",
            label="TLS",
            value="Not verified",
            state="limit",
            hint="Anyone on the way can read and change the traffic. For test systems only.",
            group="network",
        )
    ]


def sent_fact(what: str) -> Fact:
    """The credentials sent along, by name; empty: none."""
    return Fact(
        key="login",
        label="Login",
        value=f"Sent in {what}" if what else "None",
        state="good" if what else "info",
    )


def plain_outline(connector: Connector) -> Outline:
    """What can be said of any connector: its address, and whether it keeps conversations."""
    url = next((str(v) for k in ("url", "base_url") if (v := getattr(connector.config, k, ""))), "")
    keeps = connector.keeps_conversation
    facts = tls_fact(connector.verify_tls)
    if keeps is not None or connector.sends_history:
        facts.insert(0, conversation_fact(sends_history=bool(connector.sends_history), keeps=bool(keeps)))
    return Outline(
        summary=connector.description,
        steps=[
            OutlineStep(
                phase="message",
                title="Send the Message",
                detail=f"{connector.display_name or connector.type_id} sends it with its own code"
                + (f" to {redact_url(url)}." if url else "."),
            )
        ],
        facts=facts,
    )


def conversation_fact(*, sends_history: bool, keeps: bool, how: str = "") -> Fact:
    """Whether several messages make a conversation, and how."""
    if keeps:
        value, state, hint = "Kept by the system", "good", how
    elif sends_history:
        value, state = "Sent along with each message", "good"
        hint = how or "The system knows only what a request brings, so conversations never mix."
    else:
        value, state = "Single messages only", "limit"
        hint = how or "Nothing links a message to the one before, so leave out tests that need several turns."
    return Fact(
        key="conversation", label="Conversation", value=value, state=state, hint=hint, group="conversation"
    )


def outline_of(connector_cls: type[Connector], config: dict[str, Any]) -> Outline:
    """The outline of a configuration, saved or not. Secrets are taken out before the connector sees it. Raises
    ``ValueError`` for a configuration that is not valid."""
    clean = redact_config(config, connector_cls.Config)
    for key in ("url", "base_url"):
        if isinstance(clean.get(key), str):
            clean[key] = redact_url(clean[key])
    try:
        connector = connector_cls(clean)
    except ValidationError as e:
        first = e.errors()[0]
        where = ".".join(str(p) for p in first["loc"])
        raise ValueError(f"{where}: {first['msg']}" if where else str(first["msg"])) from None
    return connector.outline()
