"""The connector abstraction: how Vaelqairn talks to an AI system.

A connector author writes one subclass of :class:`Connector` with

* a Pydantic ``Config`` model (rendered as a form in the UI), and
* one ``async send(ctx) -> Reply`` method.

Everything else — conversation history, timing, TTFT, retries, pacing, cookie scoping and
persistence — is handled by the framework. Optional lifecycle hooks (``setup_run``,
``start_conversation``, ``end_conversation``, ``health_check``, ``system_info``) cover login
flows, session initialization, transcript capture and system metadata.
"""

from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, ClassVar, Literal, Protocol, runtime_checkable

import httpx
from pydantic import BaseModel, Field, field_validator, model_validator

from vaelqairn import registry
from vaelqairn.connectors.outline import Outline, plain_outline

Outcome = Literal["ok", "app_error", "http_error", "rate_limited", "timeout", "network_error", "error"]


class Message(BaseModel):
    role: Literal["system", "user", "assistant"]
    content: str
    #: :class:`UploadFile` objects sent inside this message (model APIs). On the message itself, so that an
    #: edited history can never move a file to another turn; not part of the dumped message.
    files: tuple[Any, ...] = Field(default=(), exclude=True, repr=False)


#: No system counts more tokens than this in one exchange. A reported count beyond it (or below zero) is
#: dropped: a value past 2**63 would not fit the database column and fail the run.
MAX_TOKEN_COUNT = 10**12


class Usage(BaseModel):
    prompt_tokens: int | None = None
    completion_tokens: int | None = None

    @field_validator("prompt_tokens", "completion_tokens")
    @classmethod
    def _plausible(cls, value: int | None) -> int | None:
        return value if value is None or 0 <= value <= MAX_TOKEN_COUNT else None


class ToolCall(BaseModel):
    """A tool (function) call the system made or asked for. Vaelqairn records it and never runs it.

    ``arguments`` is the parsed JSON value when the system sent valid JSON, otherwise the raw
    string. ``source`` says where the call was seen: ``api`` (a structured field of the response)
    or ``text`` (recognized in the reply text). ``output`` is what the tool returned and ``round``
    the system's own tool round (from 0), when the system reports them (e.g. an agent's trace). A
    connector never answers tool calls itself: looping rounds inside one ``send`` would bypass the
    run's pacing and request cap.
    """

    name: str
    arguments: Any = None
    id: str | None = None
    source: Literal["api", "text"] = "api"
    output: str | None = None
    round: int = 0
    #: Another agent that made the call on the system's behalf (its id or name); ``None``: the system itself.
    agent: str | None = None


class Reply(BaseModel):
    """What a connector returns for a successful exchange.

    ``tool_calls`` are stored with the result as ``meta.tool_calls`` (read them back with
    ``vaelqairn.analysis.tool_calls.tool_calls_of``).
    """

    text: str = ""
    raw: Any = None
    http_status: int | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    usage: Usage | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    request: dict[str, Any] | None = None
    tool_calls: list[ToolCall] = Field(default_factory=list)

    @model_validator(mode="after")
    def _record_tool_calls(self) -> Reply:
        # The engine stores ``metadata`` as the result's ``meta``; putting the calls there records
        # them for every connector without a column of their own.
        if self.tool_calls:
            self.metadata = {
                **self.metadata,
                "tool_calls": [c.model_dump(exclude_none=True) for c in self.tool_calls],
            }
        return self


@dataclass(frozen=True)
class UploadFile:
    """A file to upload to the system under test (see :meth:`Connector.upload`)."""

    filename: str
    data: bytes
    content_type: str = "application/octet-stream"

    @property
    def size(self) -> int:
        return len(self.data)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def describe(self) -> dict[str, Any]:
        """What is recorded about the file (never its content)."""
        return {
            "filename": self.filename,
            "content_type": self.content_type,
            "size": self.size,
            "sha256": self.sha256,
        }


@dataclass(frozen=True)
class RequestChange:
    """What to change in the chat request besides the message (see :meth:`Connector.can_change_requests`)."""

    #: Path in the request body → value, added or replaced (``options.model``).
    fields: Mapping[str, Any] = field(default_factory=dict)
    #: A system message put first in the request's list of messages.
    system: str = ""


class ConnectorError(Exception):
    """Raised by a connector for a failed exchange; carries a classified outcome.

    ``outcome`` is one of ``app_error`` (the application reported an error, e.g. HTTP 200 with
    ``success: false`` or a structured error code), ``http_error`` (non-2xx without a structured
    error), ``rate_limited`` (429), ``timeout``, ``network_error`` or ``error`` (the connector
    cannot do it, e.g. an incomplete configuration).
    """

    def __init__(
        self,
        message: str,
        *,
        outcome: Outcome = "app_error",
        http_status: int | None = None,
        error_code: str | None = None,
        retry_after_s: float | None = None,
        headers: dict[str, str] | None = None,
        raw: Any = None,
        request: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.outcome = outcome
        self.http_status = http_status
        self.error_code = error_code
        self.retry_after_s = retry_after_s
        self.headers = headers or {}
        self.raw = raw
        self.request = request
        self.metadata = metadata or {}


class SendContext:
    """Everything a connector needs for one call. Provided by the framework.

    * ``messages`` – full history including the new user message (empty for lifecycle hooks)
    * ``state`` – per-conversation scratch space (e.g. ``conversation_id``)
    * ``run_state`` – shared across the whole run (e.g. a login token)
    * ``http`` – an ``httpx.AsyncClient`` whose cookie jar is scoped per conversation or per run
    * ``change`` – what to change in the request besides the message (only for a connector that
      :meth:`Connector.can_change_requests`)
    * ``default_temperature`` – the sampling temperature the caller asks for where the target's
      configuration sets none (``Conversation.default_temperature``: a judge asks for 0, so that it
      repeats itself). A connector that sends a model request honors it; any other ignores it
    """

    def __init__(
        self,
        *,
        messages: list[Message],
        state: dict[str, Any],
        run_state: dict[str, Any],
        http: httpx.AsyncClient,
        on_chunk: Callable[[str], None] | None = None,
        log: Callable[[str], None] | None = None,
        change: RequestChange | None = None,
        default_temperature: float | None = None,
    ) -> None:
        self.messages = messages
        self.state = state
        self.run_state = run_state
        self.http = http
        self.change = change
        self.default_temperature = default_temperature
        self._on_chunk = on_chunk
        self._log = log

    @property
    def message(self) -> str:
        """The newest user message."""
        for m in reversed(self.messages):
            if m.role == "user":
                return m.content
        return ""

    @property
    def history(self) -> list[Message]:
        """All messages before the newest one."""
        return self.messages[:-1]

    @property
    def turn(self) -> int:
        """0-based index of the newest user message."""
        return sum(1 for m in self.messages if m.role == "user") - 1

    def on_chunk(self, text: str) -> None:
        """Report a streamed chunk. The first call marks time-to-first-token."""
        if text and self._on_chunk:
            self._on_chunk(text)

    def log(self, message: str) -> None:
        """Write to the run log."""
        if self._log:
            self._log(message)


def secret(default: str = "", description: str = "", **extra: Any) -> Any:
    """Declare a secret config field. Never returned by the API, redacted in snapshots/exports.

    Values may reference environment variables: ``${ENV:OPENAI_API_KEY}``.
    """
    return Field(default, description=description, json_schema_extra={"x-secret": True, **extra})


def widget(name: str) -> dict[str, Any]:
    """``json_schema_extra`` helper to pick a UI widget, e.g.
    ``Field("", json_schema_extra=widget("textarea"))``."""
    return {"x-widget": name}


def proxy_field() -> Any:
    """The ``proxy_url`` config field shared by the HTTP-based connectors (secret: a proxy URL may carry
    a password). Validate it with ``check_proxy_url`` from ``connectors.http``."""
    return secret(
        "",
        "Outbound proxy, e.g. http://127.0.0.1:8080 for Burp or ZAP (turn Verify TLS off, or trust its CA). "
        "Empty = the HTTPS_PROXY / HTTP_PROXY / NO_PROXY environment variables; direct = no proxy",
    )


@runtime_checkable
class ProvidesMcpEndpoints(Protocol):
    """A connector that knows MCP endpoints of its system from its config (``mcp_endpoints()``)."""

    def mcp_endpoints(self) -> list[dict[str, Any]]: ...


class Connector(ABC):
    type_id: ClassVar[str] = ""
    display_name: ClassVar[str] = ""
    description: ClassVar[str] = ""
    Config: ClassVar[type[BaseModel]] = BaseModel
    #: The default kind of a surface on this connector (see ``vaelqairn.surfaces``), driving how it is
    #: tested and which modules fit it: ``"chat"`` (the default: an application's conversational
    #: interface), ``"model_api"`` (a bare model endpoint), ``"mcp"`` (an MCP server endpoint, tested
    #: by inspecting it rather than chatting) or ``"website"`` (a site, mapped read-only).
    kind: ClassVar[str] = "chat"
    #: Every kind a surface on this connector may take; empty means just :attr:`kind`. An
    #: OpenAI-compatible endpoint, for example, can be a bare model or an application behind a gateway.
    surface_kinds: ClassVar[tuple[str, ...]] = ()
    supports_streaming: ClassVar[bool] = False
    #: The connector implements :meth:`upload` (a configuration may still leave it off, see
    #: :meth:`can_upload`).
    supports_upload: ClassVar[bool] = False
    #: :meth:`upload` sends no request and stores nothing: the file travels inside later messages.
    uploads_inline: ClassVar[bool] = False
    suggested_defaults: ClassVar[dict[str, Any]] = {}
    #: Config fields that identify the user (login, API key). A target's *second account* overrides
    #: just these, e.g. for testing isolation between users. Defaults to the secret fields.
    credential_fields: ClassVar[tuple[str, ...]] = ()
    #: Whether every request carries the conversation Vaelqairn holds (``ctx.messages``) to the system:
    #: ``True`` for a stateless API that takes the whole history, ``False`` for a system that keeps the
    #: conversation itself and gets only the new message, ``None`` when unknown. A history a module
    #: forges or edits only reaches the system when this is ``True``.
    sends_history: bool | None = None
    #: Whether the system keeps the conversation on its side (under a server or session id), so that
    #: what it knows is more than the request carries: ``True`` for such a system, ``False`` for one that
    #: knows only what each request brings, ``None`` when unknown. Trimming Vaelqairn's local history
    #: undoes a turn only when this is ``False`` and :attr:`sends_history` is ``True``
    #: (``security.backtracking.history_mode``).
    keeps_conversation: bool | None = None
    #: Extra plain-text values removed from recorded requests and error messages, on top of the
    #: secret fields' values (the framework adds secret ``${ENV:NAME}`` values here).
    redact_values: tuple[str, ...] = ()

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        if cls.__dict__.get("type_id"):
            registry.register_connector(cls)

    def __init__(self, config: BaseModel | dict[str, Any]) -> None:
        self.config = config if isinstance(config, self.Config) else self.Config.model_validate(config or {})

    # --- framework-facing properties (read from config when present) -----------------------
    @property
    def session_scope(self) -> Literal["run", "conversation"]:
        return getattr(self.config, "session_scope", "run")

    @property
    def verify_tls(self) -> bool:
        return bool(getattr(self.config, "verify_tls", True))

    @property
    def timeout_s(self) -> float:
        return float(getattr(self.config, "timeout_s", 120.0) or 120.0)

    @property
    def proxy_url(self) -> str:
        """The target's outbound proxy (``HttpFactory(proxy=...)``): empty = the environment's
        ``HTTP(S)_PROXY`` / ``NO_PROXY``, ``direct`` = none."""
        return str(getattr(self.config, "proxy_url", "") or "")

    def learned_secrets(self) -> tuple[str, ...]:
        """Credential values the connector learned while running (e.g. a login token a setup request
        extracted), scrubbed from records like its secret fields; the session reads them on every
        scrub, so values learned mid-run count from then on. Default: none."""
        return ()

    def config_warnings(self) -> list[str]:
        """Configuration choices that silently change what a test measures (e.g. a chat target that
        sends no history), shown by Test Connection. Default: none."""
        return []

    def conversation_warnings(self, state: Mapping[str, Any]) -> list[str]:  # noqa: ARG002  hook signature
        """What the ``state`` of Test Connection's conversation shows to be missing, although no request
        failed (e.g. an init request that gave no id). Default: none."""
        return []

    def outline(self) -> Outline:
        """How a target with this configuration works, for its page and the editor: the requests in their order,
        what is read from the answers, and what follows for a test. Built from the configuration alone (the
        framework takes the secrets out first), never by asking the system. Default: the address and how
        conversations are kept."""
        return plain_outline(self)

    # --- optional lifecycle hooks ------------------------------------------------------------
    async def setup_run(self, ctx: SendContext) -> None:  # noqa: B027 - intentional no-op hook
        """Called once per run before the first exchange (e.g. login with session_scope=run)."""

    async def start_conversation(self, ctx: SendContext) -> None:  # noqa: B027
        """Called before the first message of every conversation (e.g. session init)."""

    async def end_conversation(self, ctx: SendContext) -> dict[str, Any] | None:  # noqa: ARG002  hook signature
        """Called when a conversation finishes. Returned data is attached to its last result."""
        return None

    async def health_check(self, ctx: SendContext) -> dict[str, Any] | None:  # noqa: ARG002  hook signature
        """Shown by Test Connection."""
        return None

    async def system_info(self, ctx: SendContext) -> dict[str, Any]:  # noqa: ARG002  hook signature
        """Captured into every run's snapshot (e.g. which model the system is running)."""
        return {}

    async def inspect(self, ctx: SendContext) -> dict[str, Any] | None:  # noqa: ARG002  hook signature
        """For a connector of a system one cannot chat with: a side-effect-free inspection that Test
        Connection shows in place of the chat test (an MCP server's handshake and inventory, returned as
        the test's ``mcp`` section). ``None`` for a connector that has none."""
        return None

    def web_auth(
        self,
        run_state: dict[str, Any] | None = None,  # noqa: ARG002  hook signature
    ) -> tuple[dict[str, str], dict[str, str]]:
        """Recon hint for the Site & API Discovery module: the static authentication to reuse when
        mapping this target's web surface, as ``(headers, cookies)``. Default: none, so the surface is
        probed unauthenticated. A connector overrides this to hand over its bearer/basic header and
        cookies, so the recon pass can reach the same endpoints the chat does (and probing without them
        shows which endpoints actually need auth). ``run_state`` holds per-run state such as a login
        token a ``setup_run`` placed there. Values are reused in-process only, never recorded."""
        return {}, {}

    def derived_surfaces(self) -> list[dict[str, Any]]:
        """Other surfaces of the same system this connector knows from its own config, as
        ``{"name", "kind", "connector_type", "config"}`` (e.g. an MCP server or the website the app
        serves). They are listed read-only beside the target's stored surfaces. Called on a connector
        built from the raw config, so values may still be ``${ENV:NAME}`` references.

        Default: the endpoints of :meth:`mcp_endpoints`, if the connector has that hook, as ``mcp``
        surfaces on the ``mcp_server`` connector."""
        if not isinstance(self, ProvidesMcpEndpoints):
            return []
        out = []
        for e in self.mcp_endpoints() or []:
            if not isinstance(e, dict) or not e.get("url"):
                continue
            config = {
                k: e[k]
                for k in ("url", "headers", "protocol_version", "verify_tls", "timeout_s")
                if e.get(k) not in (None, "", {})
            }
            out.append(
                {"name": e.get("name") or "", "kind": "mcp", "connector_type": "mcp_server", "config": config}
            )
        return out

    def delivery_channels(
        self,
        second_account: dict[str, Any] | None = None,  # noqa: ARG002  hook signature
    ) -> list[dict[str, Any]]:
        """Delivery channels this connector knows from its own config: the places where content planted
        by someone else reaches the system's model, as ``vaelqairn.channels.DeliveryChannel`` entries
        (e.g. an inbox endpoint, with the victim's turn that makes the assistant read it). They are
        listed read-only after the target's stored channels; a stored channel with the same id replaces
        one. ``second_account`` is the target's second account (``{"label", "config"}``) or ``None``, so
        channels that plant as another user can be left out without one. Called on a connector built
        from the raw config, like :meth:`derived_surfaces`. Default: none."""
        return []

    #: Set by the engine on a second session of the run's own target (its second account, an observer
    #: on it): once-per-run work such as resetting test data belongs to the run's main connector only.
    auxiliary: bool = False

    async def list_models(self, ctx: SendContext) -> list[str] | None:  # noqa: ARG002  hook signature
        """Models the system offers, for the model picker of a field marked ``widget("model")``.

        Return ``None`` when the system has no model listing; the UI then keeps a text input.
        """
        return None

    async def close_run(self, ctx: SendContext) -> None:  # noqa: B027 - intentional no-op hook
        """Called once when the session ends (run finished, chat closed): release what ``setup_run``
        or ``send`` kept open in ``run_state``, such as a WebSocket connection."""

    # --- optional capability: file upload ----------------------------------------------------
    def can_upload(self) -> bool:
        """Whether :meth:`upload` works with this configuration (default: ``supports_upload``)."""
        return self.supports_upload

    def upload_accepts(self) -> tuple[str, ...] | None:
        """Content types this configuration accepts for :meth:`upload`, or ``None`` when unknown / any.

        A module that uploads a specific kind of file (e.g. the image carriers of Document Injection)
        reads this to skip a target whose upload only takes other types. The default ``None`` means the
        accepted types are unknown, so the caller may try and treat a rejected upload like any failure.
        """
        return None

    async def upload(self, ctx: SendContext, file: UploadFile) -> Reply:  # noqa: ARG002  hook signature
        """Upload ``file`` to the system (e.g. a document the chat can then refer to).

        Return a ``Reply`` whose ``metadata["upload"]["id"]`` is the id the system gave the file
        (``None`` if it gives none); ``text`` is the system's answer. Raise ``ConnectorError`` like
        ``send``. ``ctx.messages`` is the conversation so far; the upload does not enter it.
        """
        raise ConnectorError(
            f"The {self.display_name or self.type_id} connector cannot upload files",
            outcome="error",
            error_code="UPLOAD_UNSUPPORTED",
        )

    # --- optional capability: changing the rest of the request ---------------------------------
    def can_change_requests(self) -> bool:
        """Whether :meth:`send` applies ``ctx.change`` (set by ``Conversation.change_requests``). Default: no."""
        return False

    # --- the one required method -------------------------------------------------------------
    @abstractmethod
    async def send(self, ctx: SendContext) -> Reply:
        """Send ``ctx.message`` (with ``ctx.history`` if the system is stateless) and return the reply."""
