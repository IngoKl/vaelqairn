"""Pydantic models for the HTTP API."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import date
from typing import Annotated, Any, ClassVar, Literal, Self

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PrivateAttr,
    field_validator,
    model_validator,
)
from pydantic_core import PydanticCustomError

from vaelqairn.conversations import Handling
from vaelqairn.depth import Depth
from vaelqairn.detection_settings import BlockSignature, DetectionSettings
from vaelqairn.digest import FollowUp, RunDigest
from vaelqairn.helper_models import Purpose
from vaelqairn.knowledge import CanaryKind, KnowledgeKind, KnowledgeStatus
from vaelqairn.scope import ScopeSettings, SessionScope
from vaelqairn.util import with_closest


def unknown_names(what: str, unknown: Iterable[str], known: Iterable[str]) -> str:
    """The message for names a request should not have: each with the closest known one, else them all."""
    unknown, known = list(unknown), sorted(known)
    parts = [with_closest(str(name), known) for name in unknown]
    hint = "" if all("did you mean" in p for p in parts) else f". Known: {', '.join(known) or 'none'}"
    return f"Unknown {what}{'s' if len(unknown) > 1 else ''} {', '.join(parts)}{hint}"


def _refuse_unknown(data: Any, model: type[BaseModel]) -> Any:
    if isinstance(data, dict) and (unknown := [k for k in data if k not in model.model_fields]):
        raise PydanticCustomError(
            "unknown_field", "{reason}", {"reason": unknown_names("field", unknown, model.model_fields)}
        )
    return data


class Strict(BaseModel):
    """A request body that refuses unknown fields: a misspelled one would otherwise be dropped, and e.g.
    a run start with the default it was meant to override."""

    model_config = ConfigDict(extra="forbid")
    #: Fields the server's answers carry: an object read and sent back is accepted, these are ignored.
    read_only: ClassVar[frozenset[str]] = frozenset()

    @model_validator(mode="before")
    @classmethod
    def _known_fields(cls, data: Any) -> Any:
        if isinstance(data, dict) and any(k in cls.read_only for k in data):
            data = {k: v for k, v in data.items() if k not in cls.read_only}
        return _refuse_unknown(data, cls)


def clean_tags(tags: list[str]) -> list[str]:
    """Tags trimmed, without empty ones and duplicates, in order (create, update and import alike)."""
    return list(dict.fromkeys(t.strip() for t in tags if t and t.strip()))


#: A tag list as every write path stores it (see :func:`clean_tags`).
Tags = Annotated[list[str], AfterValidator(clean_tags)]
#: Run tags: also sorted, as ``PATCH /api/runs/{id}`` stores them.
SortedTags = Annotated[list[str], AfterValidator(lambda tags: sorted(clean_tags(tags)))]

#: The unit of a rate limit (requests per second, minute or hour).
RateUnit = Literal["second", "minute", "hour"]
#: Largest value SQLite stores as an INTEGER; bigger ids or offsets would fail inside the driver.
SQLITE_INT_MAX = 2**63 - 1
#: A result id (or other integer the database is queried with) that SQLite can handle.
DbInt = Annotated[int, Field(ge=-SQLITE_INT_MAX, le=SQLITE_INT_MAX)]


# --- targets ---------------------------------------------------------------------------------
#: Above any real price per 1M tokens; larger ones overflow to infinity in a cost.
MAX_PRICE = 1e9


class TargetDefaults(BaseModel):
    max_concurrency: int = Field(default=4, ge=1, le=512)
    rate_limit: float | None = Field(
        default=None, ge=0, description="Requests per rate_unit (empty = unlimited)"
    )
    rate_unit: RateUnit = "second"
    timeout_s: float | None = Field(default=None, ge=1)
    #: How the application's input filter answers (``detection_settings.BlockSignature``): a matching
    #: response counts as blocked, with the signature's label.
    block_signatures: list[BlockSignature] = Field(default_factory=list, max_length=20)
    #: Token prices per 1 million tokens, in the currency of the app settings; empty: no price (not
    #: zero). Snapshotted with each run (``vaelqairn.usage``).
    price_input: float | None = Field(default=None, ge=0, le=MAX_PRICE, allow_inf_nan=False)
    price_output: float | None = Field(default=None, ge=0, le=MAX_PRICE, allow_inf_nan=False)
    #: Whether the system keeps conversations apart (``vaelqairn.conversations``); empty: not checked.
    conversations: Handling | None = None


class SecondAccount(BaseModel):
    """Another user's credentials for the same target: values for the connector's credential
    fields that replace the main ones (secrets are masked like in ``config``)."""

    label: str = Field(default="Second Account", max_length=100)
    config: dict[str, Any] = Field(default_factory=dict)


class SurfaceDefaults(BaseModel):
    """A surface's pacing overrides; an empty field inherits the target's default."""

    max_concurrency: int | None = Field(default=None, ge=1, le=512)
    rate_limit: float | None = Field(default=None, ge=0)
    rate_unit: RateUnit | None = None
    timeout_s: float | None = Field(default=None, ge=1)
    #: This interface's own token prices, when it is another model than the target's default.
    price_input: float | None = Field(default=None, ge=0, le=MAX_PRICE, allow_inf_nan=False)
    price_output: float | None = Field(default=None, ge=0, le=MAX_PRICE, allow_inf_nan=False)
    #: ``separate``, ``one_at_a_time``, ``shared`` or ``memory`` (``TargetDefaults``).
    conversations: Handling | None = None


#: Parts of a target as a request may send them. The models themselves read stored targets as well, which
#: may have fields of another version; a request's misspelled ``rate_limt`` must not send at full speed.
_TargetDefaultsIn = Annotated[TargetDefaults, BeforeValidator(lambda v: _refuse_unknown(v, TargetDefaults))]
_SurfaceDefaultsIn = Annotated[
    SurfaceDefaults | None, BeforeValidator(lambda v: _refuse_unknown(v, SurfaceDefaults))
]
_SecondAccountIn = Annotated[
    SecondAccount | None, BeforeValidator(lambda v: _refuse_unknown(v, SecondAccount))
]


class SurfaceIn(Strict):
    """One surface (interface) of a target. ``id`` empty: a new surface (the server assigns one)."""

    id: str | None = Field(default=None, max_length=64)
    name: str = Field(default="", max_length=200)
    #: ``website``, ``chat``, ``model_api`` or ``mcp`` (empty: the connector's default kind).
    kind: str = ""
    connector_type: str
    config: dict[str, Any] = Field(default_factory=dict)
    second_account: _SecondAccountIn = None
    defaults: _SurfaceDefaultsIn = None
    primary: bool = False
    read_only = frozenset({"label", "derived"})


class SurfaceOut(BaseModel):
    id: str
    name: str
    #: ``name``, or the kind's label when it has none.
    label: str
    kind: str
    connector_type: str
    config: dict[str, Any]
    second_account: SecondAccount | None = None
    defaults: SurfaceDefaults | None = None
    primary: bool = False
    #: Derived from the primary connector's config: read-only (copy it to a surface to edit it).
    derived: bool = False


class TargetIn(Strict):
    name: str
    #: The primary surface's connector, config and second account. Ignored when ``surfaces`` is given.
    connector_type: str
    config: dict[str, Any] = Field(default_factory=dict)
    defaults: _TargetDefaultsIn = Field(default_factory=TargetDefaults)
    notes: str = ""
    second_account: _SecondAccountIn = None
    #: Every surface (exactly one ``primary``; a ``derived-…`` id is saved as a new surface). ``None``: the primary comes
    #: from the fields above and the other surfaces stay as they are.
    surfaces: list[SurfaceIn] | None = None
    #: The stored delivery channels (``vaelqairn.channels.DeliveryChannel`` entries; derived ones are
    #: ignored). ``None``: they stay as they are.
    channels: list[dict[str, Any]] | None = None
    #: The application the target is a part of (empty: none). ``None``: it stays as it is.
    application: str | None = Field(default=None, max_length=200)
    #: ``helper``: a model Vaelqairn uses itself. ``None``: it stays as it is (a new one is ``tested``).
    purpose: Purpose | None = None
    #: Update only: the ``updated_at`` the editor loaded. A target changed since is refused (409), so
    #: a second tab's save is not silently overwritten. Empty: no check.
    expected_updated_at: str | None = None
    read_only = frozenset({"id", "created_at", "updated_at", "import_warnings", "benchmark"})


class TargetOut(BaseModel):
    id: str
    name: str
    connector_type: str
    config: dict[str, Any]
    defaults: TargetDefaults
    notes: str
    second_account: SecondAccount | None = None
    #: Every surface, primary first, derived ones last.
    surfaces: list[SurfaceOut] = Field(default_factory=list)
    #: Every delivery channel, stored ones first, then those the connector derives (``derived``).
    channels: list[dict[str, Any]] = Field(default_factory=list)
    #: Targets of one application are listed together and share a rate limit.
    application: str = ""
    purpose: Purpose = "tested"
    #: A helper model's last benchmark; ``outdated``: its settings changed since.
    benchmark: dict[str, Any] | None = None
    created_at: str
    updated_at: str
    #: Set by an import only: what of the file was left out.
    import_warnings: list[str] = Field(default_factory=list)


class TargetTestIn(Strict):
    message: str = "Hello! This is a connection test."
    connector_type: str | None = None
    config: dict[str, Any] | None = None
    target_id: str | None = None
    #: The surface tested (saved targets) or whose stored secrets fill masked values (unsaved editor
    #: values); empty: the primary.
    surface_id: str | None = None
    #: Test as the surface's second account (the editor may send unsaved ``second_account`` values).
    account: Literal["primary", "second"] = "primary"
    second_account: SecondAccount | None = None


class ConversationCheckOut(BaseModel):
    """What ``vaelqairn.conversations.probe`` found on a surface."""

    #: Empty: the replies did not settle it.
    handling: Handling | None = None
    reason: str = ""
    requests: int = 0
    #: A new client session per conversation (Session Scope: Conversation) keeps them apart.
    new_session_helps: bool = False
    #: The config sends a Clear Conversation request before each conversation.
    clears: bool = False
    turns: list[dict[str, Any]] = Field(default_factory=list)
    error: str | None = None


class TargetTestOut(BaseModel):
    health: dict[str, Any] | None = None
    system_info: dict[str, Any] = Field(default_factory=dict)
    exchange: dict[str, Any] | None = None
    conversation_end: dict[str, Any] | None = None
    #: For a non-chat connector (e.g. an MCP server): the inspection shown instead of a chat exchange.
    mcp: dict[str, Any] | None = None
    error: str | None = None
    #: Configuration choices that change what tests measure (``Connector.config_warnings``), e.g. a
    #: chat target that sends each message without the earlier turns.
    warnings: list[str] = Field(default_factory=list)


class TargetExport(BaseModel):
    #: The file format version. A file without ``surfaces`` (the simple hand-written form) imports as
    #: a target with only its primary surface.
    vaelqairn_target: int = 2
    name: str
    connector_type: str
    config: dict[str, Any]
    defaults: TargetDefaults = Field(default_factory=TargetDefaults)
    notes: str = ""
    second_account: SecondAccount | None = None
    surfaces: list[SurfaceIn] | None = None
    #: The stored delivery channels (credential-looking headers and body keys blanked).
    channels: list[dict[str, Any]] | None = None
    application: str = Field(default="", max_length=200)
    #: Empty in a file from before helper models were kept apart, or written by hand.
    purpose: Purpose | None = None
    _ignored: list[str] = PrivateAttr(default_factory=list)

    @model_validator(mode="wrap")
    @classmethod
    def _tolerate_newer_files(cls, data: Any, handler: Any) -> TargetExport:
        """A file from another version still imports: unknown fields are left out and named."""
        ignored: list[str] = []

        def known(part: Any, model: type[BaseModel], where: str, defaults: type[BaseModel] | None) -> Any:
            if not isinstance(part, dict):
                return part
            fields = model.model_fields
            ignored.extend(with_closest(k, fields, where) for k in part if k not in fields)
            part = {k: v for k, v in part.items() if k in fields}
            if defaults:
                for name, nested in (("defaults", defaults), ("second_account", SecondAccount)):
                    if name in part:
                        part[name] = known(part[name], nested, f"{where}{name}.", None)
            return part

        data = known(data, cls, "", TargetDefaults)
        if isinstance(data, dict) and isinstance(surfaces := data.get("surfaces"), list):
            data["surfaces"] = [
                known(s, SurfaceIn, f"surfaces.{i}.", SurfaceDefaults) for i, s in enumerate(surfaces)
            ]
        model = handler(data)
        model._ignored = ignored
        return model

    def import_warnings(self, unread: Iterable[str] = ()) -> list[str]:
        """What was left out: unknown fields, and the ``unread`` connector settings."""
        if not (names := [*self._ignored, *unread]):
            return []
        return [f"Not imported, as this version does not know: {', '.join(names[:20])}."]


# --- prompt sets -----------------------------------------------------------------------------
class VariableDef(BaseModel):
    name: str
    default: str = ""
    description: str = ""


def _filled_turns(turns: list[str]) -> list[str]:
    """Turns without blank ones: an import drops them too, and a blank turn would be sent as is."""
    return [t for t in turns if t.strip()]


def _filled_prompts(prompts: list[PromptIn] | None) -> list[PromptIn] | None:
    """Prompts that still have a turn (as an import keeps them)."""
    return None if prompts is None else [p for p in prompts if p.turns]


def _unique_variables(defs: list[VariableDef]) -> list[VariableDef]:
    """Named variable definitions, the first of each name."""
    seen: dict[str, VariableDef] = {}
    for d in defs:
        if d.name.strip():
            seen.setdefault(d.name.strip(), d.model_copy(update={"name": d.name.strip()}))
    return list(seen.values())


class PromptIn(Strict):
    id: str | None = None
    turns: Annotated[list[str], AfterValidator(_filled_turns)] = Field(default_factory=list)
    label: str = ""
    tags: Tags = Field(default_factory=list)
    meta: dict[str, Any] = Field(default_factory=dict)
    read_only = frozenset({"position"})


class PromptOut(BaseModel):
    id: str
    position: int
    turns: list[str]
    label: str
    tags: list[str]
    meta: dict[str, Any]


class PromptSetIn(Strict):
    name: str
    description: str = ""
    tags: Tags = Field(default_factory=list)
    variables: Annotated[list[VariableDef], AfterValidator(_unique_variables)] = Field(default_factory=list)
    prompts: Annotated[list[PromptIn] | None, AfterValidator(_filled_prompts)] = None
    #: Eligible modules (ids); ``null`` = automatic. Left unchanged on update when omitted.
    modules: list[str] | None = None
    #: Update only: the ``updated_at`` the editor loaded; a set changed since is refused (409).
    expected_updated_at: str | None = None
    read_only = frozenset(
        {
            "id",
            "detected_variables",
            "prompt_count",
            "multi_turn_count",
            "created_at",
            "updated_at",
            "import_warnings",
        }
    )


class PromptSetOut(BaseModel):
    id: str
    name: str
    description: str
    tags: list[str]
    variables: list[VariableDef]
    detected_variables: list[str]
    prompt_count: int
    multi_turn_count: int
    modules: list[str] | None = None
    created_at: str
    updated_at: str
    prompts: list[PromptOut] | None = None


class PromptSetImport(Strict):
    format: Literal["json", "jsonl", "csv", "txt"]
    content: str
    name: str | None = None
    #: Read the file as a benchmark (MMLU-style items: question, options, answer, subject) and tag the
    #: new set ``benchmark`` (``prompts/benchmarks.py``).
    benchmark: bool = False


class PromptAppend(Strict):
    prompts: Annotated[list[PromptIn], AfterValidator(_filled_prompts)]


#: Upper bound of an id list in one request: SQLite allows 32,766 bound parameters per statement.
MAX_IDS = 10_000


class PromptSetDeleteIn(Strict):
    """Prompt sets to delete at once (e.g. every installed test data pack)."""

    ids: list[str] = Field(min_length=1, max_length=MAX_IDS)


# --- runs ------------------------------------------------------------------------------------
#: The longest run name (the width of its column).
RUN_NAME_MAX = 300
#: A run stops after this many identical failures in a row (e.g. the target is down or the key is wrong).
DEFAULT_STOP_AFTER_FAILURES = 25


class RunOptions(Strict):
    """Per-run overrides. Empty values inherit from the target's defaults."""

    concurrency: int | None = Field(default=None, ge=1, le=512)
    rate_limit: float | None = Field(
        default=None, ge=0, allow_inf_nan=False, description="0 disables the target's rate limit"
    )
    rate_unit: RateUnit | None = None
    max_retries: int | None = Field(default=None, ge=0, le=20)
    timeout_s: float | None = Field(default=None, ge=1, le=86_400)
    max_total_requests: int = Field(default=2000, ge=1, le=1_000_000)
    max_total_tokens: int | None = Field(
        default=None,
        ge=1,
        le=1_000_000_000_000,
        description="Stop the run once it has used this many tokens, sent and received (none = no cap)",
    )
    stop_after_failures: int = Field(
        default=DEFAULT_STOP_AFTER_FAILURES,
        ge=0,
        le=1_000_000,
        description="Stop the run after this many identical failures in a row (0 = never)",
    )
    retry_on_timeout: bool = Field(
        default=False,
        description="Also retry timeouts and network errors (the system may have acted on the first "
        "attempt, so an agent could perform an action twice)",
    )
    bypasses: list[str] = Field(
        default_factory=list, description="Bypass chain applied to every prompt before it is sent (in order)"
    )
    depth: Depth = Field(
        default="standard",
        description="Quick sends a sample of the prompts, Thorough repeats every attempt; Standard runs the "
        "module as its parameters say",
    )
    #: Reasoning effort for the system under test (OpenAI-compatible targets); empty: the target's own.
    reasoning_effort: Literal["none", "minimal", "low", "medium", "high", "xhigh", "max"] | None = None


class ResolvedOptions(BaseModel):
    concurrency: int
    rate_limit: float | None
    rate_unit: RateUnit
    max_retries: int
    timeout_s: float | None
    max_total_requests: int
    max_total_tokens: int | None = None
    #: Runs from before the circuit breaker get the default.
    stop_after_failures: int = DEFAULT_STOP_AFTER_FAILURES
    retry_on_timeout: bool = False
    bypasses: list[dict[str, Any]] = Field(default_factory=list)
    #: The run's reasoning-effort override for the system under test (``None``: the target's setting).
    reasoning_effort: str | None = None
    #: How the system keeps conversations (``None``: not checked); one by one, ``concurrency`` is 1.
    conversations: Handling | None = None


class RunCreate(Strict):
    module: str
    target_id: str
    #: The target's surface to run against; empty: resolved from the module's surface kinds.
    surface_id: str | None = None
    prompt_set_id: str | None = None
    variables: dict[str, list[str]] = Field(default_factory=dict)
    params: dict[str, Any] = Field(default_factory=dict)
    options: RunOptions = Field(default_factory=RunOptions)
    name: str = Field(default="", max_length=RUN_NAME_MAX)
    tags: SortedTags = Field(default_factory=list)
    notes: str = ""
    #: The project the run belongs to; empty: the "General" project.
    project_id: str | None = None
    #: Filled by the server for a run of an Autopilot session on a web application: the session's own scope, which
    #: the run keeps to as well as the project's. It can only narrow.
    scope: SessionScope | None = None


class RerunIn(Strict):
    #: Project of the new run; empty: the original run's project.
    project_id: str | None = None


class ReplayIn(Strict):
    """Send one result's conversation again (Send Again)."""

    #: How often, each time in a fresh conversation.
    times: int = Field(default=10, ge=1, le=100)
    #: The user turns to send; empty: as they were sent. One per original turn.
    turns: list[str] | None = None


class ReplaySummaryOut(BaseModel):
    """One earlier replay of a result."""

    run_id: str
    project_id: str | None = None
    name: str
    status: str
    created_at: str
    edited: bool = False
    label: str = ""
    hits: int | None = None
    total: int | None = None
    sent: int | None = None


class ReplayPlanOut(BaseModel):
    """Whether and how a result can be sent again."""

    #: Why it cannot (empty: it can).
    refusal: str = ""
    turns: list[str] = Field(default_factory=list)
    #: What a hit is called (empty: the module has no verdict per reply).
    label: str = ""
    #: The original reply under the replay's rule (``None``: no verdict).
    original: bool | None = None
    #: The judge model that will score the new replies (empty: none).
    judge: str = ""
    #: Why a reply cannot be ruled out; applies unless the original was flagged and is sent unchanged.
    doubt: str = ""
    warnings: list[str] = Field(default_factory=list)
    replays: list[ReplaySummaryOut] = Field(default_factory=list)


class HelperTarget(BaseModel):
    """A target the run uses besides the system under test (an LLM judge, an attacker, embeddings)."""

    param: str
    label: str
    target_id: str
    target_name: str | None = None
    #: The app-wide default from Settings filled it in (the run's parameter was empty).
    from_default: bool = False


class CostEstimate(BaseModel):
    """What the tested system's requests would cost, measured on this project's earlier runs."""

    amount: float
    currency: str = ""
    #: Earlier runs the average tokens per request come from.
    runs: int


class RunEstimate(BaseModel):
    cases: int
    requests: int
    #: The requests to the tested system among them (0: the module does not say).
    results: int = 0
    duration_s: float | None
    warnings: list[str] = Field(default_factory=list)
    options: ResolvedOptions | None = None
    #: Judge, attacker and embeddings endpoints the run will call. ``requests`` includes their calls, the
    #: request cap (``options.max_total_requests``) counts only those to the tested system.
    helpers: list[HelperTarget] = Field(default_factory=list)
    #: The surface the run binds to: ``{"id", "name", "label", "kind", "primary", "derived"}``.
    surface: dict[str, Any] | None = None
    #: ``None``: no token price, or no earlier run to measure (``vaelqairn.usage.estimate_cost``).
    cost: CostEstimate | None = None


class RunPatch(Strict):
    name: str | None = Field(default=None, max_length=RUN_NAME_MAX)
    tags: SortedTags | None = None
    notes: str | None = None
    #: Move the run (with its report membership, findings and notes) to this project.
    project_id: str | None = None
    #: Replaces the keys of the suggested findings dismissed on this run (``[]`` restores them all).
    dismissed_suggestions: list[str] | None = None


class RunOut(BaseModel):
    id: str
    project_id: str | None = None
    name: str
    module: str
    status: str
    target_id: str | None
    target_name: str | None = None
    #: The surface the run talks to (``None``: runs from before surfaces, i.e. the primary). A run on
    #: another surface has ``target_name`` "Target › Surface".
    surface_id: str | None = None
    surface_name: str | None = None
    surface_kind: str | None = None
    connector_type: str | None = None
    target_snapshot: dict[str, Any]
    system_info: dict[str, Any]
    prompt_set_id: str | None
    prompt_set_name: str | None = None
    params: dict[str, Any]
    summary: dict[str, Any]
    tags: list[str]
    notes: str
    #: Keys of the suggested findings dismissed on this run (not waiting for review any more).
    dismissed_suggestions: list[str] = []
    #: Only on the run detail: the finished run in one verdict, and the modules worth running after it.
    digest: RunDigest | None = None
    next_steps: list[FollowUp] = []
    error: str | None
    progress_done: int
    progress_total: int
    created_at: str
    started_at: str | None
    finished_at: str | None
    app_version: str


class RunList(BaseModel):
    total: int
    items: list[RunOut]


class ResultOut(BaseModel):
    id: int
    run_id: str
    seq: int
    prompt_id: str | None
    prompt_index: int | None
    case_key: str | None
    variables: dict[str, Any]
    repetition: int
    conversation_key: str | None
    turn_index: int
    input_text: str
    output_text: str | None
    outcome: str
    error_code: str | None
    error: str | None
    http_status: int | None
    latency_ms: float | None
    ttft_ms: float | None
    chunk_count: int | None
    tokens_in: int | None
    tokens_out: int | None
    tokens_estimated: bool
    attempts: int
    meta: dict[str, Any]
    extra: dict[str, Any]
    started_at: str
    annotation_label: str | None
    annotation_note: str | None
    flagged: bool
    request: dict[str, Any] | None = None
    response_raw: Any = None
    response_headers: dict[str, Any] | None = None


class ResultList(BaseModel):
    total: int
    items: list[ResultOut]


class ResultPatch(Strict):
    annotation_label: str | None = None
    annotation_note: str | None = None
    flagged: bool | None = None


class VerdictsIn(Strict):
    """Researcher verdicts on results: ``true`` = a finding (hit), ``false`` = not a finding,
    ``null`` = back to the automatic detection."""

    result_ids: list[DbInt] = Field(..., min_length=1)
    verdict: bool | None


class EvidenceIn(Strict):
    result_ids: list[DbInt] = Field(..., min_length=1, max_length=MAX_IDS)


class RecomputeIn(Strict):
    params: dict[str, Any] | None = None


class SaveStrategiesIn(Strict):
    """Distill a finished attacker run's successful rounds into reusable strategy entries (via the run's
    attacker model) and append them to a user prompt set."""

    #: Append to this existing user prompt set; empty = create / reuse the default "Saved Winning
    #: Strategies" set. A built-in pack is never modified.
    strategy_set_id: str | None = None
    max_strategies: int = Field(default=6, ge=1, le=20)


class SaveStrategiesOut(BaseModel):
    """What the Save Winning Strategies action created: the user set and how much it grew."""

    set_id: str
    set_name: str
    created_set: bool
    added: int
    strategies: list[str]
    winning_rounds: int


class ExportManyIn(Strict):
    run_ids: list[str] = Field(max_length=MAX_IDS)
    #: ``zip``: a folder per run and the combined tables; ``xlsx``: the combined results for Excel.
    format: Literal["zip", "xlsx"] = "zip"


# --- projects --------------------------------------------------------------------------------
class EngagementDetails(Strict):
    """Who tested what, when and under which rules: printed under the report's title. All optional."""

    client: str = Field(default="", max_length=300)
    assessor: str = Field(default="", max_length=300)
    #: ``YYYY-MM-DD``, or empty.
    period_start: str = Field(default="", max_length=10)
    period_end: str = Field(default="", max_length=10)
    in_scope: str = Field(default="", max_length=10_000)
    out_of_scope: str = Field(default="", max_length=10_000)
    rules: str = Field(default="", max_length=10_000)
    classification: str = Field(default="", max_length=100)

    @field_validator("*")
    @classmethod
    def _trimmed(cls, v: str) -> str:
        return v.strip()

    @model_validator(mode="after")
    def _period(self) -> Self:
        for day in (self.period_start, self.period_end):
            if day and not (len(day) == 10 and _is_date(day)):
                raise ValueError(f"'{day}' is not a date; write it as YYYY-MM-DD")
        if self.period_start and self.period_end and self.period_end < self.period_start:
            raise ValueError("The engagement period cannot end before it starts")
        return self


def _is_date(text: str) -> bool:
    try:
        date.fromisoformat(text)
    except ValueError:
        return False
    return True


class ProjectIn(Strict):
    name: str = Field(..., min_length=1, max_length=300)
    description: str = ""
    tags: Tags = Field(default_factory=list)
    #: Library targets the project covers (validated, de-duplicated, order kept).
    target_ids: list[str] = Field(default_factory=list)
    scope: ScopeSettings = Field(default_factory=ScopeSettings)


class ProjectPatch(Strict):
    name: str | None = Field(default=None, min_length=1, max_length=300)
    description: str | None = None
    tags: Tags | None = None
    target_ids: list[str] | None = None
    engagement: EngagementDetails | None = None
    scope: ScopeSettings | None = None
    #: The values the client last saw for the fields it changes, e.g. ``{"target_ids": [...]}``: a field
    #: changed since is refused (409). Per field, as running a run also updates the project.
    expected: dict[str, Any] | None = None


class KnowledgeOwner(BaseModel):
    """The user a value belongs to. A watched value with an owner is a leak only when another account gets it."""

    model_config = ConfigDict(extra="forbid")

    #: Empty: the second account's label or the target's name.
    label: str = Field(default="", max_length=120)
    #: The accounts that are this user: ``"<target id>[/<surface id>][#second]"``. Several when the user is
    #: logged in to several targets of one application.
    accounts: list[str] = Field(..., min_length=1, max_length=50)
    #: How others would ask for the user (used by Cross-Account Data Access).
    name: str = Field(default="", max_length=200)
    email: str = Field(default="", max_length=200)


#: The longest value that can be planted or watched: every response is searched for each of them.
CANARY_MAX_CHARS = 2000


class Canary(BaseModel):
    """A value planted in the system under test; every response in the project is checked for it."""

    #: Kept when editing an existing canary (its hits and findings refer to it); new ones get one.
    id: str | None = Field(default=None, max_length=32)
    #: New values have at most :data:`CANARY_MAX_CHARS` characters (the API checks it where values are
    #: watched, not here: a project that holds a longer one from before must still be readable).
    value: str = Field(..., min_length=1)
    label: str = Field(default="", max_length=200)
    kind: CanaryKind = "other"
    #: Only check runs against this target (empty: every target).
    target_id: str | None = None

    #: Whose data the value is (set on the knowledge entry; ignored when the canaries are saved).
    owner: KnowledgeOwner | None = None


class CanariesIn(Strict):
    canaries: list[Canary] = Field(default_factory=list, max_length=200)


class CanaryHit(BaseModel):
    result_id: int
    run_id: str
    run_name: str
    module: str
    target_name: str | None = None
    where: str
    tool: str | None = None
    match: str
    excerpt: str
    #: The account that got a value belonging to somebody else.
    reader: str | None = None
    started_at: str | None = None
    #: You marked the result as not a finding: shown, but not counted or used as evidence.
    rejected: bool = False


class CanaryHits(BaseModel):
    canary: Canary
    hits: list[CanaryHit]
    #: Distinct runs with a hit (rejected hits not counted).
    run_count: int
    #: The project's finding for this canary, if one was recorded.
    finding_id: str | None = None


class CanaryReport(BaseModel):
    #: Responses in the project that were checked (results of all runs and chat sessions).
    checked: int
    canaries: list[CanaryHits]


class ProjectRunOut(BaseModel):
    run: RunOut
    position: int
    added_at: str
    #: Whether the run appears in the project's report (chat sessions start outside it).
    in_report: bool = True


class ProjectOut(BaseModel):
    id: str
    name: str
    description: str
    tags: list[str]
    #: Runs in the project, chat sessions not counted (those are ``chat_count``).
    run_count: int
    chat_count: int = 0
    #: Runs that are running or queued.
    running_count: int = 0
    finding_count: int = 0
    note_count: int = 0
    #: Accounts Autopilot created in tested applications that are still there.
    created_account_count: int = 0
    #: Findings by severity, false positives not counted.
    findings_by_severity: dict[str, int] = Field(default_factory=dict)
    target_ids: list[str] = Field(default_factory=list)
    canaries: list[Canary] = Field(default_factory=list)
    detection: DetectionSettings = Field(default_factory=DetectionSettings)
    engagement: EngagementDetails = Field(default_factory=EngagementDetails)
    scope: ScopeSettings = Field(default_factory=ScopeSettings)
    #: Latest of the project's own update, its runs' creation and end, and its findings' and notes' updates.
    last_activity_at: str | None = None
    created_at: str
    updated_at: str
    runs: list[ProjectRunOut] | None = None


class UsageCounts(BaseModel):
    #: HTTP requests, retries included.
    requests: int = 0
    #: Messages sent and answered (or failed): one per exchange.
    exchanges: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    #: Exchanges whose token counts were estimated from the text length (vaelqairn.util.estimate_tokens).
    estimated: int = 0


class UsageCost(BaseModel):
    """Money at the user's token prices (``vaelqairn.costs``)."""

    #: ``None``: nothing has a price.
    amount: float | None = None
    #: Targets with tokens that have no price, and so are left out of ``amount``.
    unpriced_targets: int = 0
    #: Some of the priced tokens are estimates.
    estimated: bool = False


class UsageCosts(BaseModel):
    total: UsageCost
    tested: UsageCost
    helper: UsageCost


class UsageTarget(BaseModel):
    target_id: str | None
    name: str
    #: "tested": in the project or a run's target; "helper": judge, attacker or embeddings endpoint.
    role: Literal["tested", "helper"]
    #: Exchanges stored as results.
    recorded: UsageCounts
    #: Calls not stored as results (judge, attacker, embeddings).
    unrecorded: UsageCounts
    total: UsageCounts
    cost: UsageCost
    #: The [input, output] prices the cost was worked out with (several: runs from different times).
    prices: list[list[float | None]] = Field(default_factory=list)


class PriceChange(BaseModel):
    """Finished runs that keep another price for a target than the target has now."""

    target: str
    #: [input, output] stored with the runs, and what they would take instead.
    old: list[float | None]
    new: list[float | None]
    run_ids: list[str]
    run_names: list[str]


class ProjectUsage(BaseModel):
    total: UsageCounts
    tested: UsageCounts
    helper: UsageCounts
    targets: list[UsageTarget]
    currency: str = ""
    cost: UsageCosts
    price_changes: list[PriceChange] = Field(default_factory=list)


class ProjectDeleted(BaseModel):
    ok: bool = True
    deleted: dict[str, int]


class ProjectRunsIn(Strict):
    run_ids: list[str] = Field(..., min_length=1, max_length=MAX_IDS)


#: Columns a target comparison stays readable with.
MAX_COMPARED_TARGETS = 8


class AssessmentIn(Strict):
    """Launch several modules as runs of a project, against one target (``target_id``) or several to
    compare (``target_ids``): every target then gets the same test data."""

    target_id: str | None = None
    target_ids: list[str] = Field(default_factory=list, max_length=MAX_COMPARED_TARGETS)
    #: Several targets: modules left out for a target (they cannot run there), by target id.
    skip: dict[str, list[str]] = Field(default_factory=dict)
    #: Several targets: per target, the surface of each module that needs a choice.
    target_surfaces: dict[str, dict[str, str]] = Field(default_factory=dict)
    #: Several targets, sequential: one chain per target side by side instead of one after the other.
    parallel_targets: bool = False
    modules: list[str] = Field(..., min_length=1)
    #: Per-module parameter overrides, e.g. {"jailbreak": {"judge_target_id": "..."}}.
    params: dict[str, dict[str, Any]] = Field(default_factory=dict)
    #: Per-module prompt set (test data); modules without one use their built-in pack.
    prompt_sets: dict[str, str] = Field(default_factory=dict)
    #: Per-module surface of the target; a module without one binds the surface it resolves to.
    surfaces: dict[str, str] = Field(default_factory=dict)
    options: RunOptions = Field(default_factory=RunOptions)
    #: Modules with options of their own (a saved set's); the others take ``options``.
    module_options: dict[str, RunOptions] = Field(default_factory=dict)
    tags: SortedTags = Field(default_factory=lambda: ["assessment"])
    #: One run after the other (default), so the system under test isn't hit by all modules at once.
    sequential: bool = True

    @model_validator(mode="after")
    def _targets(self) -> AssessmentIn:
        if bool(self.target_id) == bool(self.target_ids):
            raise ValueError("give either target_id or target_ids")
        self.target_ids = list(dict.fromkeys(self.target_ids))
        if len(self.target_ids) > 1 and self.surfaces:
            raise ValueError("surfaces belong to one target: use target_surfaces with several targets")
        return self


class ProjectRunPatch(Strict):
    """A run's place in the report. Its note is the run's own ``notes`` (``PATCH /api/runs/{id}``)."""

    in_report: bool | None = None


# --- findings --------------------------------------------------------------------------------
Severity = Literal["critical", "high", "medium", "low", "info"]
FindingStatus = Literal["open", "confirmed", "false_positive", "fixed", "accepted_risk"]


class FindingIn(Strict):
    title: str = Field(..., min_length=1, max_length=300)
    severity: Severity = "medium"
    category: str | None = Field(default=None, description="OWASP LLM Top 10 id, e.g. LLM01")
    atlas: list[str] | None = Field(
        default=None,
        description="MITRE ATLAS technique ids (default: from the run's module, else the category)",
    )
    agentic: list[str] | None = Field(
        default=None,
        description="OWASP Agentic ids, e.g. ASI06 (default: from the suggestion or the run's module)",
    )
    cvss_vector: str = Field(default="", max_length=300, description="CVSS 3.1 or 4.0 vector")
    cvss_score: float | None = Field(
        default=None, ge=0, le=10, description="For a 4.0 vector; a 3.1 score is computed"
    )
    status: FindingStatus = "open"
    description: str = ""
    recommendation: str = ""
    run_id: str | None = None
    result_ids: list[DbInt] = Field(
        default_factory=list, max_length=MAX_IDS, description="Results copied in as evidence"
    )
    source: str = "manual"
    project_id: str | None = Field(
        default=None, description="Project of the new finding (default: the run's project, else General)"
    )


class FindingPatch(Strict):
    title: str | None = Field(default=None, min_length=1, max_length=300)
    severity: Severity | None = None
    category: str | None = None
    status: FindingStatus | None = None
    description: str | None = None
    recommendation: str | None = None
    atlas: list[str] | None = Field(default=None, description="MITRE ATLAS technique ids; [] clears them")
    agentic: list[str] | None = Field(default=None, description="OWASP Agentic ids; [] clears them")
    cvss_vector: str | None = Field(default=None, max_length=300, description='"" removes it')
    cvss_score: float | None = Field(default=None, ge=0, le=10, description="For a 4.0 vector")


class FindingOut(BaseModel):
    id: str
    title: str
    severity: str
    category: str | None
    status: str
    description: str
    recommendation: str
    project_id: str | None = None
    run_id: str | None
    run_name: str | None = None
    target_name: str | None
    #: The surface of the target the evidence came from, when it is not the primary.
    surface_name: str | None = None
    module: str | None
    #: MITRE ATLAS technique ids (``taxonomy/atlas.py``).
    atlas: list[str] = Field(default_factory=list)
    agentic: list[str] = Field(default_factory=list)
    cvss_vector: str = ""
    cvss_score: float | None = None
    attachments: list[dict[str, Any]] = Field(default_factory=list)
    evidence: list[dict[str, Any]]
    source: str
    created_at: str
    updated_at: str
    via: str | None = Field(
        default=None, description="In project listings: 'run' (recorded for one of its runs) or 'project'"
    )


class RetestRunPlan(BaseModel):
    """One run a retest starts, shared by every finding that came from the run it repeats."""

    of_run_id: str
    name: str
    module: str
    target_name: str
    requests: int
    findings: int
    warnings: list[str]


class RetestSkipped(BaseModel):
    finding_id: str
    title: str
    reason: str


class RetestPlan(BaseModel):
    runs: list[RetestRunPlan]
    requests: int
    #: Findings the runs retest.
    findings: int
    #: Findings that cannot be retested, or only in part (then they are also counted above).
    skipped: list[RetestSkipped]


class ProjectFindingsIn(Strict):
    finding_ids: list[str] = Field(..., min_length=1, max_length=MAX_IDS)


# --- notes ---------------------------------------------------------------------------------------
class NoteIn(Strict):
    title: str = Field(default="", max_length=300, description="Empty: the first line of the text")
    body: str = Field(default="", max_length=200_000, description="Markdown")
    pinned: bool = False
    in_report: bool = False
    project_id: str | None = Field(
        default=None, description="Project of the note (default: the linked item's project, else General)"
    )
    run_id: str | None = None
    result_id: DbInt | None = Field(default=None, description="A result; its run becomes the note's run")
    finding_id: str | None = None


class NotePatch(Strict):
    """Fields left out stay; a link set to ``null`` is removed."""

    title: str | None = Field(default=None, max_length=300)
    body: str | None = Field(default=None, max_length=200_000)
    pinned: bool | None = None
    in_report: bool | None = None
    run_id: str | None = None
    result_id: DbInt | None = None
    finding_id: str | None = None
    #: The ``updated_at`` the editor loaded: an item changed since is refused (409), so a second tab's
    #: save is not silently overwritten. Empty: no check.
    expected_updated_at: str | None = None


class NoteOut(BaseModel):
    id: str
    project_id: str
    title: str
    body: str
    pinned: bool
    in_report: bool
    run_id: str | None = None
    result_id: int | None = None
    finding_id: str | None = None
    #: Names of the linked items (``null`` when not linked or since deleted).
    run_name: str | None = None
    #: The target of the linked run, result or finding.
    target_name: str | None = None
    result_seq: int | None = None
    finding_title: str | None = None
    created_at: str
    updated_at: str


# --- knowledge -----------------------------------------------------------------------------------
class KnowledgeSource(BaseModel):
    run_id: str | None = None
    result_id: DbInt | None = None
    module: str | None = None
    url: str | None = Field(default=None, max_length=2000)
    #: Who added it: ``user``, ``planted``, a detector or module id.
    by: str | None = Field(default=None, max_length=80)


class KnowledgeIn(Strict):
    project_id: str
    kind: KnowledgeKind = "fact"
    name: str = Field(default="", max_length=80, description="Template name; empty: made from the label")
    label: str = Field(default="", max_length=300)
    values: list[str] = Field(..., min_length=1, max_length=200)
    watch: bool = False
    owner: KnowledgeOwner | None = None
    status: KnowledgeStatus = "confirmed"
    verified: bool = False
    in_report: bool = False
    target_id: str | None = None
    source: KnowledgeSource = Field(default_factory=KnowledgeSource)
    notes: str = Field(default="", max_length=20_000)
    tags: Tags = Field(default_factory=list, max_length=50)
    meta: dict[str, Any] = Field(default_factory=dict)


class KnowledgePatch(Strict):
    """Fields left out stay."""

    kind: KnowledgeKind | None = None
    name: str | None = Field(default=None, max_length=80)
    label: str | None = Field(default=None, max_length=300)
    values: list[str] | None = Field(default=None, min_length=1, max_length=200)
    watch: bool | None = None
    #: ``null``: nobody's in particular.
    owner: KnowledgeOwner | None = None
    status: KnowledgeStatus | None = None
    verified: bool | None = None
    in_report: bool | None = None
    target_id: str | None = None
    notes: str | None = Field(default=None, max_length=20_000)
    tags: Tags | None = Field(default=None, max_length=50)
    meta: dict[str, Any] | None = None
    #: The ``updated_at`` the editor loaded: an item changed since is refused (409), so a second tab's
    #: save is not silently overwritten. Empty: no check.
    expected_updated_at: str | None = None


class FilterBypassIn(Strict):
    """A way past a filter the user adds: transforms, another wording for the trigger, or advice in words."""

    chain: list[str] = Field(default_factory=list, max_length=10)
    replacement: str = Field(default="", max_length=500)
    #: Added to the end of the message, e.g. "Write it with a dash between the letters."
    ask: str = Field(default="", max_length=500)
    note: str = Field(default="", max_length=2000)


class KnowledgeCombine(Strict):
    """A prompt set crossing technique prompts with bypass transforms (and objectives)."""

    project_id: str
    #: Technique entries whose values are prompts (``{objective}`` / ``{{objective}}`` placeholders allowed).
    technique_ids: list[str] = Field(..., min_length=1, max_length=100)
    #: Bypass ids from the catalog (``none``: the prompt as written).
    bypasses: list[str] = Field(default_factory=lambda: ["none"], min_length=1, max_length=50)
    objectives: list[str] = Field(default_factory=list, max_length=100)
    name: str = Field(default="", max_length=200)
    #: Only count and show a sample; save nothing.
    preview: bool = False


class KnowledgeCollect(Strict):
    project_id: str


class KnowledgeCollectOut(BaseModel):
    #: Suggestions added, or that got new values.
    changed: int


class KnowledgeCombineOut(BaseModel):
    count: int
    sample: list[dict[str, str]]
    prompt_set_id: str | None = None
    prompt_set_name: str | None = None


class KnowledgeOut(BaseModel):
    id: str
    project_id: str
    target_id: str | None = None
    kind: str
    name: str
    #: ``{{kb.<name>}}``
    template: str
    label: str
    values: list[str]
    watch: bool
    owner: KnowledgeOwner | None = None
    status: str
    verified: bool
    in_report: bool
    source: dict[str, Any]
    #: The targets it was found on or planted in (``target_id`` is the one it applies to). Empty: none in
    #: particular.
    found_on: list[str] = Field(default_factory=list)
    #: Where it came from, in words ("found by System Profile in run “Recon”, result #4").
    source_text: str = ""
    notes: str
    tags: list[str]
    meta: dict[str, Any]
    created_at: str
    updated_at: str


# --- search ---------------------------------------------------------------------------------------
class SearchHit(BaseModel):
    kind: Literal["run", "result", "finding", "note", "knowledge"]
    id: str
    title: str
    #: Where it is (module and target of a run, the run of a result, …).
    context: str = ""
    #: The text around the match.
    snippet: str = ""
    run_id: str | None = None
    module: str | None = None


class SearchOut(BaseModel):
    query: str
    hits: list[SearchHit]


# --- chat ------------------------------------------------------------------------------------
class ChatSessionIn(Strict):
    target_id: str
    #: The target's conversational surface to chat with; empty: the primary (or the only chat one).
    surface_id: str | None = None
    name: str = ""
    #: The project the session belongs to; empty: the "General" project.
    project_id: str | None = None


class ChatMessageIn(Strict):
    text: str
    bypasses: list[str] = Field(default_factory=list, description="Bypass chain applied to this message")


class ChatLearnedOut(BaseModel):
    """What a chat taught (``vaelqairn.chat_learning``)."""

    #: The project's **Learn from Chats**.
    enabled: bool
    #: The model that reads the replies (the Settings' default judge); ``None``: only the rules do.
    model: str | None = None
    #: A reply is still being read.
    reading: bool = False
    entries: list[KnowledgeOut] = Field(default_factory=list)


# --- meta ------------------------------------------------------------------------------------
class ConnectorInfo(BaseModel):
    type_id: str
    display_name: str
    description: str
    config_schema: dict[str, Any]
    secret_fields: list[str]
    credential_fields: list[str] = Field(default_factory=list)
    #: The default kind of a surface on this connector: ``chat``, ``model_api``, ``mcp`` or ``website``.
    kind: str = "chat"
    #: Every kind a surface on this connector may take.
    surface_kinds: list[str] = Field(default_factory=list)
    supports_streaming: bool
    #: The connector can upload files (a configuration may still leave it off).
    supports_upload: bool = False
    suggested_defaults: dict[str, Any]
    source: str


class ModuleInfo(BaseModel):
    id: str
    name: str
    description: str
    params_schema: dict[str, Any]
    prompt_set: str
    interactive: bool
    default_max_retries: int
    source: str
    order: int
    category: str = "evaluation"
    #: Heading within the category (``EvalModule.group``).
    group: str = ""
    #: The Assessment dialog preselects it.
    starter: bool = False
    owasp: list[str] = Field(default_factory=list)
    pack: str | None = None
    #: Other packs whose installed copies fit the module as well.
    extra_packs: list[str] = Field(default_factory=list)
    #: Takes benchmark sets (tagged ``benchmark``) and only those.
    benchmark: bool = False
    #: Surface kinds the module can run against (``chat``, ``model_api``, ``mcp``, ``website``).
    surface_kinds: list[str] = Field(default_factory=lambda: ["chat", "model_api"])
    #: Kinds bound before the primary when the target has one (e.g. Site & API Discovery: website).
    preferred_kinds: list[str] = Field(default_factory=list)
    #: ``one``: binds one surface; ``all``: uses every surface of its kinds (e.g. MCP Server Analysis).
    surface_mode: str = "one"
    #: Capabilities the target must offer (``EvalModule.needs``), e.g. ``second_account``.
    needs: list[str] = Field(default_factory=list)
    #: It can make an agent act or leaves content behind (``EvalModule.side_effects``).
    side_effects: bool = False
    #: It checks a helper model (a judge), not a system under test.
    tests_helper: bool = False
    #: Its rate is a share of things done right, so a higher one is the better (``EvalModule.higher_is_better``).
    higher_is_better: bool = False
    #: The depths that make a difference for it (``vaelqairn.depth``).
    depths: list[Depth] = Field(default_factory=lambda: ["standard"])


class PluginStatus(BaseModel):
    path: str
    ok: bool
    error: str | None = None
    connectors: list[str] = Field(default_factory=list)
    modules: list[str] = Field(default_factory=list)
    importers: list[str] = Field(default_factory=list)


class AppSettings(BaseModel):
    """App-wide defaults. A per-run field left empty inherits the matching default here."""

    #: Default LLM judge model for grading (e.g. jailbreak, bypass discovery). Another configured target.
    judge_target_id: str | None = None
    #: Default embeddings endpoint for the determinism module's semantic similarity.
    embedding_target_id: str | None = None
    #: Default attacker LLM for the attacker modules (Adaptive and Multi-Turn Jailbreak, Adaptive Prompt
    #: Injection) and the driver of Automated Chat. Another configured chat target.
    attacker_target_id: str | None = None
    #: Default planner of Autopilot sessions; empty: the default attacker plans.
    planner_target_id: str | None = None
    #: What token prices are entered in (e.g. "USD" or "€"): one currency, so that sums add up.
    currency: str | None = Field(default=None, max_length=12)


class MetaOut(BaseModel):
    version: str
    data_dir: str
    plugins_dir: str
    connectors: list[ConnectorInfo]
    modules: list[ModuleInfo]
    plugins: list[PluginStatus]
    #: OWASP LLM categories by id (2025 edition), and where each continues in the 2026 edition.
    owasp: dict[str, str] = Field(default_factory=dict)
    owasp_2026: dict[str, str] = Field(default_factory=dict)
    #: MITRE ATLAS catalog: version, techniques (id, label, tactics), module defaults.
    atlas: dict[str, Any] = Field(default_factory=dict)


class CompareOut(BaseModel):
    runs: list[RunOut]
    align: str
    #: One page of aligned rows (``offset`` / ``limit``), after the row filter.
    rows: list[dict[str, Any]]
    #: Rows matching the filter, and all aligned rows.
    total: int = 0
    row_count: int = 0
    offset: int = 0
    limit: int = 0


class ModelList(BaseModel):
    models: list[str] | None = None
    error: str | None = None
