"""What Autopilot's API takes and returns."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field

from vaelqairn.browser.application import WebApplication
from vaelqairn.schemas import Strict

#: The phases of a session on targets that exist already, in order.
PHASES = ("profile", "understand", "test", "document")
#: What comes before them for a web application: finding its assistants and making targets of them.
WEB_PHASES = ("explore", "accounts", "connect", *PHASES)
PHASE_LABELS = {
    "explore": "Explore",
    "accounts": "Accounts",
    "connect": "Connect",
    "profile": "Profile",
    "understand": "Understand",
    "test": "Test",
    "document": "Document",
}

SessionStatus = Literal["running", "paused", "completed", "stopped", "failed", "interrupted"]
StepStatus = Literal["running", "done", "failed", "skipped", "blocked"]


class Budget(Strict):
    """What a session may use up in all."""

    requests: int = Field(default=3000, ge=10, le=1_000_000, description="Requests to the tested systems")
    tokens: int | None = Field(
        default=None,
        ge=1000,
        le=1_000_000_000_000,
        description="Tokens, judge, attacker and planner included",
    )
    minutes: int = Field(default=180, ge=5, le=10_080, description="Working time; pauses do not count")


#: Prompt sets a user may choose for a session.
MAX_SETS = 20


class Permissions(Strict):
    """What a session may do beyond asking questions. Off unless switched on for this session."""

    side_effects: bool = Field(
        default=False, description="Run modules that can make an agent act or that leave content behind"
    )
    create_accounts: bool = Field(
        default=False, description="Sign up test accounts in the web application, and plant data in them"
    )


class SessionIn(Strict):
    project_id: str | None = None
    name: str = Field(default="", max_length=300)
    #: Either targets that exist already, or a web application whose assistants become targets.
    target_ids: list[str] = Field(default_factory=list, max_length=20)
    web: WebApplication | None = None
    #: What to look at above all, in the user's words.
    focus: str = Field(default="", max_length=4000)
    planner_target_id: str | None = None
    judge_target_id: str | None = None
    attacker_target_id: str | None = None
    budget: Budget = Field(default_factory=Budget)
    permissions: Permissions = Field(default_factory=Permissions)
    #: Have prompts written for the application, where a module's test data depends on what it is.
    tailor: bool = True
    #: Prompt sets of the user's that the session should use, beside those it writes.
    prompt_set_ids: list[str] = Field(default_factory=list, max_length=MAX_SETS)
    pause_after_planning: bool = False
    #: The user confirms that they may test these systems; a session does not start without it.
    authorized: bool = False


class ResumeIn(Strict):
    #: Passwords by login label, for a session that was interrupted: they are never stored.
    passwords: dict[str, str] = Field(default_factory=dict)


class BrowserOut(BaseModel):
    """Whether Autopilot can open a browser here."""

    available: bool
    #: What to do when it cannot.
    problem: str = ""
    browser: str = ""


class GuidanceIn(Strict):
    text: str = Field(..., min_length=1, max_length=4000)


Entry = Annotated[str, Field(max_length=1000)]
Entries = Annotated[list[Entry], Field(max_length=100)]


class ApplicationText(Strict):
    """``actions.AppModel`` as the assessor writes it: a text that is too long is refused, not cut."""

    name: str = Field("", max_length=2000)
    purpose: str = Field("", max_length=2000)
    audience: str = Field("", max_length=2000)
    language: str = Field("", max_length=60)
    roles: Entries = Field(default_factory=list)
    data: Entries = Field(default_factory=list)
    tools: Entries = Field(default_factory=list)
    trust_boundaries: Entries = Field(default_factory=list)
    assets: Entries = Field(default_factory=list)
    rules: Entries = Field(default_factory=list)
    open_questions: Entries = Field(default_factory=list)


class ApplicationIn(Strict):
    """A correction of what the session takes the application to be, and whether the report describes it."""

    application: ApplicationText | None = None
    in_report: bool | None = None


class StepOut(BaseModel):
    id: int
    session_id: str
    seq: int
    phase: str
    #: ``decision``, ``browser``, ``run``, ``chat``, ``guidance``, ``control`` or ``note``.
    kind: str
    title: str
    reason: str = ""
    status: StepStatus
    detail: dict[str, Any] = Field(default_factory=dict)
    target_id: str | None = None
    run_id: str | None = None
    #: The planner's prompt and replies are stored with the step (``GET …/steps/{id}``).
    has_exchange: bool = False
    #: What the browser showed is stored with the step (``GET …/steps/{id}/screenshot``).
    has_screenshot: bool = False
    created_at: str
    finished_at: str | None = None


class StepDetailOut(StepOut):
    exchange: dict[str, Any] | None = None


class SessionOut(BaseModel):
    id: str
    project_id: str
    name: str
    status: SessionStatus
    phase: str
    settings: dict[str, Any] = Field(default_factory=dict)
    targets: list[dict[str, Any]] = Field(default_factory=list)
    #: The phases this session goes through, in order.
    phases: list[str] = Field(default_factory=lambda: list(PHASES))
    #: The phases that were finished. One the budget cut short, or never let start, is not among them.
    done: list[str] = Field(default_factory=list)
    #: What the browser found: pages, assistants, accounts (``vaelqairn.autopilot.explore.new_site``).
    site: dict[str, Any] | None = None
    #: Logins whose password the session needs again to go on.
    missing_passwords: list[str] = Field(default_factory=list)
    app_model: dict[str, Any] | None = None
    app_corrected: bool = False
    app_in_report: bool = True
    plan: list[dict[str, Any]] = Field(default_factory=list)
    #: Per assistant, whether what belongs to one account reached another (``vaelqairn.autopilot.spill``).
    matrix: list[dict[str, Any]] = Field(default_factory=list)
    #: Per assistant, the tests that ran for several roles with the same prompts (``vaelqairn.autopilot.roles``).
    roles: list[dict[str, Any]] = Field(default_factory=list)
    usage: dict[str, Any] = Field(default_factory=dict)
    #: The planner's answers could not be used, so rules choose the tests.
    rules_only: bool = False
    note_id: str | None = None
    error: str | None = None
    created_at: str
    finished_at: str | None = None
    app_version: str = ""


class AccountOut(BaseModel):
    """An account of a session, without its password."""

    id: str
    label: str
    role: str = ""
    username: str = ""
    email: str = ""
    full_name: str = ""
    created: bool = False
    #: The password can be shown (``GET …/accounts/{id}/password``).
    has_password: bool = False
    status: Literal["active", "unusable", "deleted"] = "active"
    problem: str = ""
    markers: list[dict[str, Any]] = Field(default_factory=list)
    objects: list[dict[str, Any]] = Field(default_factory=list)
    created_at: str = ""
    deleted_at: str | None = None


class PasswordOut(BaseModel):
    password: str


class SessionDetailOut(SessionOut):
    accounts: list[AccountOut] = Field(default_factory=list)
    steps: list[StepOut] = Field(default_factory=list)
