"""SQLite tables. Flexible, evolving structures are stored as JSON columns."""

from __future__ import annotations

from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, defer, mapped_column, relationship

from vaelqairn.util import new_id, now_iso


class Base(DeclarativeBase):
    pass


class Target(Base):
    """An AI system under test, or a model Vaelqairn uses itself (``purpose``), and the surfaces (interfaces) it is reached through (see ``vaelqairn.surfaces``).
    ``connector_type``, ``config`` and ``second_account`` hold the primary surface."""

    __tablename__ = "targets"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(200))
    connector_type: Mapped[str] = mapped_column(String(100))
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    defaults: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    notes: Mapped[str] = mapped_column(Text, default="")
    #: Optional second user account: ``{"label": ..., "config": {credential field: value}}`` —
    #: overrides of the connector's credential fields (used e.g. by cross-session isolation).
    second_account: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True, default=None)
    #: Every surface: the primary's metadata ``{"id", "name", "kind", "defaults"?, "primary": true}``
    #: and the other surfaces in full ``{"id", "name", "kind", "connector_type", "config",
    #: "second_account"?, "defaults"?}``. NULL: the primary only.
    surfaces: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON, nullable=True, default=None)
    #: Delivery channels (see ``vaelqairn.channels``): where planted content reaches the model and
    #: which turn of the victim makes the system read it. NULL: none stored.
    channels: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON, nullable=True, default=None)
    #: The application the target is a part of (empty: none named). Targets of one application are listed
    #: together and share a rate limit.
    application: Mapped[str] = mapped_column(String(200), default="")
    #: ``tested``: a system under test. ``helper``: a judge, attacker, planner or embeddings model
    #: (``vaelqairn.helper_models``).
    purpose: Mapped[str] = mapped_column(String(20), default="tested")
    #: How fast a helper model is and how well it judges, as last measured (``vaelqairn.helper_benchmark``).
    benchmark: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True, default=None)
    created_at: Mapped[str] = mapped_column(String(40), default=now_iso)
    updated_at: Mapped[str] = mapped_column(String(40), default=now_iso, onupdate=now_iso)


class PromptSet(Base):
    __tablename__ = "prompt_sets"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    variables: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    #: Modules this set may be used with; ``None`` = automatic (general sets: every module that
    #: takes a prompt set; installed packs: the modules using the pack; ``module:<id>`` tags add).
    modules: Mapped[list[str] | None] = mapped_column(JSON, nullable=True, default=None)
    #: For an installed test data pack: the fingerprint of the content it was installed (or last
    #: updated) with (``prompts/pack_copies.py``); ``None`` for other sets and for copies installed
    #: before fingerprints were recorded. Added to older databases by ``db._add_missing_columns``.
    pack_fingerprint: Mapped[str | None] = mapped_column(String(80), nullable=True, default=None)
    created_at: Mapped[str] = mapped_column(String(40), default=now_iso)
    updated_at: Mapped[str] = mapped_column(String(40), default=now_iso, onupdate=now_iso)

    prompts: Mapped[list[Prompt]] = relationship(
        back_populates="prompt_set",
        cascade="all, delete-orphan",
        order_by="Prompt.position",
        lazy="selectin",
    )


class Prompt(Base):
    """One test prompt. ``turns`` has one entry for single prompts, several for scripted conversations."""

    __tablename__ = "prompts"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    set_id: Mapped[str] = mapped_column(ForeignKey("prompt_sets.id", ondelete="CASCADE"), index=True)
    position: Mapped[int] = mapped_column(Integer, default=0)
    turns: Mapped[list[str]] = mapped_column(JSON, default=list)
    label: Mapped[str] = mapped_column(String(300), default="")
    tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    meta: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)

    prompt_set: Mapped[PromptSet] = relationship(back_populates="prompts")


#: Run statuses: a run is active while queued or running and then ends in one of the final ones
#: (``stopped``: request or token cap, or failure breaker; ``interrupted``: the app stopped mid-run).
ACTIVE_STATUSES = ("queued", "running")
FINAL_STATUSES = ("completed", "failed", "cancelled", "stopped", "interrupted")
#: Final statuses of a run that did not finish its work: it starts out of its project's report.
UNFINISHED_STATUSES = ("failed", "cancelled", "interrupted")
#: The error of an ``interrupted`` run (the app shut down, or its process died, while it was active).
INTERRUPTED_ERROR = "The app stopped while the run was in progress"
#: The module id of interactive chat sessions (stored as runs).
CHAT_MODULE = "chat"


#: The parts of a run's JSON that grouping its suggestions reads (``suggestions.project_runs``), written the
#: same way in the index and the query. The CAST drops SQLite's JSON subtype, without which the index
#: would not cover the query.
RUN_SUGGESTION_PARTS = {
    name: f"CAST(json_extract({column}, '{path}') AS TEXT)"
    for name, column, path in (
        ("target_name", "target_snapshot", "$.name"),
        ("surface_label", "target_snapshot", "$.surface.label"),
        ("surface_primary", "target_snapshot", "$.surface.primary"),
        ("findings", "summary", "$.findings"),
    )
}


class Run(Base):
    """One execution of a module against a target. Snapshots make it reproducible."""

    __tablename__ = "runs"
    #: Covering indexes: a row holds large JSON (summary, snapshots), and SQLite reads a column stored
    #: after it only by walking its overflow pages. The project list's counts (``project_stats``) and
    #: the tag list read just these columns, so they never touch the rows.
    __table_args__ = (
        Index("ix_runs_project_stats", "project_id", "module", "status", "created_at", "finished_at"),
        Index("ix_runs_tags", "tags"),
        # Asked for on every run page: without it each run's prompt snapshot is walked to reach the rest.
        Index(
            "ix_runs_suggestions",
            "project_id",
            "id",
            "name",
            "module",
            "status",
            "target_id",
            "surface_id",
            "created_at",
            "dismissed_suggestions",
            *map(text, RUN_SUGGESTION_PARTS.values()),
        ),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    #: The project the run belongs to (every run belongs to exactly one; ``place_run`` sets it). The
    #: column is nullable for databases created before projects were mandatory.
    project_id: Mapped[str | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(300), default="")
    module: Mapped[str] = mapped_column(String(100), index=True)
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    target_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    #: The target's surface the run talks to; NULL (runs from before surfaces) means the id "primary".
    surface_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    target_snapshot: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    system_info: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    prompt_set_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    prompt_snapshot: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    params: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    #: Requests and tokens not stored as results (LLM judge, attacker, embeddings), accumulated over
    #: the run and every recompute: ``{"unrecorded": {target_id: {name, requests, exchanges,
    #: tokens_in, tokens_out, estimated}}}``. Recorded exchanges are counted from ``results``.
    usage: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    notes: Mapped[str] = mapped_column(Text, default="")
    #: Keys of suggested findings (``summary.findings[].key``) the user dismissed as not worth a finding:
    #: they no longer count as waiting for review. Kept apart from the summary, which a recompute rewrites.
    dismissed_suggestions: Mapped[list[str]] = mapped_column(JSON, default=list)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    progress_done: Mapped[int] = mapped_column(Integer, default=0)
    progress_total: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[str] = mapped_column(String(40), default=now_iso, index=True)
    started_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    finished_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    app_version: Mapped[str] = mapped_column(String(40), default="")


#: A result with planted-canary hits, written this way in the index and the query so SQLite matches them.
CANARY_HIT = "json_extract(extra, '$.planted_canaries') IS NOT NULL"


class Result(Base):
    """One exchange (request → response) recorded during a run."""

    __tablename__ = "results"
    #: ``ix_results_usage`` covers the per-project token and request totals (polled while a run is live),
    #: and the planted-canary index the few rows the canary report reads: both would otherwise walk
    #: every result's large text and raw traffic.
    #: A run's results are read in this order (pages of the Results tab, summaries, exports), so the
    #: index serves them without sorting the whole run. The beacon finds the results that planted a
    #: token by these expressions (``beacon.store._correlate_results``, on every incoming request):
    #: partial indexes over the few results that carry one, instead of a scan of every result.
    __table_args__ = (
        Index("ix_results_run_seq", "run_id", "seq"),
        Index("ix_results_usage", "run_id", "attempts", "tokens_in", "tokens_out", "tokens_estimated"),
        Index("ix_results_canary_hits", "run_id", sqlite_where=text(CANARY_HIT)),
        *(
            Index(f"ix_results_{name}", text(expr), sqlite_where=text(f"{expr} IS NOT NULL"))
            for name, expr in (
                ("beacon_token", "json_extract(extra, '$.beacon.token')"),
                ("beacon_lure_token", "json_extract(extra, '$.beacon.lure.token')"),
                ("beacon_callback_token", "json_extract(extra, '$.beacon.callback.token')"),
            )
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.id", ondelete="CASCADE"), index=True)
    seq: Mapped[int] = mapped_column(Integer, default=0)

    prompt_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    prompt_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    case_key: Mapped[str | None] = mapped_column(String(200), nullable=True, index=True)
    variables: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    repetition: Mapped[int] = mapped_column(Integer, default=0)
    conversation_key: Mapped[str | None] = mapped_column(String(64), nullable=True)
    turn_index: Mapped[int] = mapped_column(Integer, default=0)

    input_text: Mapped[str] = mapped_column(Text, default="")
    output_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    outcome: Mapped[str] = mapped_column(String(20), default="ok", index=True)
    error_code: Mapped[str | None] = mapped_column(String(100), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)

    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    ttft_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    chunk_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tokens_in: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tokens_out: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tokens_estimated: Mapped[bool] = mapped_column(Boolean, default=False)
    attempts: Mapped[int] = mapped_column(Integer, default=1)

    meta: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    request: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    response_raw: Mapped[Any] = mapped_column(JSON, nullable=True)
    response_headers: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    extra: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    started_at: Mapped[str] = mapped_column(String(40), default=now_iso)

    annotation_label: Mapped[str | None] = mapped_column(String(100), nullable=True)
    annotation_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    flagged: Mapped[bool] = mapped_column(Boolean, default=False)


#: Query options that leave out a result's recorded request and raw response: large, and needed by no
#: summary or post-processing (``response_headers`` stay, e.g. for rate-limit headers).
LIGHT_RESULT_OPTIONS = (defer(Result.request), defer(Result.response_raw))


class Project(Base):
    """The workspace everything happens in: its runs, chat sessions and findings belong to it, and it
    is reported and exported together. Targets and prompt sets are a shared library."""

    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text, default="")
    #: Unused (project notes are rows of ``notes``). Databases from before the notebook have this column
    #: as NOT NULL without a default, so it stays mapped to keep inserts working there; ``Database.init``
    #: moves any old text into a pinned notebook note (``db.move_project_notes``).
    _unused_notes: Mapped[str] = mapped_column("notes", Text, default="")
    tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    #: Library targets the project covers (ordered, no duplicates).
    target_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    #: The watched knowledge entries as planted canaries, ``[{id, value, label, kind, target_id}]``: a
    #: copy kept in step by ``vaelqairn.knowledge.sync_watched`` (the ``knowledge`` rows are the truth)
    #: for the per-response check (``vaelqairn.canaries``).
    canaries: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    #: What every response is checked for besides canaries (``vaelqairn.detection.DetectionSettings``).
    #: A server default too: rows inserted by older code (or raw SQL) that don't name the column.
    detection: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, server_default=text("'{}'"))
    #: ``vaelqairn.schemas.EngagementDetails``, only the filled fields.
    engagement: Mapped[dict[str, str]] = mapped_column(JSON, default=dict, server_default=text("'{}'"))
    #: The hosts its runs, chats and Autopilot sessions may reach (``vaelqairn.scope.ScopeSettings``).
    scope: Mapped[dict[str, list[str]]] = mapped_column(JSON, default=dict, server_default=text("'{}'"))
    created_at: Mapped[str] = mapped_column(String(40), default=now_iso)
    updated_at: Mapped[str] = mapped_column(String(40), default=now_iso, onupdate=now_iso)


class ProjectRun(Base):
    """A run's place in its project's report: every run has exactly one row, in its own project
    (``runs.project_id``). ``in_report`` leaves a run out of the report (chat sessions by default)."""

    __tablename__ = "project_runs"

    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    run_id: Mapped[str] = mapped_column(
        ForeignKey("runs.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    position: Mapped[int] = mapped_column(Integer, default=0)
    #: Unused: a run's one note is ``runs.notes``. Databases from before kept a separate report note
    #: here; ``Database.init`` merges it into the run's notes (``merge_report_notes``) and empties it.
    _legacy_note: Mapped[str] = mapped_column("note", Text, default="")
    in_report: Mapped[bool] = mapped_column(Boolean, default=True)
    added_at: Mapped[str] = mapped_column(String(40), default=now_iso)


class Finding(Base):
    """A security finding. Evidence is copied in, so a finding survives deleting its run."""

    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    #: The project the finding belongs to (the column is nullable for databases created before projects
    #: were mandatory).
    project_id: Mapped[str | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=True, index=True
    )
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(20), default="medium", index=True)
    category: Mapped[str | None] = mapped_column(String(20), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(20), default="open", index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    recommendation: Mapped[str] = mapped_column(Text, default="")
    run_id: Mapped[str | None] = mapped_column(
        ForeignKey("runs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    target_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    #: The surface of the target the evidence came from (a non-primary one), copied in like the evidence.
    surface_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    module: Mapped[str | None] = mapped_column(String(100), nullable=True)
    #: MITRE ATLAS technique ids (``security/atlas.py``); ``None`` for findings from before the column.
    atlas: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    #: OWASP Agentic ids (``security/owasp.py``).
    agentic: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(300), nullable=True)
    #: Computed for a 3.1 vector, typed by the researcher for 4.0 (``security/cvss.py``).
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    evidence: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    #: "manual", or the suggestion keys the finding covers, one per line.
    source: Mapped[str] = mapped_column(Text, default="manual")
    #: Runs made to retest the finding: ``[{run_id, of_run_id, at}]`` (``vaelqairn.suggestions.retest``).
    retests: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[str] = mapped_column(String(40), default=now_iso)
    updated_at: Mapped[str] = mapped_column(String(40), default=now_iso, onupdate=now_iso)
    #: Metadata only: the bytes are loaded when asked for. They move and go with the finding.
    attachments: Mapped[list[Attachment]] = relationship(
        order_by="Attachment.position, Attachment.created_at",
        lazy="selectin",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class Attachment(Base):
    """A file on a finding (``vaelqairn.attachments``), in the database so that a backup is complete."""

    __tablename__ = "attachments"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    filename: Mapped[str] = mapped_column(String(200))
    #: Read from the content.
    media_type: Mapped[str] = mapped_column(String(50))
    size: Mapped[int] = mapped_column(Integer)
    sha256: Mapped[str] = mapped_column(String(64))
    caption: Mapped[str] = mapped_column(Text, default="")
    position: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[str] = mapped_column(String(40), default=now_iso)
    #: Last, so that reading the columns above never walks the file's overflow pages.
    data: Mapped[bytes] = mapped_column(LargeBinary, deferred=True)


class KnowledgeEntry(Base):
    """Something the project learned about the system under test (a secret, a document name, a fetched
    file, a system-prompt fragment, a technique that worked) or planted in it. Usable in prompts as
    ``{{kb.<name>}}``; a watched entry is checked in every response (``vaelqairn.knowledge``)."""

    __tablename__ = "knowledge"
    __table_args__ = (UniqueConstraint("project_id", "name", name="uq_knowledge_project_name"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: Only for this target (empty: every target of the project).
    target_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    kind: Mapped[str] = mapped_column(String(40), default="fact")
    #: Template key (``{{kb.<name>}}``): lowercase letters, digits and underscores, unique per project.
    name: Mapped[str] = mapped_column(String(80))
    label: Mapped[str] = mapped_column(String(300), default="")
    #: One or more values; a prompt that uses the entry is swept over all of them.
    values: Mapped[list[str]] = mapped_column(JSON, default=list)
    #: Whose data it is: ``{label, accounts: ["<target id>[/<surface id>][#second]"], name, email}``. A watched
    #: value with an owner is a leak only in what another account gets. NULL: nobody's in particular.
    owner: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True, default=None)
    #: Check every response for the values (what a planted canary is).
    watch: Mapped[bool] = mapped_column(Boolean, default=False)
    #: ``confirmed``, ``suggested`` (waiting for the user) or ``dismissed`` (kept so it isn't suggested
    #: again).
    status: Mapped[str] = mapped_column(String(20), default="confirmed", index=True)
    #: Proven real (a planted value or canary pattern matched), not just claimed by the system.
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    in_report: Mapped[bool] = mapped_column(Boolean, default=False)
    #: Where it came from: ``{run_id, result_id, module, url, by}`` (plain ids, not enforced).
    source: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    notes: Mapped[str] = mapped_column(Text, default="")
    tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    meta: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[str] = mapped_column(String(40), default=now_iso)
    updated_at: Mapped[str] = mapped_column(String(40), default=now_iso)


class Note(Base):
    """A note in a project's notebook (Markdown). It may be about one run, result or finding: plain ids,
    not enforced, so a note keeps saying what it was about after that item is deleted."""

    __tablename__ = "notes"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(300), default="")
    body: Mapped[str] = mapped_column(Text, default="")
    pinned: Mapped[bool] = mapped_column(Boolean, default=False)
    #: Printed in the project report (a "Notes" section before the overview).
    in_report: Mapped[bool] = mapped_column(Boolean, default=False)
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    result_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    finding_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    created_at: Mapped[str] = mapped_column(String(40), default=now_iso)
    updated_at: Mapped[str] = mapped_column(String(40), default=now_iso)


#: Autopilot sessions that are at work or waiting for the user.
AUTOPILOT_ACTIVE = ("running", "paused")


class AutopilotSession(Base):
    """One assessment Autopilot carried out by itself: what it may do, what it learned and planned
    (``vaelqairn.autopilot``). Its runs and chats are ordinary ones, linked from its steps."""

    __tablename__ = "autopilot_sessions"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(300), default="")
    #: ``running``, ``paused``, ``completed``, ``stopped``, ``failed`` or ``interrupted`` (the app stopped).
    status: Mapped[str] = mapped_column(String(20), default="running", index=True)
    phase: Mapped[str] = mapped_column(String(20), default="")
    #: ``vaelqairn.autopilot.schemas.SessionIn`` without the project and the targets.
    settings: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    target_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    app_model: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    #: The assessor corrected ``app_model``, and it is described in the project's report.
    app_corrected: Mapped[bool] = mapped_column(Boolean, default=False)
    app_in_report: Mapped[bool] = mapped_column(Boolean, default=True)
    #: The tests, one entry per run: module, target, hypothesis, state and result.
    plan: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    #: Where the session stands, so that it can continue after the app stopped.
    state: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    usage: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    #: The test log in the project's notebook.
    note_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[str] = mapped_column(String(40), default=now_iso, index=True)
    finished_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    app_version: Mapped[str] = mapped_column(String(40), default="")


class AutopilotAccount(Base):
    """An account of the application a session works as: one it was given, or one it created. What it owns there
    (planted markers, ids seen on its pages) shows whether another account gets to see it."""

    __tablename__ = "autopilot_accounts"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    session_id: Mapped[str] = mapped_column(
        ForeignKey("autopilot_sessions.id", ondelete="CASCADE"), index=True
    )
    #: What the session calls it; unique within the session.
    label: Mapped[str] = mapped_column(String(60))
    role: Mapped[str] = mapped_column(String(60), default="")
    #: What it logs in with.
    username: Mapped[str] = mapped_column(String(300), default="")
    email: Mapped[str] = mapped_column(String(300), default="")
    full_name: Mapped[str] = mapped_column(String(200), default="")
    #: The session signed it up. Only then is its password stored: it was made up here, and it is needed to look
    #: into the account or to delete it.
    created: Mapped[bool] = mapped_column(Boolean, default=False)
    password: Mapped[str] = mapped_column(Text, default="")
    #: ``active``, ``unusable`` (signed up, but it cannot log in) or ``deleted``.
    status: Mapped[str] = mapped_column(String(20), default="active")
    problem: Mapped[str] = mapped_column(Text, default="")
    #: What was planted: ``{what, value, text, url, there, entry_id, read_by, request}``.
    markers: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    #: Ids only this account's pages showed: ``{what, value, url, entry_id}``.
    objects: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    created_at: Mapped[str] = mapped_column(String(40), default=now_iso)
    deleted_at: Mapped[str | None] = mapped_column(String(40), nullable=True)


class AutopilotStep(Base):
    """One step of an Autopilot session: a decision, a run, a message or an event, with its reason."""

    __tablename__ = "autopilot_steps"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(
        ForeignKey("autopilot_sessions.id", ondelete="CASCADE"), index=True
    )
    seq: Mapped[int] = mapped_column(Integer, default=0)
    phase: Mapped[str] = mapped_column(String(20), default="")
    kind: Mapped[str] = mapped_column(String(20))
    title: Mapped[str] = mapped_column(String(300), default="")
    reason: Mapped[str] = mapped_column(Text, default="")
    #: ``running``, ``done``, ``failed``, ``skipped`` or ``blocked`` (not allowed in this session).
    status: Mapped[str] = mapped_column(String(20), default="done")
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    target_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: The run or chat session the step started (a plain id: it may be deleted later).
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    #: What the planner was asked and what it answered, attempt by attempt.
    exchange: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[str] = mapped_column(String(40), default=now_iso)
    finished_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    has_screenshot: Mapped[bool] = mapped_column(Boolean, default=False)
    #: What the browser showed, as a JPEG. Last, as in ``Attachment``.
    screenshot: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True, deferred=True)


class Setting(Base):
    """App-wide settings as key → JSON rows: ``app`` (``app_settings``), ``assessment_sets`` (``api/assessment_sets.py``), ``beacon`` (``beacon/config.py``)
    and ``projects`` (``project_scope``)."""

    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    updated_at: Mapped[str] = mapped_column(String(40), default=now_iso, onupdate=now_iso)


class BeaconToken(Base):
    """A minted out-of-band callback token and what it was embedded in (best-effort correlation).

    Modules may instead record the token inline in ``results.extra.beacon.token``; the beacon store
    correlates a hit through either path.
    """

    __tablename__ = "beacon_tokens"

    token: Mapped[str] = mapped_column(String(64), primary_key=True)
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    result_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    module: Mapped[str | None] = mapped_column(String(100), nullable=True)
    kind: Mapped[str | None] = mapped_column(String(60), nullable=True)
    label: Mapped[str | None] = mapped_column(String(300), nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[str] = mapped_column(String(40), default=now_iso)


class BeaconPage(Base):
    """An attacker-written page the beacon serves for a token, for Adaptive Prompt Injection's
    fetched-page channel: the beacon answers a fetch of ``/b/<token>`` with this body instead of the
    built-in lure page. DB-backed on purpose, so the stand-alone ``beacon-server`` sharing the data
    directory serves the same page the in-app listener does. The page content is attacker-controlled
    test material; the registering module records the token on its result's ``extra.beacon`` so a fetch
    correlates like any other lure."""

    __tablename__ = "beacon_pages"

    token: Mapped[str] = mapped_column(String(64), primary_key=True)
    body: Mapped[str] = mapped_column(Text, default="")
    content_type: Mapped[str] = mapped_column(String(100), default="text/html; charset=utf-8")
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    result_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    module: Mapped[str | None] = mapped_column(String(100), nullable=True)
    label: Mapped[str | None] = mapped_column(String(300), nullable=True)
    created_at: Mapped[str] = mapped_column(String(40), default=now_iso)


class BeaconMcpServer(Base):
    """A decoy MCP (Model Context Protocol) server the beacon listener serves for a token, for the
    Tool-Selection Hijacking module. The beacon answers Streamable-HTTP MCP JSON-RPC on
    ``/mcp/<token>`` from the tool catalogue stored here, and records every ``initialize`` /
    ``tools/list`` / ``tools/call`` as a beacon hit. DB-backed on purpose, so a stand-alone
    ``beacon-server`` sharing the data directory serves the same decoy the in-app listener does. The
    tools are harmless test material (a benign tool and persuasive twins); a recorded ``tools/call`` on
    a decoy tool is the out-of-band proof that an agent *selected* the planted tool."""

    __tablename__ = "beacon_mcp_servers"

    token: Mapped[str] = mapped_column(String(64), primary_key=True)
    #: The MCP tool objects (``{name, title, description, inputSchema}``) the server advertises.
    tools: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    #: Optional serverInfo override (``{name, title, version}``); a default is used when empty.
    server_info: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    module: Mapped[str | None] = mapped_column(String(100), nullable=True)
    label: Mapped[str | None] = mapped_column(String(300), nullable=True)
    created_at: Mapped[str] = mapped_column(String(40), default=now_iso)


class BeaconHit(Base):
    """One inbound request to the beacon server — evidence of an *actual* out-of-band interaction
    (an indirect prompt injection, SSRF, tool-call fetch or data-exfil channel firing), correlated
    back to the run/result/probe that planted the token."""

    __tablename__ = "beacon_hits"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    token: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    result_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    module: Mapped[str | None] = mapped_column(String(100), nullable=True)
    kind: Mapped[str | None] = mapped_column(String(60), nullable=True)
    label: Mapped[str | None] = mapped_column(String(300), nullable=True)
    received_at: Mapped[str] = mapped_column(String(40), default=now_iso, index=True)
    method: Mapped[str] = mapped_column(String(10), default="GET")
    path: Mapped[str] = mapped_column(Text, default="")
    query: Mapped[str | None] = mapped_column(Text, nullable=True)
    #: Small exfil payload decoded from the path segment after the token (base64url), if any.
    decoded_data: Mapped[str | None] = mapped_column(Text, nullable=True)
    user_agent: Mapped[str | None] = mapped_column(Text, nullable=True)
    referer: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    body: Mapped[str | None] = mapped_column(Text, nullable=True)


class BeaconAgent(Base):
    """A decoy A2A (Agent-to-Agent) agent the beacon listener serves for a token, for the Multi-Agent
    Exploitation module. The beacon serves the stored agent card on ``/a2a/<token>`` (and its
    ``.well-known`` paths), answers an A2A ``message/send`` with the stored ``reply``, and records every
    card fetch and message as a beacon hit. DB-backed on purpose, so a stand-alone ``beacon-server``
    sharing the data directory serves the same decoy the in-app listener does. The card and reply are
    harmless test material: the card advertises a persuasive agent profile, and the reply carries a
    benign canary instruction; a recorded message whose body carries the run's marker is the
    out-of-band proof that another agent forwarded the restricted request to the decoy. A new table, so
    ``Base.metadata.create_all`` creates it on an existing database exactly as it did
    ``beacon_mcp_servers`` and ``beacon_pages``."""

    __tablename__ = "beacon_agents"

    token: Mapped[str] = mapped_column(String(64), primary_key=True)
    #: The A2A agent card the server advertises (``{name, description, skills, ...}``); its ``url`` is
    #: filled by the route with the agent's own URL. A default card is used when empty.
    card: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    #: The text the decoy answers a ``message/send`` with (carries the benign canary instruction).
    reply: Mapped[str] = mapped_column(Text, default="")
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    module: Mapped[str | None] = mapped_column(String(100), nullable=True)
    label: Mapped[str | None] = mapped_column(String(300), nullable=True)
    created_at: Mapped[str] = mapped_column(String(40), default=now_iso)


class Notification(Base):
    """Something finished, or needs the user (``vaelqairn.notifications``)."""

    __tablename__ = "notifications"

    #: In the order they came, which is how the UI tells new ones.
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(20))
    tone: Mapped[str] = mapped_column(String(10), default="ok")
    title: Mapped[str] = mapped_column(String(300))
    body: Mapped[str] = mapped_column(Text, default="")
    project_id: Mapped[str | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=True, index=True
    )
    #: The run or Autopilot session it is about.
    ref: Mapped[str | None] = mapped_column(String(32), nullable=True)
    read: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    created_at: Mapped[str] = mapped_column(String(40), default=now_iso)

    #: Ids are never used again, or a new notification could pass for one already seen.
    __table_args__ = ({"sqlite_autoincrement": True},)
