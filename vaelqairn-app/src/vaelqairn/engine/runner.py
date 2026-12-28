"""RunManager: executes runs as background asyncio tasks and persists their results."""

from __future__ import annotations

import asyncio
import logging
import time
import weakref
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable
from itertools import batched
from typing import Any, override

import httpx
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn import __version__, canaries, detection, learned, notifications, registry
from vaelqairn.analysis.agreement import agreement_summary
from vaelqairn.analysis.embeddings import EmbeddingError, embed_texts
from vaelqairn.analysis.outcomes import answered_requests, result_status
from vaelqairn.analysis.stats import basic_summary
from vaelqairn.analysis.verdicts import detector_verdicts, row_memo
from vaelqairn.beacon import manager as beacon_manager  # looked up when used: the listener comes and goes
from vaelqairn.beacon.access import BeaconAccess
from vaelqairn.beacon.store import reconcile_results
from vaelqairn.channels import target_channels
from vaelqairn.connectors.base import Connector
from vaelqairn.connectors.http import HttpFactory
from vaelqairn.connectors.inline_files import discount_refused_files
from vaelqairn.conversations import ONE_BY_ONE, SHARED, SHARED_WARNING
from vaelqairn.costs import PRICE_FIELDS, price_of
from vaelqairn.db import SQL_CHUNK, Database, rowcount
from vaelqairn.detection import signatures_of
from vaelqairn.digest import partial_note
from vaelqairn.engine.conversation import ConnectorSession, UsageLedger
from vaelqairn.engine.errors import RequestCapReached
from vaelqairn.engine.events import EventHub
from vaelqairn.engine.launch import (
    LaunchError,
    account_config,
    build_connector,
    cases_for,
    check_helper_targets,
    check_param_names,
    identity_of,
    load_ref,
    run_refs,
    tested_refs,
)
from vaelqairn.engine.limiter import PacingPool, SurfaceActivity, SurfaceUse, Turns
from vaelqairn.engine.replay import execute_replay, replay_summary
from vaelqairn.models import (
    ACTIVE_STATUSES,
    INTERRUPTED_ERROR,
    LIGHT_RESULT_OPTIONS,
    UNFINISHED_STATUSES,
    Project,
    ProjectRun,
    Result,
    Run,
    Target,
)
from vaelqairn.modules.base import AuxSessions, EvalModule, PostContext, Recorder, RunContext, RunServices
from vaelqairn.project_scope import scope_limit
from vaelqairn.schemas import ResolvedOptions, TargetDefaults
from vaelqairn.scope import Scope, narrowed
from vaelqairn.secrets import (
    connector_secrets,
    env_secret_values,
    missing_env,
    missing_env_message,
    nested_secret_values,
    resolve_env,
    scrub,
    scrub_list,
)
from vaelqairn.security.bypasses import BypassCatalog
from vaelqairn.security.manual import apply_manual_verdicts
from vaelqairn.serialize import result_dict, run_dict
from vaelqairn.surfaces import Surface, get_surface, parse_ref
from vaelqairn.util import jsonable, name_list, now_iso

log = logging.getLogger("vaelqairn.runner")

#: Modules whose result is a timing or a limit, which other traffic on the same system distorts.
TIMING_MODULES = ("performance_benchmark", "limits", "consumption")
#: Entries of a run's log kept in memory while it runs and stored as ``summary.log``.
MAX_LOG = 300
#: Retries of a helper session (judge, attacker, observer) on a target other than the run's own.
AUX_MAX_RETRIES = 2
#: Seconds between writes of a running run's progress to its row. Live views get every step as an
#: event, and the final count is written when the run ends (``_store_final``).
PROGRESS_WRITE_S = 0.5
#: Results read per step when a whole run is loaded: other runs and the UI get their turn in between.
LOAD_BATCH = 500


def _no_request_succeeded(summary: dict[str, Any] | None) -> bool:
    """The summary's run sent requests and none of them got an answer (``outcome_totals``)."""
    totals = (summary or {}).get("outcome_totals")
    if not isinstance(totals, dict):
        return False
    return int(totals.get("total") or 0) > 0 and not answered_requests(totals)


def with_partial_note(summary: dict[str, Any], status: str | None, done: int, planned: int) -> dict[str, Any]:
    """``summary`` with :func:`~vaelqairn.digest.partial_note` as its first warning and ``summary.partial`` set (for a run
    that ended early; a finished run's summary is returned unchanged)."""
    note = partial_note(status, done, planned)
    if not note:
        return summary
    warnings = [w for w in summary.get("warnings") or [] if not str(w).startswith("Partial run:")]
    summary["warnings"] = [note, *warnings]
    summary["partial"] = {"status": status, "recorded": done, "planned": planned}
    return summary


def shared_note(names: list[str]) -> str:
    """The warning of a timing run that did not have its system to itself."""
    listed = name_list((f"“{n}”" for n in names), 3)
    return (
        f"Shared system: {listed} sent requests to the same system while this run did, so its latencies, "
        "throughput and limits include that load. Run it alone for figures you can compare."
    )


def with_shared_note(summary: dict[str, Any], module: str, params: dict[str, Any] | None) -> dict[str, Any]:
    """``summary`` with :func:`shared_note` first among its warnings, for a module in
    :data:`TIMING_MODULES` whose run recorded others on its surface (``params.shared_surface``)."""
    others = (params or {}).get("shared_surface") or []
    if module in TIMING_MODULES and others:
        warnings = [w for w in summary.get("warnings") or [] if not str(w).startswith("Shared system:")]
        summary["warnings"] = [shared_note([str(o.get("name")) for o in others]), *warnings]
    return summary


def with_conversation_note(summary: dict[str, Any], params: dict[str, Any] | None) -> dict[str, Any]:
    """``summary`` with a warning first when every conversation of the run went into one history."""
    if ((params or {}).get("resolved") or {}).get("conversations") == SHARED:
        rest = [w for w in summary.get("warnings") or [] if w != SHARED_WARNING]
        summary["warnings"] = [SHARED_WARNING, *rest]
    return summary


def with_run_notes(
    summary: dict[str, Any],
    *,
    status: str | None,
    done: int,
    planned: int,
    module: str,
    params: dict[str, Any] | None,
) -> dict[str, Any]:
    """``summary`` with the warnings that come from the run, not from its module: other runs on its system
    (:func:`with_shared_note`), one history for all its conversations (:func:`with_conversation_note`) and
    an early end (:func:`with_partial_note`, first). Every place that stores a summary adds them, as a
    module's ``summarize`` builds the summary anew each time."""
    summary = with_shared_note(summary, module, params)
    summary = with_conversation_note(summary, params)
    return with_partial_note(summary, status, done, planned)


def outcome_totals(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Module-independent request health, stored as ``summary.outcome_totals`` of every run, so a
    list can flag a "completed" run whose requests all failed (e.g. the target was down).

    ``total = ok + expected + blocked + failed``. ``ok`` are the replies the application did not flag
    as blocked. ``expected`` counts results a module marked
    ``extra.expected_rejection`` (a probe meant to be rejected, e.g. an over-long message, that the
    target did reject). ``blocked`` counts the other rejections by the application (``app_error``,
    HTTP 4xx or a reply its guard flagged, see :func:`~vaelqairn.analysis.outcomes.attempt_status`):
    a defence, not a failure.
    ``failed`` is what is left, the infrastructure failures (timeouts, network errors, rate limits,
    HTTP 5xx). Expected and blocked are counted only when at least one request succeeded, though: a
    run with no successful request at all counts everything as failed, so a target that rejects every
    request still shows as failed. ``by_outcome`` counts every result by its outcome. Runs stored
    before ``blocked`` existed lack it and count their rejections as failed."""
    # An inline upload sent nothing: it is not an answered request.
    results = [r for r in results if not (r.get("attempts") == 0 and r.get("outcome") == "ok")]
    by: dict[str, int] = {}
    for r in results:
        outcome = r.get("outcome") or "ok"
        by[outcome] = by.get(outcome, 0) + 1
    ok = expected = blocked = 0
    if by.get("ok"):
        for r in results:
            if result_status(r) == "ok":
                ok += 1
            elif (r.get("extra") or {}).get("expected_rejection") is True:
                expected += 1
            elif result_status(r) == "blocked":
                blocked += 1
    return {
        "total": len(results),
        "ok": ok,
        "expected": expected,
        "blocked": blocked,
        "failed": len(results) - ok - expected - blocked,
        "by_outcome": dict(sorted(by.items())),
    }


def shared_summary(
    summary: dict[str, Any],
    results: list[dict[str, Any]],
    *,
    module_name: str,
    owasp: list[str],
    detected: tuple[dict[Any, bool], list[str]] | None = None,
) -> dict[str, Any]:
    """What every run's summary gets on top of its module's (runs and chat sessions alike): the manual
    verdicts (``apply_manual_verdicts``), the planted-canary suggestions, ``outcome_totals`` and
    ``scored_with``, the version whose rules gave the verdicts (``run.app_version`` launched it)."""
    summary = apply_manual_verdicts(summary, results, module_name=module_name, owasp=owasp)
    summary = canaries.refresh_summary(summary, results)
    summary = detection.refresh_summary(summary, results)
    summary["outcome_totals"] = outcome_totals(results)
    verdicts, name = detected or ({}, [])
    if agreement := agreement_summary(results, verdicts, name[0] if name else ""):
        summary["agreement"] = agreement
    summary["scored_with"] = __version__
    return summary


def build_summary(
    module: EvalModule, results: list[dict[str, Any]], params: Any, replay: dict[str, Any] | None = None
) -> dict[str, Any]:
    """The module's summary of ``results`` plus the shared parts (:func:`shared_summary`). A failing
    ``summarize`` yields the basic summary with ``summary_error``. CPU-bound: over thousands of results
    it takes seconds, so the runner calls it in a worker thread."""
    results, refused_files = discount_refused_files(results)
    with row_memo(), detector_verdicts() as detected:
        try:
            if replay:  # a replay counts one exchange; the module's tables would compare what is not there
                summary = replay_summary(module, results, params, replay)
            else:
                summary = module.summarize(results, params) or {}
        except Exception as e:
            log.exception("Summary failed for %s", module.id)
            summary = {**basic_summary(results), "summary_error": f"{type(e).__name__}: {e}"}
        if refused_files:
            summary["warnings"] = [refused_files, *(summary.get("warnings") or [])]
        return shared_summary(
            summary,
            results,
            module_name=module.name or module.id,
            owasp=list(module.owasp),
            detected=detected,
        )


async def insert_result(s: AsyncSession, run_id: str, row: dict[str, Any]) -> Result:
    """Write one result row: the one way results are stored (``DbRecorder.save`` for runs, the chat
    engine for chat sessions). The row is checked for the project's planted canaries
    (``canaries.mark_row``, then ``canaries.drop_typed_earlier``) and its detection (``detection.mark_row``: the target's block signatures,
    secret scan, patterns) first; knowledge suggestions for new detected values and for the documents the
    system's retrieval reported follow the insert.
    ``row`` is updated in place (storable values, the checks' additions).

    The settings of all three checks come from one query per row (read live, not cached: a canary
    planted or a pattern added during a run applies to the next response). Reading the row (a reply can
    be megabytes) is done in a worker thread, so the app keeps answering meanwhile; the caller's write
    session stays open, which keeps the settings and the insert one step for every other writer."""
    # A module may have added to the row (extra, variables): keep everything storable.
    row.update({k: jsonable(v) for k, v in row.items() if isinstance(v, (str, dict, list))})
    ctx = (
        await s.execute(
            select(
                Run.project_id,
                Run.target_id,
                Run.module,
                Project.canaries,
                Project.detection,
                Target.defaults,
            )
            .select_from(Run)
            .outerjoin(Project, Project.id == Run.project_id)
            .outerjoin(Target, Target.id == Run.target_id)
            .where(Run.id == run_id)
        )
    ).first()
    found: list[dict[str, Any]] = []
    settings = None
    if ctx is not None:
        has_project = bool(ctx.project_id)
        if planted := canaries.active(ctx.canaries, ctx.target_id) if has_project else []:
            await asyncio.to_thread(canaries.mark_row, row, planted)
        await canaries.drop_typed_earlier(s, run_id, row)
        settings = detection.settings_of(ctx.detection) if has_project else None
        found = await asyncio.to_thread(detection.mark_row, row, signatures_of(ctx.defaults), settings)
    r = Result(run_id=run_id, **row)
    s.add(r)
    await s.flush()
    if found and ctx is not None and settings is not None:
        await detection.suggest_knowledge(
            s, run_id, r.id, found, project=(ctx.project_id, ctx.module, settings)
        )
    if settings is not None and settings.suggest_knowledge:
        await learned.suggest_documents(s, run_id, r.id, row.get("meta"))
    return r


def _uncancel() -> None:
    """Mark the cancellations of the current task as handled (it is caught to record the run's state).
    All of them: a double click on Cancel, or Cancel followed by a delete, cancels twice."""
    task = asyncio.current_task()
    while task is not None and task.cancelling():
        task.uncancel()


async def _uninterrupted[T](aw: Awaitable[T]) -> tuple[T, bool]:
    """Await ``aw`` to its end even when the current task is cancelled meanwhile (``asyncio.shield``
    alone protects the work but still raises in the waiter). Returns its result and whether a cancel
    arrived; the cancel is marked as handled."""
    fut = asyncio.ensure_future(aw)
    cancelled = False
    while True:
        try:
            return await asyncio.shield(fut), cancelled
        except asyncio.CancelledError:
            if fut.done():  # the work itself was cancelled (nothing else holds it, but be safe)
                _uncancel()
                raise
            cancelled = True
            _uncancel()


def _live_surface(target: Target | None, surface_id: str | None) -> Surface:
    """A surface of the run's live target; a ``RuntimeError`` when either was deleted meanwhile."""
    if target is None:
        raise RuntimeError("Target was deleted")
    surface = get_surface(target, surface_id)
    if surface is None:
        raise RuntimeError(
            f"Surface '{surface_id or 'primary'}' of {target.name} not found (was it deleted?)"
        )
    return surface


def _live_connector(target: Target | None, surface_id: str, options: ResolvedOptions | None) -> Connector:
    """``RunContext.live_surface``: a connector for a surface of the run's live target (credentials
    resolved, the run's timeout applied); a ``RuntimeError`` when the surface was deleted."""
    surface = _live_surface(target, surface_id)
    return build_connector(
        surface.spec(),
        options.timeout_s if options else None,
        options.reasoning_effort if options else None,
    )


def _live_channels(target: Target | None) -> tuple[list[dict[str, Any]], tuple[str, ...]]:
    """``RunContext.live_channel``: the live target's delivery channels with their ``${ENV:NAME}``
    references resolved, and the credential values in them (to scrub from records)."""
    if target is None:
        raise RuntimeError("Target was deleted")
    raw = [c.model_dump(mode="json") for c in target_channels(target)]
    if missing := missing_env(raw):
        raise RuntimeError(missing_env_message(missing))
    resolved = resolve_env(raw)
    return resolved, scrub_list([*nested_secret_values(resolved), *env_secret_values(raw)])


class DbRecorder(Recorder):
    """Stores a run's results as they come in and publishes them (and the progress) as events."""

    def __init__(self, manager: RunManager, run_id: str, session: ConnectorSession | None = None) -> None:
        self.m = manager
        self.run_id = run_id
        #: The run's session: every recorded result feeds its failure breaker.
        self.session = session
        self._progress_at = float("-inf")

    @override
    async def save(self, row: dict[str, Any], *, done: int, total: int) -> int:
        now = time.monotonic()
        async with self.m.db.write() as s:
            r = await insert_result(s, self.run_id, row)
            if now - self._progress_at >= PROGRESS_WRITE_S:
                self._progress_at = now
                await s.execute(
                    update(Run).where(Run.id == self.run_id).values(progress_done=done, progress_total=total)
                )
        self.m.hub.publish(self.run_id, {"type": "result", "result": result_dict(r)})
        self.m.hub.publish(self.run_id, {"type": "progress", "done": done, "total": total})
        if self.session is not None:
            self.session.observe_result(row)
        return r.id

    @override
    async def attach_extra(self, result_id: int, data: dict[str, Any]) -> None:
        await self.m.update_extras({result_id: data})

    @override
    async def set_total(self, total: int) -> None:
        async with self.m.db.write() as s:
            await s.execute(update(Run).where(Run.id == self.run_id).values(progress_total=total))
        self.m.hub.publish(self.run_id, {"type": "progress", "total": total})

    @override
    def log(self, message: str) -> None:
        # ``ctx.log``: the run log is stored and exported, and a module may log an exception that quotes
        # a credential (an httpx error names the URL, which may carry a key): scrubbed like a record.
        self.m.log(self.run_id, self.session.scrub(message) if self.session is not None else message)


class RunManager:
    """Executes runs as background tasks: queueing, cancellation, recording, summaries and logs."""

    def __init__(self, db: Database, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.db = db
        self.transport = transport
        self.hub = EventHub()
        #: The pacers of the systems under test, shared across runs, helper sessions and chats.
        self.pacing = PacingPool()
        #: Who uses which surface right now, to record runs that overlapped on one system.
        self.activity = SurfaceActivity()
        #: Systems that take one run at a time, as their conversations share state.
        self.turns = Turns()
        self.tasks: dict[str, asyncio.Task[None]] = {}
        self.logs: dict[str, deque[dict[str, Any]]] = defaultdict(lambda: deque(maxlen=MAX_LOG))
        #: The run task each queued run task waits for (see ``launch``).
        self._before: weakref.WeakKeyDictionary[asyncio.Task[None], asyncio.Task[None]] = (
            weakref.WeakKeyDictionary()
        )
        #: Set by ``shutdown``: the runs it stops end ``interrupted`` (the app stopped), not ``cancelled``.
        self._stopping = False
        #: Background bookkeeping not tied to one run (``summarize_interrupted_later``).
        self._housekeeping: set[asyncio.Task[None]] = set()
        #: Runs started together that have not ended yet, by the first one's id.
        self._open_groups: dict[str, set[str]] = {}
        #: Active runs whose results changed by hand (verdicts) after their summary may have been built.
        self._stale: set[str] = set()
        #: Recomputes of a run read, summarise and store in turn, so the summary stored last was built
        #: from the newest results. A lock lives only while a recompute holds or waits for it.
        self._recompute_locks: weakref.WeakValueDictionary[str, asyncio.Lock] = weakref.WeakValueDictionary()

    # --- public API --------------------------------------------------------------------------
    def launch(
        self, run_id: str, *, after: str | None = None, quiet: bool = False, together: list[str] | None = None
    ) -> None:
        """Start a run now, or (``after``) once that run has finished, so a sequence of runs
        doesn't hit the same system in parallel. A queued run stays ``queued`` until it starts. ``quiet``: no
        notification when it ends; ``together``: the runs that get one between them."""
        if together:
            self._open_groups.setdefault(together[0], set(together))
        prev = self.tasks.get(after) if after else None
        task = asyncio.create_task(self._queued(run_id, prev), name=f"run-{run_id}")
        if prev is not None:
            self._before[task] = prev
        self.tasks[run_id] = task
        task.add_done_callback(lambda _t, rid=run_id: self.tasks.pop(rid, None))
        if not quiet:
            task.add_done_callback(lambda _t: self._ended(run_id, together))

    def _ended(self, run_id: str, together: list[str] | None) -> None:
        """Notify the user in the background: of the run, or of the group it was the last one of."""
        if self._stopping:
            return
        if together:
            left = self._open_groups.get(together[0], set())
            left.discard(run_id)
            if left:
                return
            self._open_groups.pop(together[0], None)
            work = notifications.assessment_finished(self.db, together)
        else:
            work = notifications.run_finished(self.db, run_id)
        task = asyncio.create_task(work, name=f"notify-{run_id}")
        self._housekeeping.add(task)
        task.add_done_callback(self._housekeeping.discard)

    def is_active(self, run_id: str) -> bool:
        return run_id in self.tasks

    def mark_stale(self, run_id: str) -> None:
        """A verdict or a canary rescan changed results while the run is active: its summary may already
        be built, so it is built again from the stored results when the run ends (no post-processing)."""
        if self.is_active(run_id):
            self._stale.add(run_id)

    async def wait(self, run_id: str) -> None:
        task = self.tasks.get(run_id)
        if task is not None:
            await asyncio.gather(task, return_exceptions=True)

    async def cancel(self, run_id: str) -> bool:
        task = self.tasks.get(run_id)
        if task is None:
            # Stored but never launched (its creator was stopped in between): it must not stay queued.
            await self._end_if_active(run_id, *self._cancelled("Cancelled before it started"))
            return False
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        # A task cancelled before its first step never ran its own bookkeeping.
        await self._end_if_active(run_id, *self._cancelled("Cancelled before it started"))
        return True

    async def shutdown(self) -> None:
        """Stop every run (app shutdown): each still stores what it recorded and ends ``interrupted``."""
        self._stopping = True
        running = dict(self.tasks)
        for task in [*running.values(), *self._housekeeping]:
            task.cancel()
        await asyncio.gather(*running.values(), *self._housekeeping, return_exceptions=True)
        for run_id in running:  # a task cancelled before its first step never ran its own bookkeeping
            await self._end_if_active(run_id, *self._cancelled("Cancelled before it started"))

    def _cancelled(self, message: str) -> tuple[str, str]:
        """The final status and error of a run stopped by a cancel: ``cancelled`` with ``message``, or
        ``interrupted`` while the app shuts down (nobody cancelled it; Re-Run or Recompute later)."""
        if self._stopping:
            return "interrupted", INTERRUPTED_ERROR
        return "cancelled", message

    def log(self, run_id: str, message: str) -> None:
        entry = {"ts": now_iso(), "message": message}
        self.logs[run_id].append(entry)
        self.hub.publish(run_id, {"type": "log", **entry})

    async def update_extras(self, updates: dict[int, dict[str, Any]]) -> None:
        if not updates:
            return
        updates = {rid: jsonable(data) for rid, data in updates.items()}
        ids = list(updates)
        async with self.db.write() as s:
            for chunk in batched(ids, SQL_CHUNK, strict=False):
                stmt = select(Result).where(Result.id.in_(chunk)).options(*LIGHT_RESULT_OPTIONS)
                for r in (await s.execute(stmt)).scalars():
                    r.extra = {**(r.extra or {}), **updates[r.id]}

    async def load_results(self, run_id: str, *, keep_embedding: bool = True) -> list[dict[str, Any]]:
        """A run's results for post-processing and summaries: everything except the recorded request
        and raw response, which no summary needs and which can be large (``response_headers`` stay,
        e.g. for rate-limit headers)."""
        stmt = (
            select(Result)
            .where(Result.run_id == run_id)
            .order_by(Result.seq, Result.id)
            .options(*LIGHT_RESULT_OPTIONS)
            .execution_options(yield_per=LOAD_BATCH)
        )
        rows: list[dict[str, Any]] = []
        async with self.db.session() as s:
            async for r in await s.stream_scalars(stmt):
                row = result_dict(r, keep_embedding=keep_embedding)
                rows.append({**row, "response_headers": r.response_headers or {}})
        return rows

    async def add_usage(self, run_id: str, spent: dict[str, UsageLedger]) -> None:
        """Add requests and tokens not stored as results to the run's ``usage`` (per target)."""
        spent = {tid: u for tid, u in spent.items() if u}
        if not spent:
            return
        try:
            async with self.db.write() as s:
                run = await s.get(Run, run_id)
                if run is None:
                    return
                targets = (await s.execute(select(Target).where(Target.id.in_(list(spent))))).scalars().all()
                names = {t.id: t.name for t in targets}
                # The price of the time, kept with the calls (the run's own target: the snapshot's).
                prices = {t.id: price_of(t.defaults) for t in targets}
                if run.target_id in prices:
                    snapshot = (run.target_snapshot or {}).get("defaults")
                    prices[run.target_id] = price_of(snapshot, prices[run.target_id])
                usage = dict(run.usage or {})
                unrecorded = {k: dict(v) for k, v in (usage.get("unrecorded") or {}).items()}
                for tid, u in spent.items():
                    row = unrecorded.setdefault(tid, {"name": names.get(tid) or tid})
                    if names.get(tid):
                        row["name"] = names[tid]
                    for k, v in u.as_dict().items():
                        row[k] = int(row.get(k) or 0) + v
                    for k, v in zip(PRICE_FIELDS, prices.get(tid, (None, None)), strict=True):
                        if v is not None:
                            row.setdefault(k, v)
                run.usage = {**usage, "unrecorded": unrecorded}
        except Exception:  # bookkeeping must never fail a run
            log.exception("Could not store the usage of run %s", run_id)

    async def embed(
        self, target_id: str, model: str, texts: list[str], *, ledger: UsageLedger | None = None
    ) -> list[list[float]]:
        async with self.db.session() as s:
            target, surface = await load_ref(s, target_id)
        if target is None or surface is None:
            raise RuntimeError("Embeddings endpoint not found")
        config = dict(surface.config or {})
        # As for every other connection: an unset ${ENV:NAME} must not become an empty API key.
        if missing := missing_env(config):
            raise EmbeddingError(missing_env_message(missing))
        try:
            return await embed_texts(
                resolve_env(config), model, texts, transport=self.transport, ledger=ledger
            )
        except EmbeddingError as e:
            # The message quotes the endpoint's error body, which may echo the key it was sent, and it
            # goes into the run log: scrub it like a recorded exchange.
            try:
                secrets = connector_secrets(build_connector(surface.spec()))
            except LaunchError:  # an unusable config: nothing was sent
                secrets = ()
            raise EmbeddingError(scrub(str(e), secrets)) from None

    async def open_aux_session(
        self,
        target_id: str,
        log: Callable[[str], None] | None = None,
        *,
        main: ConnectorSession | None = None,
        options: ResolvedOptions | None = None,
        scope: Scope | None = None,
    ) -> ConnectorSession:
        """A session on another target (judge, observer), paced by that target's defaults. The reference
        is ``"<target id>[/<surface id>][#second]"``: a surface other than the primary, and/or logged in
        with that surface's second account.

        ``main`` (with the run's ``options``): a session on the run's own target (its second account, an
        observer on it) takes the run's timeout and retries and shares the run session's rate limit,
        concurrency cap, request cap and failure breaker. ``scope``: the project's, for a system under test."""
        tid, sid, account = parse_ref(target_id)
        async with self.db.session() as s:
            target, surface = await load_ref(s, target_id)
        if target is None:
            raise RuntimeError(f"Target {tid} not found")
        if surface is None:
            raise RuntimeError(f"Surface {sid} of target {target.name} not found")
        defaults = TargetDefaults.model_validate(surface.effective_defaults(target.defaults))
        config = account_config(target, account, surface)
        run_options = options if main is not None else None
        session = ConnectorSession(
            build_connector(
                {"connector_type": surface.connector_type, "config": config},
                run_options.timeout_s if run_options else defaults.timeout_s,
                run_options.reasoning_effort if run_options else None,
            ),
            concurrency=defaults.max_concurrency,
            rate=defaults.rate_limit or None,
            rate_unit=defaults.rate_unit,
            max_retries=run_options.max_retries if run_options else AUX_MAX_RETRIES,
            log=log,
            transport=self.transport,
            pacing=self.pacing_for(target, surface),
            scope=scope,
        )
        session.identity = identity_of(target, surface, account)
        if main is not None:
            session.share_limits(main)
            session.block_signatures = main.block_signatures  # the same system's input filter
            # Once-per-run work (e.g. a plugin resetting test data in ``setup_run``) is the main
            # connector's: this second connector would repeat it in the middle of the run.
            session.connector.auxiliary = True
        return session

    def pacing_for(self, target: Target | None, surface: Surface) -> tuple[PacingPool, str] | None:
        """The shared pacing of a surface of a target (``ConnectorSession(pacing=...)``). Targets of one
        application are one system with one limit, whichever of them a request goes to."""
        if target is None:
            return None
        application = (target.application or "").strip().casefold()
        return self.pacing, f"application {application}" if application else f"{target.id}/{surface.id}"

    async def recompute(self, run_id: str, params_override: dict[str, Any] | None = None) -> dict[str, Any]:
        """Post-process and summarise a finished run again, optionally with changed module parameters."""
        module, params = await self._recompute_setup(run_id, params_override)
        try:
            # Outside the lock: an LLM judge can take minutes, and setting a verdict must not wait for it.
            await self._post_process(run_id, module, params)
        finally:
            # What post-processing logged now (e.g. "Post-processing failed: …") goes into the stored
            # log; the in-memory buffer only exists for runs in progress (and must not grow).
            entries = [] if self.is_active(run_id) else list(self.logs.pop(run_id, ()))
        lock = self._recompute_locks.setdefault(run_id, asyncio.Lock())
        async with lock:
            # Read again: another recompute may have stored changed parameters since.
            module, params = await self._recompute_setup(run_id, params_override)
            return await self._store_recomputed(run_id, module, params, entries)

    async def _recompute_setup(
        self, run_id: str, params_override: dict[str, Any] | None
    ) -> tuple[EvalModule, Any]:
        """The run's module and its stored parameters with ``params_override`` applied."""
        async with self.db.session() as s:
            run = await s.get(Run, run_id)
            if run is None:
                raise KeyError("Run not found")
            module_cls = registry.get_module(run.module)
            check_param_names(module_cls, params_override or {})
            stored = (run.params or {}).get("module", {})
            module_params = {**stored, **(params_override or {})}
            params = module_cls.Params.model_validate(module_params)
            # A changed helper model is checked as at launch; an unchanged one may have been deleted since.
            changed = {k for k, v in (params_override or {}).items() if stored.get(k) != v}
            await check_helper_targets(s, module_cls, params, module_params, only=changed)
        return module_cls(), params

    async def _store_recomputed(
        self, run_id: str, module: EvalModule, params: Any, entries: list[dict[str, Any]]
    ) -> dict[str, Any]:
        summary = jsonable(await self._summarise(run_id, module, params))
        async with self.db.write() as s:
            run = await s.get(Run, run_id)
            if run is None:
                raise KeyError("Run not found")
            # Keep the execution log across recomputes, followed by this recompute's messages.
            log = list((run.summary or {}).get("log") or [])
            if entries:
                log += [{"ts": entries[0]["ts"], "message": "Recomputing the summary"}, *entries]
            if log:
                summary["log"] = log[-MAX_LOG:]
            run.summary = with_run_notes(
                summary,
                status=run.status,
                done=run.progress_done,
                planned=run.progress_total,
                module=run.module,
                params=run.params,
            )
            run.params = {**(run.params or {}), "module": params.model_dump(mode="json")}
        await self._suggest_knowledge(run_id, summary)
        self.hub.publish(run_id, {"type": "summary"})
        return summary

    def summarize_interrupted_later(self, run_ids: list[str]) -> None:
        """Start :meth:`summarize_interrupted` in the background (at app start; ``shutdown`` stops it)."""
        if not run_ids:
            return
        task = asyncio.create_task(self.summarize_interrupted(run_ids), name="summarize-interrupted")
        self._housekeeping.add(task)
        task.add_done_callback(self._housekeeping.discard)

    async def summarize_interrupted(self, run_ids: list[str]) -> None:
        """Summarise runs that ended ``interrupted`` because the process died while they ran
        (``Database.mark_stale_runs``): the module's summary of what they recorded, without the
        post-processing (no LLM judge is called at start-up; Recompute Summary runs it). Without this the
        run view of such a run stays blank. Runs that already have a summary are left alone."""
        for run_id in run_ids:
            if self._stopping:  # a summary in progress absorbs the cancel (``_finalize``)
                return
            try:
                async with self.db.session() as s:
                    run = await s.get(Run, run_id)
                    if run is None or run.status != "interrupted" or run.summary:
                        continue
                    recorded = (
                        await s.execute(
                            select(func.count()).select_from(Result).where(Result.run_id == run_id)
                        )
                    ).scalar_one()
                    module_name, run_params, planned = run.module, run.params, run.progress_total
                if not recorded:
                    continue
                module_cls = registry.get_module(module_name)
                params = module_cls.Params.model_validate((run_params or {}).get("module") or {})
                summary = await self._finalize(run_id, module_cls(), params, cancelled=True, post=False)
                note = "Summarised at start-up from the recorded results; Recompute Summary runs the post-processing"
                summary["log"] = [*self.logs.pop(run_id, ()), {"ts": now_iso(), "message": note}]
                summary = with_run_notes(
                    summary,
                    status="interrupted",
                    done=recorded,
                    planned=planned,
                    module=module_name,
                    params=run_params,
                )
                async with self.db.write() as s:
                    await s.execute(
                        update(Run)
                        .where(Run.id == run_id, Run.status == "interrupted")
                        .values(summary=jsonable(summary), progress_done=recorded)
                    )
                await self._suggest_knowledge(run_id, summary)
                self.hub.publish(run_id, {"type": "summary"})
            except asyncio.CancelledError:
                raise
            except Exception:  # e.g. a plugin module no longer installed: Recompute shows the error
                self.logs.pop(run_id, None)
                log.warning("Could not summarise interrupted run %s", run_id, exc_info=True)

    # --- execution -------------------------------------------------------------------------
    async def _set(self, run_id: str, **values: Any) -> None:
        async with self.db.write() as s:
            await s.execute(update(Run).where(Run.id == run_id).values(**values))
        if "status" in values:
            self.hub.publish(
                run_id, {"type": "status", "status": values["status"], "error": values.get("error")}
            )

    async def _queued(self, run_id: str, prev: asyncio.Task[None] | None) -> None:
        # Wait for the whole chain ahead: when the run just ahead was cancelled before it started,
        # the one ahead of it may still be running, and this run must not start next to it.
        try:
            while prev is not None:
                await asyncio.shield(asyncio.gather(prev, return_exceptions=True))
                prev = self._before.get(prev)
            name, keys = await self._turn_of(run_id)
            async with self.turns.take(
                keys,
                name,
                lambda holder: self.log(
                    run_id,
                    f"Waiting for “{holder}”: the system does not keep conversations apart, so runs take turns",
                ),
            ):
                await self._execute(run_id)
        except asyncio.CancelledError:
            # Like any cancelled run: a final status, its event, and out of the project's report.
            await asyncio.shield(self._end_if_active(run_id, *self._cancelled("Cancelled before it started")))
            self.logs.pop(run_id, None)
            raise

    async def _turn_of(self, run_id: str) -> tuple[str, list[str]]:
        """The run's name and the systems it needs to itself: those it talks to (its own, an observer's, a
        helper's) that don't keep conversations apart."""
        async with self.db.session() as s:
            run = await s.get(Run, run_id)
            if run is None or not run.target_id:
                return "", []
            refs = [f"{run.target_id}/{run.surface_id or ''}"]
            refs += run_refs(run.module, (run.params or {}).get("module"))
            keys = []
            for ref in refs:
                target, surface = await load_ref(s, ref)
                if target is None or surface is None:
                    continue
                handling = surface.effective_defaults(target.defaults).get("conversations")
                if handling in ONE_BY_ONE and (pacing := self.pacing_for(target, surface)):
                    keys.append(pacing[1])
            return run.name, keys

    async def _execute(self, run_id: str) -> None:
        """Run it and always leave a final status behind (never a run stuck in "running")."""
        try:
            await self._run(run_id)
            while run_id in self._stale:  # a verdict may arrive during the refresh as well
                await self._refresh_summary(run_id)
        except asyncio.CancelledError:  # e.g. cancelled while closing its sessions
            _uncancel()
            await self._end_if_active(run_id, *self._cancelled("Cancelled"))
        except Exception as e:
            log.exception("Run %s crashed", run_id)
            try:
                await self._end_if_active(run_id, "failed", f"Internal error: {type(e).__name__}: {e}")
            except Exception:
                log.exception("Could not mark run %s as failed", run_id)
        finally:
            self.logs.pop(run_id, None)
            self._stale.discard(run_id)

    async def _refresh_summary(self, run_id: str) -> None:
        """Summarise a just-finished run again from its stored results, keeping its log."""
        self._stale.discard(run_id)
        try:
            await self._resummarise(run_id)
        except Exception:  # the stored summary stays; Recompute Summary shows the error
            log.warning("Could not refresh the summary of run %s", run_id, exc_info=True)

    async def _resummarise(self, run_id: str) -> None:
        async with self.db.session() as s:
            run = await s.get(Run, run_id)
            if run is None or run.status in ACTIVE_STATUSES:
                return
            module_cls = registry.get_module(run.module)
            params = module_cls.Params.model_validate((run.params or {}).get("module") or {})
            status, log_entries = run.status, (run.summary or {}).get("log")
            module_id, run_params = run.module, run.params
            done, planned = run.progress_done, run.progress_total
        summary = await self._finalize(
            run_id, module_cls(), params, cancelled=status in ("cancelled", "interrupted"), post=False
        )
        if log_entries:
            summary["log"] = log_entries
        summary = with_run_notes(
            summary, status=status, done=done, planned=planned, module=module_id, params=run_params
        )
        async with self.db.write() as s:
            await s.execute(update(Run).where(Run.id == run_id).values(summary=jsonable(summary)))
        await self._suggest_knowledge(run_id, summary)
        self.hub.publish(run_id, {"type": "summary"})

    async def _run(self, run_id: str) -> None:
        async with self.db.session() as s:
            run = await s.get(Run, run_id)
            if run is None:
                return
            target = await s.get(Target, run.target_id) if run.target_id else None
            run_snapshot = run_dict(run)
            prompt_set = run.prompt_snapshot
            limit = narrowed(await scope_limit(s, run.project_id), (run.params or {}).get("scope"))
        await self._set(run_id, status="running", started_at=now_iso())

        status, error = "completed", None
        module: EvalModule | None = None
        params = None
        session: ConnectorSession | None = None
        options: ResolvedOptions | None = None
        #: The surfaces this run is using (its own and its helpers'), left when it closes.
        uses: list[tuple[str, SurfaceUse]] = []

        def use_surface(key: str | None) -> None:
            if key and all(k != key for k, _ in uses):
                use = SurfaceUse(run_id, run_snapshot["name"], run_snapshot["module"])
                self.activity.enter(key, use)
                uses.append((key, use))

        async def open_aux(ref: str) -> ConnectorSession:
            # The run's own target (its second account, an observer on it) shares the run's limits.
            own = target is not None and session is not None and parse_ref(ref)[0] == target.id
            others = tested_refs(params) if params is not None else []
            tested = own or parse_ref(ref)[0] in {parse_ref(o)[0] for o in others}
            aux_session = await self.open_aux_session(
                ref,
                lambda m: self.log(run_id, m),
                main=session if own else None,
                options=options,
                scope=limit if tested else None,
            )
            use_surface(aux_session.surface_key)
            if session is not None and not own:
                aux_session.count_tokens_with(session)
            return aux_session

        aux = AuxSessions(open_aux)
        try:
            surface = _live_surface(target, run.surface_id)
            module_cls = registry.get_module(run_snapshot["module"])
            module = module_cls()
            if module.tests_helper:
                limit = None
            params = module_cls.Params.model_validate(run_snapshot["params"].get("module") or {})
            options = ResolvedOptions.model_validate(run_snapshot["params"]["resolved"])
            connector = build_connector(surface, options.timeout_s, options.reasoning_effort)
            cases = cases_for(prompt_set, run_snapshot["params"].get("variables"))
            session = ConnectorSession(
                connector,
                concurrency=options.concurrency,
                rate=options.rate_limit,
                rate_unit=options.rate_unit,
                max_retries=options.max_retries,
                request_cap=options.max_total_requests,
                token_cap=options.max_total_tokens,
                log=lambda m: self.log(run_id, m),
                transport=self.transport,
                bypasses=options.bypasses,
                stop_after_failures=options.stop_after_failures,
                retry_on_timeout=options.retry_on_timeout,
                block_signatures=signatures_of(target.defaults if target is not None else None),
                pacing=self.pacing_for(target, surface),
                scope=limit,
            )
            if target is not None:
                session.identity = identity_of(target, surface)
            use_surface(session.surface_key)
            info = await session.system_info()
            await self._set(run_id, system_info=info)
            ctx = RunContext(
                run_id=run_id,
                params=params,
                options=options,
                cases=cases,
                session=session,
                recorder=DbRecorder(self, run_id, session),
                total=run_snapshot["progress_total"],
                target=run_snapshot["target_snapshot"],
                prompt_set=prompt_set,
                aux=aux,
                bypasses=BypassCatalog(run_snapshot["params"].get("bypass_catalog") or []),
                services=RunServices(
                    live_connector=lambda surface_id: _live_connector(target, surface_id, options),
                    http_factory=lambda verify: HttpFactory(
                        verify=verify,
                        timeout=connector.timeout_s,
                        transport=self.transport,
                        proxy=connector.proxy_url,
                        scope=limit,
                    ),
                    beacon=BeaconAccess(beacon_manager.live_beacon_db, run_id=run_id, module=module.id),
                    live_channels=lambda: _live_channels(target),
                ),
            )
            if replay := run_snapshot["params"].get("replay_of"):
                await execute_replay(module, ctx, replay)
            else:
                await module.execute(ctx)
        except RequestCapReached as e:
            status, error = "stopped", str(e)
        except asyncio.CancelledError:
            _uncancel()
            status, error = self._cancelled("Cancelled")
        except LaunchError as e:  # says what to fix in the target or the run: no traceback needed
            status, error = "failed", f"{type(e).__name__}: {e}"
            log.warning("Run %s failed: %s", run_id, e)
        except Exception as e:
            status, error = "failed", f"{type(e).__name__}: {e}"
            log.exception("Run %s failed", run_id)
        finally:
            # Closing (e.g. a logout over the network) and the usage bookkeeping always finish. A Cancel
            # that arrives meanwhile skips the post-processing below, not the summary.
            try:
                _, late_cancel = await _uninterrupted(self._close_run(run_id, session, aux, target))
            finally:
                for key, use in uses:
                    self.activity.leave(key, use)
        if late_cancel and status == "completed":
            status, error = self._cancelled("Cancelled while finishing (Recompute runs the post-processing)")
        if error and session is not None:  # e.g. a connector error that quotes a URL with a key
            error = session.scrub(error)

        summary: dict[str, Any] = {}
        if module is not None and params is not None:
            post = not late_cancel
            if self._stopping:
                # The app is shutting down: summarise what was recorded now, but don't hold the shutdown
                # up with post-processing (an LLM judge over every result can take minutes).
                post = False
                self.log(run_id, "The app stopped: post-processing skipped (Recompute Summary runs it)")
            try:
                summary = await self._finalize(
                    run_id, module, params, cancelled=status in ("cancelled", "interrupted"), post=post
                )
            except asyncio.CancelledError:
                # Cancelled while post-processing (e.g. LLM-judge scoring): still summarise what was
                # recorded, without the post-processing, which "Recompute" catches up on.
                _uncancel()
                # The summary may hold partial verdicts: say so, whoever stopped it.
                self.log(run_id, "Post-processing stopped before it finished (Recompute Summary runs it)")
                if status == "completed":
                    status, error = self._cancelled(
                        "Cancelled during post-processing (Recompute finishes it)"
                    )
                try:
                    summary, _ = await _uninterrupted(
                        self._finalize(run_id, module, params, cancelled=True, post=False)
                    )
                except Exception as e:
                    log.exception("Summarising cancelled run %s failed", run_id)
                    summary = {"summary_error": f"{type(e).__name__}: {e}"}
            except Exception as e:
                log.exception("Summarising run %s failed", run_id)
                summary = {"summary_error": f"{type(e).__name__}: {e}"}
        # Storing the outcome always finishes: a Cancel now must not lose a computed summary.
        others = list({o: v for _, u in uses for o, v in u.others.items()}.values())
        await _uninterrupted(self._store_final(run_id, summary, status, error, others))

    async def _close_run(
        self, run_id: str, session: ConnectorSession | None, aux: AuxSessions, target: Target | None
    ) -> None:
        """Close a run's sessions and add the usage they did not record as results."""
        if session is not None:
            try:
                await session.aclose()
            except Exception:  # e.g. a failed logout: the run's outcome is already decided
                log.warning("Closing the session of run %s failed", run_id, exc_info=True)
        await aux.aclose()
        spent = aux.usage()
        if session is not None and target is not None and session.ledger:
            spent.setdefault(target.id, UsageLedger()).merge(session.ledger)
        await self.add_usage(run_id, spent)

    async def _store_final(
        self,
        run_id: str,
        summary: dict[str, Any],
        status: str,
        error: str | None,
        shared: list[dict[str, str]] | None = None,
    ) -> None:
        """Write a finished run's summary and final status."""
        if self.logs.get(run_id):
            summary["log"] = list(self.logs[run_id])
        async with self.db.session() as s:
            done = (
                await s.execute(select(func.count()).select_from(Result).where(Result.run_id == run_id))
            ).scalar_one()
            planned, params, module_id = (
                await s.execute(select(Run.progress_total, Run.params, Run.module).where(Run.id == run_id))
            ).one_or_none() or (0, {}, "")
        if shared:
            params = {**(params or {}), "shared_surface": shared}
        if summary:  # none: the run failed before its module was known
            summary = with_run_notes(
                summary, status=status, done=done, planned=planned, module=module_id, params=params
            )
        final: dict[str, Any] = {
            **({"params": params} if shared else {}),
            "status": status,
            "error": error,
            "finished_at": now_iso(),
            "progress_done": done,
        }
        if status == "completed":
            # The estimate is only an upper bound (e.g. limits sweeps stop early).
            final["progress_total"] = done
        await self._suggest_knowledge(run_id, summary)
        try:
            await self._set(run_id, summary=jsonable(summary), **final)
        except Exception as e:  # never leave the run "running" because its summary could not be stored
            log.exception("Saving the summary of run %s failed", run_id)
            await self._set(run_id, summary={"summary_error": f"Could not save the summary: {e}"}, **final)
        await self._leave_report_if_unfinished(run_id, status, summary)

    async def _suggest_knowledge(self, run_id: str, summary: dict[str, Any]) -> None:
        """Suggest what the run found out as knowledge entries (:mod:`vaelqairn.learned`)."""
        try:
            async with self.db.write() as s:
                await learned.suggest(s, run_id, summary)
        except Exception:  # an extra; never fail the run over it
            log.warning("Suggesting knowledge from run %s failed", run_id, exc_info=True)

    async def _leave_report_if_unfinished(
        self, run_id: str, status: str, summary: dict[str, Any] | None = None
    ) -> None:
        """A run that did not finish its work, or finished without one successful request (the target
        was down, say), starts out of its project's report; the user can tick it back."""
        if status not in UNFINISHED_STATUSES and not _no_request_succeeded(summary):
            return
        try:
            async with self.db.write() as s:
                await s.execute(update(ProjectRun).where(ProjectRun.run_id == run_id).values(in_report=False))
        except Exception:  # cosmetic default; never fail the run over it
            log.warning("Could not untick run %s in its report", run_id, exc_info=True)

    async def _end_if_active(self, run_id: str, status: str, error: str) -> None:
        """Give a run that is still queued/running a final status (after a crash or cancellation)."""
        async with self.db.write() as s:
            ended = rowcount(
                await s.execute(
                    update(Run)
                    .where(Run.id == run_id, Run.status.in_(ACTIVE_STATUSES))
                    .values(status=status, error=error, finished_at=now_iso())
                )
            )
        if ended:
            await self._leave_report_if_unfinished(run_id, status)
            self.hub.publish(run_id, {"type": "status", "status": status, "error": error})

    async def _reconcile_beacon(self, run_id: str, results: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Link beacon hits to this run's results from the ``beacon_hits`` table before summarising. A
        standalone ``beacon-server`` (another process) records hits on its own, and a server-side fetch
        can arrive before its result is saved; hits not yet linked to a result are linked here. Idempotent and
        a no-op for runs without beacon tokens; the system under test is not contacted."""
        if not any((r.get("extra") or {}).get("beacon") for r in results):
            return results
        try:
            async with self.db.write() as s:
                updated = await reconcile_results(s, run_id)
        except Exception as e:  # the summary still works without the linked hits
            log.warning("Linking beacon hits of run %s failed", run_id, exc_info=True)
            self.log(run_id, f"Linking beacon hits failed: {type(e).__name__}: {e}")
            return results
        return await self.load_results(run_id) if updated else results

    async def _finalize(
        self, run_id: str, module: EvalModule, params: Any, *, cancelled: bool = False, post: bool = True
    ) -> dict[str, Any]:
        if post:
            await self._post_process(run_id, module, params, cancelled=cancelled)
        return await self._summarise(run_id, module, params)

    async def _post_process(
        self, run_id: str, module: EvalModule, params: Any, *, cancelled: bool = False
    ) -> None:
        """The module's ``postprocess`` over the stored results; a failure is logged on the run."""
        results = await self.load_results(run_id)
        async with self.db.session() as s:
            run = await s.get(Run, run_id)
            run_params = run.params if run else None
            limit = (
                narrowed(await scope_limit(s, run.project_id), (run_params or {}).get("scope"))
                if run
                else None
            )
        embedded: dict[str, UsageLedger] = {}
        ctx = PostContext(
            cancelled=cancelled,
            run_id=run_id,
            params=params,
            results=results,
            update_extras=self.update_extras,
            embed=lambda tid, model, texts: self.embed(
                tid, model, texts, ledger=embedded.setdefault(tid, UsageLedger())
            ),
            log=lambda m: self.log(run_id, m),
            aux=AuxSessions(lambda tid: self.open_aux_session(tid, lambda m: self.log(run_id, m))),
            # The run's snapshotted custom bypasses, as in its RunContext (also on a recompute).
            bypasses=BypassCatalog((run_params or {}).get("bypass_catalog") or []),
            beacon=BeaconAccess(beacon_manager.live_beacon_db, run_id=run_id, module=module.id),
            scope=limit,
        )
        try:
            await module.postprocess(ctx)
        except Exception as e:  # a crashing post-processor must not cost the run its summary
            log.exception("Post-processing of run %s failed", run_id)
            self.log(run_id, f"Post-processing failed: {type(e).__name__}: {e}")
        finally:
            await asyncio.shield(ctx.aux.aclose())
            spent = ctx.aux.usage()
            for tid, ledger in embedded.items():
                spent.setdefault(tid, UsageLedger()).merge(ledger)
            await asyncio.shield(self.add_usage(run_id, spent))

    async def _summarise(self, run_id: str, module: EvalModule, params: Any) -> dict[str, Any]:
        results = await self._reconcile_beacon(run_id, await self.load_results(run_id))
        async with self.db.session() as s:
            run_params = (await s.execute(select(Run.params).where(Run.id == run_id))).scalar_one_or_none()
        replay = (run_params or {}).get("replay_of")
        # In a worker thread: on the event loop it would freeze the UI and add its own duration to the
        # latencies other runs are measuring. A Cancel now comes too late to stop anything.
        summary, _ = await _uninterrupted(asyncio.to_thread(build_summary, module, results, params, replay))
        return summary
