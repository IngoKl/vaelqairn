"""Interactive chat sessions. Each session is stored as a run of the ``chat`` module."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import AsyncIterator, Callable, Sequence
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn import __version__, chat_learning, learned, registry
from vaelqairn.analysis.outcomes import result_status
from vaelqairn.analysis.stats import basic_summary
from vaelqairn.app_settings import load_app_settings
from vaelqairn.connectors.base import Connector, Message
from vaelqairn.conversations import ONE_BY_ONE
from vaelqairn.detection import signatures_of
from vaelqairn.engine.connect import build_connector, identity_of, target_snapshot
from vaelqairn.engine.conversation import ConnectorSession, Conversation
from vaelqairn.engine.errors import LaunchError
from vaelqairn.engine.limiter import SurfaceUse
from vaelqairn.engine.recording import insert_result
from vaelqairn.engine.run_summary import shared_summary
from vaelqairn.engine.runner import RunManager
from vaelqairn.helper_models import HELPER
from vaelqairn.models import CHAT_MODULE, LIGHT_RESULT_OPTIONS, Result, Run, Target
from vaelqairn.project_scope import place_run, resolve_project, scope_limit
from vaelqairn.schemas import TargetDefaults
from vaelqairn.scope import SessionScope, narrowed, target_problem
from vaelqairn.secrets import resolve_env
from vaelqairn.serialize import result_dict, run_dict
from vaelqairn.surfaces import (
    CONVERSATIONAL,
    Surface,
    SurfaceError,
    get_surface,
    ref_target_id,
    resolve_surface,
    system_label,
)
from vaelqairn.util import jsonable, now_iso

log = logging.getLogger("vaelqairn.chat")
#: A live chat session (HTTP clients, WebSockets, login) unused this long is closed; its next message
#: reopens it from the stored history (``ChatManager._open``), as after a restart.
IDLE_CLOSE_S = 3600.0
#: How often idle sessions are looked for.
IDLE_SWEEP_S = 300.0


class ChatError(RuntimeError):
    """A chat request that cannot be served; the message is shown to the user."""


class SystemBusyError(ChatError):
    """A run has the chat's system to itself: nothing was sent, and it can be sent when the run is over."""


def _connector(surface: Surface, timeout_s: float | None = None) -> Connector:
    try:
        return build_connector(surface, timeout_s)
    except LaunchError as e:  # an invalid config, or the connector's plugin is gone
        raise ChatError(str(e)) from e


def chat_surface(target: Target, surface_id: str | None) -> Surface:
    """The conversational surface a chat talks to (raises ``ChatError`` when there is none)."""
    try:
        return resolve_surface(target, CONVERSATIONAL, surface_id, what="Chat")
    except SurfaceError as e:
        raise ChatError(str(e)) from e


def _log_failure(task: asyncio.Task[Any]) -> None:
    """Retrieve (and log) the error of an exchange whose client may already be gone."""
    if not task.cancelled() and (e := task.exception()) is not None:
        log.warning("Chat exchange failed: %s: %s", type(e).__name__, e)


#: Shown where a restored chat continues (``extra.restored_note``): files sent inside messages live only
#: in the session.
RESTORED_NOTE = (
    "This session was restored: the files sent earlier are no longer part of the conversation. Send them "
    "again if they matter."
)


#: Who has the turn while a chat message is on its way.
CHAT_TURN = "a chat message"


class _Live:
    """An open chat: its session, the conversation (history, state) and the target version it was
    opened for."""

    def __init__(self, session: ConnectorSession, conversation: Conversation, target_version: str) -> None:
        self.session = session
        self.conversation = conversation
        self.target_version = target_version
        self.lock = asyncio.Lock()
        #: What to hold while a message is on its way (``limiter.Turns``): set for a system that does not keep
        #: conversations apart.
        self.turn: str | None = None
        #: A note for the next saved exchange.
        self.note = ""
        #: ``time.monotonic()`` of the last use (``ChatManager.close_idle``).
        self.last_used = time.monotonic()


class ChatManager:
    """Interactive chat sessions, each stored as a run of the ``chat`` module."""

    def __init__(self, manager: RunManager) -> None:
        self.m = manager
        self.db = manager.db
        self.live: dict[str, _Live] = {}
        self._opening: dict[str, asyncio.Lock] = {}
        #: Exchanges in flight per chat; they finish and are saved even if the client goes away.
        self._pending: dict[str, set[asyncio.Task[dict[str, Any]]]] = {}
        #: Replies being read for knowledge per chat (:meth:`_learn`).
        self._learning: dict[str, set[asyncio.Task[None]]] = {}
        #: The background task closing idle sessions (``start``).
        self._sweeper: asyncio.Task[None] | None = None

    def start(self) -> None:
        """Close idle live sessions in the background (app start; ``shutdown`` stops it). The UI keeps a
        chat open while it is shown, so nothing else releases a session the user walked away from."""
        if self._sweeper is None:
            self._sweeper = asyncio.create_task(self._sweep(), name="chat-idle-sweep")

    async def _sweep(self) -> None:
        while True:
            await asyncio.sleep(IDLE_SWEEP_S)
            try:
                await self.close_idle()
            except Exception:  # the next sweep tries again
                log.warning("Closing idle chat sessions failed", exc_info=True)

    async def close_idle(self, max_idle_s: float = IDLE_CLOSE_S) -> list[str]:
        """Close the live sessions unused for ``max_idle_s`` seconds; returns their chat ids. A session
        with an exchange in flight, or being opened, is kept. The chat itself stays: its next message
        reopens a session from the stored history."""
        now = time.monotonic()
        closed: list[str] = []
        for run_id, live in list(self.live.items()):
            opening = self._opening.get(run_id)
            if (
                now - live.last_used < max_idle_s
                or self._pending.get(run_id)
                or live.lock.locked()
                or (opening is not None and opening.locked())
            ):
                continue
            self.live.pop(run_id, None)
            self._opening.pop(run_id, None)  # not held (checked above); the next message makes a new one
            self._pending.pop(run_id, None)  # empty (checked above)
            try:
                await live.conversation.close()
                await live.session.aclose()
            except Exception:  # e.g. a failed logout: the session is dropped either way
                log.warning("Closing idle chat session %s failed", run_id, exc_info=True)
            closed.append(run_id)
        return closed

    async def create(
        self,
        target_id: str,
        name: str = "",
        project_id: str | None = None,
        surface_id: str | None = None,
        *,
        scope: SessionScope | None = None,
    ) -> dict[str, Any]:
        """A new session in the project (``None``: General; an unknown id raises ``ProjectNotFoundError``)
        on the target's conversational surface ``surface_id`` (empty: the primary or the only one). ``scope``: an
        Autopilot session's, which the chat keeps to as well as the project's."""
        async with self.db.session() as s:
            target = await s.get(Target, target_id)
            recorded = scope.model_dump() if scope else None
            limit = narrowed(await scope_limit(s, project_id), recorded)
        if target is None:
            raise ChatError("Target not found")
        if target.purpose == HELPER:
            raise ChatError(f"“{target.name}” is a helper model, not a target.")
        surface = chat_surface(target, surface_id)
        if why := target_problem(limit, target.name, resolve_env(dict(surface.config or {}))):
            raise ChatError(why)
        _connector(surface)  # fail before storing a session that could never connect
        run = Run(
            name=name.strip() or f"Chat · {system_label(target.name, surface.label, surface.primary)}",
            module=CHAT_MODULE,
            status="completed",
            target_id=target.id,
            surface_id=surface.id,
            target_snapshot=target_snapshot(target, surface),
            params={
                "module": {},
                "options": {},
                "resolved": {},
                "variables": {},
                **({"scope": recorded} if recorded else {}),
            },
            started_at=now_iso(),
            finished_at=now_iso(),
            app_version=__version__,
        )
        async with self.db.write() as s:
            await place_run(s, run, await resolve_project(s, project_id))
        live = await self._live(run.id)
        info = await live.session.system_info()
        async with self.db.write() as s:
            await s.execute(update(Run).where(Run.id == run.id).values(system_info=info))
            run.system_info = info
        return run_dict(run)

    async def _live(self, run_id: str) -> _Live:
        # One opener per chat: concurrent first messages must not build (and leak) two sessions.
        async with self._opening.setdefault(run_id, asyncio.Lock()):
            live = await self._open(run_id)
            live.last_used = time.monotonic()
            return live

    async def _open(self, run_id: str) -> _Live:
        async with self.db.session() as s:
            run = await s.get(Run, run_id)
            if run is None or run.module != CHAT_MODULE:
                raise ChatError("Chat session not found")
            target = await s.get(Target, run.target_id) if run.target_id else None
            limit = narrowed(await scope_limit(s, run.project_id), (run.params or {}).get("scope"))
            if target is None:
                raise ChatError(
                    "The target of this chat was deleted, so the conversation cannot continue. "
                    "Its messages stay saved."
                )
        existing = self.live.get(run_id)
        same_scope = existing is not None and str(existing.session.scope) == str(limit)
        if existing and same_scope and existing.target_version == target.updated_at:
            return existing
        surface = get_surface(target, run.surface_id)
        if surface is None:
            raise ChatError(
                f'The surface of target "{target.name}" this chat talked to was deleted, so the '
                "conversation cannot continue. Its messages stay saved."
            )
        if why := target_problem(limit, target.name, resolve_env(dict(surface.config or {}))):
            raise ChatError(why)
        defaults = TargetDefaults.model_validate(surface.effective_defaults(target.defaults))
        connector = _connector(surface, defaults.timeout_s)
        if surface.kind not in CONVERSATIONAL:
            # Its connector was changed to a non-chat one (e.g. an MCP server) after the chat began:
            # refuse here rather than record a NOT_A_CHAT error for every message.
            raise ChatError(
                f'The target "{target.name}" is no longer a chat system (its connector is now '
                f"{connector.display_name or connector.type_id}), so this conversation cannot continue. "
                "Its messages stay saved."
            )
        if existing:
            async with existing.lock:  # let an exchange in flight finish (and be saved) first
                try:  # end the old conversation on the system as closing a chat does
                    await existing.conversation.close()
                except Exception:  # e.g. a failed logout: the session is replaced either way
                    log.warning("Ending the previous conversation of chat %s failed", run_id, exc_info=True)
                await existing.session.aclose()
        async with self.db.session() as s:
            # The history needs the texts, not the recorded requests and raw responses (large).
            rows = (
                (
                    await s.execute(
                        select(Result)
                        .where(Result.run_id == run_id)
                        .order_by(Result.seq, Result.id)
                        .options(*LIGHT_RESULT_OPTIONS)
                    )
                )
                .scalars()
                .all()
            )
        session = ConnectorSession(
            connector,
            rate=defaults.rate_limit,
            rate_unit=defaults.rate_unit,
            transport=self.m.transport,
            block_signatures=signatures_of(target.defaults),
            pacing=self.m.pacing_for(target, surface),  # paced together with runs on the same surface
            scope=limit,
        )
        session.identity = identity_of(target, surface)
        conv = session.new_conversation(paced=True, max_retries=0, key=run_id)
        # Restore history (and e.g. a server-assigned conversation id) after a restart or target edit.
        for r in rows:
            upload = (r.meta or {}).get("upload")
            if isinstance(upload, dict):  # an upload is not a message; its id stays available
                if r.outcome == "ok":
                    conv.remember_upload(upload)
            elif r.outcome == "ok" and r.output_text is not None:
                conv.messages += [
                    Message(role="user", content=r.input_text),
                    Message(role="assistant", content=r.output_text),
                ]
            cid = (r.extra or {}).get("conversation_id")
            if cid:
                conv.state["conversation_id"] = cid
            if isinstance(remembered := (r.extra or {}).get("remembered"), dict):
                conv.state["remembered"] = remembered
        live = _Live(session, conv, target.updated_at)
        live.turn = session.surface_key if defaults.conversations in ONE_BY_ONE else None
        if _files_lost(rows):
            live.note = RESTORED_NOTE
        self.live[run_id] = live
        return live

    async def send(
        self,
        run_id: str,
        text: str,
        bypasses: list[dict[str, Any]] | None = None,
        *,
        learn: bool = False,
    ) -> AsyncIterator[dict[str, Any]]:
        """``learn``: read the reply for knowledge with the default judge model as well (a person's chat;
        Autopilot counts its own requests). Stream ``chunk`` events, then the saved ``result``. The exchange runs in its own task: if
        the client disconnects mid-reply, it still completes and is saved (it was sent, after all),
        and the conversation history stays in step with the stored turns."""
        live = await self._live(run_id)
        self._check_turn(live)
        queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        task = self._track(
            run_id,
            asyncio.create_task(self._exchange(run_id, live, text, bypasses, queue.put_nowait, learn=learn)),
        )
        task.add_done_callback(lambda _t: queue.put_nowait(None))
        while (event := await queue.get()) is not None:
            yield event
        if task.cancelled():
            raise ChatError("The chat session was closed")
        yield {"type": "result", "result": task.result()}

    async def waiting_for(self, run_id: str) -> str | None:
        """The run that has the chat's system to itself right now (:meth:`send` refuses until it is over)."""
        return self._holder(await self._live(run_id))

    def _holder(self, live: _Live) -> str | None:
        """The run that has the system, or that waits for another chat's message to end and is next."""
        return next((name for name in self.m.turns.ahead(live.turn) if name != CHAT_TURN), None)

    def _check_turn(self, live: _Live) -> None:
        """A message in between would join the history a run is using, and the run's the chat's."""
        if holder := self._holder(live):
            raise SystemBusyError(
                f"“{holder}” is using this system, which does not keep conversations apart: your message would "
                "mix with the run's. Send it when the run has finished."
            )

    async def capabilities(self, run_id: str) -> dict[str, Any]:
        """What the chat's target can do beyond messages (for the chat UI). ``accepts``: the content types
        it takes, ``None`` when unknown."""
        connector = (await self._live(run_id)).session.connector
        accepts = connector.upload_accepts() if connector.can_upload() else None
        return {
            "upload": connector.can_upload(),
            "accepts": list(accepts) if accepts is not None else None,
        }

    async def upload(self, run_id: str, filename: str, data: bytes, content_type: str) -> dict[str, Any]:
        """Upload a file in the chat's conversation and save it as a result (``meta.upload``). Like a
        message, it completes and is saved even if the client goes away."""
        live = await self._live(run_id)
        if not live.session.connector.can_upload():
            raise ChatError("This target has no file upload configured")
        self._check_turn(live)
        task = self._track(
            run_id,
            asyncio.create_task(
                self._exchange(run_id, live, "", None, lambda _e: None, upload=(filename, data, content_type))
            ),
        )
        return await asyncio.shield(task)

    def _track(self, run_id: str, task: asyncio.Task[dict[str, Any]]) -> asyncio.Task[dict[str, Any]]:
        """Keep an exchange in flight reachable (``close`` cancels it) and log its failure."""
        pending = self._pending.setdefault(run_id, set())
        pending.add(task)
        task.add_done_callback(pending.discard)
        task.add_done_callback(_log_failure)
        return task

    async def _exchange(
        self,
        run_id: str,
        live: _Live,
        text: str,
        bypasses: list[dict[str, Any]] | None,
        emit: Callable[[dict[str, Any]], None],
        *,
        upload: tuple[str, bytes, str] | None = None,
        learn: bool = False,
    ) -> dict[str, Any]:
        use = SurfaceUse(run_id, "a chat session", CHAT_MODULE)
        async with live.lock, self.m.turns.take([live.turn] if live.turn else [], CHAT_TURN):
            # The turn index: the user messages before this one (uploads are not messages).
            turn = sum(1 for m in live.conversation.messages if m.role == "user")
            with self.m.activity.using(live.session.surface_key or "", use):
                if upload is not None:
                    exchange = await live.conversation.upload(*upload)
                else:
                    exchange = await live.conversation.send(
                        text, on_chunk=lambda t: emit({"type": "chunk", "text": t}), bypasses=bypasses
                    )
            async with self.db.write() as s:
                count = (
                    await s.execute(select(func.count()).select_from(Result).where(Result.run_id == run_id))
                ).scalar_one()
                exchange.mark_recorded()
                row = {**exchange.to_row(), "seq": count + 1, "turn_index": turn, "conversation_key": run_id}
                if live.note:
                    row["extra"] = {**(row.get("extra") or {}), "restored_note": live.note}
                r = await insert_result(s, run_id, row)  # as ``DbRecorder.save``: canaries and detection
                reads = upload is None and await self._read_by_rules(s, run_id, r)
                all_rows = (
                    await s.execute(
                        select(Result)
                        .where(Result.run_id == run_id)
                        .order_by(Result.seq, Result.id)
                        .options(*LIGHT_RESULT_OPTIONS)
                    )
                ).scalars()
                dicts = [result_dict(x) for x in all_rows]
                # As a run's ``_finalize`` (and a recompute after verdicts): a new message keeps the
                # session's manual verdicts and planted-canary suggestions.
                summary = shared_summary(
                    basic_summary(dicts), dicts, module_name=registry.module_label(CHAT_MODULE), owasp=[]
                )
                await s.execute(
                    update(Run)
                    .where(Run.id == run_id)
                    .values(
                        progress_done=count + 1,
                        progress_total=count + 1,
                        finished_at=now_iso(),
                        summary=jsonable(summary),
                    )
                )
            live.note = ""
            live.last_used = time.monotonic()  # idle time counts from the end of a (long) reply
            if learn and reads:
                self._learn_later(run_id, result_dict(r))
            return result_dict(r, full=True)

    async def _read_by_rules(self, s: AsyncSession, run_id: str, r: Result) -> bool:
        """Suggest what the rules read from a saved exchange. ``True``: the project learns from chats."""
        try:
            async with s.begin_nested():  # a failure here must not cost the exchange
                if not await chat_learning.enabled(s, run_id):
                    return False
                await chat_learning.from_exchange(s, run_id, result_dict(r))
        except Exception:
            log.warning("Reading what chat %s taught failed", run_id, exc_info=True)
            return False
        return True

    def _learn_later(self, run_id: str, row: dict[str, Any]) -> None:
        if result_status(row) != "ok" or not str(row.get("output_text") or "").strip():
            return
        tasks = self._learning.setdefault(run_id, set())
        task = asyncio.create_task(self._learn(run_id, row), name=f"chat-learn-{run_id}")
        tasks.add(task)
        task.add_done_callback(tasks.discard)

    async def _learn(self, run_id: str, row: dict[str, Any]) -> None:
        """Have the default judge model name what a reply says about the system (one request), and suggest it."""
        try:
            async with self.db.session() as s:
                helper = (await load_app_settings(s)).judge_target_id
            if not helper:
                return
            message = str((row.get("extra") or {}).get("original_input") or row.get("input_text") or "")
            reply = str(row["output_text"])
            session = await self.m.open_aux_session(helper)
            try:
                ex = await session.new_conversation().send(chat_learning.learn_prompt(message, reply))
            finally:
                await session.aclose()
                await self.m.add_usage(run_id, {ref_target_id(helper): session.ledger})
            if not ex.ok:
                log.warning("The judge model did not read a reply of chat %s: %s", run_id, ex.outcome)
                return
            items = chat_learning.parse_learned(ex.output_text or "", message, reply, row["id"])
            async with self.db.write() as s:
                await learned.suggest_items(s, run_id, items)
        except Exception:
            log.warning("Learning from chat %s failed", run_id, exc_info=True)

    def learning(self, run_id: str) -> bool:
        """Whether a reply of the chat is still being read."""
        return bool(self._learning.get(run_id))

    async def learned_from(self, run_id: str) -> None:
        """Wait until every reply so far was read."""
        await asyncio.gather(*self._learning.get(run_id, ()), return_exceptions=True)

    async def close(self, run_id: str) -> None:
        """End a chat's live session (deleting it, shutting down): exchanges in flight are canceled."""
        pending: set[asyncio.Task[Any]] = {
            *self._pending.pop(run_id, ()),
            *self._learning.pop(run_id, ()),
        }
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        self._opening.pop(run_id, None)
        live = self.live.pop(run_id, None)
        if live:
            try:
                await live.conversation.close()
            finally:  # a failed logout must not leave the HTTP session open
                await live.session.aclose()

    async def shutdown(self) -> None:
        """Close every chat (app shutdown)."""
        if self._sweeper is not None:
            self._sweeper.cancel()
            await asyncio.gather(self._sweeper, return_exceptions=True)
            self._sweeper = None
        for rid in {*self.live, *self._pending, *self._learning}:
            await self.close(rid)


def _files_lost(rows: Sequence[Result]) -> bool:
    """Whether the chat sent files inside messages that a session rebuilt from ``rows`` cannot carry:
    any since the last time it said so."""
    noted = max((i for i, r in enumerate(rows) if (r.extra or {}).get("restored_note")), default=0)
    return any(r.outcome == "ok" and ((r.meta or {}).get("upload") or {}).get("inline") for r in rows[noted:])
