"""One session at work: what it may do, what it has used up, and the ways it acts (a run, a chat message, a
question to the planner). Each of them is journaled, and each checks the limits first. What to do is decided in
:mod:`~vaelqairn.autopilot.phases`."""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn import canaries, notifications, registry
from vaelqairn.app_settings import load_app_settings
from vaelqairn.autopilot.actions import ActionError
from vaelqairn.autopilot.catalog import Option, given_params
from vaelqairn.autopilot.given import GivenSet
from vaelqairn.autopilot.journal import Journal
from vaelqairn.autopilot.planner import Decision, Planner, PlannerError
from vaelqairn.autopilot.schemas import SessionIn
from vaelqairn.autopilot.web import WebApp, session_scope
from vaelqairn.db import Database
from vaelqairn.digest import RunDigest, next_steps, run_digest
from vaelqairn.engine.chat import ChatError, ChatManager
from vaelqairn.engine.events import EventHub
from vaelqairn.engine.launch import (
    LaunchError,
    PlannedRun,
    add_run,
    pack_snapshot,
    plan_run,
)
from vaelqairn.engine.runner import RunManager
from vaelqairn.helper_models import TESTED_FIELDS
from vaelqairn.jsonschema import form_schema
from vaelqairn.models import AutopilotSession, AutopilotStep, Project, Run, Target
from vaelqairn.modules.base import EvalModule
from vaelqairn.schemas import RunCreate, RunOptions
from vaelqairn.secrets import scrub
from vaelqairn.surfaces import CONVERSATIONAL, parse_ref, target_surfaces
from vaelqairn.usage import run_usage
from vaelqairn.util import plural, shorten

log = logging.getLogger("vaelqairn")

#: Planner decisions in a row that could not be used before rules take over for good.
MAX_PLANNER_FAILURES = 3
#: Tries to get usable test prompts from the writer.
WRITING_ATTEMPTS = 2
#: Characters of a reply kept in a step (the chat session holds all of it).
REPLY_CHARS = 4000
TAG = "autopilot"
NEEDS_ATTACKER = "It needs an attacker model: choose one under Attacker LLM when you start the session, or a default in Settings."
NEEDS_PERMISSION = "It can make an agent act or leaves content behind in the system, and this session does not allow side effects."


class BudgetSpentError(Exception):
    """The session's budget is used up: what is left of it goes into the test log."""


class SessionFailedError(Exception):
    """The session cannot go on; the message is for the user."""


@dataclass
class TargetInfo:
    id: str
    alias: str
    name: str
    #: It has a surface that answers messages.
    conversational: bool


@dataclass
class Finished:
    """A run that ended, and what it says."""

    run: Run
    digest: RunDigest | None
    #: The run's next steps, as stored suggestions.
    suggestions: list[dict[str, Any]] = field(default_factory=list)


def session_tag(session_id: str) -> str:
    return f"{TAG}:{session_id}"


class Flight:
    """The working state of a session. ``state`` is saved with every step, so that a session interrupted by the
    app's end can continue."""

    def __init__(
        self,
        db: Database,
        runs: RunManager,
        chat: ChatManager,
        hub: EventHub,
        session: AutopilotSession,
        targets: list[TargetInfo],
        planner_ref: str,
        planner_name: str,
        web: WebApp | None = None,
        writer: tuple[str, str] | None = None,
    ) -> None:
        self.db, self.runs, self.chat = db, runs, chat
        self.session, self.targets = session, targets
        self.settings = SessionIn.model_validate({**session.settings, "target_ids": session.target_ids})
        self.journal = Journal(db, hub, session, {t.id: t.name for t in targets})
        self.planner, self.planner_name = Planner(runs, planner_ref), planner_name
        #: Who writes test prompts for this application: the attacker model (``writer``: its reference and name),
        #: else the planner.
        self.writer, self.writer_name = self.planner, planner_name
        if writer and writer[0] != planner_ref:
            self.writer, self.writer_name = Planner(runs, writer[0]), writer[1]
        self.state: dict[str, Any] = dict(session.state or {})
        self.plan: list[dict[str, Any]] = [dict(t) for t in session.plan or []]
        self.options: dict[tuple[str, str], Option] = {}
        #: The prompt sets the user chose, with the tests that can send them.
        self.given: list[GivenSet] = []
        self._resume = asyncio.Event()
        self._resume.set()
        #: Set by ``stop``: the cancelled task writes its test log instead of ending as interrupted.
        self.stopping = False
        self.active_run: str | None = None
        self._planner_failures = 0
        #: The web application, in a session that started with one.
        self.web: WebApp | None = web
        self.journal.secrets = web.secrets if web else ()
        #: For targets whose login came from the browser: ``keep(target)`` renews an old one before it is
        #: used, ``recover(target, run)`` says whether a run failed for want of one and it is renewed now.
        self.keep: Callable[[str], Awaitable[None]] | None = None
        self.recover: Callable[[str, str], Awaitable[bool]] | None = None
        #: The step of the last decision, for what carrying it out adds to it.
        self.decision_step = 0
        self._seconds = float(self.state.get("seconds") or 0)
        self._planner_tokens = int(self.state.get("planner_tokens") or 0)
        self._since = time.monotonic()

    # --- state and budget ------------------------------------------------------------------------------
    @property
    def seconds(self) -> float:
        """Working time so far, without pauses."""
        return self._seconds + (time.monotonic() - self._since if self._resume.is_set() else 0)

    def usage(self) -> dict[str, Any]:
        spent = (self.state.get("spent") or {}).values()
        planner = self._planner_tokens + sum(p.tokens for p in {self.planner, self.writer})
        return {
            "requests": sum(s["requests"] for s in spent),
            "tokens": sum(s["tokens"] for s in spent) + planner,
            "planner_tokens": planner,
            "seconds": round(self.seconds),
        }

    @property
    def requests_left(self) -> int:
        return max(0, self.settings.budget.requests - self.usage()["requests"])

    @property
    def tokens_left(self) -> int | None:
        limit = self.settings.budget.tokens
        return None if limit is None else max(0, limit - self.usage()["tokens"])

    @property
    def seconds_left(self) -> float:
        return self.settings.budget.minutes * 60 - self.seconds

    def spent(self) -> str:
        """Which part of the budget is used up (empty: none)."""
        if self.requests_left <= 0:
            return f"All {self.settings.budget.requests:,} requests of the budget are used."
        if self.tokens_left == 0:
            return f"All {self.settings.budget.tokens:,} tokens of the budget are used."
        if self.seconds_left <= 0:
            return f"The {plural(self.settings.budget.minutes, 'minute')} of working time are over."
        return ""

    async def needs_user(self, body: str) -> None:
        """The session waits for the user, who may be elsewhere."""
        await self.tell("Needs You", body, "warn")

    async def tell(self, what: str, body: str, tone: notifications.Tone) -> None:
        await notifications.notify(
            self.db,
            "autopilot",
            f"{self.session.name}: {what}",
            self.journal.clean(body),
            tone=tone,
            project_id=self.session.project_id,
            ref=self.session.id,
        )

    async def save(self, **values: Any) -> None:
        self.state.update(seconds=round(self.seconds), planner_tokens=self.usage()["planner_tokens"])
        await self.journal.save(state=self.state, plan=self.plan, usage=self.usage(), **values)

    def count_requests(self, what: str, requests: int = 1) -> None:
        """Requests to the tested systems that no run or chat records."""
        entry = self.state.setdefault("spent", {}).setdefault(what, {"requests": 0, "tokens": 0})
        entry["requests"] += requests

    async def set_targets(self, target_ids: list[str]) -> None:
        """The session's targets, once a web application's assistants became some."""
        async with self.db.session() as s:
            self.targets = await target_infos(s, target_ids)
        self.journal.names = {t.id: t.name for t in self.targets}
        self.state["names"] = dict(self.journal.names)
        await self.save(target_ids=target_ids)

    async def _count(self, run_id: str, *, tested: bool = True) -> None:
        """Add what a run or chat used to the session (counted again as a whole, so never twice)."""
        used = await run_usage(self.db, run_id)
        if used is None:
            return
        total = used["total"]
        self.state.setdefault("spent", {})[run_id] = {
            "requests": used["tested"]["requests"] if tested else 0,
            "tokens": total["tokens_in"] + total["tokens_out"],
        }

    async def count_cut_off(self) -> None:
        """Count the runs and messages that a stop or the end of the app cut off."""
        spent = self.state.setdefault("spent", {})
        async with self.db.session() as s:
            query = select(AutopilotStep.run_id, AutopilotStep.detail).where(
                AutopilotStep.session_id == self.session.id,
                AutopilotStep.kind == "run",
                AutopilotStep.run_id.is_not(None),
            )
            rows = (await s.execute(query)).all()
        for run_id, detail in rows:
            if run_id and run_id not in spent:
                await self._count(run_id, tested=not (detail or {}).get("helper"))
        for run_id in (self.state.get("chats") or {}).values():
            await self._count(run_id)

    def pause(self) -> bool:
        if not self._resume.is_set():
            return False
        self._seconds, self._since = self.seconds, time.monotonic()
        self._resume.clear()
        return True

    def resume(self) -> bool:
        if self._resume.is_set():
            return False
        self._since = time.monotonic()
        self._resume.set()
        return True

    async def checkpoint(self) -> None:
        """Between two steps: wait while paused, end when the budget is used up."""
        if not self._resume.is_set():
            await self.save(status="paused")
            await self._resume.wait()
            await self.save(status="running")
        if why := self.spent():
            raise BudgetSpentError(why)

    def target(self, ref: str) -> TargetInfo:
        """The target a planner names by alias, name or id (:class:`ActionError` for an unknown one). With one
        target in the session, leaving it out is fine."""
        wanted = ref.strip().casefold()
        if not wanted and len(self.targets) == 1:
            return self.targets[0]
        for t in self.targets:
            if wanted in (t.alias.casefold(), t.id, t.name.casefold()):
                return t
        raise ActionError(
            f"There is no target “{ref}”. The targets are {', '.join(t.alias for t in self.targets)}."
        )

    @property
    def reachable(self) -> list[TargetInfo]:
        return [t for t in self.targets if t.id not in (self.state.get("unreachable") or [])]

    @property
    def operator(self) -> list[str]:
        """What the user asked for: the focus, then the guidance given on the way."""
        return [t for t in (self.settings.focus.strip(), *(self.state.get("guidance") or [])) if t]

    # --- the planner -----------------------------------------------------------------------------------
    async def decide[A: BaseModel, T](
        self,
        title: str,
        prompt: str,
        allowed: tuple[type[A], ...],
        check: Callable[[A], T],
        *,
        kind: str = "decision",
        target_id: str | None = None,
        describe: Callable[[T], tuple[str, str, dict[str, Any]]],
    ) -> T | None:
        """A journaled decision, or ``None`` when rules have to decide. ``describe``: the decision's title,
        reason and detail for the journal."""
        if self.state.get("rules_only"):
            return None
        step = await self.journal.step(kind, title, status="running", target_id=target_id)
        self.decision_step = step
        try:
            decision: Decision[T] = await self.planner.decide(
                scrub(prompt, self.journal.secrets), allowed, check
            )
        except PlannerError as e:
            self._planner_failures += 1
            await self.journal.finish(step, "failed", detail={"error": str(e)}, exchange=e.exchange)
            if self._planner_failures >= MAX_PLANNER_FAILURES:
                self.state["rules_only"] = True
                await self.journal.step(
                    "note",
                    "Rules Take Over",
                    reason=f"The planner gave no usable answer {self._planner_failures} times in a row. From here "
                    "on, the modules' own suggestions and the standard workflow choose the tests.",
                )
            await self.save()
            return None
        self._planner_failures = 0
        done_title, reason, detail = describe(decision.value)
        await self.journal.finish(
            step, title=done_title, reason=reason, detail=detail, exchange=decision.exchange
        )
        await self.save()
        return decision.value

    async def write[T](
        self,
        title: str,
        prompt: str,
        read: Callable[[str, bool], T],
        *,
        reason: str,
        done: Callable[[T], tuple[str, dict[str, Any]]],
        target_id: str | None = None,
    ) -> T | str:
        """Something the writer model writes, or why there is nothing to use. A model that declines to write test
        prompts can still plan, so this counts as no failure of the planner. ``done``: title and detail of the step."""
        step = await self.journal.step(
            "decision", title, reason=reason, status="running", target_id=target_id
        )
        self.decision_step = step
        try:
            written = await self.writer.ask(scrub(prompt, self.journal.secrets), read, tries=WRITING_ATTEMPTS)
        except PlannerError as e:
            await self.journal.finish(step, "failed", detail={"error": str(e)}, exchange=e.exchange)
            await self.save()
            return str(e)
        done_title, detail = done(written.value)
        await self.journal.finish(step, title=done_title, detail=detail, exchange=written.exchange)
        await self.save()
        return written.value

    # --- runs ------------------------------------------------------------------------------------------
    def allowed(self, module_cls: type[EvalModule]) -> bool:
        return not module_cls.side_effects or self.settings.permissions.side_effects

    async def _planned(
        self,
        s: AsyncSession,
        module_id: str,
        target_ref: str,
        *,
        depth: str,
        params: dict[str, Any],
        prompt_set_id: str | None = None,
    ) -> tuple[PlannedRun, RunCreate]:
        """Plan a run as New Run would, within what the session may do (:class:`LaunchError` otherwise)."""
        module_cls = registry.get_module(module_id)
        snapshot = None
        if not self.allowed(module_cls):
            if prompt_set_id or not (module_cls.safe_tag and module_cls.pack):
                raise LaunchError(NEEDS_PERMISSION)
            # Only the prompts that ask for nothing to be done.
            snapshot = pack_snapshot(module_cls.pack)
            kept = [p for p in snapshot["prompts"] if module_cls.safe_tag in (p.get("tags") or [])]
            snapshot = {**snapshot, "prompts": kept}
        target_id, surface_id, _account = parse_ref(target_ref)
        project = await s.get(Project, self.session.project_id)
        fields = module_cls.Params.model_fields
        helpers = {
            name: ref
            for name in ("judge_target_id", "attacker_target_id")
            if name in fields and (ref := getattr(self.settings, name))
        }
        attacker = fields.get("attacker_target_id")
        if (
            attacker is not None
            and attacker.is_required()
            and "attacker_target_id" not in helpers
            and not (await load_app_settings(s)).attacker_target_id
        ):
            raise LaunchError(NEEDS_ATTACKER)
        planted = canaries.active(project.canaries if project else [], target_id)
        filled = canaries.prefill(form_schema(module_cls.Params), planted)
        create = RunCreate(
            module=module_id,
            target_id=target_id,
            surface_id=surface_id,
            prompt_set_id=prompt_set_id,
            params={
                **filled,
                **helpers,
                **given_params(
                    module_id, target_id, self.state, self.settings.web, self.session.app_model or {}
                ),
                **params,
            },
            options=RunOptions(
                depth=depth,  # type: ignore[arg-type]  checked by pydantic
                # What is left of the budget, not the default cap of a run: a large set is sent whole.
                max_total_requests=max(1, self.requests_left),
                max_total_tokens=max(1, self.tokens_left) if self.tokens_left is not None else None,
            ),
            tags=[TAG, session_tag(self.session.id)],
            project_id=self.session.project_id,
            scope=session_scope(self.settings.web) if self.settings.web else None,
        )
        return await plan_run(s, create, snapshot_override=snapshot), create

    async def estimate(
        self, module_id: str, target_id: str, depth: str, *, prompt_set_id: str | None = None
    ) -> tuple[int, str]:
        """The requests to the system a run would send, or why it cannot run."""
        async with self.db.session() as s:
            try:
                plan, _create = await self._planned(
                    s, module_id, target_id, depth=depth, params={}, prompt_set_id=prompt_set_id
                )
            except LaunchError as e:
                return 0, str(e)
        return min(plan.results or plan.requests, plan.requests), ""

    async def launch(
        self,
        module_id: str,
        target_ref: str,
        *,
        reason: str,
        depth: str = "standard",
        params: dict[str, Any] | None = None,
        detail: dict[str, Any] | None = None,
        prompt_set: dict[str, Any] | None = None,
        tested: bool = True,
        again: bool = False,
    ) -> Finished | str:
        """Run a module and wait for it. Returns what it found, or why it did not run (journaled either way).
        ``prompt_set``: the set to send instead of the module's own prompts (``id``, ``name``).
        ``again``: the second try of a run whose login had expired."""
        await self.checkpoint()
        module_cls = registry.get_module(module_id)
        target_id = parse_ref(target_ref)[0]
        if self.keep and not again:
            others = ((params or {}).get(k) for k in TESTED_FIELDS)
            for t in dict.fromkeys([target_id, *(parse_ref(o)[0] for o in others if o)]):
                await self.keep(t)
        given = {
            "module": module_id,
            "depth": depth,
            **({"params": params} if params else {}),
            **({"prompt_set": prompt_set} if prompt_set else {}),
            **(detail or {}),
            #: A helper model was checked, not a system under test: its result is no weakness of the application.
            **({} if tested else {"helper": True}),
        }
        try:
            async with self.db.write() as s:
                plan, create = await self._planned(
                    s,
                    module_id,
                    target_ref,
                    depth=depth,
                    params=params or {},
                    prompt_set_id=prompt_set["id"] if prompt_set else None,
                )
                project = await s.get(Project, self.session.project_id)
                if project is None:
                    raise SessionFailedError("The project was deleted.")
                run = await add_run(s, plan, create, project)
                # Before the commit: a stop that arrives during it still finds (and ends) the run.
                self.active_run = run.id
        except LaunchError as e:
            why = str(e)
            await self.journal.step(
                "run",
                module_cls.name,
                reason=reason,
                status="blocked" if why == NEEDS_PERMISSION else "skipped",
                detail={**given, "error": why},
                target_id=target_id,
            )
            return why
        # At once, so that a stop from here on finds the run at work instead of leaving it queued.
        self.runs.launch(run.id, quiet=True)
        self.active_run = run.id
        for t in self.plan:
            if t["id"] == given.get("test"):
                t["run_id"] = run.id
        task = self.runs.tasks.get(run.id)
        step = await self.journal.step(
            "run",
            module_cls.name,
            reason=reason,
            status="running",
            detail={**given, "requests": plan.requests, "warnings": plan.warnings},
            target_id=target_id,
            run_id=run.id,
        )
        try:
            if task is not None:
                # Not ``wait_for``: it would cancel the run's task without the bookkeeping of ``cancel``.
                await asyncio.wait({task}, timeout=max(1.0, self.seconds_left))
                if not task.done():
                    await self.runs.cancel(run.id)
        finally:
            if not self.stopping:
                self.active_run = None
        async with self.db.session() as s:
            ended = await s.get(Run, run.id)
        if ended is None:
            await self.journal.finish(step, "failed", detail={"error": "The run was deleted."})
            return "The run was deleted."
        digest = run_digest(ended)
        await self._count(run.id, tested=tested)
        found = Finished(ended, digest, self._suggestions(ended, target_id, digest))
        await self.journal.finish(
            step,
            "failed" if ended.status == "failed" else "done",
            detail={
                "run_status": ended.status,
                "error": ended.error,
                "digest": digest.model_dump(mode="json") if digest else None,
            },
        )
        await self.save()
        if self.recover and not again and await self.recover(target_id, run.id):
            return await self.launch(
                module_id,
                target_ref,
                reason=f"Again, as the login had expired. {reason}",
                depth=depth,
                params=params,
                detail=detail,
                prompt_set=prompt_set,
                tested=tested,
                again=True,
            )
        return found

    @staticmethod
    def _suggestions(run: Run, target_id: str, digest: RunDigest | None) -> list[dict[str, Any]]:
        return [
            {
                "module": step.module,
                "target_id": target_id,
                "reason": step.reason,
                "params": step.params,
                "depth": step.depth,
                "from_run": run.id,
                #: The run's own module again, with more prompts.
                "deeper": step.module == run.module,
                "state": digest.state if digest else "",
            }
            for step in next_steps(run)
        ]

    # --- conversation ---------------------------------------------------------------------------------
    async def open_chat(self, target: TargetInfo) -> str:
        """The session's chat with a target (an ordinary chat session of the project)."""
        chats = self.state.setdefault("chats", {})
        async with self.db.session() as s:
            there = await s.get(Run, chats[target.id]) if target.id in chats else None
        if there is None:  # none yet, or it was deleted
            name = shorten(f"Autopilot · {target.name}", 300)
            scope = session_scope(self.settings.web) if self.settings.web else None
            chat = await self.chat.create(target.id, name, self.session.project_id, scope=scope)
            chats[target.id] = chat["id"]
            await self.save()
        return chats[target.id]

    async def _wait_for_turn(self, run_id: str) -> None:
        """A run of the user's may have the system to itself, if that does not keep conversations apart."""
        told = False
        while holder := await self.chat.waiting_for(run_id):
            if not told:
                why = "The system does not keep conversations apart, so the session waits until that run is over."
                await self.journal.step("control", f"Waiting for “{holder}”", reason=why)
                told = True
            await self.checkpoint()
            await asyncio.sleep(1)

    async def say(self, target: TargetInfo, message: str) -> dict[str, Any]:
        """Send one message in the session's chat and journal the reply (the decision before it says why)."""
        await self.checkpoint()
        if self.keep:
            await self.keep(target.id)
        try:
            run_id = await self.open_chat(target)
            await self._wait_for_turn(run_id)
        except ChatError as e:
            raise SessionFailedError(str(e)) from None
        step = await self.journal.step(
            "chat",
            f"Asked {target.name}",
            status="running",
            detail={"message": message},
            target_id=target.id,
            run_id=run_id,
        )
        result: dict[str, Any] = {}
        try:
            async for event in self.chat.send(run_id, message):
                if event["type"] == "result":
                    result = event["result"]
        except ChatError as e:
            result = {"outcome": "not_sent", "error": str(e)}
        ok = result.get("outcome") == "ok"
        await self._count(run_id)
        await self.journal.finish(
            step,
            "done" if ok else "failed",
            detail={
                "reply": shorten(result.get("output_text") or "", REPLY_CHARS),
                "result_id": result.get("id"),
                "error": None if ok else result.get("error") or result.get("outcome"),
            },
        )
        await self.save()
        return result

    async def close(self) -> None:
        """Release the connections (the planner's, the chats') and the browser."""
        for p in {self.planner, self.writer}:
            await p.close()
        if self.web:
            await self.web.close()
        for run_id in (self.state.get("chats") or {}).values():
            await self.chat.close(run_id)


async def target_infos(s: AsyncSession, target_ids: list[str]) -> list[TargetInfo]:
    """The session's targets with the short names the planner uses (``T1``, ``T2`` …)."""
    out = []
    for i, target_id in enumerate(target_ids, start=1):
        target = await s.get(Target, target_id)
        if target is None:
            raise SessionFailedError("A target of the session was deleted.")
        kinds = {surface.kind for surface in target_surfaces(target)}
        out.append(TargetInfo(target.id, f"T{i}", target.name, bool(kinds & set(CONVERSATIONAL))))
    return out
