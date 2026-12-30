"""Starts Autopilot sessions, and pauses, resumes, guides and stops them."""

from __future__ import annotations

import asyncio
import logging
import re
from functools import partial
from typing import Any
from urllib.parse import urljoin, urlsplit

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn import __version__
from vaelqairn.app_settings import helper_target_problem, load_app_settings
from vaelqairn.autopilot.accounts import DELETED, clean_up, restore
from vaelqairn.autopilot.application import section_of, update_note
from vaelqairn.autopilot.connect import keep, recover
from vaelqairn.autopilot.document import document
from vaelqairn.autopilot.flight import BudgetSpentError, Finished, Flight, SessionFailedError, target_infos
from vaelqairn.autopilot.journal import Journal, session_dict
from vaelqairn.autopilot.phases import HANDLERS
from vaelqairn.autopilot.plan import PlanEntry
from vaelqairn.autopilot.schemas import (
    PHASE_LABELS,
    PHASES,
    WEB_PHASES,
    SessionIn,
)
from vaelqairn.autopilot.testing import settle
from vaelqairn.browser.application import GUEST, WebApplication, split_login
from vaelqairn.browser.available import availability
from vaelqairn.browser.chrome import Chrome
from vaelqairn.browser.webapp import OpenBrowser, WebApp
from vaelqairn.connectors.http import own_app_port
from vaelqairn.db import Database
from vaelqairn.digest import run_digest
from vaelqairn.engine.chat import ChatManager
from vaelqairn.engine.events import EventHub
from vaelqairn.engine.runner import RunManager
from vaelqairn.helper_models import HELPER
from vaelqairn.models import (
    AUTOPILOT_ACTIVE,
    AutopilotAccount,
    AutopilotSession,
    AutopilotStep,
    PromptSet,
    Run,
    Target,
)
from vaelqairn.project_scope import resolve_project, scope_limit
from vaelqairn.scope import (
    EXCLUDED_PATH,
    OWN_ADDRESS,
    Scope,
    ScopeError,
    ScopeSettings,
    named,
    refusal,
    scope_entry,
    scope_of,
    target_problem,
    tidy,
    tidy_excluded,
)
from vaelqairn.secrets import (
    has_mask,
    is_env_ref,
    missing_env,
    missing_env_message,
    resolve_env,
    scrub,
    scrub_list,
)
from vaelqairn.suggestions import build_groups, project_runs
from vaelqairn.surfaces import parse_ref, ref_surface, ref_target_id
from vaelqairn.util import name_list, now_iso, plural

log = logging.getLogger("vaelqairn")

STOPPED = "You stopped the session."
APP_STOPPED = "The app stopped while the session was at work."


class AutopilotError(ValueError):
    """Why a session cannot start or be changed, for the user."""


def _in_the_way(web: WebApplication, passwords: dict[str, str]) -> str:
    """Why a password (by login label) cannot be used; empty when all can. Passwords are removed from everything a
    session records and from what the planner reads. One that is part of the application's address, of a host or
    of a user name would take that along, wherever it is not kept on purpose (``journal.FIXED``)."""
    named = {
        "the application's address": [split_login(web.url)[0], split_login(web.login_url)[0]],
        "a host in the session's scope": [*web.allowed_hosts, *web.excluded_hosts],
        "a user name": [x.username for x in web.logins],
    }
    for label, password in passwords.items():
        secrets = scrub_list([str(resolve_env(password))])
        for what, values in named.items():
            if any(scrub(v, secrets) != v for v in values):
                return (
                    f"The password of {label} is part of {what}. Vaelqairn removes passwords from everything it "
                    "records and from what the planner reads, and would remove that with it. Change the password "
                    f"in the application, or choose I Log In Myself for {label}."
                )
    return ""


def _without_passwords(body: SessionIn) -> dict[str, Any]:
    """The settings to store: a password stays only when it names an environment variable."""
    out = body.model_dump(mode="json", exclude={"project_id", "name", "target_ids"})
    for login in (out["web"] or {}).get("logins") or []:
        if not is_env_ref(login["password"]):
            login["password"] = ""
    return out


class AutopilotManager:
    """Runs sessions as background tasks, at most one per project."""

    def __init__(self, db: Database, runs: RunManager, chat: ChatManager) -> None:
        self.db, self.runs, self.chat = db, runs, chat
        #: Opens the browser for a web application (tests put a stand-in here).
        self.open_browser: OpenBrowser = Chrome.launch
        #: The passwords of each session's logins, by label. In memory only: they go with the app.
        self.passwords: dict[str, dict[str, str]] = {}
        self.hub = EventHub()
        self.flights: dict[str, Flight] = {}
        self.tasks: dict[str, asyncio.Task[None]] = {}
        #: Sessions whose accounts are being deleted, with their project.
        self.cleaning: dict[str, str] = {}

    async def mark_interrupted(self) -> None:
        """At start-up: sessions that were at work when the app ended can be continued."""
        async with self.db.write() as s:
            # Of every session: a clean-up works in one that has ended.
            await s.execute(
                update(AutopilotStep)
                .where(AutopilotStep.status == "running")
                .values(status="failed", finished_at=now_iso())
            )
            await s.execute(
                update(AutopilotSession)
                .where(AutopilotSession.status.in_(AUTOPILOT_ACTIVE))
                .values(status="interrupted", error=APP_STOPPED)
            )

    # --- start and continue ----------------------------------------------------------------------------
    async def create(self, body: SessionIn) -> AutopilotSession:
        """Store a session and start it (:class:`AutopilotError` with the reason when it cannot start)."""
        if not body.authorized:
            raise AutopilotError("Confirm that you may test these systems before Autopilot starts.")
        once = {k: list(dict.fromkeys(getattr(body, k))) for k in ("target_ids", "prompt_set_ids")}
        body = body.model_copy(update=once)
        if bool(body.target_ids) == bool(body.web):
            raise AutopilotError("Choose targets, or give the address of a web application.")
        async with self.db.write() as s:
            project = await resolve_project(s, body.project_id)
            settings = scope_of(project.scope)
            if body.web:
                body = body.model_copy(update={"web": self._checked_web(body.web, settings)})
            await self._refuse_second(s, project.id)
            targets = [await s.get(Target, t) for t in body.target_ids]
            if any(t is None for t in targets):
                raise AutopilotError("Target not found (was it deleted?): choose another one.")
            if helpers := [t.name for t in targets if t and t.purpose == HELPER]:
                raise AutopilotError(f"Helper models are not tested: {', '.join(helpers)}. Choose targets.")
            for id_ in body.prompt_set_ids:
                if await s.get(PromptSet, id_) is None:
                    raise AutopilotError("Prompt set not found (was it deleted?): choose another one.")
            for t in targets:
                if t and (why := target_problem(settings.limit(), t.name, resolve_env(dict(t.config or {})))):
                    raise AutopilotError(why)
            for name in ("planner_target_id", "judge_target_id", "attacker_target_id"):
                if ref := getattr(body, name):
                    await self._check_helper(s, name, ref)
            planner_ref = await self._planner_ref(s, body.planner_target_id)
            await self._check_helper(s, "planner_target_id", planner_ref)
            if ref_target_id(planner_ref) in body.target_ids:
                raise AutopilotError(
                    "The planner must not be a system under test: it would decide about itself. Choose another "
                    "chat target as the planner."
                )
            names = [t.name for t in targets if t is not None]
            if body.web:
                names = [urlsplit(split_login(body.web.url)[0]).netloc]
            session = AutopilotSession(
                project_id=project.id,
                name=body.name.strip() or f"Assessment of {name_list(names, 3)}"[:300],
                settings={
                    **_without_passwords(body),
                    "planner_target_id": planner_ref,
                },
                target_ids=body.target_ids,
                state={"names": {t.id: t.name for t in targets if t is not None}},
                phase=(WEB_PHASES if body.web else PHASES)[0],
                app_version=__version__,
            )
            s.add(session)
            # Its targets belong to the project from the start, as for a run.
            project.target_ids = list(dict.fromkeys([*project.target_ids, *body.target_ids]))
        if body.web:
            self.passwords[session.id] = {x.label: x.password for x in body.web.logins if x.password}
        await self._start_or_fail(session)
        return session

    def _checked_web(self, web: WebApplication, project: ScopeSettings) -> WebApplication:
        """The web application with its address, scope and logins tidied (:class:`AutopilotError` for what cannot
        work). ``project``: the scope a session cannot leave."""
        url = web.url.strip()
        if has_mask([url, web.login_url]):  # the settings of an earlier session, as the API shows them
            raise AutopilotError(
                "Give the password in the application's address again: Vaelqairn does not show a stored one."
            )
        try:
            web = self._within(web, url, project)
        except ScopeError as e:
            raise AutopilotError(str(e)) from None
        logins = [x.model_copy(update={"label": x.label.strip(), "role": x.role.strip()}) for x in web.logins]
        labels = [x.label.casefold() for x in logins]
        if "" in labels or GUEST.casefold() in labels or len(set(labels)) < len(labels):
            raise AutopilotError(f"Give every login a name of its own (not {GUEST}).")
        for x in logins:
            if x.by_hand and not web.show_browser:
                raise AutopilotError(
                    f"To log in as {x.label} by hand, let Autopilot show the browser window."
                )
            if not x.by_hand and not (x.username.strip() and x.password):
                raise AutopilotError(f"{x.label} needs a user name and a password.")
            if missing := missing_env({"password": x.password}):
                raise AutopilotError(missing_env_message(missing))
        new = web.new_accounts
        email = new.email.strip()
        if not re.fullmatch(r"[^@\s]*\{user\}[^@\s]*@[^@\s]+\.[^@\s]+", email):  # as the form checks it
            raise AutopilotError(
                "The e-mail address of new accounts needs {user} before the @, e.g. {user}@example.com: every account "
                "gets one of its own."
            )
        if new.role.strip().casefold() in ("", GUEST.casefold()):
            raise AutopilotError(f"Give the role of new accounts a name (not {GUEST}).")
        self._need_browser()
        # "customer" and "Customer" are one role: the spelling that comes first is used.
        spelling: dict[str, str] = {}
        for role in [x.role for x in logins] + [new.role.strip()]:
            spelling.setdefault(role.casefold(), role)
        logins = [x.model_copy(update={"role": spelling[x.role.casefold()]}) for x in logins]
        new = new.model_copy(update={"email": email, "role": spelling[new.role.strip().casefold()]})
        web = web.model_copy(
            update={"url": url, "login_url": web.login_url.strip(), "logins": logins, "new_accounts": new}
        )
        if why := _in_the_way(web, {x.label: x.password for x in logins if x.password}):
            raise AutopilotError(why)
        return web

    def _need_browser(self) -> None:
        """:class:`AutopilotError` when no browser can be opened here (a stand-in of the tests always can)."""
        if self.open_browser == Chrome.launch and (problem := availability().problem):
            raise AutopilotError(problem)

    @staticmethod
    def _within(web: WebApplication, url: str, project: ScopeSettings) -> WebApplication:
        """``web`` with the hosts of its scope written out."""
        start, limit = scope_entry(url), project.limit()
        chosen, left_out = tidy(web.allowed_hosts), tidy_excluded(web.excluded_hosts)
        if limit:
            for entry in (url, *chosen):
                if why := limit.entry_problem(entry):
                    raise AutopilotError(refusal("The session would reach", entry, why))
        hosts = [*(project.hosts if web.project_scope else []), *chosen]
        hosts = [h for h in dict.fromkeys(hosts) if h != start]
        excluded = list(dict.fromkeys([*left_out, *project.excluded]))
        scope = Scope((start, *hosts), own_app_port(), excluded=excluded)
        why = scope.entry_problem(url)
        if why == OWN_ADDRESS:
            raise AutopilotError("This is the address of Vaelqairn itself. Give the application's.")
        if why:
            raise AutopilotError(
                f"{named(url, why)} is under Out of Scope. Remove it there, or give another address."
            )
        try:
            login = urljoin(url, web.login_url.strip()) if web.login_url else ""
        except ValueError:
            raise AutopilotError(
                "The address of the login page cannot be read. Give it as the browser shows it."
            ) from None
        if login and scope.url_problem(login) == EXCLUDED_PATH:
            raise AutopilotError(
                f"The login page {named(login, EXCLUDED_PATH)} is under Out of Scope. Remove it there."
            )
        if login and not scope.allows(login):
            raise AutopilotError(
                "The login page is on a host that is not in scope. Add its host to the scope."
            )
        return web.model_copy(update={"allowed_hosts": hosts, "excluded_hosts": excluded})

    async def _refuse_second(self, s: AsyncSession, project_id: str) -> None:
        active = select(AutopilotSession.name).where(
            AutopilotSession.project_id == project_id, AutopilotSession.status.in_(AUTOPILOT_ACTIVE)
        )
        if name := (await s.execute(active)).scalars().first():
            raise AutopilotError(f"“{name}” is still at work in this project. Stop it first.")

    async def _planner_ref(self, s: AsyncSession, chosen: str | None) -> str:
        settings = await load_app_settings(s)
        ref = chosen or settings.planner_target_id or settings.attacker_target_id
        if not ref:
            raise AutopilotError(
                "Autopilot needs a planner: choose a capable chat model, or set a Default Planner in Settings."
            )
        return ref

    async def _check_helper(self, s: AsyncSession, name: str, ref: str) -> None:
        label = name.removesuffix("_target_id")
        target_id, surface_id, _account = parse_ref(ref)
        target = await s.get(Target, target_id)
        surface = ref_surface(target, surface_id) if target is not None else None
        if target is None or surface is None:
            raise AutopilotError(f"The {label}'s target was not found (was it deleted?).")
        if why := helper_target_problem(name, target, surface):
            raise AutopilotError(f"“{target.name}” cannot be the {label}: it {why}")

    async def _start_or_fail(self, session: AutopilotSession) -> None:
        """One that cannot start ends as failed: left as running, it could be neither stopped nor deleted."""
        try:
            await self._start(session)
        except Exception as e:
            why = str(e) if isinstance(e, SessionFailedError) else f"{type(e).__name__}: {e}"
            if not isinstance(e, SessionFailedError):
                log.exception("Autopilot session %s could not start", session.id)
            async with self.db.write() as s:
                await s.execute(
                    update(AutopilotSession)
                    .where(AutopilotSession.id == session.id)
                    .values(status="failed", error=why, finished_at=now_iso())
                )
            self.passwords.pop(session.id, None)  # nothing is left that could go on with them
            raise AutopilotError(why) from None

    async def _start(self, session: AutopilotSession) -> None:
        async with self.db.session() as s:
            targets = await target_infos(s, session.target_ids)
            planner_ref = str(session.settings["planner_target_id"])
            planner = await s.get(Target, ref_target_id(planner_ref))
            created = await self._created_accounts(s, session.id)
            writer = await self._writer(s, session)
            limit = await scope_limit(s, session.project_id)
        name = planner.name if planner else "the planner"
        web = self._web_app(session, limit)
        if web:
            restore(web, created)
        flight = Flight(
            self.db, self.runs, self.chat, self.hub, session, targets, planner_ref, name, web, writer
        )
        if web:
            flight.keep = partial(keep, flight)
            flight.recover = partial(recover, flight)
        self.flights[session.id] = flight
        task = asyncio.create_task(self._fly(flight), name=f"autopilot-{session.id}")
        self.tasks[session.id] = task
        task.add_done_callback(lambda _t, sid=session.id: self._landed(sid))

    @staticmethod
    async def _writer(s: AsyncSession, session: AutopilotSession) -> tuple[str, str] | None:
        """The attacker model, which writes the test prompts when there is one that is not under test itself."""
        chosen = session.settings.get("attacker_target_id")
        ref = str(chosen or (await load_app_settings(s)).attacker_target_id or "")
        target = await s.get(Target, ref_target_id(ref)) if ref else None
        return (ref, target.name) if target and target.id not in session.target_ids else None

    def _web_app(self, session: AutopilotSession, limit: Scope | None) -> WebApp | None:
        """The session's web application with the passwords that are known (or named by ``${ENV:…}``)."""
        if not (settings := session.settings.get("web")):
            return None
        web = WebApplication.model_validate(settings)
        named = {x.label: x.password for x in web.logins if x.password}
        passwords = {**named, **self.passwords.get(session.id, {})}
        return WebApp(web, passwords, self.open_browser, own_app_port(), limit)

    @staticmethod
    async def _created_accounts(s: AsyncSession, session_id: str) -> list[AutopilotAccount]:
        """The accounts the session created that still exist and can log in."""
        query = select(AutopilotAccount).where(
            AutopilotAccount.session_id == session_id,
            AutopilotAccount.created.is_(True),
            AutopilotAccount.status == "active",
        )
        return list((await s.execute(query.order_by(AutopilotAccount.created_at))).scalars())

    def _landed(self, session_id: str) -> None:
        self.tasks.pop(session_id, None)
        flight = self.flights.pop(session_id, None)
        if flight is None or flight.session.status != "interrupted":
            self.passwords.pop(session_id, None)

    async def _fly(self, f: Flight) -> None:
        """Work through the phases. Every way this ends leaves a final status."""
        try:
            await self._work(f)
        except asyncio.CancelledError:
            if not f.stopping:
                await self._end(f, "interrupted", APP_STOPPED)
                raise
            current = asyncio.current_task()
            if current is not None:
                current.uncancel()  # stopping still has to end the run at work and write the log
            await self._stop_work(f)
        except SessionFailedError as e:
            await self._end(f, "failed", str(e))
        except Exception as e:
            log.exception("Autopilot session %s failed", f.session.id)
            await self._end(f, "failed", f"{type(e).__name__}: {e}")
        finally:
            await self._settle(f)
            await f.close()

    async def _settle(self, f: Flight) -> None:
        """The safety net under every ending: a session whose ending itself failed (stopping it, writing
        its log) must not stay "running" with nothing at work, where it can be neither stopped nor
        deleted and blocks a new session in its project."""
        if f.session.status not in AUTOPILOT_ACTIVE:
            return
        status = "stopped" if f.stopping else "failed"
        error = None if f.stopping else "The session could not be ended properly (see the app's log)."
        log.error("Autopilot session %s was still %s when its work ended", f.session.id, f.session.status)
        try:
            async with self.db.write() as s:
                await s.execute(
                    update(AutopilotSession)
                    .where(AutopilotSession.id == f.session.id)
                    .values(status=status, error=error, finished_at=now_iso())
                )
            f.session.status, f.session.error = status, error
        except Exception:  # nothing more can be done here; the next app start marks it interrupted
            log.exception("Could not end Autopilot session %s", f.session.id)

    async def _work(self, f: Flight) -> None:
        done: list[str] = f.state.setdefault("done", [])
        ended = ""
        await f.count_cut_off()
        for phase in (WEB_PHASES if f.web else PHASES)[:-1]:
            if phase in done or ended:
                continue
            await f.save(phase=phase)
            try:
                await HANDLERS[phase](f)
                done.append(phase)
            except BudgetSpentError as e:
                ended = str(e)
                await f.journal.step("control", "The Budget Is Used Up", reason=ended)
        await f.save(phase="document")
        await document(f, ended=ended, with_planner=f.tokens_left != 0)
        await self._end(f, "completed", None)

    async def _stop_work(self, f: Flight) -> None:
        try:
            if f.active_run:
                await self.runs.cancel(f.active_run)
            await f.journal.close_open_steps(STOPPED)
            await f.count_cut_off()
            for t in f.plan:
                if t["status"] == "running":
                    await self._cut_off(f, t)
        except Exception:  # the log is still written, and the session still ends
            log.exception("Could not close the work in progress of session %s", f.session.id)
        try:
            await document(f, ended=STOPPED, with_planner=False)
        except Exception:  # a session the user stopped ends, log or not
            log.exception("Could not write the test log of session %s", f.session.id)
        await self._end(f, "stopped", None)

    async def _cut_off(self, f: Flight, test: PlanEntry) -> None:
        """A test that a stop cut off: what its run recorded until then counts."""
        async with self.db.session() as s:
            run = await s.get(Run, test["run_id"]) if test.get("run_id") else None
        if run is not None and run.progress_done:
            await settle(f, test, Finished(run, run_digest(run)))
        else:
            test.update(status="skipped", reason=STOPPED)

    async def _end(self, f: Flight, status: str, error: str | None) -> None:
        await f.journal.close_open_steps(error or "The session ended.")
        if status == "failed":
            for t in f.plan:
                if t["status"] == "running":  # nothing will finish it
                    t.update(status="skipped", reason=error or "")
        if error:
            title = "The App Stopped" if status == "interrupted" else "The Session Failed"
            await f.journal.step("control", title, reason=error, status="failed")
        await f.save(status=status, error=error, finished_at=now_iso())
        if status == "failed":
            await f.tell("Failed", error or "", "err")
        elif status == "completed":
            tests = sum(t["status"] == "done" for t in f.plan)
            found = await self._suggested(f)
            parts = [plural(tests, "test"), plural(found, "suggested finding") if found else ""]
            await f.tell("Finished", " · ".join(p for p in parts if p), "ok")

    async def _suggested(self, f: Flight) -> int:
        """The findings the session's runs suggest, counted as the Findings page lists them."""
        async with self.db.session() as s:
            runs = await project_runs(s, f.session.project_id)
        return len(build_groups([r for i, r in runs.items() if i in f.run_ids], []))

    # --- controls ----------------------------------------------------------------------------------------
    def _flight(self, session_id: str) -> Flight:
        flight = self.flights.get(session_id)
        if flight is None or flight.stopping:
            raise AutopilotError("This session is not at work.")
        return flight

    async def pause(self, session_id: str) -> None:
        """Pause after the current step (a run in progress is finished first)."""
        f = self._flight(session_id)
        if f.pause():
            await f.journal.step(
                "control", "You Paused the Session", reason="The current step is finished first."
            )

    async def resume(self, session_id: str, passwords: dict[str, str] | None = None) -> None:
        """Go on: after a pause, or where an interrupted session was cut off. ``passwords``: by login label,
        what an interrupted session no longer knows."""
        if session_id in self.flights:
            f = self._flight(session_id)
            if f.resume():
                await f.journal.step("control", "You Resumed the Session")
            return
        async with self.db.write() as s:
            if session_id in self.cleaning:  # asked while writing, as clean_up looks at the status
                raise AutopilotError("Its accounts are being deleted. Wait until that is done.")
            session = await s.get(AutopilotSession, session_id)
            if session is None or session.status != "interrupted":
                raise AutopilotError("Only a paused or interrupted session can be resumed.")
            await self._refuse_second(s, session.project_id)
            known = {
                **self.passwords.get(session_id, {}),
                **{k: v for k, v in (passwords or {}).items() if v},
            }
            if missing := session_dict(session, {}, known)["missing_passwords"]:
                raise AutopilotError(
                    f"Give the password of {name_list(missing)} again: Vaelqairn does not store it."
                )
            if settings := session.settings.get("web"):
                web = WebApplication.model_validate(settings)
                named = {x.label: x.password for x in web.logins if x.password}  # by the environment
                if missing := missing_env(named):
                    raise AutopilotError(missing_env_message(missing))
                if why := _in_the_way(web, {**named, **known}):
                    raise AutopilotError(why)
            self.passwords[session_id] = known
            session.status, session.error, session.finished_at = "running", None, None
        await self._start_or_fail(session)
        phase = PHASE_LABELS.get(session.phase, session.phase)
        await self.flights[session_id].journal.step(
            "control", "You Resumed the Session", reason=f"It goes on in the {phase} phase."
        )

    async def guide(self, session_id: str, text: str) -> None:
        """Tell the planner something: it reads it with every later decision."""
        f = self._flight(session_id)
        f.state.setdefault("guidance", []).append(text.strip())
        await f.journal.step("guidance", "Your Guidance", reason=text.strip())
        await f.save()

    async def describe(self, session_id: str, model: dict[str, Any] | None, in_report: bool | None) -> None:
        """Correct what the session takes the application to be; a session at work plans with it from then on.
        ``in_report``: whether the project's report describes it."""
        values: dict[str, Any] = {} if model is None else {"app_model": model, "app_corrected": True}
        if in_report is not None:
            values["app_in_report"] = in_report
        async with self.db.write() as s:
            session = await s.get(AutopilotSession, session_id)
            if session is None or session.app_model is None:
                raise AutopilotError("The session has not described the application yet.")
            old = section_of(session)
            for k, v in values.items():
                setattr(session, k, v)
            await update_note(s, session, old)
        if f := self.flights.get(session_id):
            await f.save(**values)
            if model is not None:
                await f.journal.step(
                    "guidance", "You Corrected the Application", reason=str(model.get("purpose") or "")
                )

    async def stop(self, session_id: str) -> None:
        """End the session: the run at work is canceled, and the test log is written from what there is."""
        f = self._flight(session_id)
        f.stopping = True
        task = self.tasks[session_id]
        await f.journal.step("control", "You Stopped the Session")
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        # Canceled before its first step, the task ran nothing that would have ended the session.
        if f.session.status in AUTOPILOT_ACTIVE:
            try:
                await self._stop_work(f)
            finally:
                await self._settle(f)
                await f.close()

    async def clean_up(self, session_id: str, account_id: str | None = None) -> None:
        """Delete the accounts the session created in the application (``account_id``: only this one)."""
        if session_id in self.cleaning:
            raise AutopilotError("Its accounts are being deleted already.")
        async with self.db.write() as s:  # nothing resumes or deletes the session meanwhile
            session = await s.get(AutopilotSession, session_id)
            if session is None or session_id in self.flights or session.status in AUTOPILOT_ACTIVE:
                raise AutopilotError("Stop the session first: it is still using its accounts.")
            rows = await self._created_accounts(s, session_id)
            limit = await scope_limit(s, session.project_id)
            self.cleaning[session_id] = session.project_id
        try:
            await self._clean_up(session, [r for r in rows if account_id in (None, r.id)], limit)
        finally:
            self.cleaning.pop(session_id, None)

    async def _clean_up(
        self, session: AutopilotSession, rows: list[AutopilotAccount], limit: Scope | None
    ) -> None:
        settings = (
            WebApplication.model_validate(session.settings["web"]) if session.settings.get("web") else None
        )
        if settings is None or not rows:
            raise AutopilotError("There is no account to delete that this session created.")
        self._need_browser()
        # Without the logins you supplied: nothing here can touch those accounts.
        web = WebApp(
            settings.model_copy(update={"logins": [], "as_guest": True}),
            {},
            self.open_browser,
            own_app_port(),
            limit,
        )
        passwords = scrub_list(r.password for r in rows)
        journal = Journal(
            self.db, self.hub, session, (session.state or {}).get("names") or {}, lambda: passwords
        )

        async def change(row_id: str, values: dict[str, Any]) -> None:
            async with self.db.write() as s:
                if row := await s.get(AutopilotAccount, row_id):
                    for k, v in values.items():
                        setattr(row, k, v)

        try:
            await clean_up(web, journal, rows, change)
        finally:
            await web.close()

    async def mark_deleted(self, session_id: str, account_id: str) -> None:
        """Take the user's word that an account Clean Up could not delete is gone. Its password goes with it."""
        async with self.db.session() as s:
            session = await s.get(AutopilotSession, session_id)
        if session is None or session_id in self.flights or session.status in AUTOPILOT_ACTIVE:
            raise AutopilotError("Stop the session first: it is still using its accounts.")
        if session_id in self.cleaning:
            raise AutopilotError("Its accounts are being deleted already.")
        async with self.db.write() as s:
            row = await s.get(AutopilotAccount, account_id)
            if row is None or row.session_id != session_id or not row.created or row.status == "deleted":
                raise AutopilotError("There is no such account that this session created.")
            if not row.problem:
                raise AutopilotError("Use Clean Up first: nothing says that this account cannot be deleted.")
            label, problem = row.label, row.problem
            for k, v in DELETED.items():
                setattr(row, k, v)
            row.deleted_at = now_iso()
        names = (session.state or {}).get("names") or {}
        await Journal(self.db, self.hub, session, names, tuple).step(
            "note",
            f"Marked the Account of {label} as Deleted",
            reason="You said that it is gone from the application. Autopilot did not check it.",
            detail={"account": label, "error": problem},
        )

    async def wait(self, session_id: str) -> None:
        if task := self.tasks.get(session_id):
            await asyncio.wait({task})

    def busy(self, project_id: str) -> bool:
        at_work = [f.session.project_id for f in self.flights.values()]
        return project_id in (*at_work, *self.cleaning.values())

    async def shutdown(self) -> None:
        """The app stops: sessions end as interrupted, before the runs and chats they use."""
        tasks = list(self.tasks.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
