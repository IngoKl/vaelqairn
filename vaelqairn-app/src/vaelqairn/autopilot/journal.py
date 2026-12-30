"""The record of a session: every step with its reason, stored and published as it happens. :mod:`.session_log` writes
the test log from it."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Collection
from contextlib import asynccontextmanager
from typing import Any

from sqlalchemy import func, select, update

from vaelqairn.autopilot import plan, state
from vaelqairn.autopilot.schemas import PHASES, WEB_PHASES
from vaelqairn.browser.driver import BrowserError, Tab
from vaelqairn.browser.webapp import picture
from vaelqairn.db import Database
from vaelqairn.engine.events import EventHub
from vaelqairn.models import AutopilotAccount, AutopilotSession, AutopilotStep
from vaelqairn.secrets import mask_nested, redact_url, scrub
from vaelqairn.util import jsonable, now_iso, shorten


def step_dict(step: AutopilotStep, *, full: bool = False, has_exchange: bool | None = None) -> dict[str, Any]:
    """``has_exchange``: for a step loaded without its exchange."""
    out = {
        "id": step.id,
        "session_id": step.session_id,
        "seq": step.seq,
        "phase": step.phase,
        "kind": step.kind,
        "title": step.title,
        "reason": step.reason,
        "status": step.status,
        "detail": step.detail or {},
        "target_id": step.target_id,
        "run_id": step.run_id,
        "has_exchange": step.exchange is not None if has_exchange is None else has_exchange,
        "has_screenshot": bool(step.has_screenshot),
        "created_at": step.created_at,
        "finished_at": step.finished_at,
    }
    return {**out, "exchange": step.exchange} if full else out


def session_dict(
    session: AutopilotSession, names: dict[str, str], passwords: Collection[str] | None = None
) -> dict[str, Any]:
    """The session for the API. ``passwords``: the labels of the logins whose password is known, for a session
    that could go on."""
    state = session.state or {}
    web = (session.settings or {}).get("web") or {}
    return {
        "id": session.id,
        "project_id": session.project_id,
        "name": session.name,
        "status": session.status,
        "phase": session.phase,
        "settings": mask_nested(session.settings or {}),  # an address may hold a password, as a target's
        "targets": [
            {"id": t, "alias": f"T{i}", "name": names.get(t) or (state.get("names") or {}).get(t) or t}
            for i, t in enumerate(session.target_ids or [], start=1)
        ],
        "phases": list(WEB_PHASES if web else PHASES),
        "done": state.get("done") or [],
        "site": state.get("site"),
        "missing_passwords": [
            login["label"]
            for login in web.get("logins") or []
            if session.status == "interrupted"
            and not login.get("by_hand")
            and not login.get("password")
            and login["label"] not in (passwords or ())
        ],
        "app_model": session.app_model,
        "app_corrected": bool(session.app_corrected),
        "app_in_report": session.app_in_report is not False,
        "plan": session.plan or [],
        "matrix": state.get("matrix") or [],
        "roles": state.get("roles") or [],
        "usage": session.usage or {},
        "rules_only": bool(state.get("rules_only")),
        "note_id": session.note_id,
        "error": session.error,
        "created_at": session.created_at,
        "finished_at": session.finished_at,
        "app_version": session.app_version,
    }


def account_dict(account: AutopilotAccount) -> dict[str, Any]:
    """An account for the API: without its password, and without the request that planted a value."""
    return {
        "id": account.id,
        "label": account.label,
        "role": account.role,
        "username": account.username,
        "email": account.email,
        "full_name": account.full_name,
        "created": account.created,
        "has_password": bool(account.password),
        "status": account.status,
        "problem": account.problem,
        "markers": [{k: v for k, v in m.items() if k != "request"} for m in account.markers or []],
        "objects": list(account.objects or []),
        "created_at": account.created_at,
        "deleted_at": account.deleted_at,
    }


#: Values that code takes from fixed lists, that are ids, or that name an account or an element of a page: they
#: hold no password, but a weak one ("test") may be part of them, and a session could not go on without them.
FIXED = frozenset(
    {
        *plan.FIXED_KEYS,
        *state.FIXED_KEYS,
        *state.NAMED_KEYS,
        # Columns of the session, and the plan entry a run's step names.
        *("status", "phase", "target_ids", "note_id", "test"),
    }
)
#: Addresses: a weak password ("portal") may be part of a host or a path, and a session that goes on opens them.
ADDRESSES = state.ADDRESS_KEYS


def _address(value: Any, secrets: tuple[str, ...]) -> Any:
    """An address with its host and path as they are. What follows them (a query, a fragment) can hold what a
    form sent, and is scrubbed like everything else. A login written into it is removed."""
    if isinstance(value, list):
        return [_address(v, secrets) for v in value]
    if not isinstance(value, str):
        return _scrubbed(value, secrets)
    value = redact_url(value)
    cut = min((i for i in (value.find("?"), value.find("#")) if i >= 0), default=len(value))
    return value[:cut] + scrub(value[cut:], secrets)


def _scrubbed(value: Any, secrets: tuple[str, ...]) -> Any:
    if isinstance(value, dict):
        return {
            k: v if k in FIXED else _address(v, secrets) if k in ADDRESSES else _scrubbed(v, secrets)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_scrubbed(v, secrets) for v in value]
    return scrub(value, secrets)


class BrowserStep:
    """A step in the browser that is being carried out (:meth:`Journal.browser_step`)."""

    def __init__(self, journal: Journal, step_id: int) -> None:
        self._journal, self.id = journal, step_id
        self.open = True
        #: Why the browser could not do it (empty: it could).
        self.error = ""

    async def finish(
        self,
        status: str = "done",
        *,
        title: str = "",
        reason: str = "",
        detail: dict[str, Any] | None = None,
        tab: Tab | None = None,
        screenshot: bytes | None = None,
    ) -> None:
        """Say how the step ended. ``tab``: what it shows now goes with the step, unless ``screenshot`` is given."""
        if screenshot is None and tab is not None:
            screenshot = await picture(tab)
        self.open = False
        await self._journal.finish(
            self.id, status, title=title, reason=reason, detail=detail, screenshot=screenshot
        )


class Journal:
    """Writes one session's steps and state, and tells the open dashboards."""

    def __init__(
        self,
        db: Database,
        hub: EventHub,
        session: AutopilotSession,
        names: dict[str, str],
        secrets: Callable[[], tuple[str, ...]] = lambda: (),
    ) -> None:
        """``secrets``: the passwords of the session's accounts as they are now."""
        self.db, self.hub, self.session, self.names = db, hub, session, names
        self._secrets = secrets

    @property
    def secrets(self) -> tuple[str, ...]:
        """Values no record may hold."""
        return self._secrets()

    def clean(self, text: str) -> str:
        """``text`` without the session's passwords, for what leaves the journal."""
        return str(self._clean(text))

    def _clean(self, value: Any) -> Any:
        return _scrubbed(jsonable(value), self.secrets)

    def _publish(self, event: dict[str, Any]) -> None:
        self.hub.publish(self.session.id, event)

    def show_accounts(self, accounts: list[dict[str, Any]]) -> None:
        self._publish({"type": "accounts", "accounts": self._clean(accounts)})

    async def save(self, **values: Any) -> None:
        """Change the session's columns."""
        values = self._clean(values)
        async with self.db.write() as s:
            await s.execute(
                update(AutopilotSession).where(AutopilotSession.id == self.session.id).values(**values)
            )
        for k, v in values.items():
            setattr(self.session, k, v)
        self._publish({"type": "session", "session": session_dict(self.session, self.names)})

    async def step(
        self,
        kind: str,
        title: str,
        *,
        reason: str = "",
        status: str = "done",
        detail: dict[str, Any] | None = None,
        target_id: str | None = None,
        run_id: str | None = None,
        exchange: dict[str, Any] | None = None,
        screenshot: bytes | None = None,
    ) -> int:
        """Record a step; returns its id, to finish it with :meth:`finish` when it is ``running``."""
        async with self.db.write() as s:
            last = select(func.coalesce(func.max(AutopilotStep.seq), 0)).where(
                AutopilotStep.session_id == self.session.id
            )
            step = AutopilotStep(
                session_id=self.session.id,
                seq=(await s.execute(last)).scalar_one() + 1,
                phase=self.session.phase,
                kind=kind,
                title=shorten(self._clean(title), 300),
                reason=self._clean(reason),
                status=status,
                detail=self._clean(detail or {}),
                target_id=target_id,
                run_id=run_id,
                exchange=self._clean(exchange) if exchange else None,
                screenshot=screenshot,
                has_screenshot=screenshot is not None,
                finished_at=None if status == "running" else now_iso(),
            )
            s.add(step)
            await s.flush()
        self._publish({"type": "step", "step": step_dict(step)})
        return step.id

    async def finish(
        self,
        step_id: int,
        status: str = "done",
        *,
        detail: dict[str, Any] | None = None,
        title: str = "",
        reason: str = "",
        exchange: dict[str, Any] | None = None,
        screenshot: bytes | None = None,
    ) -> None:
        async with self.db.write() as s:
            step = await s.get(AutopilotStep, step_id)
            if step is None:
                return
            step.status, step.finished_at = status, now_iso()
            step.detail = {**(step.detail or {}), **self._clean(detail or {})}
            step.title = shorten(self._clean(title), 300) if title else step.title
            step.reason = self._clean(reason) or step.reason
            step.exchange = self._clean(exchange) if exchange else step.exchange
            if screenshot is not None:
                step.screenshot, step.has_screenshot = screenshot, True
        self._publish({"type": "step", "step": step_dict(step)})

    @asynccontextmanager
    async def browser_step(
        self, title: str, *, reason: str = "", detail: dict[str, Any] | None = None
    ) -> AsyncIterator[BrowserStep]:
        """A step in the browser, running until the block ends or finishes it itself. A ``BrowserError`` ends
        the block and the step, as failed; it is not raised again."""
        step = BrowserStep(
            self, await self.step("browser", title, reason=reason, status="running", detail=detail)
        )
        try:
            yield step
        except BrowserError as e:
            step.error = str(e)
            if step.open:
                await step.finish("failed", detail={"error": step.error})
        else:
            if step.open:
                await step.finish()

    async def close_open_steps(self, note: str) -> None:
        """A session that ends in the middle of a step leaves none running."""
        async with self.db.session() as s:
            ids = (
                await s.execute(
                    select(AutopilotStep.id).where(
                        AutopilotStep.session_id == self.session.id, AutopilotStep.status == "running"
                    )
                )
            ).scalars()
            open_ids = list(ids)
        for step_id in open_ids:
            await self.finish(step_id, "failed", detail={"error": note})
