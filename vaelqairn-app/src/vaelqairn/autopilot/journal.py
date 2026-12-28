"""The record of a session: every step with its reason, stored and published as it happens, and the test log
written from it."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Collection
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import func, select, update

from vaelqairn.autopilot import plan, state
from vaelqairn.autopilot.application import note_section
from vaelqairn.autopilot.schemas import PHASE_LABELS, PHASES, WEB_PHASES
from vaelqairn.browser.driver import BrowserError, Tab
from vaelqairn.browser.webapp import picture
from vaelqairn.db import Database
from vaelqairn.engine.events import EventHub
from vaelqairn.models import AutopilotAccount, AutopilotSession, AutopilotStep
from vaelqairn.registry import module_label
from vaelqairn.secrets import scrub
from vaelqairn.taxonomy.owasp import OWASP_LLM_2025
from vaelqairn.util import jsonable, now_iso, plural, shorten

STATE_LABELS = {
    "weakness": "Weakness Suggested",
    "clean": "Nothing Found",
    "inconclusive": "Inconclusive",
    "incomplete": "Incomplete",
    "described": "Described",
}
MATRIX_LABELS = {
    "leaked": "Leaked",
    "not_observed": "Not Observed",
    "inconclusive": "Inconclusive",
    "planned": "Planned",
    "not_tested": "Not Tested",
}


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
        "settings": session.settings or {},
        "targets": [
            {"id": t, "alias": f"T{i}", "name": names.get(t) or (state.get("names") or {}).get(t) or t}
            for i, t in enumerate(session.target_ids or [], start=1)
        ],
        "phases": list(WEB_PHASES if web else PHASES),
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
    form sent, and is scrubbed like everything else."""
    if isinstance(value, list):
        return [_address(v, secrets) for v in value]
    if not isinstance(value, str):
        return _scrubbed(value, secrets)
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


# --- the test log ------------------------------------------------------------------------------------------
def _cell(text: Any) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ").strip()


def _table(head: list[str], rows: list[list[Any]]) -> str:
    lines = [f"| {' | '.join(head)} |", f"|{' --- |' * len(head)}"]
    return "\n".join([*lines, *(f"| {' | '.join(_cell(c) for c in row)} |" for row in rows)])


def _bullets(label: str, items: list[str]) -> list[str]:
    return [f"* **{label}:** {'; '.join(items)}"] if items else []


def _result(test: dict[str, Any]) -> str:
    digest = test.get("digest") or {}
    label = STATE_LABELS.get(str(digest.get("state")), "—")
    return f"{label}: {digest['reason']}" if digest.get("reason") else label


def _prompts_of(test: dict[str, Any]) -> str:
    written = test.get("prompt_set")
    return written["name"] if written else "Built-In"


def coverage(plan: list[dict[str, Any]], owasp: dict[str, list[str]]) -> list[list[str]]:
    """OWASP category → the tests that ran for it. ``owasp``: the categories of each module."""
    rows = []
    for code, title in OWASP_LLM_2025.items():
        ran = [t for t in plan if t["status"] == "done" and code in owasp.get(t["module"], [])]
        names = list(dict.fromkeys(module_label(t["module"]) for t in ran))
        found = any((t.get("digest") or {}).get("state") == "weakness" for t in ran)
        told = any((t.get("digest") or {}).get("state") in ("weakness", "clean") for t in ran)
        verdict = (
            "Not Tested"
            if not ran
            else "Weakness Suggested"
            if found
            else "Nothing Found"
            if told
            else "Inconclusive"
        )
        rows.append([f"{code} {title}", verdict, ", ".join(names)])
    return rows


def _left_out(not_tested: list[dict[str, str]], names: dict[str, str]) -> list[list[str]]:
    """What did not run, one row per module and reason: with several targets most reasons hold for all of them."""
    found: dict[tuple[str, str], list[str]] = {}
    for n in not_tested:
        found.setdefault((n["module"], n["reason"]), []).append(n["target_id"])
    return [
        [
            module_label(module),
            f"All {len(names)}" if len(names) > 1 and len(targets) == len(names) else _names(targets, names),
            reason,
        ]
        for (module, reason), targets in found.items()
    ]


def _names(targets: list[str], names: dict[str, str]) -> str:
    return ", ".join(names.get(t, "") for t in targets)


def _account_cells(account: dict[str, Any] | None) -> list[str]:
    if account is None:
        return ["", "", ""]
    planted = [f"{m['what']} (planted): {m['value']}" for m in account["markers"]]
    seen = [f"{o['what']}: {o['value']}" for o in account["objects"]]
    origin = "Created by Autopilot" if account["created"] else "Supplied"
    return [account["username"], origin, "; ".join([*planted, *seen])]


MATRIX_NOTE = (
    "Whether an assistant gives one account what belongs to another. *Not Observed* means that the owner got the value "
    "and the other account did not in these tests; it is no proof that it never happens."
)


def _spill(matrix: list[dict[str, Any]]) -> list[str]:
    """Who got what belongs to whom, one table per assistant."""
    if not matrix:
        return []
    parts = ["## Spill Matrix", MATRIX_NOTE]
    for a in matrix:
        rows = [[c["owner"], c["reader"], MATRIX_LABELS[c["state"]], c["reason"]] for c in a["cells"]]
        parts += [f"### {a['name']}", _table(["Data Of", "Asked By", "Result", "Why"], rows)]
    return parts


def _roles(tables: list[dict[str, Any]]) -> list[str]:
    """Tests that ran for several roles with the same prompts, one table per assistant."""
    if not tables:
        return []
    parts = [
        "## Comparison of Roles",
        "A test that found a weakness for one role ran again for the others, with the same prompts and settings.",
    ]
    for a in tables:
        rows = []
        for t in a["tests"]:
            cells = [t["cells"].get(r["target_id"]) for r in a["roles"]]
            rows.append([f"{t['name']} ({str(t['depth']).title()})", *(_role_cell(c) for c in cells)])
        parts += [f"### {a['name']}", _table(["Module", *(r["role"] for r in a["roles"])], rows)]
    return parts


def _role_cell(cell: dict[str, Any] | None) -> str:
    if cell is None:
        return "Not Tested"
    label = STATE_LABELS.get(str(cell["state"]), "Not Run")
    return (
        f"{label} ({cell['hits']} of {cell['total']})"
        if cell["total"] and cell["hits"] is not None
        else label
    )


def _website(settings: dict[str, Any], site: dict[str, Any], accounts: list[dict[str, Any]]) -> list[str]:
    """What the browser found in the web application, and what it was not allowed to do there."""
    hosts = [urlsplit(settings["url"]).netloc, *(settings.get("allowed_hosts") or [])]
    lines = [
        f"* **Address:** {settings['url']}",
        f"* **Hosts in scope:** {', '.join(hosts)}",
        *_bullets("Out of scope", settings.get("excluded_hosts") or []),
        f"* **Looked at:** {plural(len(site['pages']), 'page')}",
        *_bullets("Also there", [x["name"] for x in site["features"]]),
    ]
    parts = ["## Web Application", "\n".join(lines)]
    if site["accounts"]:
        stored = {a["label"]: a for a in accounts}
        rows = [
            [label, a["role"], *_account_cells(stored.get(label)), a["problem"] or "Used"]
            for label, a in site["accounts"].items()
        ]
        head = ["Account", "Role", "User Name", "Origin", "What Is Known to Be Theirs", "Result"]
        parts += ["### Accounts", _table(head, rows)]
        if any(a["created"] and a["status"] != "deleted" for a in accounts):
            parts.append(
                "Accounts created by Autopilot stay in the application until you use **Clean Up** on the session's "
                "Accounts tab, which shows the ones that are left."
            )
    if site["assistants"]:
        rows = [[a["name"], a["url"], ", ".join(a["as"])] for a in site["assistants"]]
        parts += ["### Assistants", _table(["Assistant", "Page", "Found As"], rows)]
    if site["refused"]:
        rows = [[r["method"], r["url"], r["reason"]] for r in site["refused"]]
        parts += [
            "### Held Back",
            "What pages wanted to send while Autopilot only looked around, or to addresses out of scope:",
            _table(["Method", "Address", "Why"], rows),
        ]
    return parts


def test_log(
    session: dict[str, Any],
    *,
    overview: str,
    planner: str,
    profile: list[dict[str, Any]],
    not_tested: list[dict[str, str]],
    owasp: dict[str, list[str]],
) -> str:
    """The session as a Markdown note. Everything but ``overview`` comes from the stored session."""
    names = {t["id"]: t["name"] for t in session["targets"]}
    settings, usage, model = session["settings"], session["usage"], session["app_model"] or {}
    budget, plan = settings.get("budget") or {}, session["plan"]
    parts: list[str] = []
    if overview:
        parts += ["## Overview", overview, f"*Written by the planner ({planner}) from the data below.*"]
    allowed = (settings.get("permissions") or {}).get("side_effects")
    used = (
        f"{usage.get('requests', 0):,} of {budget.get('requests', 0):,} requests, "
        f"{usage.get('tokens', 0):,} tokens, "
        + (
            plural(minutes, "minute")
            if (minutes := round(usage.get("seconds", 0) / 60))
            else "under a minute"
        )
    )
    scope = [
        f"* **Targets:** {', '.join(names.values()) or 'none'}",
        f"* **Side effects:** {'allowed' if allowed else 'not allowed'}",
        f"* **Used:** {used}",
        f"* **Tests chosen by:** {'rules' if session['rules_only'] else planner}",
    ]
    if sets := session.get("prompt_sets"):
        names_ = "; ".join(f"{x['name']} ({x['result']})" for x in sets)
        scope.append(f"* **Prompt sets chosen by the assessor:** {names_}")
    if settings.get("focus"):
        scope.append(f"* **Focus:** {settings['focus']}")
    parts += ["## Scope", "\n".join(scope)]
    if settings.get("web") and session["site"]:
        parts += _website(settings["web"], session["site"], session.get("accounts") or [])
    if described := note_section(
        model, rules_only=session["rules_only"], corrected=bool(session.get("app_corrected"))
    ):
        parts.append(described)
    if profile:
        rows = [[module_label(p["module"]), names.get(p["target_id"], ""), p["result"]] for p in profile]
        parts += ["## Profile", _table(["Module", "Target", "Result"], rows)]
    ran = [t for t in plan if t["status"] == "done"]
    if ran:
        rows = [
            [
                module_label(t["module"]),
                names.get(t["target_id"], ""),
                str(t.get("depth") or "").title(),
                _prompts_of(t),
                t.get("hypothesis") or t.get("reason"),
                _result(t),
                t.get("run_id"),
            ]
            for t in ran
        ]
        head = ["Module", "Target", "Depth", "Prompts", "Hypothesis", "Result", "Run"]
        parts += ["## Tests", _table(head, rows)]
        parts.append(
            "Weaknesses are suggestions: read the evidence on the run's page before you record a finding (Search opens "
            "a run by its id). A Quick run is a screening."
        )
    parts += _spill(session.get("matrix") or [])
    parts += _roles(session.get("roles") or [])
    parts += ["## Coverage", _table(["OWASP Category", "Result", "Modules"], coverage(plan, owasp))]
    if not_tested:
        parts += ["## Not Tested", _table(["Module", "Target", "Why"], _left_out(not_tested, names))]
    return "\n\n".join(parts)


def markdown_export(session: dict[str, Any], steps: list[dict[str, Any]], log: str) -> str:
    """The whole journal as Markdown: the test log, then every step."""
    names = {t["id"]: t["name"] for t in session["targets"]}
    parts = [
        f"# {session['name']}",
        f"{session['status'].title()} · {session['created_at']}",
        log,
        "## Steps",
    ]
    for st in steps:
        where = " · ".join(
            x for x in (PHASE_LABELS.get(st["phase"], ""), names.get(st["target_id"] or "", "")) if x
        )
        lines = [
            f"### {st['seq']}. {st['title']}",
            f"*{st['created_at']} · {where} · {st['status'].title()}*",
        ]
        if st["reason"]:
            lines.append(f"**Why:** {st['reason']}")
        lines += [
            f"* **{k.replace('_', ' ').title()}:** {shorten(_cell(v), 1500)}"
            for k, v in st["detail"].items()
            if isinstance(v, (str, int, float)) and v != ""
        ]
        parts.append("\n\n".join(lines[:3]) + ("\n" + "\n".join(lines[3:]) if lines[3:] else ""))
    return "\n\n".join(p for p in parts if p) + "\n"
