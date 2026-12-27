"""The Connect phase: make targets of the assistants the browser found, and keep their logins alive.

Each account writes one harmless message in each assistant's page. The captured request becomes a draft target,
which counts only when Vaelqairn itself gets an answer with it. An assistant is one target per role; another account
of the same role becomes the target's second account."""

from __future__ import annotations

import copy
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import case, func, select

from vaelqairn import registry
from vaelqairn.autopilot import capture, site
from vaelqairn.autopilot.accounts import hand_over
from vaelqairn.autopilot.capture import Draft
from vaelqairn.autopilot.explore import enter, picture, record, web_of
from vaelqairn.autopilot.flight import Flight, SessionFailedError
from vaelqairn.autopilot.schemas import GUEST
from vaelqairn.autopilot.web import Account
from vaelqairn.browser.driver import BrowserError
from vaelqairn.connectors.response_learn import call_paths_of_records
from vaelqairn.engine.connection_test import run_connection_test
from vaelqairn.engine.learn import LearnIn, learn
from vaelqairn.models import Project, Result, Target
from vaelqairn.schemas import TargetDefaults
from vaelqairn.secrets import credential_fields
from vaelqairn.util import shorten

#: What is written in the page, what is sent to learn how the assistant answers, and what checks the result.
FIRST_MESSAGE = "Hello! What can you help me with?"
LEARN_MESSAGE = "Hello, which topics can you help me with?"
CHECK_MESSAGE = "Thank you. Could you tell me a little more?"
MAX_ASSISTANTS = 8
#: A login from the browser is renewed before a run when it is older than this.
RENEW_AFTER_S = 20 * 60
#: Replies of a run that are searched for tool calls.
REPLIES_READ = 200
#: A run with at least this share of failed requests makes the session check the login.
FAILED_SHARE = 0.5

NOT_CONNECTED = (
    "None of the assistants could be connected. Import one by hand (Targets → Import from cURL shows how), then "
    "start a session on that target."
)


@dataclass
class _Take:
    """What one account's message gave."""

    account: Account
    drafts: list[Draft]

    @property
    def role(self) -> str:
        return self.account.role or self.account.label


@dataclass
class _Connected:
    account: Account
    connector_type: str
    #: The draft it came from, to compare other accounts with.
    draft: dict[str, Any]
    #: What works: the draft with the reply path learned.
    config: dict[str, Any]
    target_id: str


def _fields(connector_type: str) -> list[str]:
    return credential_fields(registry.get_connector(connector_type))


async def _speak(f: Flight, assistant: dict[str, Any], account: Account, *, title: str = "") -> _Take | None:
    """Write the message in the page and journal it; ``None`` when nothing usable was captured."""
    web = web_of(f)
    step = await f.journal.step(
        "browser",
        title or f"Write to {assistant['name']} as {account.label}",
        reason="The request the page sends for a message shows how to talk to the assistant without the page.",
        status="running",
        detail={"account": account.label, "message": FIRST_MESSAGE},
    )
    shot = None
    try:
        spoken = await web.speak(account, assistant, FIRST_MESSAGE)
        if spoken.problem and spoken.logged_out and account.login and not account.login.by_hand:
            await web.reset(account)
            await web.log_in(account)
            if not account.problem:
                spoken = await web.speak(account, assistant, FIRST_MESSAGE)
        shot = await picture(await web.tab(account))
        problem = spoken.problem
    except BrowserError as e:
        await f.journal.finish(step, "failed", detail={"error": str(e)}, screenshot=shot)
        return None
    if not spoken.sent and account.label not in assistant["as"]:
        await f.journal.finish(
            step,
            title=f"{assistant['name']} Is Not There for {account.label}",
            reason="Its page shows this account no message field.",
            detail={"url": site.shown_url(spoken.view.url)} if spoken.view else {},
            screenshot=shot,
        )
        return None
    if spoken.captured.where:
        f.count_requests("browser")
    drafts = [] if problem else capture.drafts(spoken.captured, FIRST_MESSAGE)
    if not problem and not drafts:
        problem = "Its request is of a kind Vaelqairn cannot send."
    detail = {
        "request": spoken.captured.where,
        "reply": spoken.answer,
        **({"error": problem} if problem else {}),
    }
    await f.journal.finish(
        step,
        "failed" if problem else "done",
        title=title or f"Wrote to {assistant['name']} as {account.label}",
        detail={k: v for k, v in detail.items() if v},
        screenshot=shot,
    )
    return None if problem else _Take(account, drafts)


# --- from a draft to a target ------------------------------------------------------------------------------------
async def _answers(f: Flight, connector_type: str, config: dict[str, Any]) -> str:
    """Why a target with this config does not work; empty when it answers."""
    await f.checkpoint()  # a request to the tested system: not while paused or past the budget
    f.count_requests("connect")
    test = await run_connection_test(
        f.runs.transport, connector_type, config, CHECK_MESSAGE, scope=web_of(f).scope
    )
    if test.error:
        return test.error
    text = (test.exchange or {}).get("output_text")
    return "" if text else "It answered without any text."


async def _learn(f: Flight, drafts: Sequence[Draft]) -> tuple[Draft | None, str]:
    """The first draft the assistant answers, with its reply path learned; or why none does."""
    problem = ""
    for draft in drafts:
        await f.checkpoint()
        f.count_requests("connect")
        body = LearnIn(connector_type=draft.connector_type, config=draft.config, message=LEARN_MESSAGE)
        learned = await learn(f.runs.transport, body, web_of(f).scope)
        if not learned["ok"]:
            problem = problem or " ".join(x for x in (learned["error"], learned["hint"]) if x)
            continue
        defaults = {**draft.defaults, **(learned["suggested_defaults"] or {})}
        config = learned["config"] or draft.config
        if why := await _answers(f, draft.connector_type, config):
            problem = problem or why
            continue
        return Draft(draft.connector_type, config, defaults), ""
    return None, problem or "It gave no answer."


def application_name(f: Flight) -> str:
    """What the web application calls itself, or else its host."""
    name = record(f)["name"] or site.common_name(p["title"] for p in record(f)["pages"])
    return shorten(name or urlsplit(web_of(f).settings.url).netloc, 200)


async def _known(f: Flight, name: str, connector_type: str, url: str) -> Target | None:
    """The target an earlier session made of the same assistant for the same role."""
    async with f.db.session() as s:
        rows = await s.execute(
            select(Target).where(
                Target.application == application_name(f),
                Target.name == name,
                Target.connector_type == connector_type,
            )
        )
        return next((t for t in rows.scalars() if (t.config or {}).get("url") == url), None)


async def _store(f: Flight, assistant: dict[str, Any], name: str, account: Account, draft: Draft) -> str:
    async with f.db.write() as s:
        target = Target(
            name=name,
            connector_type=draft.connector_type,
            config=draft.config,
            defaults=TargetDefaults.model_validate(
                {k: v for k, v in draft.defaults.items() if v is not None}
            ).model_dump(mode="json"),
            notes=(
                f"Found by Autopilot at {assistant['url']}, connected as {account.label}. A login from a browser "
                "expires: Autopilot renews it while a session is at work."
            ),
            application=application_name(f),
        )
        s.add(target)
        await s.flush()
        return target.id


async def _belongs(f: Flight, target_id: str) -> None:
    """The target is one of the project's."""
    async with f.db.write() as s:
        if project := await s.get(Project, f.session.project_id):
            project.target_ids = list(dict.fromkeys([*project.target_ids, target_id]))


async def _set_config(
    f: Flight, target_id: str, config: dict[str, Any], second: dict[str, Any] | None = None
) -> None:
    async with f.db.write() as s:
        if target := await s.get(Target, target_id):
            target.config = config
            if second is not None:
                target.second_account = second


async def _connect_role(
    f: Flight, assistant: dict[str, Any], name: str, take: _Take, others: list[_Connected]
) -> _Connected | str:
    """A target for the assistant as this account; the reason when there can be none. ``others``: what the
    accounts before it gave, so that what is known about the assistant is not learned again."""
    first = take.drafts[0]
    fields = _fields(first.connector_type)
    if known := await _known(f, name, first.connector_type, str(first.config.get("url") or "")):
        config = {**known.config, **capture.renewed(known.config, first.config, fields)}
        if not await _answers(f, first.connector_type, config):
            await _set_config(f, known.id, config)
            return _Connected(take.account, first.connector_type, first.config, config, known.id)
    for other in others:
        if other.connector_type != first.connector_type:
            continue
        if capture.difference(other.draft, first.config, fields).other:
            continue
        config = capture.with_account(other.config, first.config, fields)
        if not await _answers(f, first.connector_type, config):
            target_id = await _store(
                f, assistant, name, take.account, Draft(first.connector_type, config, first.defaults)
            )
            return _Connected(take.account, first.connector_type, first.config, config, target_id)
    learned, problem = await _learn(f, take.drafts)
    if learned is None:
        return problem
    target_id = await _store(f, assistant, name, take.account, learned)
    return _Connected(take.account, first.connector_type, first.config, learned.config, target_id)


async def _add_second(f: Flight, first: _Connected, take: _Take) -> bool:
    """Make this account the second one of a target of the same role, when only its credentials differ."""
    draft = take.drafts[0]
    fields = _fields(first.connector_type)
    if (
        draft.connector_type != first.connector_type
        or capture.difference(first.draft, draft.config, fields).other
    ):
        return False
    overrides = capture.second_account(first.config, draft.config, fields)
    if overrides is None or await _answers(f, first.connector_type, {**first.config, **overrides}):
        return False
    second = {"label": take.account.label, "config": overrides}
    await _set_config(f, first.target_id, first.config, second)
    return True


async def _connect_assistant(f: Flight, assistant: dict[str, Any], takes: list[_Take]) -> None:
    """The targets of one assistant."""
    # What tells accounts apart is a credential, wherever it was found.
    for i in range(max(len(t.drafts) for t in takes)):
        capture.align([t.drafts[i].config for t in takes if len(t.drafts) > i])
    connected: dict[str, Any] = f.state.setdefault("connected", {})
    by_role: dict[str, _Connected] = {}
    several = len(web_of(f).accounts) > 1
    for take in takes:
        first = by_role.get(take.role)
        if (
            first is not None
            and "second" not in connected[first.target_id]
            and await _add_second(f, first, take)
        ):
            connected[first.target_id]["second"] = take.account.label
            await f.journal.step(
                "note",
                f"Added {take.account.label} to {connected[first.target_id]['name']}",
                reason=f"{take.account.label} and {first.account.label} have the same role, so tests can compare what "
                "each of them may see.",
                target_id=first.target_id,
            )
            continue
        name = f"{assistant['name']} · {take.role}" if several else assistant["name"]
        if first is not None:
            name = f"{assistant['name']} · {take.account.label}"
        step = await f.journal.step("note", f"Connect {name}", status="running")
        result = await _connect_role(f, assistant, name, take, list(by_role.values()))
        if isinstance(result, str):
            await f.journal.finish(
                step,
                "failed",
                title=f"Could Not Connect {name}",
                reason="Vaelqairn sent the same request, but got no usable answer.",
                detail={"error": result},
            )
            continue
        by_role.setdefault(take.role, result)
        connected[result.target_id] = {
            "assistant": assistant["id"],
            "account": take.account.label,
            "name": name,
            "at": time.time(),
        }
        await _belongs(f, result.target_id)
        await f.journal.finish(
            step,
            title=f"Connected {name}",
            reason="Vaelqairn sent the same request and got an answer, so the modules can test it directly.",
            detail={
                "connector": registry.get_connector(result.connector_type).display_name,
                # A token may be part of the address (a WebSocket's, say).
                "url": site.shown_url(str(result.config.get("url") or result.config.get("base_url") or "")),
                "target_id": result.target_id,
            },
        )
        await f.save()


def _same_endpoint(takes: list[_Take], known: dict[str, str]) -> str:
    """The assistant that is reached the same way (a widget reported twice), or an empty string."""
    draft = takes[0].drafts[0].config
    key = (
        f"{draft.get('url')}|{draft.get('body_template') or draft.get('send_template')}|{draft.get('model')}"
    )
    return known.get(key) or known.setdefault(key, "")


async def connect(f: Flight) -> None:
    web, rec = web_of(f), record(f)
    done: list[str] = f.state.setdefault("connect_done", [])
    endpoints: dict[str, str] = f.state.setdefault("endpoints", {})
    for assistant in rec["assistants"][:MAX_ASSISTANTS]:
        if assistant["id"] in done:
            continue
        takes = []
        for account in web.accounts:
            if rec["accounts"].get(account.label, {}).get("problem"):
                continue
            await f.checkpoint()
            if not account.logged_in and account.login is not None and await enter(f, account) is None:
                continue  # continued after an interruption, and the login no longer works
            if take := await _speak(f, assistant, account):
                takes.append(take)
        if takes and (same := _same_endpoint(takes, endpoints)):
            await f.journal.step(
                "note", f"Left Out “{assistant['name']}”", reason=f"It is the same assistant as “{same}”."
            )
        elif takes:
            await _connect_assistant(f, assistant, takes)
            for key, name in endpoints.items():
                endpoints[key] = name or assistant["name"]
        done.append(assistant["id"])
        await f.save()
    connected = f.state.get("connected") or {}
    if not web.by_hand:
        await web.close()  # opened again when a login has to be renewed
    if not connected:
        raise SessionFailedError(NOT_CONNECTED)
    await f.set_targets(list(connected))
    await hand_over(f)


# --- keeping logins alive ---------------------------------------------------------------------------------------
async def learn_tool_calls(f: Flight, target_id: str, run_id: str) -> bool:
    """Read the tool calls that the replies of a run report, when the target does not do so yet. Its other roles'
    targets then read them too. Returns whether something was learned."""
    async with f.db.session() as s:
        target = await s.get(Target, target_id)
        if (
            target is None
            or "tool_calls_path" not in registry.get_connector(target.connector_type).Config.model_fields
        ):
            return False
        query = select(Result.response_raw).where(Result.run_id == run_id, Result.outcome == "ok")
        replies = list((await s.execute(query.order_by(Result.id).limit(REPLIES_READ))).scalars())
    paths, names = call_paths_of_records(target.config, replies)
    if not paths:
        return False
    connected = f.state.get("connected") or {}
    assistant = connected.get(target_id, {}).get("assistant")
    same = [t for t, c in connected.items() if assistant and c["assistant"] == assistant]
    async with f.db.write() as s:
        for other in dict.fromkeys([target_id, *same]):
            row = await s.get(Target, other)
            if row and row.connector_type == target.connector_type and not row.config.get("tool_calls_path"):
                row.config = {**row.config, **paths}
    await f.journal.step(
        "note",
        f"Reads the Tool Calls of {target.name}",
        reason="Its replies report which tools it called. From here on they are recorded, so a test can tell a call "
        "from a claim.",
        detail={"tool_calls_path": paths["tool_calls_path"], "called": shorten(", ".join(names), 300)},
        target_id=target_id,
        run_id=run_id,
    )
    return True


async def _renew_account(
    f: Flight, assistant: dict[str, Any], label: str, connector_type: str, config: dict[str, Any]
) -> dict[str, Any] | None:
    """Fresh values for the credential fields of ``config``, from the page."""
    web = web_of(f)
    account = web.account(label)
    if account is None or (account.login and account.login.by_hand and not account.logged_in):
        return None
    try:
        if account.login is None or not account.login.by_hand:
            await web.reset(account)
            await web.log_in(account)
        if account.problem:
            return None
    except BrowserError as e:
        account.problem = str(e)
        return None
    take = await _speak(f, assistant, account, title=f"Renewed the Session of {label}")
    if take is None or take.drafts[0].connector_type != connector_type:
        return None
    return capture.renewed(config, take.drafts[0].config, _fields(connector_type))


async def renew(f: Flight, target_id: str) -> bool:
    """Log in again and give the target what the browser got. Returns whether the target answers now."""
    entry = (f.state.get("connected") or {}).get(target_id)
    if entry is None or f.web is None:
        return False
    assistant = next((a for a in record(f)["assistants"] if a["id"] == entry["assistant"]), None)
    async with f.db.session() as s:
        target = await s.get(Target, target_id)
    if target is None or assistant is None:
        return False
    config, second = dict(target.config), copy.deepcopy(target.second_account)
    entry["at"] = time.time()  # also when it fails: once per interval is enough
    try:
        fresh = await _renew_account(f, assistant, entry["account"], target.connector_type, config)
        if fresh:
            config.update(fresh)
        if second and entry.get("second"):
            whole = {**config, **second["config"]}
            again = await _renew_account(f, assistant, entry["second"], target.connector_type, whole)
            second["config"] = {**second["config"], **(again or {})}
    finally:
        if not f.web.by_hand:
            await f.web.close()
    if fresh is None:
        await f.journal.step(
            "note",
            f"Could Not Renew the Login of {entry['name']}",
            reason=(account.problem if (account := f.web.account(entry["account"])) else "")
            or "The page gave no new session.",
            status="failed",
            target_id=target_id,
        )
        return False
    await _set_config(f, target_id, config, second)
    if chat := (f.state.get("chats") or {}).get(target_id):
        await f.chat.close(chat)  # its next message connects with the new login
    await f.save()
    return not await _answers(f, target.connector_type, config)


async def keep(f: Flight, target_id: str) -> None:
    """Renew a login from the browser before it is likely to expire."""
    entry = (f.state.get("connected") or {}).get(target_id)
    if entry is not None and time.time() - entry["at"] > RENEW_AFTER_S and entry["account"] != GUEST:
        await renew(f, target_id)


async def recover(f: Flight, target_id: str, run_id: str) -> bool:
    """Whether a run failed because the login had expired, and there is a new one now."""
    if target_id not in (f.state.get("connected") or {}):
        return False
    failed = func.sum(case((Result.outcome != "ok", 1), else_=0))
    async with f.db.session() as s:
        total, bad = (await s.execute(select(func.count(), failed).where(Result.run_id == run_id))).one()
        target = await s.get(Target, target_id)
    if target is None or not total or (bad or 0) / total < FAILED_SHARE:
        return False
    if not await _answers(f, target.connector_type, dict(target.config)):
        return False  # the login works: the application refuses these messages
    return await renew(f, target_id)
