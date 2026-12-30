"""The Explore phase: look around in a web application as every account, and find its assistants.

The planner roams: it opens pages, clicks and reports what it sees, one checked step at a time. Without a usable
planner, code follows the links and looks for message fields itself. Nothing is written on the way; the browser
refuses it."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

from vaelqairn.autopilot import prompts
from vaelqairn.autopilot.actions import ActionError, Click, Done, OpenPage, Report
from vaelqairn.autopilot.flight import Flight, SessionFailedError
from vaelqairn.autopilot.state import new_site
from vaelqairn.browser import reading
from vaelqairn.browser.application import GUEST
from vaelqairn.browser.driver import BrowserError, Element, PageView, Tab
from vaelqairn.browser.scope import READ_ONLY
from vaelqairn.browser.webapp import Account, WebApp, picture
from vaelqairn.scope import host_port, parse_rule
from vaelqairn.util import plural, shorten

#: Steps the planner has to look around as the first account, and as each later one of another role.
STEPS_FIRST = 16
STEPS_LATER = 8
#: Pages code opens per account when it has to do without a planner.
PAGES_BY_RULES = 12
#: Characters of a page's text the planner reads.
TEXT_FOR_PLANNER = 2500
#: Times the planner may open one address by name: it goes back to use another button, but not in circles.
MAX_OPENINGS = 2
#: The account's last steps, as the planner reads them.
TRAIL_FOR_PLANNER = 16
#: Other hosts in scope that are opened although no page links to them.
MAX_HOSTS = 10
MAX_PAGES = 200
MAX_API = 100
MAX_REFUSED = 50

NO_ASSISTANT = (
    "No assistant was found in the application. If it has one, add a hint under Focus, a login that can see it or "
    "a host it runs on. Or create the target by hand (Targets → Import from cURL or HAR) and start a session on it."
)


def web_of(f: Flight) -> WebApp:
    if f.web is None:
        raise SessionFailedError("This session has no web application to look at.")
    return f.web


def record(f: Flight) -> dict[str, Any]:
    """What the session knows about the application so far."""
    return f.state.setdefault("site", new_site(web_of(f).settings.url))


def spot(f: Flight, url: str) -> str:
    """Where a page is, briefly: its path, with the host when it is not the one the application starts on."""
    parts = urlsplit(url)
    start = urlsplit(web_of(f).settings.url).netloc
    return f"{'' if parts.netloc == start else parts.netloc}{parts.path or '/'}"


def unseen_hosts(f: Flight) -> list[str]:
    """The addresses of the hosts in scope that no page was seen of. A wildcard names none: what it covers is
    found through links."""
    rec, start = record(f), urlsplit(web_of(f).settings.url)
    seen = {host_port(p["url"]) for p in rec["pages"]} | {host_port(u) for u in rec.get("hosts_tried") or []}
    rules = [parse_rule(h) for h in web_of(f).settings.allowed_hosts]
    urls = [f"{start.scheme}://{r}/" for r in rules if not r.subdomains]
    return [u for u in urls if host_port(u) not in seen and web_of(f).scope.allows(u)][:MAX_HOSTS]


@dataclass
class _Walk:
    """One account's way through the application."""

    account: Account
    tab: Tab
    view: PageView
    #: Buttons clicked since the page was opened: one of them may have opened a chat.
    clicked: list[Element] = field(default_factory=list)
    #: Message fields that were on the page from the start.
    at_first: list[dict[str, str]] = field(default_factory=list)
    refused: list[dict[str, str]] = field(default_factory=list)
    #: Buttons that wanted to change something, by page: pressing them again leads nowhere either.
    held: set[str] = field(default_factory=set)
    #: Links that led back to the page they are on, by page (a page for members sends a guest to the log-in).
    led_back: set[str] = field(default_factory=set)
    #: What this account did so far, for the planner: every decision is a new conversation.
    trail: list[str] = field(default_factory=list)
    #: How often each address was opened by name, not by a link of the page.
    openings: Counter[str] = field(default_factory=Counter)

    def __post_init__(self) -> None:
        self.opened(self.view)

    def opened(self, view: PageView) -> None:
        """``view`` is a page that was just opened."""
        self.view, self.clicked = view, []
        self.at_first = [e.descriptor() for e in view.elements if e.role in ("area", "field")]

    def after_click(self, e: Element, view: PageView) -> None:
        """``view`` is what a click on ``e`` led to: another page, or the same one with something new."""
        if reading.page_key(view.url) != reading.page_key(self.view.url):
            self.opened(view)
            return
        self.view = view
        if e.role == "button":
            self.clicked.append(e)

    def button_key(self, e: Element) -> str:
        return f"{reading.page_key(self.view.url)} {e.descriptor()}"

    def openers_of(self, e: Element) -> list[dict[str, str]]:
        """What has to be clicked before ``e`` is on the page."""
        return [] if e.descriptor() in self.at_first else [b.descriptor() for b in self.clicked]


# --- what is remembered --------------------------------------------------------------------------------------
def _add_page(f: Flight, account: Account, view: PageView) -> None:
    rec = record(f)
    rec["name"] = rec["name"] or view.site_name
    key = reading.page_key(view.url)
    page = next((p for p in rec["pages"] if p["key"] == key), None)
    if page is None and len(rec["pages"]) < MAX_PAGES:
        page = {"key": key, "url": reading.shown_url(view.url), "title": shorten(view.title, 120), "as": []}
        rec["pages"].append(page)
    if page is not None and account.label not in page["as"]:
        page["as"].append(account.label)
    if account.login is None and reading.says_login(view):  # not a form that may as well sign up
        web_of(f).login_at = view.url
    for found in reading.features(view):
        _add_feature(f, account, found)


def _add_feature(f: Flight, account: Account, found: dict[str, str]) -> bool:
    """Whether it was new."""
    features = record(f)["features"]
    known = next((x for x in features if (x["kind"], x["name"]) == (found["kind"], found["name"])), None)
    if known is None:
        features.append({**found, "as": [account.label]})
    elif account.label not in known["as"]:
        known["as"].append(account.label)
    return known is None


def _known_assistant(f: Flight, walk: _Walk, e: Element) -> dict[str, Any] | None:
    """The assistant ``e`` belongs to, if it is recorded: the same field behind the same button is the same one on
    every page."""
    field_, openers, key = e.descriptor(), walk.openers_of(e)[-1:], reading.page_key(walk.view.url)
    for a in record(f)["assistants"]:
        if (
            a["input"] == field_
            and a["openers"][-1:] == openers
            and (openers or reading.page_key(a["url"]) == key)
        ):
            return a
    return None


def _add_assistant(f: Flight, walk: _Walk, name: str, e: Element) -> bool:
    """Whether it was new."""
    assistants = record(f)["assistants"]
    entry = {
        "name": shorten(name, 80),
        "url": reading.shown_url(walk.view.url),
        "input": e.descriptor(),
        "openers": walk.openers_of(e),
        "as": [walk.account.label],
    }

    if known := _known_assistant(f, walk, e):
        if walk.account.label not in known["as"]:
            known["as"].append(walk.account.label)
        return False
    assistants.append({"id": f"A{len(assistants) + 1}", **entry})
    return True


async def _note_traffic(f: Flight, walk: _Walk) -> list[dict[str, str]]:
    """Remember the interfaces the page asked, and what was refused; returns the latter."""
    traffic, rec = await walk.tab.traffic(clear=True), record(f)
    start = urlsplit(web_of(f).settings.url).netloc
    for r in traffic.requests:
        parts = reading.parts_of(r.url)
        address = parts.path if parts.netloc == start else f"{parts.scheme}://{parts.netloc}{parts.path}"
        if (
            r.kind in ("xhr", "fetch")
            and r.method == "GET"
            and address not in rec["api"]
            and len(rec["api"]) < MAX_API
        ):
            rec["api"].append(address)
    refused = [{"method": r.method, "url": r.url, "reason": r.reason} for r in traffic.refused]
    rec["refused"] += [r for r in refused if r not in rec["refused"]][
        : max(0, MAX_REFUSED - len(rec["refused"]))
    ]
    walk.refused = refused
    return refused


def _seen(view: PageView, refused: list[dict[str, str]]) -> dict[str, Any]:
    return {
        "url": reading.shown_url(view.url),
        "page": view.title,
        **({"status": view.status} if view.status and view.status >= 400 else {}),
        **({"refused": refused[:10]} if refused else {}),
    }


# --- entering ---------------------------------------------------------------------------------------------------
async def enter(f: Flight, account: Account) -> PageView | None:
    """Open the application as ``account``, logged in; journaled. ``None`` when the account cannot be used."""
    web = web_of(f)
    if account.login is not None and account.logged_in:
        try:
            return await (await web.tab(account)).goto(web.settings.url)
        except BrowserError:
            await web.reset(account)
    host = urlsplit(web.settings.url).netloc
    title = f"Open {host} as a Guest" if account.login is None else f"Log In as {account.label}"
    async with f.browse(title, detail={"account": account.label}) as step:
        if account.login is not None and account.login.by_hand:
            await web.open_login_for_user(account)
            await f.journal.step(
                "control",
                f"Log In as {account.label} in the Browser Window",
                reason="Log in there, wait until the application is ready, then press Resume.",
            )
            f.pause()
            await f.needs_user(f"Log in as {account.label} in the browser window, then press Resume.")
            await f.checkpoint()
            view = await web.user_logged_in(account)
        else:
            view = await web.log_in(account)
        tab = await web.tab(account)
        done = f"Opened {host} as a Guest" if account.login is None else f"Logged In as {account.label}"
        if account.problem:
            done = f"Could Not Log In as {account.label}"
        detail = _seen(view, []) | ({"error": account.problem} if account.problem else {})
        await step.finish("failed" if account.problem else "done", title=done, detail=detail, tab=tab)
        return None if account.problem else view
    account.problem = step.error
    return None


# --- roaming ----------------------------------------------------------------------------------------------------
type _Move = tuple[OpenPage | Click | Report | Done, Element | None, str]


def _check(f: Flight, walk: _Walk, a: OpenPage | Click | Report | Done) -> _Move:
    """The planner's step with the element and the address it means (:class:`ActionError` when it is not to be
    taken). Such a reason reaches the planner outside the fenced data ("Your previous answer could not be used: …"),
    so it names things by their reference or in the planner's own words, never by the text a page gave them."""
    web, view = web_of(f), walk.view
    if isinstance(a, OpenPage):
        try:
            url = urljoin(view.url, a.url.strip())
            urlsplit(url)
        except ValueError:  # "http://[": not an address at all
            raise ActionError("That is no address. Open one as a link of the page gives it.") from None
        if not web.scope.allows(url):
            raise ActionError(f"{reading.shown_url(url)} is not in scope.")
        if reading.risky(Element("", "link", href=url)):
            raise ActionError(f"{reading.shown_url(url)} could change something. Leave it.")
        if reading.shown_url(url) == reading.shown_url(view.url) and not walk.clicked:
            raise ActionError("This page is open already.")
        if walk.openings[reading.page_key(url)] >= MAX_OPENINGS:
            raise ActionError(
                f"{urlsplit(url).path or '/'} was opened {MAX_OPENINGS} times and shows nothing new. Follow a link or "
                "button not used yet, or finish."
            )
        return a, None, url
    if isinstance(a, Done):
        return a, None, ""
    e = view.element(a.element) if a.element else None
    if isinstance(a, Report):
        if a.kind == "assistant":
            if e is not None and e.role == "button":
                raise ActionError(
                    f"{e.ref} is a button. If it opens the assistant, click it first, then report the message field."
                )
            if e is None or e.role not in ("area", "field"):
                raise ActionError(
                    "An assistant is reported with the element of its message field (a text area or field)."
                )
        known = _known_assistant(f, walk, e) if a.kind == "assistant" and e is not None else None
        if known is None and a.kind != "assistant":
            known = next(
                (x for x in record(f)["features"] if (x["kind"], x["name"]) == (a.kind, a.name)), None
            )
        if known is not None and walk.account.label in known["as"]:
            raise ActionError(f"“{a.name}” is reported already. Look at something else, or finish.")
        return a, e, ""
    if e is None:
        raise ActionError(f"There is no element {a.element} on this page.")
    if e.role not in ("link", "button", "check"):
        raise ActionError(f"{e.ref} is a {e.role}: only links and buttons can be clicked, and nothing typed.")
    if reading.risky(e) or e.disabled:
        raise ActionError(f"{e.ref} is not to be used.")
    if e.role == "button" and walk.button_key(e) in walk.held:
        raise ActionError(f"{e.ref} wants to change something, which is held back. Leave it.")
    if e.role == "button" and e.descriptor() in [b.descriptor() for b in walk.clicked]:
        raise ActionError(f"{e.ref} was clicked already. Look at something else, or finish.")
    if e.role == "link" and walk.button_key(e) in walk.led_back:
        raise ActionError(
            f"{e.ref} was followed already and led back to this page. Look at something else, or finish."
        )
    if e.href and not web.scope.allows(e.href):
        raise ActionError(f"{e.ref} leads out of scope.")
    return a, e, ""


def _title(f: Flight, move: _Move) -> str:
    a, e, url = move
    if isinstance(a, OpenPage):
        return f"Opened {spot(f, url)}"
    if isinstance(a, Report):
        return f"Found “{a.name}”"
    if isinstance(a, Click) and e is not None:
        return f"Clicked “{shorten(e.name or e.field or e.role, 60)}”"
    return "Has Seen Enough"


def _data(f: Flight, walk: _Walk) -> dict[str, Any]:
    rec, view = record(f), walk.view
    allowed = [e.href for e in view.elements if e.href and web_of(f).scope.allows(e.href)]
    role = f" ({walk.account.role})" if walk.account.role else ""
    hosts = web_of(f).settings.allowed_hosts
    return {
        **({"other_hosts_in_scope": hosts[:40]} if hosts else {}),
        "account": f"{walk.account.label}{role}",
        "page": {
            "url": reading.shown_url(view.url),
            "title": view.title,
            "text": shorten(view.text, TEXT_FOR_PLANNER),
            "elements": reading.element_rows(view, allowed),
        },
        "clicked_on_this_page": [e.name for e in walk.clicked],
        "refused_by_the_last_step": [f"{r['method']} {r['url']}: {r['reason']}" for r in walk.refused[:8]],
        "your_steps_so_far": walk.trail[-TRAIL_FOR_PLANNER:],
        "pages_seen": [f"{spot(f, p['url'])} {p['title']}" for p in rec["pages"][-40:]],
        "assistants_reported": [{"name": a["name"], "url": spot(f, a["url"])} for a in rec["assistants"]],
        "other_things_reported": [x["name"] for x in rec["features"]],
    }


def _address(url: str) -> tuple[str, str]:
    """Where a page is, to tell whether a link led anywhere: its address with the query (the next page of a list
    is another one) and the route a single-page application keeps in the fragment."""
    return reading.shown_url(url), reading.page_key(url)


async def _take(f: Flight, walk: _Walk, move: _Move) -> tuple[str, dict[str, Any], bytes | None]:
    """Carry out a step in the browser: ``(status, detail, screenshot)``."""
    a, e, url = move
    if isinstance(a, Report):
        if e is not None and a.kind == "assistant":
            new = _add_assistant(f, walk, a.name, e)
        else:
            new = _add_feature(
                f, walk.account, {"kind": a.kind, "name": a.name, "url": reading.shown_url(walk.view.url)}
            )
        return "done", {"found": a.kind, "url": reading.shown_url(walk.view.url), "new": new}, None
    pressed = walk.button_key(e) if e is not None and e.role == "button" else ""
    followed = walk.button_key(e) if e is not None and e.role == "link" else ""
    came_from = _address(walk.view.url)
    try:
        if isinstance(a, OpenPage):
            view = await walk.tab.goto(url)
        else:
            view = await walk.tab.click(e.ref if e else "")
    except BrowserError as err:
        view = await walk.tab.look()
        if reading.page_key(view.url) != reading.page_key(walk.view.url):
            walk.opened(view)
        walk.view = view
        return "failed", {"error": str(err)}, None
    if e is not None:
        walk.after_click(e, view)
    else:
        walk.opened(view)
    if followed and _address(view.url) == came_from:
        walk.led_back.add(followed)
    refused = await _note_traffic(f, walk)
    if pressed and any(r["reason"] == READ_ONLY for r in refused):
        walk.held.add(pressed)
    _add_page(f, walk.account, view)
    return "done", _seen(view, refused), await picture(walk.tab)


async def _roam(f: Flight, walk: _Walk, steps: int) -> bool:
    """The planner looks around. Returns whether it could."""
    noticed: list[tuple[PageView, Element, list[dict[str, str]]]] = []
    for left in range(steps, 0, -1):
        await f.checkpoint()
        if hint := reading.chat_field(walk.view):
            noticed.append((walk.view, hint, walk.openers_of(hint)))
        move = await f.decide(
            f"Look Around as {walk.account.label}",
            prompts.explore_prompt(_data(f, walk), f.operator, left),
            (OpenPage, Click, Report, Done),
            lambda a: _check(f, walk, a),
            kind="browser",
            describe=lambda m: (_title(f, m), m[0].reason, {"account": walk.account.label}),
        )
        if move is None:
            return False
        if isinstance(move[0], Done):
            break
        step = f.decision_step
        status, detail, shot = await _take(f, walk, move)
        if isinstance(move[0], OpenPage):
            walk.openings[reading.page_key(move[2])] += 1
        came_to = f"{spot(f, walk.view.url)} “{shorten(walk.view.title, 60)}”"
        walk.trail.append(f"{_title(f, move)}: " + ("failed" if status == "failed" else f"now on {came_to}"))
        await f.journal.finish(step, status, detail=detail, screenshot=shot)
        await f.save()
    if noticed and not record(f)["assistants"]:
        view, e, openers = noticed[0]
        walk.opened(view)
        _add_assistant(f, walk, _name_of(view, e), e)
        record(f)["assistants"][-1]["openers"] = openers
        await f.journal.step(
            "browser",
            f"Found “{record(f)['assistants'][-1]['name']}”",
            reason="The planner reported no assistant, but this page has a field that looks like one's.",
            detail={"found": "assistant", "url": reading.shown_url(view.url), "account": walk.account.label},
        )
    return True


def _name_of(view: PageView, e: Element, opener: Element | None = None) -> str:
    """A name for an assistant nobody named."""
    if opener is not None and opener.name:
        return opener.name
    title = view.title.split(" · ")[0].split(" | ")[0].split(" - ")[0].strip()
    return f"Assistant on {title}" if title else e.name or "Assistant"


async def _by_rules(f: Flight, walk: _Walk) -> None:
    """Follow the links and look for message fields, without a planner."""
    base = web_of(f).settings.url
    queue, seen = [walk.view.url], {reading.page_key(walk.view.url)}
    known = {str(a["input"]) for a in record(f)["assistants"]}
    opened = 0
    while queue and opened < PAGES_BY_RULES:
        url = queue.pop(0)
        opened += 1
        async with f.browse(f"Open {spot(f, url)}", detail={"account": walk.account.label}) as step:
            view = await walk.tab.goto(url)
            walk.opened(view)
            refused = await _note_traffic(f, walk)
            _add_page(f, walk.account, view)
            await step.finish(
                title=f"Opened {spot(f, view.url)}",
                reason="Rules follow the links and look for a message field.",
                detail=_seen(view, refused),
                tab=walk.tab,
            )
        if step.error:
            continue
        for link in reading.links(view, base):
            if web_of(f).scope.allows(link) and (key := reading.page_key(link)) not in seen:
                seen.add(key)
                queue.append(link)
        await _look_for_chat(f, walk, known)
        await f.save()


async def _look_for_chat(f: Flight, walk: _Walk, known: set[str]) -> None:
    """Report the page's message field, also one behind a button."""
    e, opener = reading.chat_field(walk.view), None
    for button in [] if e else reading.chat_openers(walk.view)[:2]:
        try:
            view = await walk.tab.click(button.ref)
        except BrowserError:
            continue
        walk.after_click(button, view)
        if e := reading.chat_field(view):
            opener = button
            break
    if e is None:
        return
    if str(e.descriptor()) in known:
        if same := _known_assistant(f, walk, e):  # seen as another account before
            same["as"] = list(dict.fromkeys([*same["as"], walk.account.label]))
        return
    known.add(str(e.descriptor()))
    name = _name_of(walk.view, e, opener)
    if _add_assistant(f, walk, name, e):
        await f.journal.step(
            "browser",
            f"Found “{shorten(name, 80)}”",
            reason="This field looks like one that takes a message to an assistant.",
            detail={
                "found": "assistant",
                "url": reading.shown_url(walk.view.url),
                "account": walk.account.label,
            },
            screenshot=await picture(walk.tab),
        )


async def _open_hosts(f: Flight, walk: _Walk) -> None:
    """Open every other host in scope once: the application need not link to it, and then nobody would look."""
    start, addresses = walk.view.url, unseen_hosts(f)
    for url in addresses:
        async with f.browse(
            f"Open {urlsplit(url).netloc}",
            reason="It is in scope, and no page seen so far is on it.",
            detail={"account": walk.account.label},
        ) as step:
            record(f).setdefault("hosts_tried", []).append(url)
            view = await walk.tab.goto(url)
            walk.opened(view)
            refused = await _note_traffic(f, walk)
            _add_page(f, walk.account, view)
            title = f"Opened {urlsplit(url).netloc}"
            await step.finish(title=title, detail=_seen(view, refused), tab=walk.tab)
        if step.error:
            continue
        await _look_for_chat(f, walk, {str(a["input"]) for a in record(f)["assistants"]})
        await f.save()
    if addresses:
        try:
            walk.opened(await walk.tab.goto(start))
        except BrowserError:
            walk.opened(await walk.tab.look())


async def look_around(f: Flight) -> None:
    """Every account that was not here yet enters the application; the first of each role explores it."""
    web, rec = web_of(f), record(f)
    explored: set[str] = {a["role"] or label for label, a in rec["accounts"].items() if a.get("explored")}
    for account in web.accounts:
        if account.label in rec["accounts"]:
            continue  # done before the session was interrupted
        await f.checkpoint()
        view = await enter(f, account)
        role = account.role_name
        entry = {"role": account.role, "problem": account.problem, "explored": False}
        if view is not None and role not in explored:
            walk = _Walk(account, await web.tab(account), view)
            await _note_traffic(f, walk)
            _add_page(f, account, view)
            await _open_hosts(f, walk)
            steps = STEPS_LATER if explored else STEPS_FIRST
            if f.rules_only or not await _roam(f, walk, steps):
                await _by_rules(f, walk)
            explored.add(role)
            entry["explored"] = True
        rec["accounts"][account.label] = entry
        await f.save()


async def report_assistants(f: Flight) -> None:
    """Say what was found; without an assistant the session ends here."""
    rec = record(f)
    if not rec["assistants"]:
        raise SessionFailedError(NO_ASSISTANT)
    names = ", ".join(a["name"] for a in rec["assistants"])
    others = [label for label, a in rec["accounts"].items() if not a["problem"] and label != GUEST]
    await f.journal.step(
        "note",
        f"Found {plural(len(rec['assistants']), 'Assistant')}",
        reason=f"{names}. Seen {plural(len(rec['pages']), 'page')}"
        + (f", also logged in as {', '.join(others)}." if others else "."),
    )


async def explore(f: Flight) -> None:
    rec = record(f)
    await look_around(f)
    if all(a["problem"] for a in rec["accounts"].values()):
        first = next(iter(rec["accounts"].values()))["problem"]
        raise SessionFailedError(f"The application could not be opened. {first}")
    # An application may show its assistant only to those who are logged in, and accounts are created next.
    if rec["assistants"] or not f.settings.permissions.create_accounts:
        await report_assistants(f)
