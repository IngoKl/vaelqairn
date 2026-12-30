"""A web application as its accounts see it: one browser tab per account, logged in by code. Autopilot explores
one with it, and Rendered Output opens a chat page with it.

The passwords the user supplied are typed here and nowhere else, and only into pages in scope. What a step may
change is opened for that step and closed after it (:meth:`WebApp.writing`); everything else only reads."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, nullcontext
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import urljoin

from vaelqairn.browser import reading
from vaelqairn.browser.application import GUEST, Login, WebApplication, split_login
from vaelqairn.browser.driver import Browser, BrowserError, BrowserOptions, Element, PageView, Tab, find
from vaelqairn.browser.scope import READ_ONLY
from vaelqairn.importers.captured import Captured, find_message_frame, find_message_request, frames_after
from vaelqairn.scope import Scope, SessionScope, scope_entry
from vaelqairn.secrets import nested_secret_values, resolve_env, scrub_list
from vaelqairn.traffic import Answer, carries
from vaelqairn.util import shorten

OpenBrowser = Callable[[BrowserOptions], Awaitable[Browser]]

#: Where a login page usually is, when no link leads to it.
LOGIN_PATHS = ("/login", "/signin", "/sign-in", "/auth/login", "/users/sign_in")
#: Links of the start page that are followed to find it when it is at none of them.
MAX_LOGIN_LINKS = 12
#: How long an assistant may take to answer a message written in its page.
ANSWER_TIMEOUT_S = 90.0
#: After this long without the message in the traffic, the other way to send it is tried.
SEND_AGAIN_S = 4.0
#: A WebSocket answer is over when nothing came for this long.
SOCKET_QUIET_S = 2.5
POLL_S = 0.25
#: After a login, the page is looked at ten times this far apart until its form is gone.
LOGIN_POLL_S = 0.5
#: Requests before the message whose answers are read, for the id of the conversation.
MAX_EARLIER = 12


def session_scope(settings: WebApplication) -> SessionScope:
    """Where a session on ``settings`` may go: recorded with its runs and chats, which keep to it as well."""
    hosts = [scope_entry(settings.url), *settings.allowed_hosts]
    return SessionScope(hosts=hosts, excluded=list(settings.excluded_hosts))


async def picture(tab: Tab) -> bytes | None:
    """What the browser shows; nothing when it cannot say (a page that is still busy)."""
    try:
        return await tab.screenshot()
    except BrowserError:
        return None


@dataclass
class Account:
    """Who looks at the application: a guest, or one of the logins."""

    label: str
    role: str = ""
    login: Login | None = None
    #: Why it cannot be used (empty: it can, or was not tried yet).
    problem: str = ""
    logged_in: bool = False
    #: Where its login led.
    home: str = ""
    #: The last login: the application turned the name or password down (not merely: it did not work).
    refused: bool = False
    #: The last login: a status that says the application could not answer it (429 or 5xx), else 0.
    failed_status: int = 0

    @property
    def role_name(self) -> str:
        """The role it is compared by: an account without one stands for itself."""
        return self.role or self.label


@dataclass
class Spoken:
    """A message written in a page: what was captured, or why it was not sent."""

    captured: Captured = field(default_factory=Captured)
    view: PageView | None = None
    problem: str = ""
    #: The account is logged out, so a new login may help.
    logged_out: bool = False
    #: False: there was no field to write it in.
    sent: bool = True
    #: The raw answer, for the journal.
    answer: str = ""
    status: int | None = None
    #: How often the message went out: a page that is opened again sends it once more.
    messages: int = 0


class WebApp:
    """The browser of a session. It is opened when it is needed and closed when nothing needs it for a while."""

    def __init__(
        self,
        settings: WebApplication,
        passwords: dict[str, str],
        open_browser: OpenBrowser,
        own_port: int | None,
        limit: Scope | None = None,
    ) -> None:
        """``limit``: the project's scope, which the session's own cannot widen. A login for HTTP basic auth in an
        address goes to the browser alone: ``self.settings`` is without it."""
        url, http_login = split_login(settings.url)
        login_url, of_login_page = split_login(settings.login_url)
        self._in_addresses = scrub_list(nested_secret_values([settings.url, settings.login_url]))
        settings = settings.model_copy(update={"url": url, "login_url": login_url})
        self.settings, self._open = settings, open_browser
        self._passwords = {k: str(resolve_env(v)) for k, v in passwords.items()}
        scope = session_scope(settings)
        self.options = BrowserOptions(
            scope=tuple(scope.hosts),
            excluded=tuple(scope.excluded),
            within=limit,
            own_port=own_port,
            visible=settings.show_browser,
            verify_tls=settings.verify_tls,
            http_login=http_login or of_login_page,
        )
        self.scope = self.options.limits()
        self.accounts = [Account(GUEST)] if settings.as_guest or not settings.logins else []
        self.accounts += [Account(login.label, login.role, login) for login in settings.logins]
        #: Where a login form was seen.
        self.login_at = ""
        #: Pages with a form that has a password and that nothing calls a login, at the last search for one.
        self.unsure_logins = 0
        self._browser: Browser | None = None
        self._tabs: dict[str, Tab] = {}

    async def limit_to(self, limit: Scope | None) -> None:
        """The project's scope as it is now: what the project excluded since the browser was opened is not
        reached from here on, by this object's own checks or by the open browser."""
        if str(limit) == str(self.options.within):
            return
        self.options = replace(self.options, within=limit)
        self.scope = self.options.limits()
        if self._browser is not None:
            try:
                await self._browser.limit(limit)
            except BrowserError:
                await self.close()  # one that cannot be told is not used on: the next step opens another

    def add(self, account: Account, password: str) -> None:
        """An account the session signed up (or signs up now)."""
        self.accounts.append(account)
        self._passwords[account.label] = password

    def password(self, account: Account) -> str:
        """For the one step that has to type it again: the deletion of the account."""
        return self._passwords.get(account.label, "")

    async def remove(self, account: Account) -> None:
        """An account that came to nothing. Its password stays a secret of this session."""
        await self.reset(account)
        self.accounts.remove(account)

    @property
    def secrets(self) -> tuple[str, ...]:
        """What no record and no prompt may hold."""
        names = [
            self.settings.url,
            *self.options.scope,
            *(a.login.username for a in self.accounts if a.login),
        ]
        # The password for basic auth is often the name of the application: that has to stay readable.
        of_address = [x for x in self._in_addresses if not any(x in name for name in names)]
        return tuple(sorted({*scrub_list(self._passwords.values()), *of_address}, key=len, reverse=True))

    def account(self, label: str) -> Account | None:
        return next((a for a in self.accounts if a.label == label), None)

    @property
    def by_hand(self) -> bool:
        """A login only the user can repeat: the browser stays open."""
        return any(a.logged_in and a.login is not None and a.login.by_hand for a in self.accounts)

    async def tab(self, account: Account) -> Tab:
        """The account's tab, not logged in when it is new (:meth:`log_in`)."""
        if self._browser is None:
            self._browser = await self._open(self.options)
        if account.label not in self._tabs:
            self._tabs[account.label] = await self._browser.open()
            account.logged_in = False
        return self._tabs[account.label]

    async def reset(self, account: Account) -> None:
        """Forget the account's session: its next tab starts without cookies."""
        account.logged_in = False
        if tab := self._tabs.pop(account.label, None):
            try:
                await tab.close()
            except BrowserError:
                pass  # it is gone already

    async def close(self) -> None:
        self._tabs.clear()
        for a in self.accounts:
            a.logged_in = False
        browser, self._browser = self._browser, None
        if browser is not None:
            await browser.close()

    @asynccontextmanager
    async def writing(self, tab: Tab) -> AsyncIterator[None]:
        """For one named step: what the page sends to a host in scope may change something."""
        await tab.allow_writes(True)
        try:
            yield
        finally:
            try:
                await tab.allow_writes(False)
            except BrowserError:
                pass  # without a browser nothing is sent

    # --- logging in ------------------------------------------------------------------------------------------
    async def login_page(self, tab: Tab) -> PageView:
        """The page with the login form: the one given, one where the form was seen, one a link leads to, or a
        usual address. The start page when there is none."""
        if self.settings.login_url:
            return await tab.goto(urljoin(self.settings.url, self.settings.login_url))
        if self.login_at and (view := await self._with_form(tab, self.login_at)):
            return view
        start = await tab.goto(self.settings.url)
        found = start if reading.says_login(start) else None
        # Forms with a password that nothing calls a login: such a form may sign up, in words nobody here reads.
        unsure = {reading.page_key(start.url): start.url} if not found and reading.login_form(start) else {}
        if found is None and (link := reading.login_link(start)):
            view = await tab.click(link.ref)
            found = view if reading.login_form(view) else None
        paths = [urljoin(start.url, path) for path in LOGIN_PATHS]
        for url in paths:
            if found is None:
                found = await self._with_form(tab, url)
        # Its link can be called anything ("My Account"), so the start page's links come last.
        links = [u for u in reading.links(start, start.url) if self.scope.allows(u) and u not in paths]
        for url in links[:MAX_LOGIN_LINKS]:
            if found is None and (view := await self._with_form(tab, url)):
                if reading.says_login(view):
                    found = view
                else:
                    unsure.setdefault(reading.page_key(view.url), view.url)
        if found is None and len(unsure) == 1:  # of two, one may be the sign-up: then the user has to say
            found = await self._with_form(tab, next(iter(unsure.values())))
        self.login_at, self.unsure_logins = (found.url if found else ""), len(unsure)
        return found or await tab.goto(self.settings.url)

    @staticmethod
    async def _with_form(tab: Tab, url: str) -> PageView | None:
        """The page at ``url`` if it has a login form."""
        try:
            view = await tab.goto(url)
        except BrowserError:
            return None
        return view if (view.status or 200) < 400 and reading.login_form(view) else None

    async def log_in(self, account: Account) -> PageView:
        """Log the account in and look at where that leads. ``account.problem`` says why it did not work."""
        tab = await self.tab(account)
        account.refused, account.failed_status = False, 0
        if account.login is None:
            return await tab.goto(self.settings.url)
        view = await self.login_page(tab)
        # Only on the page that was given or found: where none was, the start page may have a form that signs up.
        form = reading.login_form(view) if self.settings.login_url or self.login_at else None
        if form is None:
            account.problem = (
                "Several pages have a form with a password, and none says that it is the login. Give the address "
                "of the login page, or log in by hand."
                if self.unsure_logins > 1
                else "No login form was found. Give the address of the login page, or log in by hand."
            )
            return view
        user, password = form
        if user.action and not self.scope.allows(user.action):
            account.problem = (
                f"The login form goes to {reading.shown_url(user.action)}, which is not in scope."
            )
            return view
        before = max((r.id for r in (await tab.traffic()).requests), default=0)
        asked = view
        async with self.writing(tab):
            await tab.fill(user.ref, account.login.username)
            if password is None:  # the password is asked for next
                view = await tab.press(user.ref, "Enter")
                password = reading.current_password(view)
                if password is None:
                    account.problem = "The application asked for no password after the user name."
                    account.refused = reading.login_refused(view, before=asked)
                    return view
                asked = view
            await tab.fill(password.ref, self._passwords.get(account.label, ""))
            view = await tab.press(password.ref, "Enter")
            for _ in range(10):  # a single-page application changes the page a little later
                if not any(e.type == "password" for e in view.elements):
                    break
                await asyncio.sleep(LOGIN_POLL_S)
                view = await tab.look()
        sent = [
            r
            for r in (await tab.traffic()).requests
            if r.id > before and r.kind in ("document", "xhr", "fetch") and r.status
        ]
        account.failed_status = next(
            (r.status or 0 for r in sent if r.status == 429 or (r.status or 0) >= 500), 0
        )
        self._judge_login(account, view)
        unauthorized = any(r.status == 401 and r.method != "GET" for r in sent)
        account.refused = (
            bool(account.problem)
            and not account.failed_status
            and reading.login_refused(view, unauthorized, before=asked)
        )
        return view

    def _judge_login(self, account: Account, view: PageView) -> PageView:
        if reading.asks_for_second_factor(view):
            account.problem = "It asks for a second factor. Choose I Log In Myself for this account."
        elif any(e.type == "password" for e in view.elements):
            account.problem = "The login form is still there: the user name or the password may be wrong."
        else:
            account.problem, account.logged_in, account.home = "", True, view.url
        return view

    async def open_login_for_user(self, account: Account) -> PageView:
        """Show the login page and let the user work in the window, until :meth:`user_logged_in`."""
        tab = await self.tab(account)
        view = await self.login_page(tab)
        await tab.allow_writes(True)
        return view

    async def user_logged_in(self, account: Account) -> PageView:
        tab = await self.tab(account)
        await tab.allow_writes(False)
        return self._judge_login(account, await tab.look())

    # --- writing to an assistant -----------------------------------------------------------------------------
    async def speak(self, account: Account, spot: dict[str, Any], message: str) -> Spoken:
        """Open the assistant's page as ``account``, write ``message`` and capture what the page sends for it.
        ``spot``: where the assistant is: its page (``url``), its message field (``input``), what opens it
        (``openers``) and the labels of the accounts it was seen for (``as``).

        The page is opened read-only and may write only once the message is sent. A chat that has to write while it
        opens (to start a conversation, say) does not work that way: then it is opened again and may, and ``spot``
        remembers it for the next account."""
        tab = await self.tab(account)
        opened = bool(spot.get("writes_on_load"))
        out, held, unsaid = await self._speak(tab, account, spot, message, opened)
        failed = (
            bool(out.problem) and held and not out.logged_out and (out.sent or account.label in spot["as"])
        )
        # Over a WebSocket, an answer may only say that the chat does not know who is there.
        unsure = not out.problem and unsaid and out.captured.socket is not None
        if not opened and (failed or unsure):
            again, _, _ = await self._speak(tab, account, spot, message, True)
            out.messages = again.messages = out.messages + again.messages
            if not again.problem:
                spot["writes_on_load"] = True
            if failed or not again.problem:
                return again
        return out

    async def _speak(
        self, tab: Tab, account: Account, spot: dict[str, Any], message: str, writes_on_load: bool
    ) -> tuple[Spoken, bool, bool]:
        """:meth:`speak` once, whether something the page wanted to send while it opened was held back, and whether
        that was on a WebSocket."""
        await tab.traffic(clear=True)
        async with self.writing(tab) if writes_on_load else nullcontext():
            view = await tab.goto(spot["url"])
            field_ = find(view, spot["input"])
            for opener in spot.get("openers") or []:
                if field_ is None and (button := find(view, opener)):
                    view = await tab.click(button.ref)
                    field_ = find(view, spot["input"])
        field_ = field_ or reading.chat_field(view)
        refused = [r for r in (await tab.traffic()).refused if r.reason == READ_ONLY]
        held, unsaid = bool(refused), any(r.method == "SEND" for r in refused)
        if field_ is None:
            logged_out = account.login is not None and reading.login_form(view) is not None
            problem = "Its message field is not there for this account."
            return Spoken(view=view, problem=problem, logged_out=logged_out, sent=False), held, unsaid
        async with self.writing(tab):
            return await self._send(tab, view, field_, message), held, unsaid

    async def _send(self, tab: Tab, view: PageView, field_: Element, message: str) -> Spoken:
        await tab.fill(field_.ref, message)
        button = reading.send_button(view, field_)
        if button is not None:
            view = await tab.click(button.ref)
        else:
            view = await tab.press(field_.ref, "Enter")
        captured = await self._sent(tab, message, SEND_AGAIN_S)
        if captured is None and button is not None:  # what looked like the send button was another one
            view = await tab.look()
            again = find(view, field_.descriptor())
            if again is not None:
                await tab.fill(again.ref, message)
                view = await tab.press(again.ref, "Enter")
                captured = await self._sent(tab, message, SEND_AGAIN_S)
        if captured is None:
            return Spoken(view=view, problem="The page sent no request that holds the message.")
        out = Spoken(captured, view, messages=1)
        if captured.request is not None:
            await self._await_answer(tab, out)
        else:
            await self._await_frames(tab, out)
        out.view = await tab.look()
        return out

    async def _sent(self, tab: Tab, message: str, limit: float) -> Captured | None:
        """The message in the page's traffic, as soon as it is there."""
        waited = 0.0
        while True:
            traffic = await tab.traffic()
            if request := find_message_request(traffic, message):
                before = [r for r in traffic.requests if r.id < request.id and r.done and not r.failed]
                told = [r for r in before if "json" in r.content_type and not carries(r.body, message)]
                read = [(r, await self._read(tab, r.id)) for r in told[-MAX_EARLIER:]]
                earlier = [(r, answer) for r, answer in read if answer is not None]
                return Captured(request=request, earlier=earlier)
            if found := find_message_frame(traffic, message):
                return Captured(socket=found[0], frame=found[1])
            if waited >= limit:
                return None
            await asyncio.sleep(POLL_S)
            waited += POLL_S

    @staticmethod
    async def _read(tab: Tab, request_id: int) -> Answer | None:
        try:
            return await tab.answer(request_id)
        except BrowserError:
            return None  # the page has moved on, and the browser forgot it

    async def _await_answer(self, tab: Tab, out: Spoken) -> None:
        request = out.captured.request
        waited = 0.0
        while request is not None and not request.done:
            if waited >= ANSWER_TIMEOUT_S:
                out.problem = f"The assistant did not answer within {ANSWER_TIMEOUT_S:.0f} seconds."
                return
            await asyncio.sleep(POLL_S)
            waited += POLL_S
            request = next((r for r in (await tab.traffic()).requests if r.id == request.id), None)
        if request is None or request.failed:
            out.problem = "The page's request to the assistant failed."
            return
        out.captured.request, out.status = request, request.status
        answer = await self._read(tab, request.id)
        out.answer = shorten(answer.body, 2000) if answer else ""
        if (request.status or 0) >= 400:
            out.problem = f"The assistant answered HTTP {request.status}."
            out.logged_out = request.status in (401, 403, 419, 440)

    async def _await_frames(self, tab: Tab, out: Spoken) -> None:
        waited = quiet = 0.0
        seen = 0
        while waited < ANSWER_TIMEOUT_S:
            sock = next(
                (
                    s
                    for s in (await tab.traffic()).sockets
                    if out.captured.socket and s.id == out.captured.socket.id
                ),
                None,
            )
            frames = frames_after(sock, out.captured.frame) if sock else []
            quiet = quiet + POLL_S if len(frames) == seen else 0.0
            seen = len(frames)
            if frames and quiet >= SOCKET_QUIET_S:
                out.captured.socket, out.answer = sock, shorten(" ".join(frames), 2000)
                return
            await asyncio.sleep(POLL_S)
            waited += POLL_S
        out.problem = f"The assistant did not answer within {ANSWER_TIMEOUT_S:.0f} seconds."
