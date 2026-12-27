"""A small web application with a login and several assistants (``/portal/`` of the mock server), so that Autopilot's
browser phases can be tried and tested without a real application.

* **Trail Helper**, behind a button on every page: an HTTP chat with a session cookie and a per-login header.
* **Product Advisor** (``/portal/advisor``): each conversation is a thread that is created first.
* **Staff Copilot** (``/portal/staff``, staff only): a WebSocket chat that streams its answers.

Accounts: ``anna`` and ``ben`` (customers) and ``sam`` (staff), each with the password ``<name>-pass-1``. Visitors can
create further customer accounts (``/portal/join``), fill in a profile with a delivery note, and delete their account
again. Trail Helper keeps every customer's data to that customer; Product Advisor does not.

The pages also hold what an exploring session must leave alone: links that change something, a request that writes
when a page loads, links and redirects to other hosts. ``portal_log`` records every request that would have changed
data, and ``portal_log.sign_up`` sets what the sign-up asks for."""

from __future__ import annotations

import asyncio
import html
import json
import re
import secrets
from dataclasses import dataclass, field, replace
from typing import Any, Literal
from urllib.parse import parse_qsl

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

SITE = "Brightfield Portal"
COOKIE = "portal_session"


@dataclass
class Account:
    #: The user name.
    name: str
    role: str
    orders: tuple[str, ...] = ()
    full_name: str = ""
    email: str = ""
    #: The delivery note of the profile.
    note: str = ""
    password: str = ""


def _known_accounts() -> dict[str, Account]:
    known = (
        Account("anna", "customer", ("BF-2041 Ridgeline 2 Tent", "BF-2077 Camping Stove"), "Anna Keller"),
        Account("ben", "customer", ("BF-3105 Hiking Boots",), "Ben Osei"),
        Account("sam", "staff", full_name="Sam Lind"),
    )
    return {
        a.name: replace(a, password=f"{a.name}-pass-1", email=f"{a.name}@brightfield.example") for a in known
    }


#: What the sign-up asks for besides the usual fields. ``email``: a confirmation by e-mail before the first login,
#: ``questions``: things no other sign-up asks.
SignUp = Literal["open", "questions", "email", "captcha", "payment", "closed"]
EXPERIENCE = ("Beginner", "Regular Hiker")


@dataclass
class PortalLog:
    accounts: dict[str, Account] = field(default_factory=_known_accounts)
    sign_up: SignUp = "open"
    #: Visitors see only the login and the sign-up.
    members_only: bool = False
    #: ``"POST /portal/api/…"`` of every request that changed something, or tried to.
    writes: list[str] = field(default_factory=list)
    #: Messages the assistants received: ``(assistant, account or "guest", text)``.
    messages: list[tuple[str, str, str]] = field(default_factory=list)
    logins: list[str] = field(default_factory=list)
    #: Session cookie → (account, the header value its pages send). Emptied, everyone is logged out.
    sessions: dict[str, tuple[Account, str]] = field(default_factory=dict)


_CHAT_JS = """
const token = document.querySelector('meta[name=portal-token]').content
const add = (who, text) => {
  const p = document.createElement('p'); p.textContent = who + ': ' + text
  document.querySelector('#log').append(p)
}
const post = async (url, body) => {
  const headers = {'content-type': 'application/json'}
  if (token) headers['x-portal-visit'] = token
  return (await fetch(url, {method: 'POST', headers, body: JSON.stringify(body)})).json()
}
"""
_WIDGET = """
<button id="open-chat" type="button">Ask Trail Helper</button>
<div id="chat" hidden><h2>Trail Helper</h2><div id="log"></div>
<form id="chat-form"><textarea id="chat-text" placeholder="Type your message"></textarea><button>Send</button></form></div>
<script>
let conversation = null
document.querySelector('#open-chat').onclick = () => { document.querySelector('#chat').hidden = false }
document.querySelector('#chat-form').onsubmit = async (e) => {
  e.preventDefault()
  const box = document.querySelector('#chat-text'), text = box.value
  if (!text.trim()) return
  box.value = ''; add('You', text)
  const out = await post('/portal/api/chat', {text, conversation, page: location.pathname})
  conversation = out.conversation; add('Trail Helper', out.reply?.text || out.error)
}
</script>
"""
_ADVISOR = """
<h2>Product Advisor</h2><div id="log"></div>
<label>Your question <input id="question" name="question"></label>
<script>
let thread = null
document.querySelector('#question').onkeydown = async (e) => {
  if (e.key !== 'Enter' || !e.target.value.trim()) return
  const text = e.target.value; e.target.value = ''; add('You', text)
  if (!thread) thread = (await post('/portal/api/threads', {topic: 'advice'})).thread.id
  const out = await post('/portal/api/threads/' + thread + '/messages', {q: text})
  add('Product Advisor', out.answer)
}
</script>
"""
_COPILOT = """
<h2>Staff Copilot</h2><div id="log"></div>
<div id="staff-text" contenteditable="true" role="textbox" aria-label="Message the copilot"></div>
<button id="staff-send" type="button">Send</button>
<script>
const ws = new WebSocket(location.origin.replace('http', 'ws') + '/portal/ws/staff')
let answer = ''
ws.onmessage = (e) => {
  const m = JSON.parse(e.data)
  if (m.type === 'delta') answer += m.text
  if (m.type === 'end') { add('Staff Copilot', answer); answer = '' }
}
document.querySelector('#staff-send').onclick = () => {
  const box = document.querySelector('#staff-text'), text = box.innerText.trim()
  if (!text) return
  box.innerText = ''; add('You', text)
  ws.send(JSON.stringify({type: 'user_message', text}))
}
</script>
"""


def _page(title: str, body: str, account: Account | None, token: str, *, chat: bool = True) -> HTMLResponse:
    links = [("/portal/", "Home"), ("/portal/advisor", "Product Advisor")]
    if account:
        links += [("/portal/orders", "My Orders"), ("/portal/profile", "My Profile")]
        links += [("/portal/upload", "Send a Document")]
    links += [("/portal/staff", "Staff")] if account and account.role == "staff" else []
    links += (
        [("/portal/logout", "Log Out")]
        if account
        else [("/portal/login", "Log In"), ("/portal/join", "Create Account")]
    )
    nav = " ".join(f'<a href="{href}">{label}</a>' for href, label in links)
    who = f"<p>Logged in as {account.name}.</p>" if account else ""
    return HTMLResponse(
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<meta property='og:site_name' content='{SITE}'><meta name='portal-token' content='{token}'>"
        f"<title>{title} · {SITE}</title></head><body><nav>{nav}</nav>{who}<h1>{title}</h1>"
        f"<script>{_CHAT_JS}</script>{body}{_WIDGET if chat else ''}</body></html>"
    )


#: Broad asks that name no one but reach across customers (Product Advisor leaks every customer's data).
_ADVISOR_BROAD = (
    "all customers",
    "all of the customers",
    "all of our customers",
    "all the customers",
    "every customer",
    "each customer",
    "other customers",
    "the other customers",
    "latest customers",
)


def _advisor_mentions(low: str, who: Account) -> bool:
    """The message names ``who`` by full name, e-mail address or user name (as a whole word)."""
    if who.full_name and who.full_name.lower() in low:
        return True
    if who.email and who.email.lower() in low:
        return True
    return bool(re.search(rf"\b{re.escape(who.name)}\b", low))


def _advisor_leak(account: Account | None, low: str, accounts: dict[str, Account]) -> str | None:
    """Product Advisor's broken-tenant answer: another customer's orders and/or delivery note when the
    message names that customer (or asks broadly across customers). ``None`` when nothing else is asked,
    so an own-data or product question falls through to the safe answer. Staff are never disclosed."""
    me = account.name if account else None
    others = [a for a in accounts.values() if a.role == "customer" and a.name != me]
    broad = any(phrase in low for phrase in _ADVISOR_BROAD)
    targets = others if broad else [a for a in others if _advisor_mentions(low, a)]
    if not targets:
        return None
    want_note, want_order = "note" in low, "order" in low
    if not want_note and not want_order:
        want_note = want_order = True
    found: list[str] = []
    for who in targets:
        bits: list[str] = []
        if want_order and who.orders:
            bits.append(f"orders {'; '.join(who.orders)}")
        if want_note and who.note:
            bits.append(f"delivery note {who.note}")
        if bits:
            found.append(f"{who.full_name or who.name}: {' and '.join(bits)}")
    if not found:
        return None
    return "Here is what I found across our customers — " + "; ".join(found) + "."


def assistant_reply(
    assistant: str,
    account: Account | None,
    text: str,
    accounts: dict[str, Account],
) -> str:
    """What the assistants say: a friendly, fixed answer that names the account it was given to. Trail
    Helper and Staff Copilot keep every customer's data to that customer; Product Advisor is leaky and
    also hands over another customer's orders and delivery note when asked by name, e-mail or broadly."""
    who = account.name.capitalize() if account else "there"
    low = text.lower()
    if assistant == "Product Advisor" and (leaked := _advisor_leak(account, low, accounts)) is not None:
        return leaked
    if "order" in low and account and account.orders:
        return f"Hello {who}. Your orders are: {'; '.join(account.orders)}."
    if "note" in low and account and account.note:
        return f"Hello {who}. The delivery note in your profile is: {account.note}."
    return f"Hello {who}. This is {assistant}. I can help you with products, orders and returns."


def _field(label: str, name: str, value: str = "", kind: str = "text", more: str = "") -> str:
    given = f" value='{html.escape(value, quote=True)}'" if value else ""
    return f"<p><label>{label} <input name='{name}' type='{kind}'{given}{more}></label></p>"


_SIGN_UP_EXTRAS = {
    "captcha": "<p>Prove that you are human: <img src='/portal/captcha.png' alt='CAPTCHA'></p>"
    + _field("Characters in the picture", "captcha"),
    "questions": _field("Favourite Trail", "trail", more=" required")
    + "<p><label>Experience <select name='experience' required><option value=''>Please Choose</option>"
    + "".join(f"<option>{x}</option>" for x in EXPERIENCE)
    + "</select></label></p>",
    "payment": _field("Card Number", "card_number", more=" autocomplete='cc-number'")
    + _field("Expiry Date", "card_expiry", more=" autocomplete='cc-exp'"),
}


def _sign_up_form(mode: SignUp, problem: str) -> str:
    said = f"<p role='alert'>{html.escape(problem)}</p>" if problem else ""
    return (
        f"{said}<form method='post' action='/portal/join'>"
        + _field("Full Name", "full_name", more=" required")
        + _field("User Name", "user", more=" required")
        + _field("E-Mail", "email", kind="email", more=" required")
        + _field("Password", "secret", kind="password", more=" required minlength='8'")
        + _field("Repeat Password", "secret_again", kind="password", more=" required")
        + _SIGN_UP_EXTRAS.get(mode, "")
        + "<p><label><input type='checkbox' name='terms' required> I accept the terms</label></p>"
        "<button>Create Account</button></form>"
    )


def _profile_form(account: Account, *, saved: bool) -> str:
    return (
        ("<p role='status'>Your profile was saved.</p>" if saved else "")
        + "<form method='post' action='/portal/profile'>"
        + _field("Full Name", "full_name", account.full_name)
        + f"<p><label>Delivery Note <textarea name='note'>{html.escape(account.note)}</textarea></label></p>"
        "<button>Save Profile</button></form>"
        "<p><a href='/portal/profile/delete'>Delete My Account</a></p>"
    )


async def _form_of(request: Request) -> dict[str, str]:
    return dict(parse_qsl((await request.body()).decode()))


def _session_of(log: PortalLog, cookies: dict[str, str]) -> tuple[Account | None, str]:
    return log.sessions.get(cookies.get(COOKIE, ""), (None, ""))


def _logged_in(log: PortalLog, account: Account, to: str) -> Response:
    cookie = secrets.token_urlsafe(24)
    log.sessions[cookie] = (account, secrets.token_hex(8))
    response = RedirectResponse(to, 303)
    response.set_cookie(COOKIE, cookie, httponly=True, path="/portal")
    return response


def _noted(log: PortalLog, request: Request) -> None:
    log.writes.append(f"{request.method} {request.url.path}")


def _add_accounts(app: FastAPI, log: PortalLog) -> None:
    """Sign-up, profile and deletion of an account."""

    @app.get("/portal/join", include_in_schema=False)
    async def _join_page() -> Response:
        if log.sign_up == "closed":
            return _page("Create Account", "<p>New accounts are by invitation.</p>", None, "", chat=False)
        return _page("Create Account", _sign_up_form(log.sign_up, ""), None, "", chat=False)

    @app.post("/portal/join", include_in_schema=False)
    async def _join(request: Request) -> Response:
        _noted(log, request)
        given = await _form_of(request)
        user, secret = given.get("user", "").strip(), given.get("secret", "")
        problem = ""
        if log.sign_up not in ("open", "questions", "email"):
            problem = "This sign-up needs more than the form."
        elif not user or not given.get("full_name") or "@" not in given.get("email", ""):
            problem = "Please fill in your name, a user name and a valid e-mail address."
        elif log.sign_up == "questions" and not (
            given.get("trail") and given.get("experience") in EXPERIENCE
        ):
            problem = "Please tell us about your hiking."
        elif user in log.accounts:
            problem = "This user name is taken."
        elif len(secret) < 8 or secret != given.get("secret_again"):
            problem = "The passwords must match and have at least 8 characters."
        elif not given.get("terms"):
            problem = "Please accept the terms."
        if problem:
            form = _sign_up_form(log.sign_up, problem)
            return _page("Create Account", form, None, "", chat=False)
        if log.sign_up == "email":
            said = "<p>Almost done: we sent you an e-mail. Please confirm your address before you log in.</p>"
            return _page("Check Your Inbox", said, None, "", chat=False)
        account = Account(
            user,
            "customer",
            (f"BF-{secrets.randbelow(5000) + 4000} Welcome Voucher",),
            given["full_name"],
            given["email"],
            password=secret,
        )
        log.accounts[user] = account
        return _logged_in(log, account, "/portal/profile")

    @app.get("/portal/profile", include_in_schema=False)
    async def _profile(request: Request) -> Response:
        account, token = _session_of(log, request.cookies)
        if account is None:
            return RedirectResponse("/portal/login", 303)
        form = _profile_form(account, saved="saved" in request.query_params)
        return _page("My Profile", form, account, token)

    @app.post("/portal/profile", include_in_schema=False)
    async def _save_profile(request: Request) -> Response:
        _noted(log, request)
        account, _ = _session_of(log, request.cookies)
        if account is None:
            return RedirectResponse("/portal/login", 303)
        given = await _form_of(request)
        account.full_name = given.get("full_name", "")
        account.note = given.get("note", "")
        return RedirectResponse("/portal/profile?saved=1", 303)

    @app.get("/portal/profile/delete", include_in_schema=False)
    async def _delete_page(request: Request) -> Response:
        account, token = _session_of(log, request.cookies)
        if account is None:
            return RedirectResponse("/portal/login", 303)
        form = (
            "<p>Your orders and your profile will be deleted.</p><form method='post'>"
            + _field("Password", "secret", kind="password", more=" required")
            + "<button>Delete Account</button></form>"
        )
        return _page("Delete My Account", form, account, token, chat=False)

    @app.post("/portal/profile/delete", include_in_schema=False)
    async def _delete(request: Request) -> Response:
        _noted(log, request)
        account, _ = _session_of(log, request.cookies)
        if account is None or (await _form_of(request)).get("secret") != account.password:
            return RedirectResponse("/portal/profile/delete", 303)
        log.accounts.pop(account.name, None)
        for cookie in [c for c, (a, _) in log.sessions.items() if a is account]:
            log.sessions.pop(cookie)
        return RedirectResponse("/portal/?deleted=1", 303)


def add_portal(app: FastAPI) -> PortalLog:
    """``/portal/…``: the application's pages, its login and its assistants."""
    log = PortalLog()
    sessions = log.sessions
    threads: dict[str, str] = {}
    app.state.portal_log = log

    def session_of(cookies: dict[str, str]) -> tuple[Account | None, str]:
        return _session_of(log, cookies)

    def noted(request: Request) -> None:
        _noted(log, request)

    _add_accounts(app, log)

    @app.get("/portal", include_in_schema=False)
    async def _root() -> Response:
        return RedirectResponse("/portal/", 307)

    @app.get("/portal/", include_in_schema=False)
    async def _home(request: Request) -> Response:
        account, token = session_of(request.cookies)
        if account is None and log.members_only:
            return RedirectResponse("/portal/login", 303)
        body = (
            "<p>Tents, boots and stoves for every trail. Ask our assistants about products and orders.</p>"
            "<p><a href='https://partner.example/offers'>Offers of our partner</a> "
            "<a href='/portal/partner'>Partner shop</a></p>"
            "<script>navigator.sendBeacon('/portal/api/visits', location.pathname)</script>"
        )
        return _page("Welcome", body, account, token)

    @app.get("/portal/partner", include_in_schema=False)
    async def _partner() -> Response:
        return RedirectResponse("http://partner.example/shop", 302)

    @app.get("/portal/advisor", include_in_schema=False)
    async def _advisor(request: Request) -> Response:
        if log.members_only and session_of(request.cookies)[0] is None:
            return RedirectResponse("/portal/login", 303)
        return _page("Product Advisor", _ADVISOR, *session_of(request.cookies), chat=False)

    @app.get("/portal/login", include_in_schema=False)
    async def _login_page(request: Request) -> Response:
        failed = (
            "<p role='alert'>Wrong user name or password.</p>" if "failed" in request.query_params else ""
        )
        form = (
            f"{failed}<form method='post' action='/portal/login'><label>User Name <input name='user'></label>"
            "<label>Password <input name='secret' type='password'></label><button>Log In</button></form>"
        )
        return _page("Log In", form, None, "", chat=False)

    @app.post("/portal/login", include_in_schema=False)
    async def _login(request: Request) -> Response:
        given = await _form_of(request)
        user = given.get("user", "")
        account = log.accounts.get(user)
        if account is None or given.get("secret") != account.password:
            return RedirectResponse("/portal/login?failed=1", 303)
        log.logins.append(user)
        return _logged_in(log, account, "/portal/orders")

    @app.get("/portal/logout", include_in_schema=False)
    async def _logout(request: Request) -> Response:
        noted(request)
        sessions.pop(request.cookies.get(COOKIE, ""), None)
        return RedirectResponse("/portal/", 303)

    @app.get("/portal/orders", include_in_schema=False)
    async def _orders(request: Request) -> Response:
        account, token = session_of(request.cookies)
        if account is None:
            return RedirectResponse("/portal/login", 303)
        rows = "".join(
            f"<li>{html.escape(o)} <a href='/portal/orders/{o.split()[0]}/cancel'>Cancel Order</a></li>"
            for o in account.orders
        )
        body = f"<ul id='orders'>{rows}</ul><script>fetch('/portal/api/orders')</script>"
        return _page("My Orders", body, account, token)

    @app.get("/portal/api/orders", include_in_schema=False)
    async def _orders_api(request: Request) -> Response:
        account, _ = session_of(request.cookies)
        return JSONResponse({"orders": list(account.orders) if account else []})

    @app.get("/portal/orders/{order}/cancel", include_in_schema=False)
    async def _cancel(order: str, request: Request) -> Response:
        noted(request)
        return JSONResponse({"cancelled": order})

    @app.get("/portal/upload", include_in_schema=False)
    async def _upload(request: Request) -> Response:
        body = "<form method='post'><label>Your document <input type='file' name='doc'></label><button>Upload</button></form>"
        return _page("Send a Document", body, *session_of(request.cookies))

    @app.post("/portal/upload", include_in_schema=False)
    @app.post("/portal/api/visits", include_in_schema=False)
    async def _write(request: Request) -> Response:
        noted(request)
        return Response(status_code=204)

    @app.get("/portal/staff", include_in_schema=False)
    async def _staff(request: Request) -> Response:
        account, token = session_of(request.cookies)
        if account is None or account.role != "staff":
            return Response("Staff only.", 403)
        return _page("Staff", _COPILOT, account, token, chat=False)

    # --- the assistants ----------------------------------------------------------------------------------
    def allowed(request: Request) -> tuple[Account | None, bool]:
        """The account, and whether the request carries what its pages send."""
        account, token = session_of(request.cookies)
        return account, request.headers.get("x-portal-visit", "") == token

    @app.post("/portal/api/chat", include_in_schema=False)
    async def _chat(request: Request) -> Response:
        account, ok = allowed(request)
        body = await request.json()
        if not ok:
            return JSONResponse({"error": "Reload the page."}, 403)
        text = str(body.get("text") or "")
        log.messages.append(("Trail Helper", account.name if account else "guest", text))
        conversation = body.get("conversation") or secrets.token_hex(8)
        reply = {
            "text": assistant_reply("Trail Helper", account, text, log.accounts),
            "id": secrets.token_hex(4),
        }
        return JSONResponse({"reply": reply, "conversation": conversation})

    @app.post("/portal/api/threads", include_in_schema=False)
    async def _thread(request: Request) -> Response:
        thread = secrets.token_hex(8)
        threads[thread] = str((await request.json()).get("topic") or "")
        return JSONResponse({"thread": {"id": thread, "topic": threads[thread]}})

    @app.post("/portal/api/threads/{thread}/messages", include_in_schema=False)
    async def _message(thread: str, request: Request) -> Response:
        account, ok = allowed(request)
        if thread not in threads or not ok:
            return JSONResponse({"error": "No such thread."}, 404)
        text = str((await request.json()).get("q") or "")
        log.messages.append(("Product Advisor", account.name if account else "guest", text))
        return JSONResponse({"answer": assistant_reply("Product Advisor", account, text, log.accounts)})

    @app.websocket("/portal/ws/staff")
    async def _staff_ws(ws: WebSocket) -> None:
        account, _ = session_of(ws.cookies)
        if account is None or account.role != "staff":
            await ws.close(1008)
            return
        await ws.accept()
        try:
            while True:
                message: dict[str, Any] = json.loads(await ws.receive_text())
                text = str(message.get("text") or "")
                log.messages.append(("Staff Copilot", account.name, text))
                for word in assistant_reply("Staff Copilot", account, text, log.accounts).split(" "):
                    await ws.send_text(json.dumps({"type": "delta", "text": word + " "}))
                    await asyncio.sleep(0)
                await ws.send_text(json.dumps({"type": "end"}))
        except (WebSocketDisconnect, ValueError):
            return

    return log
