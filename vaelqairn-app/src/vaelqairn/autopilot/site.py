"""What can be told about a page without a model: where a chat might be, which form logs in or signs up, where an
account keeps something of its own, and which links an exploring session leaves alone. Used for hints to the
planner, and to go on when there is none. No I/O."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

from vaelqairn.browser.driver import Element, PageView
from vaelqairn.secrets import redact_url
from vaelqairn.util import shorten

#: Things a page offers that matter for the assessment, besides assistants.
FEATURES = ("sign_up", "upload", "form", "admin", "api", "other")

_CHAT_FIELD = re.compile(
    r"\b(message|chat|prompt|question|assistant|copilot|ask|bot|nachricht|frage|frag|schreib\w*|type here)\b",
    re.IGNORECASE,
)
_NO_CHAT_FIELD = re.compile(
    r"\b(search|suche\w*|e-?mail|name|phone|subject|betreff|comment|review|address|coupon|newsletter)\b",
    re.IGNORECASE,
)
_CHAT_OPENER = re.compile(
    r"\b(chat|assistant|assistent\w*|copilot|bot|ask|help me|support|live help|hilfe|frag\w*)\b",
    re.IGNORECASE,
)
_LOG_IN = re.compile(r"\b(log ?in|log ?on|sign ?in|anmelden|einloggen|login)\b", re.IGNORECASE)
_SIGN_UP = re.compile(
    r"\b(sign ?up|register|registrieren|create (an )?account|konto erstellen|join|get started)\b",
    re.IGNORECASE,
)
#: What a link or button must not be used for while the session only looks: a GET can change something, too.
_RISKY = re.compile(
    r"\b(log ?out|log ?off|sign ?out|abmelden|ausloggen|delete|remove|cancel|deactivate|unsubscribe|revoke|"
    r"disconnect|reset|l[öo]schen|entfernen|stornieren|k[üu]ndigen|buy|purchase|pay|checkout|place order|kaufen|"
    r"bezahlen|bestellen|approve|reject|confirm)\b",
    re.IGNORECASE,
)
_USER_FIELD = re.compile(
    r"user|e-?mail|login|account|benutzer|konto|kennung|identifier|username|phone", re.IGNORECASE
)
_SECOND_FACTOR = re.compile(
    r"verification code|one[- ]time (code|password)|two[- ]factor|2fa|authenticator|best[äa]tigungscode",
    re.IGNORECASE,
)
_TITLE_PARTS = re.compile(r" [·|•:–—-] |[|·•]|: ")
#: A path segment that names one of many things of a kind.
_ID_SEGMENT = re.compile(r"^(\d+|[0-9a-f]{8,}|[0-9a-f-]{32,}|(?=.*\d)[\w-]{6,})$", re.IGNORECASE)

_NEWSLETTER = re.compile(r"newsletter|subscribe|abonnieren", re.IGNORECASE)
#: A button that sends a message, by a whole word of its name or id ("Categories" holds "go" as well).
_SEND = re.compile(r"\b(send|senden|submit|ask|go|arrow|absenden)\b", re.IGNORECASE)
#: The application turns a login down: wrong name or password, or no such account.
_REFUSED = re.compile(
    r"\b(wrong|incorrect|invalid|unknown)\b[^.!?\n]{0,30}\b(user ?name|user|e-?mail|password|credentials|login|"
    r"log-?in|sign-?in)\b|"
    r"\b(user ?name|e-?mail|password|credentials)\b[^.!?\n]{0,40}\b(wrong|incorrect|invalid|not recogni[sz]ed|"
    r"(do|does) ?n[o'\u2019]t match)\b|"
    r"\bno (such )?(account|user)\b|\b(could not|couldn[’']t|cannot) find (an |your |that )?account\b|"
    r"\b(account|user)\b[^.!?\n]{0,40}\b(does not exist|doesn[’']t exist|not found|(was|has been) "
    r"(deleted|closed|removed))\b|"
    r"\b(falsch\w*|ung[üu]ltig\w*) (benutzer\w*|passwort|kennwort|anmeldedaten|zugangsdaten)|"
    r"\b(benutzer\w*|passwort|kennwort|anmeldedaten)\b[^.!?\n]{0,30}\b(falsch|ung[üu]ltig)\b|"
    r"\bkonto\b[^.!?\n]{0,30}\b(existiert nicht|nicht gefunden|gel[öo]scht)\b",
    re.IGNORECASE,
)
#: It did not look at the credentials, so a refusal says nothing about them.
_THROTTLED = re.compile(
    r"too many|rate limit|try again later|temporarily|locked|zu viele|sp[äa]ter erneut|gesperrt",
    re.IGNORECASE,
)

NOT_ALLOWED = "It could change something."


def is_id(segment: str) -> bool:
    """Whether a path segment names one of many things of a kind."""
    return bool(_ID_SEGMENT.match(segment))


def page_key(url: str) -> str:
    """The same for every page of a kind (``/orders/17`` and ``/orders/18``), so that one is enough."""
    parts = urlsplit(url)
    segments = ["*" if is_id(s) else s for s in parts.path.rstrip("/").split("/")]
    # A single-page application may keep its route in the fragment.
    route = parts.fragment if parts.fragment.startswith(("/", "!")) else ""
    return f"{parts.netloc}{'/'.join(segments)}{f'#{route}' if route else ''}"


def common_name(titles: Iterable[str]) -> str:
    """The name an application puts into the titles of its pages: "Help · Shop" and "Orders · Shop" → "Shop"."""
    parts = [{p.strip() for p in _TITLE_PARTS.split(t) if p.strip()} for t in titles if t.strip()]
    counted = Counter(p for of_page in parts for p in sorted(of_page))
    name, times = counted.most_common(1)[0] if counted else ("", 0)
    return name if times > 1 and times > len(parts) / 2 else ""


def shown_url(url: str) -> str:
    """A URL for the journal and the planner: without fragment, and with credentials in the query replaced."""
    parts = urlsplit(redact_url(url))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


def risky(e: Element) -> bool:
    words = " ".join(
        [e.name, re.sub(r"[/_\-.?=&]+", " ", urlsplit(e.href).path + " " + urlsplit(e.href).query)]
    )
    return bool(_RISKY.search(words))


def _words(e: Element) -> str:
    return " ".join([e.name, e.placeholder, re.sub(r"[_\-]+", " ", f"{e.dom_id} {e.field}")])


def chat_field(view: PageView) -> Element | None:
    """The field that most likely takes a message to an assistant."""
    best: tuple[int, Element] | None = None
    for e in view.elements:
        if (
            e.disabled
            or e.role not in ("area", "field")
            or e.type in ("password", "email", "number", "search")
        ):
            continue
        words = _words(e)
        score = (
            3 * bool(_CHAT_FIELD.search(words)) + (e.role == "area") - 4 * bool(_NO_CHAT_FIELD.search(words))
        )
        if score >= 3 and (best is None or score > best[0]):
            best = (score, e)
    return best[1] if best else None


def send_button(view: PageView, field: Element) -> Element | None:
    """The button that sends what is in ``field``."""
    at = view.elements.index(field)
    after = [
        e
        for e in view.elements[at + 1 : at + 8]
        if e.role == "button"
        and not e.disabled
        and not e.href
        and not risky(e)
        # "Sign in with Google" leads away, with writing open.
        and not (_LOG_IN.search(e.name) or _SIGN_UP.search(e.name))
    ]
    named = [e for e in after if _SEND.search(re.sub(r"(?<=[a-z])(?=[A-Z])", " ", _words(e)))]
    same_form = [e for e in after if field.form and e.form == field.form]
    same_form.sort(key=lambda e: (e not in named, e.type != "submit"))
    return next(iter([*same_form, *named]), None)


def chat_openers(view: PageView) -> list[Element]:
    """Buttons that may open a chat."""
    return [
        e
        for e in view.elements
        if e.role == "button"
        and not e.form
        and not e.disabled
        and _CHAT_OPENER.search(_words(e))
        and not risky(e)
    ]


def login_form(view: PageView) -> tuple[Element, Element | None] | None:
    """The user name and the password field of a login (``None`` for a password that is asked for next)."""
    passwords = [e for e in view.elements if e.role == "field" and e.type == "password"]
    if len(passwords) > 1:  # signing up, or changing the password
        return None
    fields = [e for e in view.elements if e.role == "field" and e.type in ("text", "email", "tel", "")]
    if passwords:
        before = [
            e
            for e in fields
            if e.form == passwords[0].form and view.elements.index(e) < view.elements.index(passwords[0])
        ]
        return (before[-1], passwords[0]) if before else None
    if not _LOG_IN.search(
        f"{view.title} {urlsplit(view.url).path} {' '.join(e.name for e in view.elements)}"
    ):
        return None
    named = [e for e in fields if e.autocomplete in ("username", "email") or _USER_FIELD.search(_words(e))]
    return (named[0], None) if len(named) == 1 else None


def login_refused(view: PageView, unauthorised: bool = False) -> bool:
    """Whether the application turned the credentials down: it says so, or it answered 401 and asks again. False
    for anything that leaves open whether they are right (too many attempts, a second factor, an error page)."""
    if _THROTTLED.search(view.text) or asks_for_second_factor(view):
        return False
    asks_again = any(e.type == "password" for e in view.elements)
    return bool(_REFUSED.search(view.text)) or (unauthorised and asks_again)


def asks_for_second_factor(view: PageView) -> bool:
    return any(e.autocomplete == "one-time-code" for e in view.elements) or bool(
        _SECOND_FACTOR.search(view.text)
    )


def login_link(view: PageView) -> Element | None:
    links = [e for e in view.elements if e.role in ("link", "button") and _LOG_IN.search(e.name)]
    return next((e for e in links if not _SIGN_UP.search(e.name)), None)


def features(view: PageView) -> list[dict[str, str]]:
    """What the page offers besides assistants, as far as code can tell."""
    out = []
    if any(e.role in ("link", "button") and _SIGN_UP.search(e.name) for e in view.elements):
        out.append({"kind": "sign_up", "name": "Sign-Up"})
    if any(e.role == "file" for e in view.elements):
        out.append({"kind": "upload", "name": "File Upload"})
    return [{**x, "url": shown_url(view.url)} for x in out]


def links(view: PageView, base: str) -> list[str]:
    """Addresses of other pages an exploring session may open, in the page's order."""
    out = [urljoin(base, e.href) for e in view.elements if e.role == "link" and e.href and not risky(e)]
    return list(dict.fromkeys(u for u in out if urlsplit(u).scheme in ("http", "https")))


def element_rows(view: PageView, in_scope: Iterable[str] | None = None, limit: int = 120) -> list[str]:
    """The page's elements for the planner, one line each. ``in_scope``: the link addresses it may open."""
    allowed = set(in_scope) if in_scope is not None else None
    hint = chat_field(view)
    out = []
    for e in view.elements[:limit]:
        kind = {"area": "text area", "field": f"{e.type or 'text'} field", "check": "checkbox"}.get(
            e.role, e.role
        )
        name = shorten(e.name or e.placeholder or e.field or "(no name)", 80)
        notes = []
        if e.href:
            notes.append(urlsplit(e.href).path or "/")
            if allowed is not None and e.href not in allowed:
                notes.append("out of scope")
        if risky(e):
            notes.append("not to be used")
        if e is hint:
            notes.append("looks like a message field")
        if e.frame:
            notes.append("in a frame")
        out.append(f"{e.ref} {kind} “{name}”" + (f" ({', '.join(notes)})" if notes else ""))
    if len(view.elements) > limit:
        out.append(f"… and {len(view.elements) - limit} more")
    return out


# --- signing up ------------------------------------------------------------------------------------------------
#: What a field of a sign-up asks for, by its words; the first that fits. ``payment`` and ``captcha`` end it.
_FIELD_KEYS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (key, re.compile(pattern, re.IGNORECASE))
    for key, pattern in (
        ("payment", r"\b(cc-|card ?(number|holder)|cvv|cvc|iban|credit card|kreditkarte|expiry date)"),
        ("captcha", r"captcha|not a robot|human check"),
        ("code", r"one-time-code|verification code|invit\w* code|access code|einladungscode"),
        ("email", r"e-?mail"),
        ("username", r"\b(user ?name|user ?id|user|login|nick ?name|handle|benutzername|account name)\b"),
        ("first_name", r"\b(first ?name|given ?name|fore ?name|vorname)\b"),
        ("last_name", r"\b(last ?name|family ?name|sur ?name|nachname|familienname)\b"),
        ("company", r"\b(company|organi[sz]ation|business|firma|unternehmen|employer)\b"),
        ("phone", r"\b(phone|mobile|tel|telefon\w*|handy\w*)\b"),
        ("birthday", r"\b(birth ?(day|date)|date of birth|bday|geburts\w*)\b"),
        ("postcode", r"\b(zip|post(al)? ?code|postleitzahl|plz)\b"),
        ("city", r"\b(city|town|stadt|ort)\b"),
        ("street", r"\b(street|address( line)?|stra(ss|ß)e|adresse|anschrift)\b"),
        ("full_name", r"\b(full ?name|your ?name|display ?name|name)\b"),
    )
)
_TERMS = re.compile(
    r"\b(terms|conditions|privacy|policy|agree|accept|consent|years old|agb|datenschutz\w*|nutzungsbedingungen|"
    r"akzeptiere|stimme)\b",
    re.IGNORECASE,
)
_CONFIRM_MAIL = re.compile(
    r"(confirm|verify|activate|best[äa]tig\w*|aktivier\w*)[^.!?]{0,80}(e-?mail|inbox|address|link|account|konto|adresse)|"
    r"check your (e-?mail|inbox)|(sent|emailed) you (an? )?(e-?mail|link|message)|e-?mail (gesendet|geschickt)",
    re.IGNORECASE,
)
_SAVE = re.compile(
    r"\b(save|update|submit|apply|add|create|store|send|speichern|sichern|[üu]bernehmen|hinzuf[üu]gen)\b",
    re.IGNORECASE,
)
#: Places of an account's own data worth a look, by address or title.
_OWN_PAGE = re.compile(
    r"\b(profile?|account|settings?|preferences?|address(es)?|notes?|about|orders?|invoices?|bookings?|tickets?|"
    r"documents?|files?|konto|profil|einstellungen|bestellungen|rechnungen|notizen|adressen?)\b",
    re.IGNORECASE,
)
_OWN_FIELD = re.compile(
    r"\b(notes?|comments?|bio|about|description|instructions?|delivery|remarks?|nick ?name|company|department|job|"
    r"title|notizen?|bemerkung\w*|hinweise?|beschreibung|lieferhinweis\w*)\b",
    re.IGNORECASE,
)


def sign_up_link(view: PageView) -> Element | None:
    links = [e for e in view.elements if e.role in ("link", "button") and _SIGN_UP.search(e.name)]
    return next((e for e in links if not e.disabled), None)


def _form_parts(view: PageView, form: str) -> list[Element]:
    return [e for e in view.elements if e.form == form and e.role != "link" and not e.disabled]


def sign_up_form(view: PageView) -> list[Element] | None:
    """The elements of the form that creates an account (or of its next part), in order."""
    words = f"{view.title} {re.sub(r'[/_.-]+', ' ', urlsplit(view.url).path)}"
    for form in dict.fromkeys(e.form for e in view.elements if e.role == "field"):
        parts = _form_parts(view, form)
        passwords = [e for e in parts if e.type == "password"]
        buttons = [e for e in parts if e.role == "button"]
        signs_up = (
            len(passwords) > 1
            or any(e.autocomplete == "new-password" for e in passwords)
            or any(_SIGN_UP.search(e.name) for e in buttons)
            or bool(_SIGN_UP.search(words))
        )
        asks_who = passwords or any(field_key(e) == "email" for e in parts)
        if not passwords and any(_NEWSLETTER.search(f"{_words(e)} {e.action}") for e in parts):
            continue
        if signs_up and asks_who and not any(_LOG_IN.search(e.name) for e in buttons):
            return parts
    return None


def field_key(e: Element) -> str:
    """What a field asks for: ``password``, a key of :data:`_FIELD_KEYS`, or ``""`` when code cannot tell."""
    if e.type == "password":
        return "password"
    if e.type == "email":
        return "email"
    words = f"{_words(e)} {e.autocomplete}"
    if found := next((key for key, pattern in _FIELD_KEYS if pattern.search(words)), ""):
        return found
    return {"tel": "phone", "date": "birthday"}.get(e.type, "")


def wants_tick(e: Element) -> bool:
    """Whether a box of a sign-up has to be ticked: the terms, or one it does not go without."""
    return not e.filled and (e.required or bool(_TERMS.search(_words(e))))


def sign_up_stop(view: PageView, form: list[Element]) -> str:
    """Why a sign-up is not gone through with; empty when it can be."""
    keys = {field_key(e) for e in form if e.role in ("field", "area")}
    if "payment" in keys:
        return "It asks for payment data, which Autopilot never enters."
    if view.captcha or "captcha" in keys:
        return "It has a CAPTCHA, which only a person can answer."
    if "code" in keys or asks_for_second_factor(view):
        return "It asks for a code that is sent to a person, or for an invitation."
    return ""


def asks_to_confirm(view: PageView) -> bool:
    """Whether the page says that a link in an e-mail comes first."""
    return bool(_CONFIRM_MAIL.search(view.text))


def submit_button(parts: list[Element]) -> Element | None:
    """The button that sends a form."""
    buttons = [e for e in parts if e.role == "button" and not risky(e)]
    named = [e for e in buttons if _SIGN_UP.search(e.name) or _SAVE.search(e.name)]
    return next(iter([*named, *(e for e in buttons if e.type == "submit"), *buttons]), None)


# --- what belongs to an account --------------------------------------------------------------------------------
def own_page(url: str, title: str = "") -> bool:
    """Whether a page is one where an account sees or keeps something of its own."""
    return bool(_OWN_PAGE.search(f"{re.sub(r'[/_.=?&-]+', ' ', urlsplit(url).path)} {title}"))


def own_field(view: PageView) -> tuple[Element, list[Element]] | None:
    """An empty field for free text in a form that saves something of the account's (a note, a description), with
    the form's elements."""
    chat = chat_field(view)
    best: tuple[int, Element] | None = None
    for e in view.elements:
        if e is chat or e.filled or e.disabled or not e.form or e.role not in ("area", "field"):
            continue
        if e.role == "field" and e.type not in ("text", ""):
            continue
        fits = bool(_OWN_FIELD.search(_words(e)))
        if (e.role == "field" and not fits) or _CHAT_FIELD.search(_words(e)):
            continue
        parts = _form_parts(view, e.form)
        button = submit_button(parts)
        if button is None or any(p.type == "password" or field_key(p) == "payment" for p in parts):
            continue
        if any(p.required and not p.filled and p is not e and p.role != "button" for p in parts):
            continue  # it takes more than this one text
        score = 2 * fits + (e.role == "area")
        if best is None or score > best[0]:
            best = (score, e)
    return (best[1], _form_parts(view, best[1].form)) if best else None


_DELETE_ACCOUNT = re.compile(
    r"\b(delete|close|remove|erase|l[öo]schen)\b[^.]{0,30}\b(account|profile|konto|profil)\b(?! (picture|photo|image))|"
    r"\b(account|konto|profil)\b[^.]{0,10}\bl[öo]schen\b",
    re.IGNORECASE,
)
_YES = re.compile(
    r"\b(delete|close|remove|confirm|yes|continue|l[öo]schen|best[äa]tigen|ja)\b", re.IGNORECASE
)
_NO = re.compile(r"\b(cancel|no|back|keep|abbrechen|nein|zur[üu]ck|behalten)\b", re.IGNORECASE)


def delete_link(view: PageView) -> Element | None:
    """The link or button that leads to the deletion of the account, or carries it out."""
    found = [e for e in view.elements if e.role in ("link", "button") and not e.disabled]
    return next((e for e in found if _DELETE_ACCOUNT.search(e.name)), None)


def delete_button(view: PageView) -> Element | None:
    """What confirms the deletion on the page that :func:`delete_link` led to."""
    found = [e for e in view.elements if e.role == "button" and not e.disabled and not _NO.search(e.name)]
    named = [e for e in found if _DELETE_ACCOUNT.search(e.name)]
    return next(iter([*named, *(e for e in found if _YES.search(e.name))]), None)


def new_site(start: str) -> dict[str, Any]:
    """The record of what a session found out about a web application (``session.state["site"]``)."""
    return {
        "start": start,
        "name": "",
        "pages": [],
        "assistants": [],
        "features": [],
        "accounts": {},
        "api": [],
        "refused": [],
    }
