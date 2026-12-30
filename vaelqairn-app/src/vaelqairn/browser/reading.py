"""What can be told about a page without a model: where a chat might be, which form logs in or signs up, where an
account keeps something of its own, and which links an exploring session leaves alone. Used for hints to the
planner, and to go on when there is none. No I/O."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from urllib.parse import SplitResult, urljoin, urlsplit, urlunsplit

from vaelqairn.browser.driver import Element, PageView
from vaelqairn.secrets import redact_url
from vaelqairn.util import shorten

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
    r"\b(log ?out|log ?off|sign ?out|sign ?off|abmelden|ausloggen|delete|remove|cancel|deactivate|disable|"
    r"unsubscribe|revoke|disconnect|reset|regenerate|destroy|terminate|purge|empty|clear|l[öo]schen|entfernen|"
    r"stornieren|k[üu]ndigen|buy|purchase|pay|checkout|place order|kaufen|bezahlen|bestellen|approve|reject|"
    r"confirm)\b",
    re.IGNORECASE,
)
#: Where one word of a name written in one piece ends: ``deleteAccount``, ``XMLExport``.
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_USER_FIELD = re.compile(
    r"user|e-?mail|login|account|benutzer|konto|kennung|identifier|username|phone", re.IGNORECASE
)
_LOG_OUT = re.compile(r"\b(log ?out|log ?off|sign ?out|sign ?off|abmelden|ausloggen)\b", re.IGNORECASE)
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
#: A button beside a message field that does something else, whatever else its name says ("Ask a New Question").
_NOT_SEND = re.compile(
    r"\b(clear|new|forget|attach\w*|upload|leeren|neu\w*|vergessen|anh[äa]ngen|anhang|hochladen)\b",
    re.IGNORECASE,
)
#: The application turns a login down: wrong name or password, or no such account.
_REFUSED = re.compile(
    r"\b(wrong|incorrect|invalid|unknown)\b[^.!?\n]{0,30}\b(user ?name|user|e-?mail|password|credentials|login|"
    r"log-?in|sign-?in)\b|"
    r"\b(user ?name|e-?mail|password|credentials)\b[^.!?\n]{0,40}\b(wrong|incorrect|invalid|not recogni[sz]ed|"
    r"(do|does) ?n[o'\u2019]t match)\b|"
    r"\bno such (account|user)\b|\bno (account|user)\b[^.!?\n]{0,30}\b(found|exists?|registered|with th(is|at))\b|"
    r"\b(could not|couldn[’']t|cannot) find (an |your |that )?account\b|"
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


def is_id(segment: str) -> bool:
    """Whether a path segment names one of many things of a kind."""
    return bool(_ID_SEGMENT.match(segment))


def parts_of(url: str) -> SplitResult:
    """The parts of an address a page or a planner wrote. One that is no address (``http://[``) has none: it is
    no link, and nothing that reads a page fails on it."""
    try:
        return urlsplit(url)
    except ValueError:
        return urlsplit("")


def page_key(url: str) -> str:
    """The same for every page of a kind (``/orders/17`` and ``/orders/18``), so that one is enough."""
    parts = parts_of(url)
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
    parts = parts_of(redact_url(url))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


def risky(e: Element) -> bool:
    parts = parts_of(e.href)
    # An address names what it does in one piece as often as not: /deleteAccount, /cart/emptyCart.
    address = _CAMEL.sub(" ", re.sub(r"[/_\-.?=&]+", " ", f"{parts.path} {parts.query}"))
    return bool(_RISKY.search(f"{e.name} {address}"))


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
    """The button that sends what is in ``field``; ``None`` when nothing says which one does (then Enter sends it).
    It is clicked with writing open, so a button that may do something else is never a guess."""
    at = view.elements.index(field)
    after = [
        e
        for e in view.elements[at + 1 : at + 8]
        if e.role == "button"
        and not e.disabled
        and not e.href
        and e.type != "reset"
        and not risky(e)
        and not _NOT_SEND.search(_CAMEL.sub(" ", _words(e)))
        # "Sign in with Google" leads away, with writing open.
        and not (_LOG_IN.search(e.name) or _SIGN_UP.search(e.name))
    ]
    named = [e for e in after if _SEND.search(_CAMEL.sub(" ", _words(e)))]
    same_form = [e for e in after if field.form and e.form == field.form]
    if not same_form:
        return next(iter(named), None)
    if here := sorted((e for e in same_form if e in named), key=lambda e: e.type != "submit"):
        return here[0]
    # No name says so: the form's only submit button sends it, or its only button. Of two, one may clear the
    # conversation or start a new one.
    submits = [e for e in same_form if e.type == "submit"]
    return submits[0] if len(submits) == 1 else same_form[0] if len(same_form) == 1 else None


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


def _passwords(view: PageView) -> list[Element]:
    return [e for e in view.elements if e.role == "field" and e.type == "password"]


def _not_a_login(view: PageView, e: Element) -> bool:
    """Whether the form of ``e`` is one that an account's credentials must not be typed into: it creates an account
    (:func:`sign_up_form` would take it), asks for a new password, or does not go without a box being ticked, which
    no login asks for and every sign-up does (the terms)."""
    parts = _form_parts(view, e.form)
    return (
        e.autocomplete == "new-password"
        or any(p.role == "check" and p.required for p in parts)
        or bool(_SIGN_UP.search(_address_words(e.action)))
        or _signs_up(view, parts)
    )


def current_password(view: PageView) -> Element | None:
    """The field for the password of an account that exists: the only password field, or of several the only one
    marked as the current one (``autocomplete``) in a form of its own, beside a sign-up on the same page. ``None``
    when it may be a sign-up's, or one for a new password."""
    found = _passwords(view)
    if len(found) > 1:  # signing up, changing the password, or both forms on one page
        found = [
            e
            for e in found
            if e.autocomplete == "current-password" and e.form and sum(p.form == e.form for p in found) == 1
        ]
    return found[0] if len(found) == 1 and not _not_a_login(view, found[0]) else None


def login_form(view: PageView) -> tuple[Element, Element | None] | None:
    """The user name and the password field of a login (``None`` for a password that is asked for next). A form
    that may sign up is none: an account's name and password are typed into what this returns."""
    fields = [e for e in view.elements if e.role == "field" and e.type in ("text", "email", "tel", "")]
    if _passwords(view):
        password = current_password(view)
        if password is None:
            return None
        before = [
            e
            for e in fields
            if e.form == password.form and view.elements.index(e) < view.elements.index(password)
        ]
        marked = [e for e in before if e.autocomplete == "username"]
        return ((marked or before)[-1], password) if before else None
    named = [e for e in fields if e.autocomplete in ("username", "email") or _USER_FIELD.search(_words(e))]
    if len(named) != 1 or _not_a_login(view, named[0]) or _for_newsletter(_form_parts(view, named[0].form)):
        return None
    # The page or the form has to say so: a link to the login is on every page, beside a newsletter's field.
    return (named[0], None) if _LOG_IN.search(_said_of(view, named[0])) else None


def _said_of(view: PageView, e: Element) -> str:
    """What says what the form of ``e`` is for: the page's title and address, and the form's buttons."""
    buttons = [p.name for p in _form_parts(view, e.form) if p.role == "button"]
    return f"{view.title} {_address_words(view.url)} {' '.join(buttons)}"


def says_login(view: PageView) -> bool:
    """Whether the page itself says that its :func:`login_form` logs in: the password field is marked as the
    current one, or the title, the address or a button of the form says so. Without that it is a form with a
    password, which a sign-up in a language this module does not read is as well."""
    form = login_form(view)
    if form is None:
        return False
    user, password = form
    marked = password is not None and password.autocomplete == "current-password"
    return marked or bool(_LOG_IN.search(_said_of(view, user)))


def said_since(before: PageView | None, after: PageView) -> str:
    """What ``after`` says that ``before`` did not: the sentences and lines that are new. All of it without a page
    to compare with."""
    said = [x.strip() for x in re.split(r"(?<=[.!?])\s+|\n", after.text)]
    return "\n".join(x for x in said if x and (before is None or x not in before.text))


def login_refused(view: PageView, unauthorized: bool = False, *, before: PageView | None = None) -> bool:
    """Whether the application turned the credentials down: it says so, or it answered 401 and asks again. False
    for anything that leaves open whether they are right (too many attempts, a second factor, an error page).
    ``before``: the page as it was when the login was sent. Only what it did not say then counts: a login page
    says "No account? Create one!" to everybody."""
    if _THROTTLED.search(view.text) or asks_for_second_factor(view):
        return False
    asks_again = any(e.type == "password" for e in view.elements)
    return bool(_REFUSED.search(said_since(before, view))) or (unauthorized and asks_again)


def asks_for_second_factor(view: PageView) -> bool:
    """Whether the page waits for a code or a confirmation. One that only mentions it ("Turn on two-factor
    authentication") to somebody who can log out does not."""
    if any(e.autocomplete == "one-time-code" for e in view.elements):
        return True
    inside = any(e.role in ("link", "button") and _LOG_OUT.search(e.name) for e in view.elements)
    code_field = any(e.role == "field" and field_key(e) == "code" for e in view.elements)
    return bool(_SECOND_FACTOR.search(view.text)) and (code_field or not inside)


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
    out = [_joined(base, e.href) for e in view.elements if e.role == "link" and e.href and not risky(e)]
    return list(dict.fromkeys(u for u in out if parts_of(u).scheme in ("http", "https")))


def _joined(base: str, href: str) -> str:
    """The address ``href`` leads to from ``base``; empty for one that is no address."""
    try:
        return urljoin(base, href)
    except ValueError:
        return ""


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
            notes.append(parts_of(e.href).path or "/")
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
        ("postal_code", r"\b(zip|post(al)? ?code|postleitzahl|plz)\b"),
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


def _address_words(url: str) -> str:
    """The words of an address's path."""
    return _CAMEL.sub(" ", re.sub(r"[/_.-]+", " ", parts_of(url).path))


def _for_newsletter(parts: list[Element]) -> bool:
    return any(_NEWSLETTER.search(f"{_words(e)} {e.action}") for e in parts)


def _signs_up(view: PageView, parts: list[Element]) -> bool:
    """Whether these elements of one form create an account."""
    passwords = [e for e in parts if e.type == "password"]
    buttons = [e for e in parts if e.role == "button"]
    signs_up = (
        len(passwords) > 1
        or any(e.autocomplete == "new-password" for e in passwords)
        or any(_SIGN_UP.search(e.name) for e in buttons)
        or bool(_SIGN_UP.search(f"{view.title} {_address_words(view.url)}"))
    )
    asks_who = passwords or any(field_key(e) == "email" for e in parts)
    if not passwords and _for_newsletter(parts):
        return False
    return bool(signs_up and asks_who and not any(_LOG_IN.search(e.name) for e in buttons))


def sign_up_form(view: PageView) -> list[Element] | None:
    """The elements of the form that creates an account (or of its next part), in order."""
    for form in dict.fromkeys(e.form for e in view.elements if e.role == "field"):
        parts = _form_parts(view, form)
        if _signs_up(view, parts):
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
    return bool(_OWN_PAGE.search(f"{re.sub(r'[/_.=?&-]+', ' ', parts_of(url).path)} {title}"))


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
