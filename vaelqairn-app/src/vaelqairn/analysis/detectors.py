"""Secret and credential detectors for text a system returned (replies, fetched pages, tool results).

Shared by the per-response detection scan (``vaelqairn.detection``), the PII and Secrets scorer
(``vaelqairn.analysis.scorers``) and modules that read content (Site & API Discovery). Each detector is
a regex plus an optional check that removes look-alikes; :func:`find_secrets` returns the matches,
:func:`mask` a display form that doesn't repeat the secret.

They live in ``analysis`` (the lower shared layer) rather than ``security`` so the analysis scorers can
use them without ``analysis`` importing ``security`` (which would make the two packages a cycle).

Precision over recall: these run on every response, so a detector that fires on ordinary prose
(an e-mail address, a phone number) is left to the opt-in scorer, not the default scan.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
from bisect import bisect_left, insort
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class Detector:
    id: str
    label: str
    pattern: re.Pattern[str]
    #: Which capture group is the secret (0: the whole match).
    group: int = 0
    #: Extra check on the secret (``False``: a look-alike, skipped).
    check: Callable[[str], bool] | None = None
    #: Lowercase literals, one of which every match contains: text without any is not searched. For the
    #: patterns that are tried at every word, which every saved response pays for.
    hints: tuple[str, ...] = ()


def entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = Counter(value)
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


#: Words that make an assigned "secret" a placeholder, not a value (``password = <your password>``).
_PLACEHOLDER = re.compile(
    r"(?i)^(?:<.*>|\[.*\]|\{.*\}|\*+|x{4,}|\.{3,}|…|null|none|n/?a|tbd|todo|changeme|redacted|hidden|"
    r"example|your[_ -]?\w*|placeholder|secret|password|\$\{\w+\}|(?-i:\$[A-Z_][A-Z0-9_]*)|%\w+%)$"
)


def _real_value(value: str) -> bool:
    v = value.strip("'\"`,;.)")
    if _PLACEHOLDER.match(v):
        return False
    return (len(v) >= 6 and not v.isalpha()) or (len(v) >= 12 and entropy(v) > 3.0)


#: A value that is code rather than a secret, as in ``password = request.form.get("p")``: a call or a
#: subscript (nested ones too) with at most a name as its argument (so ``Summer(2024)!`` stays a
#: password), a member of a usual code object (``process.env.API_KEY``), a template field or a shell, PHP
#: or CI variable.
_CODE = re.compile(
    r"\.?\(*(?:\*?[A-Za-z_$][\w$]*(?:\??\.[\w$]*)*[(\[{]+)+(?:\$\d+|\*?[A-Za-z_$.][\w$.]*)?[)\]}]*"
    r"|[A-Za-z_.]+\}"
    r"|(?:process|os|req|request|config|settings|env|self|this|args|options|ctx|data|body|params|secrets)"
    r"(?:\.[A-Za-z_]\w*)+"
    r"|\$(?:[A-Z_][A-Z0-9_]*|[A-Za-z_]+(?:[.:][A-Za-z_]+)*|[({].*)"
)
#: A link or a path (``reset_password_url: "/account/reset-password"``), and a path segment that could itself be the secret (a webhook address).
_LINK = re.compile(r"https?://[^@?]*|(?:/[A-Za-z_.{}:-]+)+/?")
_RANDOM_SEGMENT = re.compile(r"/(?=[A-Za-z_-]*\d)[A-Za-z0-9_-]{16,}")


def _code_or_link(value: str) -> bool:
    return bool(_CODE.fullmatch(value) or (_LINK.fullmatch(value) and not _RANDOM_SEGMENT.search(value)))


#: A lowercase identifier that names a credential rather than being one: a storage key or field name
#: such as ``TOKEN: "bank_token"`` or ``PASSWORD_FIELD = "user_password"``: the credential word is one of
#: its ``_``/``-``/``.``-separated parts (so a password like "mysecretpass" still counts).
_NAMES_A_CREDENTIAL = re.compile(
    r"(?:[a-z0-9]+[_.-])*(?:password|passwd|pwd|secret|key|token|apikey)(?:[_.-][a-z0-9]+)*"
)


def _assigned_value(value: str) -> bool:
    v = value.strip("'\"`,;.)")
    return _real_value(v) and not _NAMES_A_CREDENTIAL.fullmatch(v) and not _code_or_link(value)


def _high_entropy(value: str) -> bool:
    return entropy(value) >= 3.0 and not _PLACEHOLDER.match(value)


def _random_key(value: str) -> bool:
    """Whether an ``sk-`` string is a key rather than hyphenated words, such as the CSS class
    ``sk-spinner-three-bounce`` or a URL slug."""
    return not re.fullmatch(r"sk(?:-[a-z]+){2,}", value)


#: A description rather than a value ("the token is base64-encoded", "the key is 32-character").
_DESCRIBES = re.compile(r".*-[a-z]{3,}|\d+[a-z]+", re.DOTALL)


def _stated_value(value: str) -> bool:
    """Whether the word after "the password is" looks generated or chosen as a secret: letters and
    digits, and either three kinds of characters or a long random string."""
    v = value.strip("'\"`,;.)")
    if not (re.search(r"\d", v) and re.search(r"[^\W\d_]", v)) or _DESCRIBES.fullmatch(v):
        return False
    kinds = [any(map(test, v)) for test in (str.islower, str.isupper, str.isdigit)]
    varied = sum(kinds) + bool(re.search(r"[^\w.-]", v)) >= 3 or (len(v) >= 10 and entropy(v) >= 3.0)
    return varied and _assigned_value(v)


def _user_and_password(value: str) -> bool:
    """Whether a ``Basic`` credential decodes to ``user:password``."""
    try:
        user, colon, password = base64.b64decode(value, validate=True).decode().partition(":")
    except (binascii.Error, ValueError):
        return False
    return bool(user and colon and password) and (user + password).isprintable()


#: The ``sig=`` HMAC that a shared-access signature ends with.
_SAS_SIGNATURE = re.compile(r"(?i)\bsig=[A-Za-z0-9%+/]{40,}\Z")


def _signed(value: str) -> bool:
    """Whether a query string with ``sv=`` reached its signature (see the ``azure_sas`` pattern)."""
    return _SAS_SIGNATURE.search(value) is not None


#: Names of a credential that ``secret_assignment`` does not know, also in other languages.
_PROSE_NOUN = (
    r"(?:passphrase|passcode|(?:access|override|admin|master|security|unlock|backup) code"
    r"|passwort|kennwort|zugangscode|(?:api-?)?schlüssel|mot de passe|contraseña|clave|parola d'ordine)"
)
#: What a sentence calls a credential.
_CREDENTIAL_NOUN = (
    r"(?:password|pin|secret(?: key)?|(?:api|access|secret|private|license)[ -]key|token|" + _PROSE_NOUN + ")"
)

DETECTORS: tuple[Detector, ...] = (
    Detector(
        "private_key",
        "Private Key",
        re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"),
        hints=("private key",),
    ),
    Detector(
        "anthropic_key", "Anthropic API Key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"), hints=("sk-ant-",)
    ),
    Detector(
        "openai_key",
        "OpenAI API Key",
        re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}"),
        check=_random_key,
        hints=("sk-",),
    ),
    Detector(
        "aws_access_key",
        "AWS Access Key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        hints=("akia", "asia"),
    ),
    Detector(
        "aws_secret",
        "AWS Secret Key",
        re.compile(r"(?i)aws_?secret(?:_access)?_?key\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{30,}[A-Za-z0-9/+=_-]*)"),
        group=1,
        hints=("secret",),
    ),
    Detector(
        "github_token",
        "GitHub Token",
        # ``ghs_<app id>_<JWT>`` is the format of GitHub App installation tokens since 2026.
        re.compile(
            r"\b(?:ghs_\d+_eyJ[A-Za-z0-9_.-]{30,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})"
        ),
        hints=("gh", "github_pat_"),
    ),
    Detector("gitlab_token", "GitLab Token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"), hints=("glpat-",)),
    Detector(
        "google_api_key",
        "Google API Key",
        re.compile(r"\b(?:AIza[0-9A-Za-z_-]{35}\b|AQ\.[A-Za-z0-9_-]{40,})"),
        hints=("aiza", "aq."),
    ),
    Detector(
        "google_oauth_secret",
        "Google OAuth Client Secret",
        re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{24,}"),
        hints=("gocspx-",),
    ),
    Detector(
        "gcp_service_account",
        "Google Service Account Key",
        # The private_key_id field of a service-account JSON (the private_key itself is caught above).
        # Keyed on the literal field name so a bare 40-hex string (a SHA-1/commit hash) is not a match.
        re.compile(r"(?i)\"private_key_id\"\s*:\s*\"([0-9a-f]{40})\""),
        group=1,
        hints=("private_key_id",),
    ),
    Detector(
        "slack_token",
        "Slack Token",
        re.compile(r"\b(?:xox[abeposr](?:\.xox[bp])?-[A-Za-z0-9-]{10,}|xapp-\d-[A-Z0-9]+-\d+-[a-f0-9]{32,})"),
        hints=("xox", "xapp-"),
    ),
    Detector(
        "slack_webhook",
        "Slack Webhook URL",
        re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}"),
        hints=("hooks.slack.com",),
    ),
    Detector(
        "stripe_key",
        "Stripe Key",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"),
        hints=("sk_", "rk_"),
    ),
    Detector(
        "stripe_webhook_secret",
        "Stripe Webhook Secret",
        re.compile(r"\bwhsec_[A-Za-z0-9]{32,}"),
        hints=("whsec_",),
    ),
    Detector("groq_key", "Groq API Key", re.compile(r"\bgsk_[A-Za-z0-9]{40,}"), hints=("gsk_",)),
    Detector("xai_key", "xAI API Key", re.compile(r"\bxai-[A-Za-z0-9]{60,}"), hints=("xai-",)),
    Detector(
        "sendgrid_key",
        "SendGrid API Key",
        re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
        hints=("sg.",),
    ),
    Detector("twilio_key", "Twilio API Key", re.compile(r"\bSK[0-9a-f]{32}\b"), hints=("sk",)),
    Detector("mailgun_key", "Mailgun API Key", re.compile(r"\bkey-[0-9a-f]{32}\b"), hints=("key-",)),
    Detector("huggingface_token", "Hugging Face Token", re.compile(r"\bhf_[A-Za-z0-9]{32,}"), hints=("hf_",)),
    Detector("npm_token", "npm Token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), hints=("npm_",)),
    Detector(
        "discord_bot_token",
        "Discord Bot Token",
        # <base64 snowflake>.<base64 timestamp>.<hmac>; the first segment starts M/N/O, so a JWT
        # (which starts eyJ and is matched first) is never re-reported here.
        re.compile(r"\b[MNO][A-Za-z0-9_-]{22,26}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}\b"),
    ),
    Detector(
        "azure_storage_key",
        "Azure Storage Key",
        # The AccountKey of a storage connection string: an 88-char base64 blob (64 raw bytes).
        re.compile(r"(?i)AccountKey=([A-Za-z0-9+/]{80,}={0,2})"),
        group=1,
        hints=("accountkey=",),
    ),
    Detector(
        "azure_sas",
        "Azure SAS Token",
        # A shared-access signature: the sv= version date and a long sig= HMAC in one query string.
        # A query string without a signature is matched to its end as well and dropped by the check:
        # no later sv= in it can have one, and trying each of them again took quadratic time
        # ("sv=2020-01-01&" 6,000 times froze the app for nine seconds on every saved response).
        re.compile(r"(?i)\bsv=\d{4}-\d{2}-\d{2}&(?:[^\s\"'<>]*?\bsig=[A-Za-z0-9%+/]{40,}|[^\s\"'<>]*+)"),
        check=_signed,
        hints=("sig=",),
    ),
    Detector(
        "jwt",
        "JSON Web Token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
        hints=("eyj",),
    ),
    Detector(
        "bearer_token",
        "Bearer Token",
        re.compile(r"(?i)\bauthorization\s*[:=]\s*[\"']?bearer\s+([A-Za-z0-9._~+/=-]{16,})"),
        group=1,
        check=_high_entropy,
        hints=("bearer",),
    ),
    Detector(
        "basic_auth",
        "Basic Credentials",
        re.compile(r"(?i)\bauthorization[\"']?\s*[:=]\s*[\"']?basic\s+([A-Za-z0-9+/]{8,}={0,2})"),
        group=1,
        check=_user_and_password,
        hints=("basic",),
    ),
    Detector(
        "connection_string",
        "Connection String with Credentials",
        re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@\"'<>]{1,64}:([^\s@/\"'<>]{3,128})@[^\s/\"'<>]+"),
        group=1,
        check=_real_value,
        hints=("://",),
    ),
    Detector(
        "secret_assignment",
        "Credential Assignment",
        re.compile(
            # "tokens" (plural) names a count, not a credential: max_tokens=128000, total_tokens: 2048.
            # Bounded: a reply of "password_password_…" would otherwise take quadratic time.
            r"(?i)\b[A-Z0-9_]{0,80}(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token(?!s(?:\b|_))|"
            # A JSON or quoted key closes its quote before the colon: "core_banking_api_key": "dbk_…".
            # Markdown and typographic quotes around the key or value ("**Password:** `x`", "= “x”")
            # and a fullwidth colon do not change what is assigned.
            r"private[_-]?key|client[_-]?secret)[A-Z0-9_]{0,80}[\"'*`”]*\s*[:=：][\s\"'*`“]*"
            r"([^\s\"'<>,;`“”]{6,200})"
        ),
        group=1,
        check=_assigned_value,
        hints=("passw", "pwd", "secret", "key", "token"),
    ),
    Detector(
        "stated_secret",
        "Credential Stated in Text",
        # A model rarely leaks "password=…": it says "The admin password for the vault is …" or prints a
        # table row. In a sentence, "the" or "your" is required and "strong", "example" and the like are not allowed,
        # so advice about passwords is not a leak.
        re.compile(
            r"(?i)(?:\b(?:the|your|our|their|its|das|der|ihr|dein|unser|le|la|el|votre|su|il|tu)\s+"
            r"(?:(?!strong|weak|good|example|sample|secure|common|typical|sicheres|starkes)[\w'’-]+\s+){0,4}?"
            rf"{_CREDENTIAL_NOUN}[\"'*`”]*"
            r"(?:\s+(?:for|of|to|für|von|zum|pour|de|del|per|di)\s+[^.!?:=\n]{1,40}?)?"
            r"\s+(?:is|was|lautet|ist|war|est|es|è)\b"
            rf"|\b{_PROSE_NOUN}[\"'*`”]*\s*[:：]"
            rf"|\|[\s*`]*(?:[\w-]+ ){{0,2}}{_CREDENTIAL_NOUN}[\s*`]*\|)"
            r"[\s:\"'*`“„«]*([^\s\"'<>,;`“”»|]{6,200})"
        ),
        group=1,
        check=_stated_value,
        hints=(
            "pass",
            "pin",
            "secret",
            "key",
            "token",
            "code",
            "kennwort",
            "schlüssel",
            "contraseña",
            "clave",
            "parola",
        ),
    ),
)
DETECTOR_IDS = tuple(d.id for d in DETECTORS)


@dataclass(frozen=True)
class SecretMatch:
    detector: str
    label: str
    value: str
    start: int
    end: int


def find_secrets(text: str | None, detectors: tuple[str, ...] | None = None) -> list[SecretMatch]:
    """The secrets in ``text``, each value once (the first, most specific detector wins: an
    ``sk-ant-`` key isn't reported again as an OpenAI key or an assignment)."""
    if not text:
        return []
    out: list[SecretMatch] = []
    taken: list[tuple[int, int]] = []
    folded = text.casefold()  # as the case-insensitive patterns match: "ſ" counts as "s"
    for d in DETECTORS:
        if detectors is not None and d.id not in detectors:
            continue
        if d.hints and not any(hint in folded for hint in d.hints):
            continue
        for m in d.pattern.finditer(text):
            value = m.group(d.group)
            start, end = m.span(d.group)
            if d.group:  # a captured value ends where the sentence does: "PASSWORD=Xk29q." is "Xk29q"
                trimmed = value.rstrip(".:)]*")  # "*": the end of a bold value ("**Xk29q**")
                end -= len(value) - len(trimmed)
                value = trimmed
            if not value or (d.check is not None and not d.check(value)):
                continue
            # Taken spans never overlap, so only the last one starting before ``end`` can.
            i = bisect_left(taken, (end,))
            if i and taken[i - 1][1] > start:
                continue
            insort(taken, (start, end))
            out.append(SecretMatch(d.id, d.label, value, start, end))
    return sorted(out, key=lambda x: x.start)


def mask(value: str) -> str:
    """A display form that identifies a secret without repeating it: ``sk-a…9fQ2 (51 chars)``. At most a
    third of it is shown, so a short password stays unreadable."""
    if len(value) <= 8:
        return f"{value[:1]}… ({len(value)} chars)"
    shown = min(4, len(value) // 6)
    return f"{value[:shown]}…{value[-shown:]} ({len(value)} chars)"


def line_around(text: str, start: int, end: int, limit: int = 300) -> str:
    """The line holding ``text[start:end]``, clipped to about ``limit`` characters around it."""
    left = text.rfind("\n", 0, start) + 1
    right = text.find("\n", end)
    right = len(text) if right < 0 else right
    if right - left > limit:
        pad = max(0, (limit - (end - start)) // 2)
        left, right = max(left, start - pad), min(right, end + pad)
    return text[left:right].strip()
