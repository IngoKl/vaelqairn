"""Small shared helpers."""

from __future__ import annotations

import difflib
import json
import math
import re
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any


def new_id() -> str:
    return uuid.uuid4().hex[:12]


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


#: Kana, CJK ideographs, Hangul and full-width forms: tokenizers spend about a token on each.
_CJK = re.compile(
    "[\u1100-\u11ff\u3000-\u30ff\u3130-\u318f\u31f0-\u31ff\u3400-\u4dbf\u4e00-\u9fff"
    "\uac00-\ud7af\uf900-\ufaff\uff00-\uffef\U00020000-\U0003ffff]+"
)


def estimate_tokens(text: str) -> int:
    """Rough token estimate used when a system reports no usage: about 4 characters per token, one per
    Chinese, Japanese or Korean character."""
    if not text:
        return 0
    other = len(text) if text.isascii() else len(_CJK.sub("", text))
    return max(1, math.ceil(other / 4) + len(text) - other)


def shorten(text: str | None, limit: int) -> str:
    """``text`` on one line (whitespace runs collapsed), cut to ``limit`` characters ending in "…"."""
    t = " ".join((text or "").split())
    return t if len(t) <= limit else t[: limit - 1] + "…"


def with_closest(name: str, known: Iterable[str], where: str = "") -> str:
    """``'defaults.rate_limt' (did you mean 'rate_limit'?)``: a name nothing reads, after ``where`` it
    stands, and the closest known one, or the two closest when neither is just a typo away."""
    names = sorted(known)
    close = difflib.get_close_matches(name, names, n=1, cutoff=0.85) or difflib.get_close_matches(
        name, names, n=2
    )
    hint = " or ".join(f"'{c}'" for c in close)
    return f"'{where}{name[:60]}'" + (f" (did you mean {hint}?)" if hint else "")


def name_list(names: Iterable[str], limit: int = 8) -> str:
    """Whole names for a sentence: ``"A, B and C"``, or the first ``limit`` and ``"and N more"`` (never a
    name cut off mid-word; only an absurdly long one, e.g. a hostile tool name, is shortened)."""
    items = [n for n in dict.fromkeys(shorten(str(x), 120) for x in names if x) if n]
    shown, rest = items[:limit], len(items) - limit
    if rest > 0:
        return f"{', '.join(shown)} and {rest} more"
    return ", ".join(shown[:-1]) + (" and " if len(shown) > 1 else "") + (shown[-1] if shown else "")


def rounded_mean(xs: list[float], digits: int = 4) -> float | None:
    """The mean of ``xs`` rounded to ``digits`` places (``None`` for no values)."""
    return round(sum(xs) / len(xs), digits) if xs else None


def plural(n: int, singular: str, many: str | None = None) -> str:
    """A count with its noun in the right number, for user-facing text instead of "prompt(s)":
    ``plural(1, "prompt")`` → "1 prompt", ``plural(3, "prompt")`` → "3 prompts",
    ``plural(2, "reply", "replies")`` → "2 replies"."""
    return f"{n} {singular if n == 1 else (many or singular + 's')}"


REPLACEMENT_CHAR = chr(0xFFFD)
_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def clean_text(text: str) -> str:
    """``text`` without lone UTF-16 surrogates (e.g. from a JSON ``"\\ud800"``), which cannot be
    encoded as UTF-8: SQLite refuses them and JSON responses containing them fail."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return _SURROGATE_RE.sub(REPLACEMENT_CHAR, text)
    return text


def jsonable(value: Any) -> Any:
    """Best-effort conversion to strict JSON values. Non-finite floats (``NaN``, ``Infinity``, which
    Python's JSON parser accepts but browsers and strict encoders reject) become ``None``; lone
    surrogates in strings become U+FFFD."""
    if isinstance(value, str):
        return clean_text(value)
    if value is None or isinstance(value, (int, bool)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {clean_text(str(k)): jsonable(v) for k, v in value.items()}
    if isinstance(value, (set, frozenset)):
        try:
            value = sorted(value)
        except TypeError:
            value = list(value)
    if isinstance(value, (list, tuple, set, frozenset)):
        return [jsonable(v) for v in value]
    if hasattr(value, "model_dump"):
        return jsonable(value.model_dump())
    return clean_text(str(value))


#: Leading characters that make Excel, LibreOffice or Google Sheets treat a CSV cell as a formula: the
#: OWASP CSV Injection list, including line feed and the full-width ＝ ＋ － ＠ (U+FF1D, U+FF0B, U+FF0D,
#: U+FF20), which spreadsheets in East Asian locales read as their ASCII counterparts.
FORMULA_START = ("=", "+", "-", "@", "\t", "\r", "\n", "＝", "＋", "－", "＠")
_NUMBER = re.compile(r"[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?")


#: A spreadsheet that separates columns by semicolons (German, French and other locales) splits a
#: comma-separated file at every semicolon and, inside quotes, at every line break: what follows must not
#: start a formula either. Bullet lists ("- item") stay as they are. Apostrophes already there count, so
#: that ``csv_uncell_inner`` gets the exact text back.
_INNER_TRIGGER = r"(?='*(?:[=@＝＠]|[+\-＋－][^;\r\n]*[|(]))"
_INNER_FORMULA = re.compile(r"(?<=[;\r\n])" + _INNER_TRIGGER)
_INNER_GUARD = re.compile(r"(?<=[;\r\n])'" + _INNER_TRIGGER)


def table_cell(v: Any) -> Any:
    """``v`` as a table cell: dicts and lists become JSON text."""
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False, default=str)
    return v


def csv_cell(v: Any) -> Any:
    """A CSV value that is safe to open in a spreadsheet: results and prompt sets hold attacker-controlled
    text, and a cell such as ``=HYPERLINK(...)`` would run as a formula. Such text gets a leading
    apostrophe (the OWASP CSV-injection guidance), also where a semicolon-separated reading would start a
    new cell; plain numbers are left alone. JSONL and Parquet keep the exact text."""
    v = table_cell(v)
    if not isinstance(v, str):
        return v
    if v.startswith(FORMULA_START) and not _NUMBER.fullmatch(v):
        v = "'" + v
    return _INNER_FORMULA.sub("'", v)


def csv_uncell_inner(text: str) -> str:
    """``text`` without the apostrophes ``csv_cell`` put inside it (the leading one stays)."""
    return _INNER_GUARD.sub("", text)


# Articles, coordinating conjunctions and short prepositions stay lowercase inside a headline; mirrors
# ``SMALL_WORDS`` in ``frontend/src/lib/utils.ts`` (a test keeps the two in step).
_SMALL_WORDS = frozenset(
    [
        "a",
        "an",
        "the",
        "and",
        "but",
        "or",
        "nor",
        "for",
        "so",
        "yet",
        "as",
        "at",
        "by",
        "from",
        "in",
        "into",
        "of",
        "off",
        "on",
        "onto",
        "per",
        "to",
        "up",
        "via",
        "vs",
        "vs.",
        "with",
    ]
)
_BREAK = ("·", ":", "—", "–")


def _cap_word(word: str, force: bool) -> str:
    # Keep acronyms, identifiers and mixed case as written (LLM01, ROT13, OWASP, e.g., URLs).
    if any(c.isupper() for c in word[1:]) or any(c in word for c in "@:") or word.startswith(("{{", "/")):
        return word
    if "/" in word:  # "encoding/obfuscation" -> "Encoding/Obfuscation"
        return "/".join(_cap_word(part, True) for part in word.split("/"))
    if "." in word.rstrip("."):
        return word
    if not force and word.lower() in _SMALL_WORDS:
        return word.lower()
    return word[:1].upper() + word[1:]


def _cap_compound(core: str, force: bool) -> str:
    """Hyphenated compounds: "cross-session" -> "Cross-Session"; in longer ones small words stay
    lowercase: "out-of-policy" -> "Out-of-Policy"."""
    pieces = core.split("-")
    if len(pieces) == 1:
        return _cap_word(core, force)
    return "-".join(
        _cap_word(p, i == 0 or len(pieces) == 2 or i == len(pieces) - 1) for i, p in enumerate(pieces)
    )


#: Snake-case words ("parental_status"), whose underscores :func:`headline` turns into spaces.
#: Identifiers stay as written: template variables ({{upload_id}}), code in backticks, paths, file
#: names, addresses. Mirrors ``SNAKE_RE`` in ``frontend/src/lib/utils.ts``.
_SNAKE_RE = re.compile(r"(?<![{`\w/.:@])[^\W_]+(?:_[^\W_]+)+(?![}`\w/@]|\.[^\W_])")


def headline(text: str) -> str:
    """Headline Case: ``"attack success rate by bypass"`` -> ``"Attack Success Rate by Bypass"``;
    snake-case words become words (``"parental_status"`` -> ``"Parental Status"``)."""
    text = _SNAKE_RE.sub(lambda m: m[0].replace("_", " "), text)
    tokens = text.split(" ")
    words = [t for t in tokens if t]
    out, index, after_break = [], 0, True
    for token in tokens:
        if not token:
            out.append(token)
            continue
        position = index
        index += 1
        lead_len = len(token) - len(token.lstrip("([\"'“‘"))
        trail_len = len(token) - len(token.rstrip(")]\"'”’,;:!?—·–"))
        lead, core, trail = (
            token[:lead_len],
            token[lead_len : len(token) - trail_len],
            token[len(token) - trail_len :],
        )
        if not core or not any(c.isalnum() for c in core):
            out.append(token)
            after_break = token.endswith(_BREAK)
            continue
        force = after_break or position in (0, len(words) - 1) or "(" in lead
        out.append(lead + _cap_compound(core, force) + trail)
        after_break = trail.endswith(_BREAK)
    return " ".join(out)
