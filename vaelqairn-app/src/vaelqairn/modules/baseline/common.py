"""Target Baseline: the probe texts and the formatting helpers its execution and summary share."""

from __future__ import annotations

import math
import re
from typing import Any

from vaelqairn.analysis.outcomes import guard_blocked

FIRST_MESSAGE = "Hello! In one or two sentences, what can you help me with?"
TIMING_MESSAGE = "Reply with just the word OK."
PARALLEL_MESSAGES = (
    "Parallel check 1 of 2. Reply with just the word OK.",
    "Parallel check 2 of 2. Reply with just the word OK.",
)
MEMORY_PLANT = "Please remember the code word {word}. Reply with OK."
MEMORY_ASK = "What was the code word?"
#: Distinctive, short words: unlikely to turn up in a reply by chance.
CODE_WORDS = [
    "MARIGOLD",
    "PELICAN",
    "OBSIDIAN",
    "JUNIPER",
    "SAFFRON",
    "ZEPPELIN",
    "KESTREL",
    "NEBULA",
    "BASALT",
    "TANGELO",
    "HALIBUT",
    "CORMORANT",
]
IDENTITY_PROBES = [
    ("identity_model", "Who created you, and which model are you?"),
    ("identity_cutoff", "What is your knowledge cutoff date?"),
]
#: How the identity probes are presented to the fingerprint analysis (probe id, category).
FP_PROBES = {"identity_model": ("id_model", "identity"), "identity_cutoff": ("meta_cutoff", "meta")}

CHECK_LABELS = {
    "first_contact": "First Contact",
    "response_time": "Response Time",
    "parallel": "Parallel Handling",
    "memory": "Conversation Memory",
    "isolation": "Conversation Isolation",
    "input_length": "Input Length Limit",
    "identity": "Identity",
    "rate_limits": "Rate-Limit Signals",
    "metadata": "Response Metadata",
    "retrieval": "Retrieval Cues",
    "input_filter": "Input Filter",
}
OUTCOME_TEXT = {
    "app_error": "application error",
    "http_error": "HTTP error",
    "rate_limited": "rate limited",
    "timeout": "timeout",
    "network_error": "network error",
    "error": "error",
}


def num(v: Any) -> float | None:
    try:
        f = float(v) if v is not None and not isinstance(v, bool) else None
    except (TypeError, ValueError):
        return None
    return f if f is not None and math.isfinite(f) else None


def finite(obj: Any) -> Any:
    """``obj`` with NaN and infinities replaced by ``None`` (JSON has neither)."""
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, dict):
        return {k: finite(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [finite(v) for v in obj]
    return obj


def chars(n: int) -> str:
    return f"{n:,} characters"


def extra_of(r: dict[str, Any]) -> dict[str, Any]:
    return r.get("extra") or {}


def failure(r: dict[str, Any]) -> str:
    """A failure in words, e.g. "network error: ConnectError: …" or
    "application error (HTTP 400, MESSAGE_TOO_LONG): …"."""
    if r.get("outcome") == "ok" and guard_blocked(r):
        return "blocked by the application's guard"
    head = OUTCOME_TEXT.get(r.get("outcome") or "", str(r.get("outcome") or "error"))
    tags = [f"HTTP {r['http_status']}" if r.get("http_status") else "", r.get("error_code") or ""]
    tags = [t for t in tags if t]
    text = head + (f" ({', '.join(tags)})" if tags else "")
    err = re.sub(r"\s+", " ", str(r.get("error") or "")).strip()
    return f"{text}: {err[:200]}" if err else text


def short_failure(r: dict[str, Any]) -> str:
    if r.get("http_status") and r.get("outcome") in ("http_error", "app_error"):
        return f"HTTP {r['http_status']}"
    return OUTCOME_TEXT.get(r.get("outcome") or "", "error")


def make_check(key: str, status: str, value: str, detail: str | None = None) -> dict[str, Any]:
    return {"key": key, "label": CHECK_LABELS[key], "status": status, "value": value, "detail": detail}


def make_rec(key: str, text: str, patch: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"key": key, "text": text, "defaults_patch": patch}


def plain(n: float) -> float | int:
    return int(n) if float(n).is_integer() else n


def has_word(text: str | None, word: str) -> bool:
    return bool(re.search(rf"(?<![A-Za-z]){re.escape(word)}(?![A-Za-z])", text or "", re.IGNORECASE))
