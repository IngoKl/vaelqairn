"""Reading the request limit a system states in its rate-limit response headers.

One reader for everything that looks at them (Target Baseline for its pacing recommendation, Limits for
its report, cURL import for the pacing it suggests), so all name the same header and the
same quota.

The header families: ``x-ratelimit-*`` (OpenAI, many gateways), ``x-rate-limit-*``, Anthropic's
``anthropic-ratelimit-*`` and the IETF ``RateLimit`` / ``RateLimit-Policy`` fields
(draft-ietf-httpapi-ratelimit-headers) with the ``RateLimit-Limit`` of its older versions.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

_RATE_HEADER = re.compile(r"^(?:x-|anthropic-)?rate-?limit", re.IGNORECASE)
#: Headers that say how long to wait after a rejection (``retry-after-ms`` is OpenAI's).
RETRY_HEADERS = frozenset({"retry-after", "retry-after-ms"})

_NUMBER = re.compile(r"\d+(?:\.\d+)?")
_LEADING_NUMBER = re.compile(r"\s*(\d+(?:\.\d+)?)")
#: The quota of a structured field: ``q=`` (``RateLimit-Policy: "default";q=100;w=60``) or ``limit=``
#: (an older draft's ``RateLimit: limit=100, remaining=50, reset=5``).
_QUOTA = re.compile(r"(?:^|[;,\s])(?:q|limit)=(\d+(?:\.\d+)?)", re.IGNORECASE)
_WINDOW = re.compile(r"(?:^|[;,\s])w=(\d+(?:\.\d+)?)", re.IGNORECASE)

#: A vendor's limit that counts requests, with the window it is known to have. Anthropic limits requests per
#: minute. ``x-ratelimit-limit-requests`` states no window: OpenAI, which limits requests per minute and
#: per day, describes it as "the maximum number of requests that are permitted before exhausting the rate
#: limit", and Groq's is always per day.
_REQUESTS = (("x-ratelimit-limit-requests", None), ("anthropic-ratelimit-requests-limit", 60.0))
#: Structured IETF fields, the current draft's first; then the plain limit headers, the IETF one first.
_STRUCTURED = ("ratelimit-policy", "ratelimit")
_PLAIN = ("ratelimit-limit", "x-ratelimit-limit", "x-rate-limit-limit")


@dataclass(frozen=True)
class ReportedLimit:
    """The request limit a response states: ``quota`` requests per ``window_s`` seconds (``None``: the
    header gives no window), read from ``header``; ``text`` is the quota as the header wrote it."""

    header: str
    quota: float
    window_s: float | None
    text: str


def is_rate_limit_header(name: str) -> bool:
    """Whether a response header belongs to one of the rate-limit families (not ``Retry-After``)."""
    return _RATE_HEADER.match(name) is not None


def first_number(value: Any) -> float | None:
    """The first number in a header value (``"30, 30;w=60"`` → 30)."""
    m = _NUMBER.search(str(value or ""))
    return float(m.group(0)) if m else None


def _window(value: str | None) -> float | None:
    m = _WINDOW.search(value or "")
    w = float(m.group(1)) if m else 0.0
    return w if w > 0 else None


def reported_limit(headers: Mapping[str, str]) -> ReportedLimit | None:
    """The request limit that rate-limit ``headers`` (lower-case names) state, or ``None``.

    The most specific statement wins:

    1. a vendor's request limit, which names what it counts, so it cannot be mistaken for a token limit
       sent beside it. Anthropic's is per minute; ``x-ratelimit-limit-requests`` gives no window;
    2. the IETF fields that carry quota and window together: ``RateLimit-Policy`` (``q=``, ``w=``; an
       older version starts with the quota: ``100;w=60``), then ``RateLimit`` when it has ``limit=``.
       The current draft's ``RateLimit: "default";r=50;t=30`` holds only the remaining count and the
       reset, so it states no limit;
    3. a plain limit header (``RateLimit-Limit``, then the unstandardised ``X-RateLimit-Limit`` /
       ``X-Rate-Limit-Limit``): a number whose window is in the value (``100, 100;w=60``), in the
       policy field, or not stated.

    A value without a positive number states no limit.
    """
    for key, window_s in _REQUESTS:
        if found := _limit(key, _LEADING_NUMBER.match(headers.get(key) or ""), window_s):
            return found
    policy = headers.get("ratelimit-policy") or headers.get("x-ratelimit-policy")
    for key in _STRUCTURED:
        raw = headers.get(key) or ""
        m = _QUOTA.search(raw) or (_LEADING_NUMBER.match(raw) if key == "ratelimit-policy" else None)
        if found := _limit(key, m, _window(raw)):
            return found
    for key in _PLAIN:
        raw = headers.get(key) or ""
        if found := _limit(key, _NUMBER.search(raw), _window(raw) or _window(policy)):
            return found
    return None


def _limit(header: str, m: re.Match[str] | None, window_s: float | None) -> ReportedLimit | None:
    if m is None:
        return None
    text = m.group(m.lastindex or 0)
    quota = float(text)
    return ReportedLimit(header, quota, window_s, text) if quota > 0 else None


def pacing_of(limit: ReportedLimit) -> dict[str, Any]:
    """A stated limit as a pacing setting (``rate_limit`` per ``rate_unit``): per minute, or per second from
    ten requests a second on. Without a window (``window_s`` ``None``) one minute is assumed."""
    if limit.window_s is None:
        return {"rate_limit": limit.quota, "rate_unit": "minute", "header": limit.header, "window_s": None}
    per_min = limit.quota * 60 / limit.window_s
    fast = per_min >= 600
    return {
        "rate_limit": math.floor((per_min / 60 if fast else per_min) * 100) / 100,
        "rate_unit": "second" if fast else "minute",
        "header": limit.header,
        "window_s": limit.window_s,
    }
