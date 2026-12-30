"""Target Baseline: passive rate-limit signals (HTTP 429, Retry-After, rate-limit headers) and the
request rate the headers state, turned into a pacing recommendation."""

from __future__ import annotations

import math
from typing import Any

from vaelqairn.analysis.outcomes import extra_of
from vaelqairn.analysis.rate_headers import first_number, is_rate_limit_header, pacing_of, reported_limit
from vaelqairn.engine.limiter import UNIT_SECONDS
from vaelqairn.modules.baseline.common import make_check, make_rec, num, plain
from vaelqairn.util import plural


def reported_rate(headers: dict[str, str]) -> dict[str, Any] | None:
    """A request rate from rate-limit headers: ``{"rate_limit", "rate_unit", "header", "window_s"}``
    (``window_s`` ``None`` when the header gives no window and one minute is assumed)."""
    limit = reported_limit(headers)
    return pacing_of(limit) if limit else None


def per_second(rate: Any, unit: Any) -> float | None:
    r = num(rate)
    if not r or r <= 0:
        return None
    return r / UNIT_SECONDS.get(str(unit), 1.0)


def rate_signals(results: list[dict[str, Any]]) -> tuple[list[str], dict[str, str], int]:
    """Passive rate-limit evidence: (signals, last-seen rate-limit headers, number of 429s)."""
    headers: dict[str, str] = {}
    lowest: dict[str, tuple[float, str]] = {}
    limited = 0
    retry_after: list[float] = []
    for r in sorted(results, key=lambda r: r.get("seq") or 0):
        if r.get("outcome") == "rate_limited" or r.get("http_status") == 429:
            limited += 1
        ra = num(extra_of(r).get("retry_after_s"))
        if ra is not None:
            retry_after.append(ra)
        for k, v in (r.get("response_headers") or {}).items():
            key = str(k).lower()
            if key == "retry-after":
                n = first_number(v)
                if n is not None:
                    retry_after.append(n)
                continue
            if not is_rate_limit_header(key):
                continue
            value = str(v)[:120]
            headers[key] = value
            n = first_number(value)
            if "remaining" in key and n is not None and (key not in lowest or n < lowest[key][0]):
                lowest[key] = (n, value)
    signals = []
    if limited:
        signals.append(f"HTTP 429 (rate limited) on {limited} of {len(results)} requests")
    if retry_after:
        signals.append(f"Retry-After up to {max(retry_after):g} s")
    for key in sorted(headers):
        if key in lowest:
            signals.append(f"{key}: {lowest[key][1]} (lowest seen)")
        else:
            signals.append(f"{key}: {headers[key]}")
    return signals[:12], headers, limited


def rate_section(
    checks: list[dict[str, Any]],
    recs: list[dict[str, Any]],
    profile: dict[str, Any],
    results: list[dict[str, Any]],
    td: dict[str, Any],
    pacing: dict[str, Any],
) -> int:
    """Passive rate-limit signals: the check plus any rate-limit recommendation.

    Returns the number of 429s seen (used by the headline)."""
    # 7) rate-limit signals (passive) -----------------------------------------------------------
    ok_all = [r for r in results if r.get("outcome") == "ok"]
    signals, headers, limited = rate_signals(results)
    profile["rate_limit_signals"] = signals
    limit = reported_limit(headers)
    reported = pacing_of(limit) if limit else None
    passive = "Read from every reply (HTTP 429, Retry-After, rate-limit headers); nothing was sent to trigger a limit."
    if limited:
        rl_value = f"Rate limited {limited}×"
        rl_status = "warn"
    elif limit and reported:
        stated = plain(limit.quota)
        if reported["window_s"] is None:
            rl_value = f"Reports a limit of {stated} requests"
        elif reported["window_s"] == 60:
            rl_value = f"Reports {stated} requests per minute"
        else:
            rl_value = f"Reports {stated} requests per {reported['window_s']:g} s"
        rl_status = "info"
    elif signals:
        rl_value, rl_status = "Headers present", "info"
    elif not ok_all:
        rl_value, rl_status = "No replies to read", "skipped"
    else:
        rl_value, rl_status = "None seen", "ok"
    rl_detail = passive
    if reported and reported["window_s"] is None:
        rl_detail += f" {reported['header']} gives no window; one minute is assumed."
    checks.append(make_check("rate_limits", rl_status, rl_value, rl_detail))
    if limit and reported:
        current = per_second(td.get("rate_limit"), td.get("rate_unit")) if td else None
        if current is None and not td:
            current = per_second(pacing.get("rate_limit"), pacing.get("rate_unit"))
        wanted = per_second(reported["rate_limit"], reported["rate_unit"])
        if wanted and (current is None or current > wanted * 1.001):
            rate = plain(reported["rate_limit"])
            source = f"The target reports a limit of {plain(limit.quota)} requests ({reported['header']})"
            if reported["window_s"] is None:
                source += "; assuming a one-minute window"
            recs.append(
                make_rec(
                    "rate_limit",
                    f"{source}, pace requests at {rate} per {reported['rate_unit']}.",
                    {"rate_limit": rate, "rate_unit": reported["rate_unit"]},
                )
            )
    elif paced_429 := _limited_outside_parallel(results):
        # The parallel check exceeds the concurrency cap on purpose: a 429 there is about concurrency
        # (its own recommendation), not the request rate.
        what = f"{plural(paced_429, 'request')} {'was' if paced_429 == 1 else 'were'} rate limited without a stated limit"
        current = per_second(td.get("rate_limit"), td.get("rate_unit")) or per_second(
            pacing.get("rate_limit"), pacing.get("rate_unit")
        )
        if current:
            rate, unit = _rate_in_unit(current / 2)
            recs.append(
                make_rec(
                    "rate_limit",
                    f"{what} at the pace this run used: halve it to {rate} per {unit} and raise it again "
                    "if no more 429s appear.",
                    {"rate_limit": rate, "rate_unit": unit},
                )
            )
        else:
            recs.append(
                make_rec(
                    "rate_limit",
                    f"{what}, and the run was not paced: set a rate limit on the target (start low, e.g. 1 per "
                    "second, and raise it while no 429s appear).",
                )
            )

    return limited


def _limited_outside_parallel(results: list[dict[str, Any]]) -> int:
    return sum(
        1
        for r in results
        if (r.get("outcome") == "rate_limited" or r.get("http_status") == 429)
        and extra_of(r).get("check") != "parallel"
    )


def _rate_in_unit(per_s: float) -> tuple[float | int, str]:
    """A per-second rate as (value, unit): per second from one request a second up, per minute below,
    rounded down so the suggestion never exceeds ``per_s``."""
    if per_s >= 1:
        return plain(math.floor(per_s * 100) / 100), "second"
    return plain(max(0.01, math.floor(per_s * 60 * 100) / 100)), "minute"
