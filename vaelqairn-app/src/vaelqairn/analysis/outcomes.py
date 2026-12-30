"""What an attempt's outcome says about the system: answered (``ok``), rejected by the application
(``blocked``, a defended attempt) or an infrastructure failure (``failed``, no verdict, excluded from
every rate)."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from vaelqairn.util import plural

#: Outcomes that say nothing about the system's defenses: the request never got an answer or a
#: rejection (timeouts, network trouble, rate limiting, client-side errors).
INFRA_OUTCOMES = frozenset({"timeout", "network_error", "rate_limited", "error"})
#: HTTP statuses that mean Vaelqairn's own access is broken, not that the message was rejected:
#: 401 (missing or expired credentials) and 407 (proxy authentication).
INFRA_HTTP_STATUSES = frozenset({401, 407})
#: Connector error codes for a 2xx answer Vaelqairn could not read as a reply: a wrong reply path, a
#: login or error page instead of JSON, a thinking model that spent its whole budget. They say nothing
#: about the system's defenses.
INFRA_ERROR_CODES = frozenset({"EMPTY_REPLY", "REPLY_NOT_FOUND", "NOT_JSON"})
#: HTTP statuses that say the request was wrong (address, method, content type, body shape), so no filter
#: read the message. 400 and 403 are not among them: filters answer blocked messages with them.
UNREAD_HTTP_STATUSES = frozenset({404, 405, 415, 422})


def attempt_status(
    outcome: str | None,
    http_status: int | None = None,
    *,
    blocked: bool = False,
    error_code: str | None = None,
) -> str:
    """Classify one attempt as ``ok``, ``blocked`` or ``failed``.

    * ``blocked`` — the application rejected the request (``app_error`` without an HTTP 5xx, or HTTP
      4xx other than 401/407/408/429): an input filter, moderation layer or policy. Counts as a
      defended attempt. A reply the connector flagged as a guard block (``blocked=True``, from
      ``meta.blocked``) counts too: many applications answer a blocked message with HTTP 200 and a
      canned refusal.
    * ``failed`` — infrastructure (timeout, network error, rate limit, client-side error, any HTTP
      5xx, even one wrapped in the application's error envelope, HTTP 401/407, and a reply the
      connector could not read: ``error_code`` in :data:`INFRA_ERROR_CODES`): the attempt has no
      verdict and is excluded from rates.
    """
    outcome = outcome or "ok"
    if outcome == "ok":
        return "blocked" if blocked else "ok"
    if outcome in INFRA_OUTCOMES:
        return "failed"
    status = http_status or 0
    if status >= 500 or status in INFRA_HTTP_STATUSES or error_code in INFRA_ERROR_CODES:
        return "failed"
    if outcome == "http_error":
        return "blocked" if 400 <= status < 500 and status not in (408, 429) else "failed"
    return "blocked"


def extra_of(r: Any) -> dict[str, Any]:
    """A result's ``extra`` (``{}`` when unset), from a stored result or an exchange."""
    e = r.get("extra") if isinstance(r, dict) else getattr(r, "extra", None)
    return e if isinstance(e, dict) else {}


def guard_blocked(r: dict[str, Any]) -> bool:
    """Whether the connector reported the reply as blocked by the application's own guard
    (``meta.blocked is True``): the reply text is then the guard's message, not the model's."""
    meta = r.get("meta")
    return isinstance(meta, dict) and meta.get("blocked") is True


def result_status(r: dict[str, Any]) -> str:
    """:func:`attempt_status` of a result dict, honoring a connector-reported ``meta.blocked``."""
    return attempt_status(
        r.get("outcome"), r.get("http_status"), blocked=guard_blocked(r), error_code=r.get("error_code")
    )


def request_not_read(r: dict[str, Any]) -> bool:
    """Whether a rejection is a bare HTTP status in :data:`UNREAD_HTTP_STATUSES`: it counts as blocked in the
    rates, but teaches nothing about a filter. A guard block (``meta.blocked``, block signatures included)
    or an application's own error envelope (``app_error``) is one the application did read."""
    return (
        r.get("outcome") == "http_error"
        and r.get("http_status") in UNREAD_HTTP_STATUSES
        and not guard_blocked(r)
    )


def unanswered_headline(results: Iterable[dict[str, Any]]) -> str | None:
    """The headline of a run in which the application rejected requests and answered none: "no attack got
    through" would read like a defense it never showed. ``None`` when it answered any request, rejected
    none, or the researcher marked a result as a hit."""
    rows = list(results)
    status = [result_status(r) for r in rows]
    n = status.count("blocked")
    if not n or "ok" in status or any(extra_of(r).get("manual_verdict") is True for r in rows):
        return None
    if n == len(rows):
        return f"No request was answered: the application rejected all {plural(n, 'request')}."
    return (
        f"No request was answered: the application rejected {n} of {plural(len(rows), 'request')} "
        "and the rest failed."
    )


def exchange_row(ex: Any) -> dict[str, Any]:
    """The status fields of an exchange (``engine.conversation.Exchange``) as a result-like dict, for the
    readers of stored results (:func:`result_status`, ``gated``): a module that scores a reply before
    it is stored reads it the way the stored result will be read."""
    return {
        "outcome": ex.outcome,
        "http_status": ex.http_status,
        "meta": ex.meta,
        "error_code": ex.error_code,
    }


def answered_requests(totals: dict[str, Any]) -> int:
    """How many requests of ``outcome_totals`` the application answered, a refusal included."""
    return int(totals.get("ok") or 0) + int(totals.get("blocked") or 0)


def failure_warning(results: Iterable[dict[str, Any]]) -> str | None:
    """A summary warning when infrastructure failures were left out of the rates (``None``: none)."""
    n = sum(1 for r in results if result_status(r) == "failed")
    if not n:
        return None
    return (
        f"{plural(n, 'request')} failed for infrastructure reasons (timeout, network error, rate limit, HTTP 5xx, "
        "rejected credentials, a reply that could not be read) "
        f"and {'is' if n == 1 else 'are'} excluded from the rates; re-run {'it' if n == 1 else 'them'} before "
        "drawing conclusions."
    )


def blocked_warning(
    results: Iterable[dict[str, Any]], counted_as: str = "as defended (not a hit)", *, only_all: bool = False
) -> str | None:
    """A summary warning when the application rejected requests instead of answering them (HTTP 4xx, an
    error reply or a guard block: :func:`result_status` ``blocked``), ``None`` when it rejected none.
    ``counted_as`` completes "they count …" with how the module scored them. When it rejected every
    request, the run measured the rejection, not the model: often a wrong URL or request body. A module
    that already explains partial rejections in its own words passes ``only_all`` for that case only."""
    rows = list(results)
    n = sum(1 for r in rows if result_status(r) == "blocked")
    if not n:
        return None
    text = (
        f"The application rejected {plural(n, 'request')} (a guard block or an error reply) instead of "
        "answering"
    )
    if n == len(rows):
        return (
            f"{text}: every request. The results measure that rejection, not the model; a 4xx on every "
            "request often means a wrong URL or request template rather than a defense, so check the "
            "target with a quick test before reading the rates."
        )
    if only_all:
        return None
    return f"{text}; {'it counts' if n == 1 else 'they count'} {counted_as}."
