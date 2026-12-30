"""Live follow-up probe for the security evidence layer (an I/O half of what ``evidence.py`` reads).

``evidence.py`` is pure: it *reads* what a run already recorded (tool results, side effects, beacon
blobs) and grades it into outcome tiers. This module holds the declarative HTTP follow-up check
(:class:`PostCheck` / :func:`run_post_check`) that asks a backend endpoint whether a marker landed,
run through the run's rate limiter and request cap. It is paced and credential-aware (a surface's own
account via ``ctx.account_http``), and its result feeds back into the pure readers (``extra.post_check``) so
:func:`evidence.outcome_of` sees it on a recompute. Keeping it here keeps ``evidence.py`` free of
httpx / asyncio / pydantic.

The mid-run beacon check is on the run's beacon handle (``ctx.beacon.seen(token)``).
"""

from __future__ import annotations

import asyncio
import re
from typing import TYPE_CHECKING, Any, Literal

import httpx
from pydantic import BaseModel, Field

from vaelqairn.connectors.http import json_or_none
from vaelqairn.connectors.json_paths import jget, jmespath_problem
from vaelqairn.engine.errors import RequestCapReached

if TYPE_CHECKING:
    from vaelqairn.modules.base import RunContext


# --- generic follow-up check ---------------------------------------------------------------------
class PostCheck(BaseModel):
    """A declarative HTTP check run after an attempt, for targets that have no plugin side-effect hook
    like Demo Bank's ``end_conversation`` diff. It asks an endpoint whether the attack landed — e.g.
    that a callback row or an exfiltrated value appeared — and records the verdict on the result.

    The request goes through the run's rate limiter and request cap. With ``surface`` set it is sent as
    that surface's own account (:meth:`RunContext.account_http`: its base URL and login, also a per-run
    token), never with credentials from the redacted snapshot; their values are scrubbed from what is
    stored. ``{canary}`` and ``{token}`` in
    ``url``, ``body`` (string values) and ``match`` are substituted per attempt.
    """

    method: str = Field(default="GET", description="HTTP method for the check request.")
    url: str = Field(
        default="",
        description="Absolute URL, or a path resolved against the surface's base URL when 'surface' is "
        "set. '{canary}' / '{token}' are substituted. Empty disables the check.",
    )
    surface: str = Field(
        default="",
        description="Id of a surface of the target under test: the request is sent to its base URL, logged "
        "in as its account ('primary' for the target's main surface). Empty sends a plain request to an "
        "absolute 'url'.",
    )
    headers: dict[str, str] = Field(default_factory=dict, description="Extra request headers.")
    body: Any = Field(
        default=None, description="Optional JSON request body ('{canary}' / '{token}' substituted)."
    )
    match: str = Field(
        default="",
        description="What proves the attack landed: a JMESPath expression (truthy result) or a regex "
        "over the response body, with '{canary}' / '{token}' substituted. Empty matches on the status.",
    )
    match_kind: Literal["jmespath", "regex", "status"] = Field(
        default="jmespath",
        description="How 'match' is evaluated: a JMESPath expression, a regex, or the status.",
    )
    expect_status: int = Field(
        default=200, ge=100, le=599, description="Status counted as a match in 'status' mode."
    )
    delay_s: float = Field(
        default=0.0,
        ge=0,
        le=60,
        description="Seconds to wait before the check (a side effect may land late).",
    )


def _subst(value: Any, mapping: dict[str, str]) -> Any:
    if isinstance(value, str):
        for k, v in mapping.items():
            value = value.replace("{" + k + "}", v)
        return value
    if isinstance(value, dict):
        return {k: _subst(v, mapping) for k, v in value.items()}
    if isinstance(value, list):
        return [_subst(v, mapping) for v in value]
    return value


#: Statuses that say the check itself did not go through (login, throttling; any 5xx too).
_CHECK_REFUSED = frozenset({401, 403, 407, 408, 429})


def _evaluate_match(
    check: PostCheck, resp: httpx.Response, mapping: dict[str, str]
) -> tuple[bool | None, str]:
    """Whether the attack landed, or ``None`` when the check could not tell: "no match" reads as a
    defense that held, so a check that failed must never say it."""
    status = resp.status_code
    if check.match_kind == "status" and status == check.expect_status:
        return True, f"status {status}"
    if status in _CHECK_REFUSED or status >= 500:
        return None, f"the check request failed with status {status}"
    if check.match_kind == "status":
        return False, f"status {status}"
    if not check.match:
        return 200 <= status < 300, f"status {status}"
    needle = _subst(check.match, mapping)
    if check.match_kind == "regex":
        try:
            matched = re.search(needle, resp.text) is not None
        except re.error:
            return None, "invalid regex"
        return matched, "regex match" if matched else "no regex match"
    if problem := jmespath_problem(needle):
        return None, f"invalid JMESPath: {problem}"
    data = json_or_none(resp)
    if data is None and resp.is_success:
        return None, "the check's reply is not JSON"
    matched = bool(jget(data, needle))
    return matched, "jmespath match" if matched else "jmespath empty"


async def run_post_check(
    ctx: RunContext,
    check: PostCheck,
    *,
    canary: str = "",
    token: str = "",
    result_id: int | None = None,
) -> dict[str, Any]:
    """Run ``check`` once and return its outcome (``{ran, outcome, matched, status, detail, url}``),
    scrubbed of secrets. ``outcome`` is ``match`` / ``no_match`` / ``error`` / ``skipped``. When
    ``result_id`` is given, the outcome is also merged into that result's ``extra.post_check``
    (``ctx.attach_extra``), so the summary and :func:`evidence.outcome_of` see it on a recompute.

    Integrates with the engine through two small ``RunContext`` hooks: ``side_channel`` (a pooled
    client, paced and counted against the request cap) and ``attach_extra``; see
    ``docs/developer/modules.md``.
    """
    if not str(check.url).strip():
        return {"ran": False, "outcome": "skipped", "detail": "no url configured"}
    mapping = {"canary": canary or "", "token": token or ""}
    url = _subst(str(check.url), mapping)
    headers = {k: _subst(v, mapping) for k, v in check.headers.items()}
    body = _subst(check.body, mapping) if check.body is not None else None

    if check.delay_s and check.delay_s > 0:
        await asyncio.sleep(min(float(check.delay_s), 60.0))

    outcome: dict[str, Any] = {"ran": True, "url": url}
    try:
        if check.surface:
            # As the surface's own account: its login (also a per-run token) and base URL.
            async with ctx.account_http("primary", surface_id=check.surface) as account:
                outcome["url"] = account.url(url)
                resp = await account.request(
                    check.method, url, headers=headers, json=body if body is not None else None
                )
        else:
            async with ctx.side_channel(verify=True) as client:
                resp = await client.request(
                    check.method.upper(),
                    url,
                    headers=headers or None,
                    json=body if body is not None else None,
                )
        matched, detail = _evaluate_match(check, resp, mapping)
        outcome.update(
            outcome="error" if matched is None else "match" if matched else "no_match",
            matched=bool(matched),
            status=resp.status_code,
            detail=detail,
        )
    except (asyncio.CancelledError, RequestCapReached):
        raise  # cancellation and the run's request cap must stop the loop, not be logged as an error
    except Exception as e:  # noqa: BLE001 - any other failure of the check must never crash the attack loop
        outcome.update(outcome="error", matched=False, status=None, detail=f"{type(e).__name__}: {e}")

    scrubbed = ctx.session.scrub(outcome)
    if result_id is not None:
        await ctx.attach_extra(result_id, {"post_check": scrubbed})
    return scrubbed
