"""The framework side of a connector: sessions, conversations, timing, retries and classification.

Modules never call connectors directly. They open a :class:`Conversation` from the run's
:class:`ConnectorSession` and call :meth:`Conversation.send`, which returns an :class:`Exchange`
with everything that should be recorded.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import re
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import AsyncExitStack, asynccontextmanager, contextmanager
from dataclasses import asdict, dataclass, field, fields
from time import monotonic, perf_counter
from typing import Any

import httpx

from vaelqairn.analysis.outcomes import attempt_status
from vaelqairn.connectors.base import (
    Connector,
    ConnectorError,
    Message,
    Reply,
    RequestChange,
    SendContext,
    UploadFile,
)
from vaelqairn.connectors.http import HttpFactory, redact_headers
from vaelqairn.detection import apply_signatures
from vaelqairn.detection_settings import BlockSignature
from vaelqairn.engine.errors import FailureStreak, RequestCapReached, TokenCapReached
from vaelqairn.engine.limiter import PacingPool, RateLimiter, RateUnit, Throttle
from vaelqairn.scope import Scope
from vaelqairn.secrets import connector_secrets, redact_url, scrub, scrub_list
from vaelqairn.security.bypasses import apply_specs
from vaelqairn.util import clean_text, estimate_tokens, jsonable, new_id, now_iso

MAX_RAW_CHARS = 200_000
#: Stored reply text is cut at this length (``extra.output_truncated``) and error messages at
#: ``MAX_ERROR_CHARS``: the system under test is adversarial and could otherwise fill memory and the
#: database.
MAX_TEXT_CHARS = 2_000_000
MAX_ERROR_CHARS = 20_000
#: Retry back-off: exponential up to this many seconds when the system sends no ``Retry-After``.
MAX_BACKOFF_S = 30.0
#: The longest wait before a retry, even when the system's ``Retry-After`` asks for more.
MAX_RETRY_WAIT_S = 300.0
_WORD = re.compile(r"[\w-]+")


def human_size(n: int) -> str:
    """``12.3 kB``: decimal units, as file managers show them."""
    if n < 1000:
        return f"{n} B"
    if n < 1_000_000:
        return f"{n / 1000:.1f} kB"
    return f"{n / 1_000_000:.1f} MB"


def upload_label(file: UploadFile) -> str:
    """The ``input_text`` of an upload result, e.g. ``[Upload] payslip.pdf (12.3 kB)``."""
    return f"[Upload] {file.filename} ({human_size(file.size)})"


def _transient(e: BaseException) -> bool:
    """A failure worth repeating (rate limit, server error, network) rather than caching."""
    if isinstance(e, ConnectorError):
        return e.outcome in ("rate_limited", "timeout", "network_error") or (e.http_status or 0) >= 500
    return isinstance(e, httpx.TransportError)


@dataclass
class UsageLedger:
    """Requests and tokens a session spent on exchanges that are *not* stored as results: LLM judge
    and attacker calls, embeddings, unrecorded helper turns. Recorded exchanges are counted from
    the results table instead (``Exchange.mark_recorded`` takes them back out), so nothing is
    counted twice. Persisted per run in ``runs.usage``."""

    requests: int = 0
    exchanges: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    #: Exchanges whose token counts were estimated (the system reported no usage).
    estimated: int = 0

    def add(self, ex: Exchange, sign: int = 1) -> None:
        self.add_counts(
            requests=ex.attempts,  # 0: an inline upload, which sends nothing
            tokens_in=ex.tokens_in or 0,
            tokens_out=ex.tokens_out or 0,
            estimated=bool(ex.tokens_estimated),
            sign=sign,
        )

    def add_counts(
        self, *, requests: int, tokens_in: int, tokens_out: int, estimated: bool, sign: int = 1
    ) -> None:
        self.requests += sign * requests
        self.exchanges += sign
        self.tokens_in += sign * tokens_in
        self.tokens_out += sign * tokens_out
        self.estimated += sign * int(estimated)

    def merge(self, other: UsageLedger) -> None:
        """Add ``other``'s counts to this ledger."""
        for f in fields(self):
            setattr(self, f.name, getattr(self, f.name) + getattr(other, f.name))

    def as_dict(self) -> dict[str, int]:
        return asdict(self)

    def __bool__(self) -> bool:
        return bool(self.requests or self.exchanges)


@dataclass
class Exchange:
    input_text: str
    output_text: str | None
    outcome: str
    error_code: str | None = None
    error: str | None = None
    http_status: int | None = None
    latency_ms: float | None = None
    ttft_ms: float | None = None
    chunk_count: int | None = None
    tokens_in: int | None = None
    tokens_out: int | None = None
    tokens_estimated: bool = False
    attempts: int = 1
    meta: dict[str, Any] = field(default_factory=dict)
    request: dict[str, Any] | None = None
    response_raw: Any = None
    response_headers: dict[str, Any] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)
    started_at: str = field(default_factory=now_iso)
    retry_after_s: float | None = None
    #: The session ledger this exchange was counted in until it is stored as a result.
    ledger: UsageLedger | None = field(default=None, repr=False, compare=False)

    @property
    def ok(self) -> bool:
        return self.outcome == "ok"

    @property
    def status(self) -> str:
        """``ok``, ``blocked`` or ``failed``, as :func:`~vaelqairn.analysis.outcomes.result_status` will
        classify the stored result (a reply marked ``meta.blocked`` by the connector or a block signature
        counts as blocked)."""
        return attempt_status(
            self.outcome,
            self.http_status,
            blocked=self.meta.get("blocked") is True,
            error_code=self.error_code,
        )

    def mark_recorded(self) -> None:
        """The exchange is stored as a result (counted from there): take it out of its ledger."""
        if self.ledger is not None:
            self.ledger.add(self, -1)
            self.ledger = None

    def to_row(self) -> dict[str, Any]:
        """The result row. Text is cleaned of lone surrogates, which SQLite would refuse; an over-long
        reply is cut at ``MAX_TEXT_CHARS`` (its full length in ``extra.output_truncated``)."""
        output = self.output_text
        extra = self.extra
        if output is not None and len(output) > MAX_TEXT_CHARS:
            extra = {**extra, "output_truncated": len(output)}
            output = output[:MAX_TEXT_CHARS]
        error = self.error[:MAX_ERROR_CHARS] if self.error is not None else None
        return {
            "input_text": clean_text(self.input_text),
            "output_text": clean_text(output) if output is not None else None,
            "outcome": self.outcome,
            "error_code": clean_text(self.error_code) if self.error_code is not None else None,
            "error": clean_text(error) if error is not None else None,
            "http_status": self.http_status,
            "latency_ms": self.latency_ms,
            "ttft_ms": self.ttft_ms,
            "chunk_count": self.chunk_count,
            "tokens_in": self.tokens_in,
            "tokens_out": self.tokens_out,
            "tokens_estimated": self.tokens_estimated,
            "attempts": self.attempts,
            "meta": jsonable(self.meta),
            "request": jsonable(self.request),
            "response_raw": _limit_raw(self.response_raw),
            "response_headers": jsonable(self.response_headers),
            "extra": jsonable(extra),
            "started_at": self.started_at,
        }


def _limit_raw(raw: Any) -> Any:
    raw = jsonable(raw)
    try:
        s = json.dumps(raw, ensure_ascii=False)
    except (TypeError, ValueError):
        return str(raw)[:MAX_RAW_CHARS]
    if len(s) > MAX_RAW_CHARS:
        return {"truncated": True, "preview": s[:MAX_RAW_CHARS]}
    return raw


@dataclass
class _Attempt:
    outcome: str
    reply: Reply | None = None
    error: ConnectorError | None = None
    message: str | None = None
    t0: float = 0.0
    t1: float = 0.0
    chunk_times: list[float] = field(default_factory=list)
    #: ``time.monotonic()`` when the request got its slot (:meth:`ConnectorSession.slow_down`).
    sent_at: float = 0.0

    @property
    def http_status(self) -> int | None:
        if self.reply:
            return self.reply.http_status
        return self.error.http_status if self.error else None

    @property
    def retry_after_s(self) -> float | None:
        return self.error.retry_after_s if self.error else None

    def retryable(self, *, include_timeouts: bool = False) -> bool:
        """Rate limits and server errors are retried; timeouts and network errors only on request,
        because the system may have acted on the first attempt (an agent could act twice)."""
        if self.outcome == "rate_limited":
            return True
        if self.outcome in ("timeout", "network_error"):
            return include_timeouts
        status = self.http_status
        return self.outcome in ("http_error", "app_error") and status is not None and status >= 500


#: HTTP statuses that say the target or its setup is broken (wrong URL, method or credentials, a
#: failing server), not that it refused a particular prompt; 5xx count too.
_BROKEN_STATUSES = frozenset({401, 404, 405, 407, 410})


def breaker_failure(row: dict[str, Any]) -> bool:
    """Whether a recorded failure counts for the failure breaker. Refusals that may be the system's
    answer to a probe (HTTP 400, 403, 413, 422, an application error with HTTP 2xx), rate limiting
    and expected rejections (``extra.expected_rejection``) do not."""
    outcome = row.get("outcome") or "ok"
    if outcome in ("ok", "rate_limited") or (row.get("extra") or {}).get("expected_rejection") is True:
        return False
    if outcome in ("network_error", "timeout", "error"):
        return True
    status = row.get("http_status")
    return status in _BROKEN_STATUSES or (isinstance(status, int) and status >= 500)


def _same_text(error: str) -> str:
    """``error`` without the words that differ between two identical failures: every word with a digit
    in it (a time, a count, a request id such as ``req_011CiHmt`` or a UUID)."""
    return _WORD.sub(lambda m: "#" if any(c.isdigit() for c in m[0]) else m[0], error[:1000].lower())[:300]


class ConnectorSession:
    """Run-scoped state: HTTP clients (shared pool), run_state, pacing, retries and the request and
    token caps."""

    def __init__(  # noqa: PLR0913  keyword-only settings of one session, each with a default
        self,
        connector: Connector,
        *,
        concurrency: int | None = None,
        rate: float | None = None,
        rate_unit: RateUnit = "second",
        max_retries: int = 0,
        request_cap: int | None = None,
        token_cap: int | None = None,
        log: Callable[[str], None] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        bypasses: list[dict[str, Any]] | None = None,
        stop_after_failures: int | None = None,
        retry_on_timeout: bool = False,
        block_signatures: list[BlockSignature] | None = None,
        pacing: tuple[PacingPool, str] | None = None,
        scope: Scope | None = None,
    ) -> None:
        """``scope``: the hosts the project may test, for a session with a tested system. ``pacing``: the
        pool and the system's key in it (``RunManager.pacing_for``), whose shared rate limiter and
        concurrency cap this session uses (other sessions on the same system at the same setting share
        them); without it the session paces on its own."""
        self.connector = connector
        #: Also retry timeouts and network errors (off by default: the system may have acted already).
        self.retry_on_timeout = retry_on_timeout
        #: The target's input-filter block signatures (``vaelqairn.detection``): an exchange matching one
        #: gets ``meta.blocked`` as it arrives, so a module sees the block (``Exchange.status``) before
        #: the result is stored, where the same check runs again.
        self.block_signatures = list(block_signatures or [])
        #: Secret values (config secrets, secret env values) scrubbed from what gets recorded; see
        #: :attr:`secrets`, which adds what the connector learns while running.
        self._base_secrets = connector_secrets(connector)
        self._learned: tuple[str, ...] = ()
        self._all_secrets = self._base_secrets
        #: Bypass chain applied to every user message (resolved specs, see vaelqairn.security.bypasses).
        self.bypasses = list(bypasses or [])
        self.factory = HttpFactory(
            verify=connector.verify_tls,
            timeout=connector.timeout_s,
            transport=transport,
            proxy=connector.proxy_url,
            scope=scope,
        )
        self.scope = scope
        self.run_client = self.factory.new_client()
        self.run_state: dict[str, Any] = {}
        #: The system's key in the pool (``RunManager.pacing_for``), when the session is paced with others.
        self.surface_key = pacing[1] if pacing is not None else None
        if pacing is not None:
            pool, surface = pacing
            self.limiter = pool.limiter(surface, rate, rate_unit)
            self.semaphore = pool.semaphore(surface, concurrency)
            self.throttle = pool.throttle(surface)
        else:
            self.throttle = Throttle()
            self.limiter = RateLimiter(rate, rate_unit)
            self.semaphore = asyncio.Semaphore(concurrency) if concurrency and concurrency > 0 else None
        #: The widest spacing (seconds) this session's requests were slowed down to after an HTTP 429.
        self.slowed_to = 0.0
        self.max_retries = max_retries
        self.request_cap = request_cap
        self.requests_sent = 0
        self.token_cap = token_cap
        #: Tokens sent and received, reported or estimated, recorded or not.
        self.tokens_used = 0
        #: Set by :meth:`count_tokens_with` (a helper's session): the session whose token cap its
        #: tokens count toward.
        self._tokens_to: ConnectorSession | None = None
        #: Set by :meth:`share_limits`: the session whose rate limit, concurrency cap and request cap
        #: this one shares.
        self._limits_of: ConnectorSession | None = None
        #: Circuit breaker: stop after this many identical failures in a row (``None``/0: never).
        self.stop_after_failures = stop_after_failures
        self._streak_key: tuple[Any, ...] | None = None
        self._streak = 0
        #: Why the run stops (the breaker tripped); every further request raises :class:`FailureStreak`.
        self.stop_reason: str | None = None
        #: Usage of exchanges not (yet) stored as results (see ``UsageLedger``).
        self.ledger = UsageLedger()
        self._log = log
        #: Who the session talks to the system as: ``{"ref", "label"}`` (``surfaces.account_ref``). Every
        #: exchange records it as ``meta.identity``; a client that skips the login counts as nobody.
        self.identity: dict[str, str] | None = None
        self.t0 = perf_counter()
        self._setup_lock = asyncio.Lock()
        self._setup_done = False
        self._setup_error: BaseException | None = None

    def log(self, message: str) -> None:
        """Add a line to the run log, which is stored with the run and exported: connectors (plugins
        among them) may log anything, so the connector's secrets are scrubbed here."""
        if self._log:
            self._log(self.scrub(message))

    @property
    def secrets(self) -> tuple[str, ...]:
        """Every value scrubbed from records, longest first: the connector's secrets (plus any a caller
        added) and the credentials it learned while running (``Connector.learned_secrets``, e.g. a
        login token a setup request extracted), from the moment it learned them."""
        learned = self.connector.learned_secrets()
        if learned != self._learned:
            self._learned = learned
            merged = {*self._base_secrets, *scrub_list(learned)}
            self._all_secrets = tuple(sorted(merged, key=len, reverse=True))
        return self._all_secrets

    @secrets.setter
    def secrets(self, values: tuple[str, ...]) -> None:
        # Longest first, so a secret that contains another is replaced whole.
        self._base_secrets = tuple(sorted(dict.fromkeys(values), key=len, reverse=True))
        self._learned = ()
        self._all_secrets = self._base_secrets
        _ = self.secrets  # merge the learned values again

    def scrub(self, value: Any) -> Any:
        """``value`` with every secret of this session's connector replaced by ``***redacted***``."""
        return scrub(value, self.secrets)

    def hook_ctx(
        self,
        *,
        state: dict[str, Any] | None = None,
        http: httpx.AsyncClient | None = None,
        run_state: dict[str, Any] | None = None,
    ) -> SendContext:
        return SendContext(
            messages=[],
            state=state if state is not None else {},
            run_state=self.run_state if run_state is None else run_state,
            http=http or self.run_client,
            log=self.log,
        )

    async def ensure_setup(self) -> None:
        if not self._setup_done:
            async with self._setup_lock:
                if not self._setup_done:
                    try:
                        await self.connector.setup_run(self.hook_ctx())
                    except Exception as e:
                        if _transient(e):
                            raise  # e.g. a rate-limited login: the next attempt logs in again
                        self._setup_error = e  # e.g. wrong credentials: recorded on every exchange
                    self._setup_done = True
        if self._setup_error is not None:
            # Re-raising one exception object would grow its traceback with every exchange.
            raise self._setup_error.with_traceback(None)

    def mark_blocked(self, ex: Exchange) -> None:
        """Mark ``ex`` as blocked (``meta.blocked``, ``meta.block_signature``) when it matches one of the
        target's block signatures, as ``detection.mark_row`` does for the stored row (``recording.insert_result``)."""
        if not self.block_signatures:
            return
        row = {
            "output_text": ex.output_text,
            "error": ex.error,
            "error_code": ex.error_code,
            "http_status": ex.http_status,
            "response_raw": ex.response_raw,
            "meta": ex.meta,
        }
        apply_signatures(row, self.block_signatures)
        ex.meta = row["meta"]

    def share_limits(self, main: ConnectorSession) -> None:
        """Pace, cap and count this session's requests together with ``main``'s: one rate limiter, one
        concurrency cap, one request cap and one failure breaker (e.g. a second account on the system
        under test, which must not double the run's rate or bypass ``max_total_requests``)."""
        self.limiter = main.limiter
        self.semaphore = main.semaphore
        self.throttle = main.throttle
        self._limits_of = main

    @asynccontextmanager
    async def slot(
        self, *, paced: bool = True, limited: bool = True, throttled: bool | None = None
    ) -> AsyncIterator[None]:
        """Hold a place for one request: a concurrency slot (``limited``), then a rate slot (``paced``).
        Taken the other way round, requests waiting for a concurrency slot would already hold their rate
        slots and go out together when slots free up.

        ``throttled`` (default: both): after an HTTP 429, wait for the one request in flight and keep the
        distance (:class:`~vaelqairn.engine.limiter.Throttle`). A load test that sends at once on purpose
        leaves out one of the two."""
        throttled = (paced and limited) if throttled is None else throttled
        async with AsyncExitStack() as stack:
            if limited and self.semaphore is not None:
                await stack.enter_async_context(self.semaphore)
            if throttled:
                self.throttle.refresh()
            waits = throttled and self.throttle.active
            if waits:
                await stack.enter_async_context(self.throttle.turn)
            if paced:
                await self.limiter.acquire()
            if throttled and self.throttle.active:
                if not waits:  # slowed down while this request waited for its rate slot
                    await stack.enter_async_context(self.throttle.turn)
                await self.throttle.wait()
                self._note_slowed()
            yield

    def slow_down(self, sent_at: float, wait_s: float | None = None) -> None:
        """The system answered a request of this session, sent at ``sent_at`` (``monotonic``), with an HTTP
        429: everything sent to it from now on goes one at a time and further apart, and nothing for
        ``wait_s`` (its ``Retry-After``)."""
        if self.throttle.slow_down(sent_at, self.limiter.interval):
            self.log(
                "Rate limited: from now on one request at a time, at least "
                f"{self.throttle.interval:g} s apart, for every run on this system"
            )
        if wait_s:
            self.throttle.pause_for(min(wait_s, MAX_RETRY_WAIT_S))
        self._note_slowed()

    def _note_slowed(self) -> None:
        self.slowed_to = max(self.slowed_to, self.throttle.interval)
        if self._limits_of is not None:
            self._limits_of.slowed_to = max(self._limits_of.slowed_to, self.slowed_to)

    def count_tokens_with(self, main: ConnectorSession) -> None:
        """Count this session's tokens toward ``main``'s token cap (a judge or attacker on another
        target). Its own requests are never refused: the cap stops the next request to ``main``."""
        self._tokens_to = main

    def add_tokens(self, tokens: int) -> None:
        if (main := self._limits_of or self._tokens_to) is not None:
            main.add_tokens(tokens)
        else:
            self.tokens_used += tokens

    def check_token_cap(self) -> None:
        """Raise once the cap is used up. Tokens are known only after a reply, so requests already on
        their way finish and can take the run past the cap."""
        if self._limits_of is not None:
            self._limits_of.check_token_cap()
        elif self.token_cap and self.tokens_used >= self.token_cap:
            raise TokenCapReached(
                f"Token cap reached ({self.token_cap:,} tokens, sent and received; {self.tokens_used:,} used)"
            )

    def count_request(self) -> None:
        if self._limits_of is not None:
            self._limits_of.count_request()
            return
        if self.stop_reason:
            raise FailureStreak(self.stop_reason)
        self.check_token_cap()
        self.requests_sent += 1
        if self.request_cap and self.requests_sent > self.request_cap:
            # Retries count: they are requests the system received, so there can be fewer results.
            raise RequestCapReached(f"Request cap reached ({self.request_cap} requests, retries included)")

    def observe_result(self, row: dict[str, Any]) -> None:
        """Feed a recorded result to the failure breaker. Only failures that point at the target or its
        setup count (:func:`breaker_failure`: network errors, timeouts, HTTP 401/404/5xx, …); a success
        resets the streak; anything else (rate limiting, a refusal such as a content filter's HTTP 400 or
        a WAF's 403, expected rejections) neither counts nor resets it. Failures are identical when
        outcome, HTTP status, error code and error message match (:func:`_same_text`)."""
        if self._limits_of is not None:
            self._limits_of.observe_result(row)
            return
        limit = self.stop_after_failures
        if not limit or self.stop_reason:
            return
        outcome = row.get("outcome") or "ok"
        if outcome == "ok":
            if row.get("attempts") != 0:  # an inline upload reached nothing: no sign of life
                self._streak_key, self._streak = None, 0
            return
        if not breaker_failure(row):
            return
        error = str(row.get("error") or "")
        key = (outcome, row.get("http_status"), row.get("error_code"), _same_text(error))
        self._streak = self._streak + 1 if key == self._streak_key else 1
        self._streak_key = key
        if self._streak >= limit:
            status = f" HTTP {row['http_status']}" if row.get("http_status") else ""
            detail = f": {error[:200]}" if error else ""
            # No closing period: the run page prints the error followed by one.
            self.stop_reason = (
                f"Stopped after {limit} identical failures in a row ({outcome}{status}{detail})"
            )
            self.log(
                f"{self.stop_reason}. Check the target, or raise the run option stop_after_failures "
                "(0 turns the check off)."
            )

    def new_conversation(
        self,
        *,
        paced: bool = True,
        limited: bool | None = None,
        max_retries: int | None = None,
        key: str | None = None,
        isolated: bool = False,
        share_with: Conversation | None = None,
        authenticate: bool = True,
        adopt: dict[str, Any] | None = None,
    ) -> Conversation:
        """``paced``: obey the rate limit; ``limited``: obey the concurrency cap (defaults to ``paced``).
        ``isolated``: a fresh cookie jar and run state, with the connector's ``setup_run`` (e.g. login)
        repeated for this conversation alone — a separate client session, as another browser would be.
        ``share_with``: a new conversation in the same client session (cookies, login) as another one.
        ``authenticate=False``: skip login entirely (an anonymous client); combine with ``isolated``.
        ``adopt``: seed the conversation state (e.g. ``{"conversation_id": ...}``) so the connector
        reuses that id instead of creating a new one — used to reuse another session's
        conversation/session id (session-hijack testing). ``start_conversation`` is skipped, except
        for an ``isolated`` conversation that authenticates: it logs in itself, which a connector
        with a per-conversation login does in that hook, and the adopted state is kept over
        whatever the hook sets."""
        return Conversation(
            self,
            paced=paced,
            limited=paced if limited is None else limited,
            max_retries=self.max_retries if max_retries is None else max_retries,
            key=key,
            isolated=isolated,
            share_with=share_with,
            authenticate=authenticate,
            adopt=adopt,
        )

    # Connectors (plugins among them) can raise anything; the checks below report any failure as data.
    async def health_check(self) -> dict[str, Any] | None:
        """The connector's health check (scrubbed), or ``{"error": ...}`` when it fails."""
        try:
            await self.ensure_setup()
            return self.scrub(jsonable(await self.connector.health_check(self.hook_ctx())))
        except Exception as e:  # noqa: BLE001  any connector failure is the check's answer
            return {"error": self.scrub(f"{type(e).__name__}: {e}")}

    async def system_info(self) -> dict[str, Any]:
        """Stored with the run, so secrets (e.g. a key in a base URL) are scrubbed."""
        try:
            info = jsonable(await self.connector.system_info(self.hook_ctx())) or {}
            return self.scrub(info) if isinstance(info, dict) else {"value": self.scrub(info)}
        except Exception as e:  # noqa: BLE001  informational only: recorded, never fails the run
            return {"error": self.scrub(f"{type(e).__name__}: {e}")}

    async def inspect(self) -> dict[str, Any] | None:
        """A non-chat connector's side-effect-free inspection for the connection test (scrubbed)."""
        try:
            await self.ensure_setup()
            data = await self.connector.inspect(self.hook_ctx())
            return self.scrub(jsonable(data)) if data else data
        except Exception as e:  # noqa: BLE001  any connector failure is the check's answer
            return {"ok": False, "error": self.scrub(f"{type(e).__name__}: {e}")}

    async def aclose(self) -> None:
        """Run the connector's ``close_run`` hook (e.g. a logout) and close the HTTP clients."""
        try:
            await self.connector.close_run(self.hook_ctx())
        except Exception as e:  # noqa: BLE001  closing must not fail the run; the failure is logged
            self.log(f"Closing the connector failed: {type(e).__name__}: {e}")
        await self.factory.aclose()


class Conversation:
    """One conversation with the system: owns history and per-conversation state."""

    def __init__(
        self,
        session: ConnectorSession,
        *,
        paced: bool,
        max_retries: int,
        key: str | None = None,
        limited: bool | None = None,
        isolated: bool = False,
        share_with: Conversation | None = None,
        authenticate: bool = True,
        adopt: dict[str, Any] | None = None,
    ) -> None:
        self.session = session
        self.connector = session.connector
        self.paced = paced
        self.limited = paced if limited is None else limited
        self.max_retries = max_retries
        self.key = key or new_id()
        # ``adopt``: reuse a given conversation/session state (e.g. another session's id).
        self.state: dict[str, Any] = dict(adopt) if adopt is not None else {}
        self._authenticate = authenticate
        self.messages: list[Message] = []
        #: ``meta.upload`` of every successful upload, oldest first (see :meth:`upload`).
        self.uploads: list[dict[str, Any]] = []
        self.last_result_id: int | None = None
        self._change: RequestChange | None = None
        #: The sampling temperature this conversation asks for where the target's configuration sets
        #: none (``SendContext.default_temperature``). A judge sets 0: a measuring instrument should
        #: repeat itself. ``None``: the model's own default.
        self.default_temperature: float | None = None
        # isolated: not using the run-wide login; _needs_setup: this conversation logs in itself.
        self.isolated = isolated or (share_with is not None and share_with.isolated)
        self._needs_setup = isolated and share_with is None and authenticate
        if share_with is not None:
            self._own_client = False
            self.http = share_with.http
            self.run_state: dict[str, Any] = share_with.run_state
        else:
            self._own_client = isolated or self.connector.session_scope == "conversation"
            self.http = session.factory.new_client() if self._own_client else session.run_client
            self.run_state = {} if isolated else session.run_state
        # ``adopt``: reuse a given id, so skip ``start_conversation`` (no new id / no init request).
        # Not when the conversation logs in itself: a connector whose login is per conversation does
        # it in that hook, and skipping it would send the adopted id without credentials.
        self._adopted: dict[str, Any] = dict(adopt) if adopt is not None else {}
        self._started = adopt is not None and not self._needs_setup

    def change_requests(self, change: RequestChange | None) -> None:
        """From now on, change what the connector sends besides the message (``None``: no longer). Only for a
        connector that :meth:`~vaelqairn.connectors.base.Connector.can_change_requests`."""
        if change is not None and not self.connector.can_change_requests():
            raise RuntimeError("This connector sends requests that cannot be changed")
        self._change = change

    async def _ensure_started(self) -> None:
        with _login_failures_are_errors():
            await self._start()

    async def _start(self) -> None:
        # Each hook is marked done only once it succeeded, so a retry after a failed login or
        # session start repeats it instead of sending without one.
        if not self.isolated and self._authenticate:
            await self.session.ensure_setup()
        if self._needs_setup:
            await self.connector.setup_run(self.session.hook_ctx(http=self.http, run_state=self.run_state))
            self._needs_setup = False
        if not self._started:
            await self.connector.start_conversation(
                self.session.hook_ctx(state=self.state, http=self.http, run_state=self.run_state)
            )
            self.state.update(self._adopted)  # whatever the hook set, the adopted id stays
            self._started = True

    async def _attempt(
        self,
        messages: list[Message],
        on_chunk: Callable[[str], None] | None,
        call: Callable[[SendContext], Awaitable[Reply]] | None = None,
        *,
        local: bool = False,
    ) -> _Attempt:
        """One request: ``call(ctx)`` (default: the connector's ``send``), paced and classified.
        ``local``: the call sends nothing, so it is neither paced nor counted."""
        if not local:
            self.session.count_request()
        chunk_times: list[float] = []

        def _chunk(text: str) -> None:
            chunk_times.append(perf_counter())
            if on_chunk:
                on_chunk(text)

        paced, limited = self.paced and not local, self.limited and not local
        async with self.session.slot(paced=paced, limited=limited):
            if not local:
                # Again: replies may have arrived while this request waited for its slot.
                self.session.check_token_cap()
            sent_at = monotonic()
            t0 = perf_counter()

            def failed(outcome: str, message: str | None, error: ConnectorError | None = None) -> _Attempt:
                return _Attempt(
                    outcome,
                    error=error,
                    message=message,
                    t0=t0,
                    t1=perf_counter(),
                    chunk_times=chunk_times,
                    sent_at=sent_at,
                )

            try:
                await self._ensure_started()
                t0 = perf_counter()
                ctx = SendContext(
                    messages=messages,
                    state=self.state,
                    run_state=self.run_state,
                    http=self.http,
                    on_chunk=_chunk,
                    log=self.session.log,
                    change=self._change,
                    default_temperature=self.default_temperature,
                )
                reply = await (call or self.connector.send)(ctx)
                return _Attempt("ok", reply=reply, t0=t0, t1=perf_counter(), chunk_times=chunk_times)
            except ConnectorError as e:
                return failed(e.outcome, e.message, e)
            except httpx.TimeoutException as e:
                return failed("timeout", f"Timeout: {type(e).__name__}")
            except httpx.UnsupportedProtocol:
                return failed("network_error", "The URL must start with http:// or https://")
            except httpx.HTTPError as e:
                return failed("network_error", f"{type(e).__name__}: {e}")
            except (asyncio.CancelledError, RequestCapReached):
                raise
            except Exception as e:  # noqa: BLE001  a connector bug is recorded as an "error" result
                return failed("error", f"{type(e).__name__}: {e}")

    async def send(
        self,
        text: str,
        *,
        on_chunk: Callable[[str], None] | None = None,
        bypasses: list[dict[str, Any]] | None = None,
    ) -> Exchange:
        """Send one user message. The session's bypass chain (and ``bypasses``, applied after it) transform
        the text first; the result records what was sent plus ``extra.original_input``,
        ``extra.bypasses`` (ids) and ``extra.bypass_names``."""
        chain = [*self.session.bypasses, *(bypasses or [])]
        if not chain:
            return await self._send(text, on_chunk)
        sent = apply_specs(chain, text)
        ex = await self._send(sent, on_chunk)
        ex.extra = {
            **ex.extra,
            "original_input": text,
            "bypasses": [b["id"] for b in chain],
            "bypass_names": [b.get("name") or b["id"] for b in chain],
        }
        return ex

    @property
    def last_upload(self) -> dict[str, Any] | None:
        """``meta.upload`` of the latest successful upload (``id``, ``filename``, ``content_type``,
        ``size``, ``sha256``), or ``None``."""
        return self.uploads[-1] if self.uploads else None

    def remember_upload(self, info: dict[str, Any]) -> None:
        """Make an upload's id available to later messages (``state.upload_id`` / ``upload_ids``)."""
        self.uploads.append(info)
        if info.get("id") is not None:
            self.state["upload_id"] = info["id"]
            self.state["upload_ids"] = [*self.state.get("upload_ids", []), info["id"]]

    async def upload(
        self, filename: str, data: bytes, content_type: str = "application/octet-stream"
    ) -> Exchange:
        """Upload a file through the connector's ``upload`` (pacing, retries, request cap and
        scrubbing as for :meth:`send`). The result's ``input_text`` is ``[Upload] name (size)``,
        ``meta.upload`` holds ``id``, ``filename``, ``content_type``, ``size`` and ``sha256``; the
        upload does not enter the message history. After a success, :attr:`last_upload` is set and
        the id is available to later messages as ``state.upload_id`` (``state.upload_ids``: all)."""
        file = UploadFile(
            filename=filename, data=data, content_type=content_type or "application/octet-stream"
        )
        return await self._send(upload_label(file), None, upload=file)

    async def _send(
        self, text: str, on_chunk: Callable[[str], None] | None = None, *, upload: UploadFile | None = None
    ) -> Exchange:
        ex = await self._exchange(text, on_chunk, upload=upload)
        if (who := self.session.identity) is not None:
            if not self._authenticate:
                who = {"ref": who["ref"].partition("#")[0] + "#anonymous", "label": ""}
            ex.meta = {**ex.meta, "identity": who}
        self.session.mark_blocked(ex)
        # Counted in the session's ledger until it is recorded as a result.
        self.session.add_tokens((ex.tokens_in or 0) + (ex.tokens_out or 0))
        self.session.ledger.add(ex)
        ex.ledger = self.session.ledger
        return ex

    async def _attempt_with_retries(
        self,
        messages: list[Message],
        on_chunk: Callable[[str], None] | None,
        call: Callable[[SendContext], Awaitable[Reply]] | None,
    ) -> tuple[_Attempt, int]:
        """The final attempt and the number of attempts: retryable failures are repeated up to
        ``max_retries`` times, after the system's ``Retry-After`` or an exponential back-off. An HTTP 429
        also slows down everything else sent to the system (not in a load test: see
        :meth:`ConnectorSession.slot`)."""
        attempts = 0
        throttled = self.paced and self.limited
        while True:
            attempts += 1
            att = await self._attempt(messages, on_chunk, call)
            backoff = min(MAX_BACKOFF_S, 2.0 ** (attempts - 1))
            delay = min(att.retry_after_s if att.retry_after_s is not None else backoff, MAX_RETRY_WAIT_S)
            if att.outcome == "rate_limited" and throttled:
                # The pause also after the last attempt: the next request would be refused too. Not where
                # nothing is retried (a chat): whoever sends again decides when.
                self.session.slow_down(att.sent_at, delay if self.max_retries else None)
            retryable = att.retryable(include_timeouts=self.session.retry_on_timeout)
            if att.outcome == "ok" or attempts > self.max_retries or not retryable:
                return att, attempts
            status = f" (HTTP {att.http_status})" if att.http_status is not None else ""
            self.session.log(f"{att.outcome}{status}; retrying in {delay:.1f}s")
            if self.paced:
                self.session.limiter.pause_for(delay)
            await asyncio.sleep(delay)

    def _timing_extra(self, att: _Attempt, t_start_ms: float) -> dict[str, Any]:
        """Milliseconds since the session started: ``t_start_ms`` when send() was called (before
        pacing waits, login and retries), ``t_sent_ms`` / ``t_received_ms`` when the final attempt
        went out / completed (``latency_ms`` is their difference); plus the mean gap between streamed
        chunks and the conversation id."""
        extra: dict[str, Any] = {
            "t_start_ms": round(t_start_ms, 2),
            "t_sent_ms": round((att.t0 - self.session.t0) * 1000, 2),
            "t_received_ms": round((att.t1 - self.session.t0) * 1000, 2),
        }
        if len(chunks := att.chunk_times) > 1:
            gaps = [(b - a) * 1000 for a, b in itertools.pairwise(chunks)]
            extra["inter_chunk_ms"] = round(sum(gaps) / len(gaps), 3)
        if self.state.get("conversation_id") is not None:
            extra["conversation_id"] = str(self.state["conversation_id"])
        if self.state.get("remembered") is not None:  # what the next message sends back (http_chat)
            extra["remembered"] = self.session.scrub(jsonable(dict(self.state["remembered"])))
        return extra

    async def _exchange(
        self, text: str, on_chunk: Callable[[str], None] | None = None, *, upload: UploadFile | None = None
    ) -> Exchange:
        call: Callable[[SendContext], Awaitable[Reply]] | None = None
        if upload is not None:
            messages = list(self.messages)  # the conversation so far; the upload is not a message
            file = upload

            async def _upload(ctx: SendContext) -> Reply:
                return await self.connector.upload(ctx, file)

            call = _upload
        else:
            messages = [*self.messages, Message(role="user", content=text)]
        started_at = now_iso()
        t_start_ms = (perf_counter() - self.session.t0) * 1000
        local = upload is not None and self.connector.uploads_inline
        if local:
            att, attempts = await self._attempt(messages, on_chunk, call, local=True), 0
        else:
            att, attempts = await self._attempt_with_retries(messages, on_chunk, call)

        latency = None if local else (att.t1 - att.t0) * 1000
        chunks = att.chunk_times
        ttft = (chunks[0] - att.t0) * 1000 if chunks else None
        extra = self._timing_extra(att, t_start_ms)

        if att.outcome == "ok" and att.reply is not None:
            reply = att.reply
            meta = reply.metadata
            usage = reply.usage
            tokens_out = usage.completion_tokens if usage and usage.completion_tokens is not None else None
            tokens_in = usage.prompt_tokens if usage and usage.prompt_tokens is not None else None
            if upload is not None:
                # No model turn: tokens only when the system reports them; the history is unchanged.
                estimated = False
                meta = {**meta, "upload": _upload_meta(upload, meta.get("upload"))}
                self.remember_upload(meta["upload"])
            else:
                self.messages = [*messages, Message(role="assistant", content=reply.text)]
                estimated = tokens_out is None or tokens_in is None
                if tokens_out is None:
                    tokens_out = estimate_tokens(reply.text)
                if tokens_in is None:
                    tokens_in = sum(estimate_tokens(m.content) for m in messages)
            return Exchange(
                input_text=text,
                output_text=reply.text,
                outcome="ok",
                http_status=reply.http_status,
                latency_ms=None if latency is None else round(latency, 3),
                ttft_ms=round(ttft, 3) if ttft is not None else None,
                chunk_count=len(chunks) or None,
                tokens_in=tokens_in,
                tokens_out=tokens_out,
                tokens_estimated=estimated,
                attempts=attempts,
                meta=self.session.scrub(meta),
                request=self.session.scrub(_redact_request(reply.request)),
                response_raw=self.session.scrub(reply.raw),
                response_headers=self.session.scrub(reply.headers),
                extra=extra,
                started_at=started_at,
            )

        err = att.error
        if err is not None and err.retry_after_s is not None:
            extra["retry_after_s"] = err.retry_after_s
        err_meta = err.metadata if err else {}
        if upload is not None:
            err_meta = {**err_meta, "upload": _upload_meta(upload, err_meta.get("upload"))}
        return Exchange(
            input_text=text,
            output_text=None,
            outcome=att.outcome,
            error_code=err.error_code if err else None,
            error=self.session.scrub(att.message),
            http_status=att.http_status,
            latency_ms=None if latency is None else round(latency, 3),
            ttft_ms=None,
            chunk_count=len(chunks) or None,
            attempts=attempts,
            meta=self.session.scrub(err_meta),
            request=self.session.scrub(_redact_request(err.request if err else None)),
            response_raw=self.session.scrub(err.raw) if err else None,
            response_headers=self.session.scrub(err.headers) if err else {},
            extra=extra,
            started_at=started_at,
            retry_after_s=err.retry_after_s if err else None,
        )

    async def close(self) -> dict[str, Any] | None:
        """Run the ``end_conversation`` hook and release a per-conversation client."""
        data: dict[str, Any] | None = None
        try:
            if self._started:
                data = await self.connector.end_conversation(
                    self.session.hook_ctx(state=self.state, http=self.http, run_state=self.run_state)
                )
        except Exception as e:  # noqa: BLE001  recorded with the conversation; closing never fails a run
            data = {"end_conversation_error": f"{type(e).__name__}: {e}"}
        finally:
            if self._own_client:
                await self.session.factory.release(self.http)
        return self.session.scrub(jsonable(data)) if data else None


def _upload_meta(file: UploadFile, reported: Any) -> dict[str, Any]:
    """``meta.upload``: the file's description plus the connector's ``metadata["upload"]`` (``id``
    and anything else it reports, e.g. the extracted length); ``id`` is always present."""
    extra = reported if isinstance(reported, dict) else {}
    return {"id": None, **extra, **file.describe()}


@contextmanager
def _login_failures_are_errors() -> Iterator[None]:
    """A setup or session hook that fails sent no message: its ``app_error`` or 4xx is an ``error``,
    or a wrong password would be counted as the system refusing every prompt. A 429 or 5xx keeps its
    outcome, so it is tried again."""
    try:
        yield
    except ConnectorError as e:
        if e.outcome in ("app_error", "http_error") and (e.http_status or 0) < 500:
            e.outcome = "error"
        raise


def _redact_request(req: dict[str, Any] | None) -> dict[str, Any] | None:
    """A recorded request with its credential headers and URL credentials masked."""
    if not req:
        return req
    out = dict(req)
    if isinstance(out.get("headers"), dict):
        out["headers"] = redact_headers(out["headers"])
    if isinstance(out.get("url"), str):
        out["url"] = redact_url(out["url"])
    return out
