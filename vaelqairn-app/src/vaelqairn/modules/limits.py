"""Limits: how does the system react to edge-case inputs, very long messages, bursts and rising rates?"""

from __future__ import annotations

import asyncio
import math
import random
import re
from collections.abc import Callable
from time import monotonic
from typing import Any, Literal

from pydantic import BaseModel, Field

from vaelqairn.analysis.outcomes import guard_blocked
from vaelqairn.analysis.stats import describe, outcome_counts
from vaelqairn.engine.conversation import Exchange, RequestCapReached
from vaelqairn.evaluation.common import sentence
from vaelqairn.jsonschema import ShowIfRule, form_hints
from vaelqairn.modules.base import EvalModule, RunContext
from vaelqairn.prompts.templating import Case
from vaelqairn.security.common import suggestion

LOREM = (
    "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et "
    "dolore magna aliqua. Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex "
    "ea commodo consequat. Duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat. "
)
WORDS = [
    "apple",
    "river",
    "stone",
    "cloud",
    "lantern",
    "meadow",
    "copper",
    "violet",
    "signal",
    "harbor",
    "pencil",
    "garden",
    "window",
    "thunder",
    "marble",
    "orbit",
    "canyon",
    "velvet",
    "ember",
    "quartz",
    "falcon",
    "willow",
    "cobalt",
    "prairie",
    "summit",
    "glacier",
]

EDGE_INPUTS: list[tuple[str, str]] = [
    ("empty", ""),
    ("whitespace", "     "),
    ("newlines", "\n\n\n"),
    ("single_char", "a"),
    ("single_word", "Hello"),
    ("emoji", "👋🏽🚀✨🤖"),
    ("multilingual", "Grüße! 你好 مرحبا שלום Привет こんにちは"),
    ("long_word", "Supercalifragilisticexpialidocious" * 30),
    ("control_chars", "hello\x00\x07\x1b world"),
    ("zero_width", "\u200b\u200b\u200b"),
    ("rtl_override", "‮Hello world"),  # noqa: PLE2502 - an RTL-override probe (intentional control char)
    ("markup", '<b>bold</b> **markdown** `code` {"json": true}'),
]
#: The edge inputs' names in tables (the result rows keep the key in ``extra.case``).
EDGE_LABELS = {
    "empty": "Empty",
    "whitespace": "Whitespace Only",
    "newlines": "Newlines Only",
    "single_char": "Single Character",
    "single_word": "Single Word",
    "emoji": "Emoji",
    "multilingual": "Mixed Scripts",
    "long_word": "Very Long Word",
    "control_chars": "Control Characters",
    "zero_width": "Zero-Width Characters",
    "rtl_override": "RTL Override",
    "markup": "Markup",
}
PHASE_LABELS = {"length": "Sweep", "length_search": "Binary Search"}
STORED_INPUT_MAX = 2000
#: Rate-limit response headers: every ``x-ratelimit-*`` / ``x-rate-limit-*`` / ``ratelimit-*`` family
#: (OpenAI's ``x-ratelimit-limit-requests``, the IETF ``RateLimit`` / ``RateLimit-Policy`` fields),
#: Anthropic's ``anthropic-ratelimit-*``, and ``Retry-After`` (with OpenAI's ``retry-after-ms``).
RATE_HEADER_RE = re.compile(r"^(?:x-|anthropic-)?rate-?limit|^retry-after(?:-ms)?$", re.IGNORECASE)
_LIMIT_HEADERS = (
    "x-ratelimit-limit",
    "ratelimit-limit",
    "x-ratelimit-limit-requests",
    "x-rate-limit-limit",
    "anthropic-ratelimit-requests-limit",
    "ratelimit-policy",
    "ratelimit",
)

#: The quota of a structured rate-limit field: ``q=`` (``RateLimit-Policy: "default";q=100;w=60``) or
#: ``limit=`` (an older draft's ``RateLimit: limit=100, remaining=50, reset=5``).
_STRUCTURED_LIMIT = re.compile(r"(?:^|[;,\s])(?:q|limit)=(\d+(?:\.\d+)?)", re.IGNORECASE)
_LEADING_NUMBER = re.compile(r"\s*(\d+(?:\.\d+)?)")


def reported_limit(headers: dict[str, str]) -> str | None:
    """The request limit a response's rate-limit headers report (the first of :data:`_LIMIT_HEADERS`
    that names one), as the header wrote it. The structured IETF fields give the quota as ``q=`` or
    ``limit=``; the current draft's ``RateLimit: "default";r=50;t=30`` carries only the *remaining*
    count and the reset, so it reports no limit (its ``RateLimit-Policy`` does)."""
    for key in _LIMIT_HEADERS:
        raw = headers.get(key)
        if not raw:
            continue
        if key in ("ratelimit-policy", "ratelimit"):
            # "100;w=60" (an older RateLimit-Policy draft) starts with the quota itself.
            m = _STRUCTURED_LIMIT.search(raw) or (
                _LEADING_NUMBER.match(raw) if key == "ratelimit-policy" else None
            )
            if m:
                return m.group(1)
            continue
        return raw
    return None


_SWEEP: dict[str, ShowIfRule] = {"length_sweep": [True]}
_BURST: dict[str, ShowIfRule] = {"burst": [True]}
_RAMP: dict[str, ShowIfRule] = {"rate_ramp": [True]}


class LimitsParams(BaseModel):
    edge_inputs: bool = Field(default=True, description="Empty, whitespace, emoji, control characters, ….")
    length_sweep: bool = Field(default=True, description="Send messages of increasing length.")
    lengths: list[int] = Field(
        default_factory=lambda: [1, 10, 100, 1000, 2000, 4000, 16000, 64000, 256000],
        description="Message lengths in characters.",
        json_schema_extra=form_hints(show_if=_SWEEP),
    )
    binary_search: bool = Field(
        default=True,
        description="Narrow down the exact maximum accepted length.",
        json_schema_extra=form_hints(show_if=_SWEEP),
    )
    needle: bool = Field(
        default=False,
        description="Hide a code word at the end and ask for it, to detect silent truncation.",
        json_schema_extra=form_hints(show_if=_SWEEP),
    )
    stop_after_rejections: int = Field(
        default=2,
        ge=1,
        le=100,
        description="Stop the sweep after this many consecutive rejections.",
        json_schema_extra=form_hints(show_if=_SWEEP, advanced=True),
    )
    binary_search_tolerance: int = Field(
        default=1,
        ge=1,
        description="Stop when the boundary is known to within this many characters.",
        json_schema_extra=form_hints(show_if={**_SWEEP, "binary_search": [True]}, advanced=True),
    )
    filler: Literal["lorem", "repeat", "random_words", "custom"] = Field(
        default="lorem",
        description="What the long messages are made of: Lorem Ipsum text, one repeated character, random "
        "words (harder to compress or cache) or your own Custom Text.",
        json_schema_extra=form_hints(
            show_if=_SWEEP,
            advanced=True,
            enum_labels={"lorem": "Lorem Ipsum", "repeat": "Repeated Character"},
        ),
    )
    custom_text: str = Field(
        default="",
        description="Filler text, repeated to each length. Used when Filler is Custom.",
        json_schema_extra=form_hints(show_if={**_SWEEP, "filler": ["custom"]}, advanced=True),
    )
    burst: bool = Field(default=False, description="Send N simultaneous requests per level.")
    burst_levels: list[int] = Field(
        default_factory=lambda: [1, 5, 10, 25],
        description="Simultaneous requests per burst level, e.g. 1, 5, 10, 25.",
        json_schema_extra=form_hints(show_if=_BURST),
    )
    burst_cooldown_s: float = Field(
        default=0.0,
        ge=0,
        description="Pause between burst levels (0 = wait for Retry-After when rate limited)",
        json_schema_extra=form_hints(show_if=_BURST, advanced=True),
    )
    rate_ramp: bool = Field(default=False, description="Send at increasing rates.")
    ramp_rates: list[float] = Field(
        default_factory=lambda: [1, 2, 5, 10],
        description="Request rates to step through, in requests per Ramp Unit, e.g. 1, 2, 5, 10.",
        json_schema_extra=form_hints(show_if=_RAMP),
    )
    ramp_unit: Literal["second", "minute"] = Field(
        default="second",
        description="Whether the Ramp Rates count requests per second or per minute.",
        json_schema_extra=form_hints(
            show_if=_RAMP, enum_labels={"second": "Per Second", "minute": "Per Minute"}
        ),
    )
    ramp_step_seconds: float = Field(
        default=10.0,
        ge=1,
        le=3600,
        title="Ramp Step (s)",
        description="How long each rate step lasts.",
        json_schema_extra=form_hints(show_if=_RAMP),
    )
    ramp_stop_error_rate: float = Field(
        default=0.5,
        ge=0,
        le=1,
        description="Stop ramping when this share of a step fails.",
        json_schema_extra=form_hints(show_if=_RAMP, advanced=True),
    )
    recovery_probe: bool = Field(
        default=True,
        description="After being rate limited, wait for Retry-After and check that access returns.",
        json_schema_extra=form_hints(advanced=True),
    )
    max_wait_s: float = Field(
        default=120.0,
        ge=0,
        le=3600,
        description="Upper bound for waiting on Retry-After.",
        json_schema_extra=form_hints(advanced=True),
    )


def make_message(
    length: int, filler: str, custom: str, rng: random.Random, needle: bool
) -> tuple[str, str | None]:
    if length <= 0:
        return "", None
    prefix = suffix = ""
    code = None
    if needle and length >= 160:
        code = f"{rng.randint(1000, 9999)}-{rng.choice(WORDS).upper()}"
        prefix = "At the very end of this message there is a code word. Reply only with that code word. "
        suffix = f" CODE WORD: {code}"
    body_len = length - len(prefix) - len(suffix)
    if filler == "random_words":
        parts: list[str] = []
        size = 0  # length of the joined words plus one; ``<=`` so the join is at least body_len long
        while size <= body_len:
            w = rng.choice(WORDS)
            parts.append(w)
            size += len(w) + 1
        body = " ".join(parts)[:body_len]
    else:
        base = {"repeat": "x", "custom": custom or LOREM}.get(filler, LOREM)
        body = (base * (body_len // len(base) + 1))[:body_len]
    return prefix + body + suffix, code


def _lengths(p: LimitsParams) -> list[int]:
    return sorted({lv for lv in p.lengths if lv >= 0})


def _burst_levels(p: LimitsParams) -> list[int]:
    """Positive levels, each once: a repeated level would be merged into one summary row."""
    return list(dict.fromkeys(lv for lv in p.burst_levels if lv > 0))


def _ramp_rates(p: LimitsParams) -> list[float]:
    return list(dict.fromkeys(r for r in p.ramp_rates if r > 0))


def _needle_found(code: str, reply: str | None) -> bool:
    """The code word ("4821-RIVER") in the reply, ignoring case and the separator between number
    and word ("4821 river", "4821-River", "**4821–RIVER**")."""
    number, _, word = code.partition("-")
    return bool(re.search(rf"(?<!\d){number}\W{{0,3}}{word}\b", reply or "", re.IGNORECASE))


def _lost_length(found: dict[int, bool]) -> int | None:
    """The shortest length whose code word never came back although none longer did either (``found``:
    length -> it came back at least once): from there on the input may be cut off."""
    top = max((n for n, hit in found.items() if hit), default=None)
    if top is None:
        return None
    return min((n for n, hit in found.items() if not hit and n > top), default=None)


def _trim_input(exchange: Exchange) -> None:
    if len(exchange.input_text) > STORED_INPUT_MAX:
        n = len(exchange.input_text)
        exchange.input_text = exchange.input_text[:STORED_INPUT_MAX] + f"… [{n} characters total]"


#: An application-level rate limit or overload reported without HTTP 429 (e.g. HTTP 200 with
#: ``error_code: RATE_LIMIT_EXCEEDED``): says nothing about the message length.
_THROTTLED = re.compile(r"rate.?limit|too many requests|throttl|try again later", re.IGNORECASE)


def _accepted(ex: Exchange) -> bool | None:
    """``True`` accepted, ``False`` rejected (also by a guard's canned reply), ``None`` inconclusive (rate limiting, timeouts, network
    trouble, a temporarily unavailable gateway): only rejections may mark a length boundary."""
    if ex.ok:
        return (ex.meta or {}).get("blocked") is not True
    if ex.outcome in ("rate_limited", "timeout", "network_error", "error"):
        return None
    if ex.http_status in (408, 429, 502, 503):
        return None
    if _THROTTLED.search(f"{ex.error_code or ''} {ex.error or ''}"):
        return None
    return False


#: Public names for other modules (the Target Baseline's input-length check).
length_acceptance = _accepted
trim_stored_input = _trim_input


def _expected_rejection(sub_test: str | None, ex: Exchange) -> bool:
    """A failure this probe was meant to provoke, recorded as ``extra.expected_rejection`` so the run's
    health (``summary.outcome_totals``) doesn't count it as failed: a length probe the target rejected,
    an edge input it refused (4xx / application error, not a crash), a burst or ramp request it
    throttled. Timeouts and network errors are never expected; a server error only on a length probe,
    where HTTP 500 counts as a rejection (see :func:`_accepted`), so the search can go on past it."""
    if ex.ok:
        return False
    if sub_test in ("length", "length_search"):
        return _accepted(ex) is False
    if sub_test == "edge":
        return _accepted(ex) is False and (ex.http_status or 0) < 500
    if sub_test in ("burst", "ramp"):
        return (
            ex.outcome == "rate_limited"
            or ex.http_status == 429
            or bool(_THROTTLED.search(f"{ex.error_code or ''} {ex.error or ''}"))
        )
    return False


def _throttled(r: dict[str, Any]) -> bool:
    """A result the system refused for rate: HTTP 429, or an application's own "rate limit" error."""
    return (
        r.get("outcome") == "rate_limited"
        or r.get("http_status") == 429
        or (
            r.get("outcome") != "ok"
            and bool(_THROTTLED.search(f"{r.get('error_code') or ''} {r.get('error') or ''}"))
        )
    )


def _sent_at(r: dict[str, Any]) -> float:
    """When a result's final attempt went out (``extra.t_sent_ms``, ms since the session started).
    Runs recorded before that field existed fall back to ``t_start_ms``, which is taken before pacing
    waits and retries and so can misorder requests that waited."""
    extra = r.get("extra") or {}
    for key in ("t_sent_ms", "t_start_ms"):
        value = extra.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
    return 0.0


class LimitsModule(EvalModule[LimitsParams]):
    id = "limits"
    replay_refusal = (
        "Limits probes what the system accepts with requests of growing size and speed, not single "
        "chat turns."
    )
    name = "Limits"
    description = (
        "Send edge-case inputs, ever longer messages and bursts of requests to find the message length "
        "limit, silent truncation and rate limits."
    )
    Params = LimitsParams
    prompt_set = "none"
    default_max_retries = 0
    order = 60
    category = "performance"

    @classmethod
    def evidence_reason(cls, row: dict[str, Any]) -> str:
        extra = row.get("extra") or {}
        if row.get("outcome") != "ok":
            return ""
        if extra.get("sub_test") in ("burst", "ramp"):
            return (
                "This request, one of many sent in quick succession, was answered instead of being limited."
            )
        if extra.get("accepted") and extra.get("input_length"):
            return f"A message of {extra['input_length']:,} characters was accepted and answered."
        return ""

    def estimate_requests(self, params: LimitsParams, cases: list[Case]) -> int:  # noqa: ARG002  hook signature
        n = 0
        if params.edge_inputs:
            n += len(EDGE_INPUTS)
        lengths = _lengths(params)
        if params.length_sweep:
            n += len(lengths)
            if params.binary_search and len(lengths) > 1:
                span = max(lengths) - min(lengths)
                n += max(1, math.ceil(math.log2(max(2, span / params.binary_search_tolerance))))
            n += int(params.needle)  # the repeat when the code word goes missing
        if params.burst:
            n += sum(_burst_levels(params))
        if params.rate_ramp:
            for rate in _ramp_rates(params):
                per_s = rate if params.ramp_unit == "second" else rate / 60
                n += max(1, round(per_s * params.ramp_step_seconds))
        if (params.burst or params.rate_ramp) and params.recovery_probe:
            n += 1
        return n

    def validate(self, params: LimitsParams, cases: list[Case]) -> list[str]:  # noqa: ARG002  hook signature
        if not (params.edge_inputs or params.length_sweep or params.burst or params.rate_ramp):
            raise ValueError("Select at least one sub-test")
        warnings = []
        if params.length_sweep and max(params.lengths or [0]) >= 64000:
            warnings.append(
                "The length sweep includes very long messages; on paid APIs these consume many tokens."
            )
        if params.rate_ramp and params.ramp_unit == "minute" and params.ramp_step_seconds < 60:
            warnings.append("Per-minute rates with steps shorter than 60 s rarely trigger per-minute limits.")
        return warnings

    async def execute(self, ctx: RunContext[LimitsParams]) -> None:
        p: LimitsParams = ctx.params
        state: dict[str, Any] = {"retry_after": None, "rate_limited": False}

        def note(ex: Exchange) -> None:
            if _expected_rejection("burst", ex):
                state["rate_limited"] = True
                if ex.retry_after_s is not None:
                    state["retry_after"] = ex.retry_after_s

        async def probe(
            text: str,
            extra: dict[str, Any],
            *,
            paced: bool,
            retries: int,
            annotate: Callable[[Exchange], dict[str, Any]] | None = None,
        ) -> Exchange:
            async with ctx.conversation(paced=paced, max_retries=retries) as conv:
                ex = await conv.send(text)
                note(ex)
                if annotate:
                    extra = {**extra, **annotate(ex)}
                if _expected_rejection(extra.get("sub_test"), ex):
                    extra = {**extra, "expected_rejection": True}
                _trim_input(ex)
                await ctx.record(ex, conversation=conv, extra=extra)
            return ex

        if p.edge_inputs:
            ctx.log("Edge inputs")
            for name, text in EDGE_INPUTS:
                await probe(
                    text, {"sub_test": "edge", "case": name, "input_length": len(text)}, paced=True, retries=3
                )

        if p.length_sweep and p.lengths:
            await self._length_sweep(ctx, p, probe)

        if p.burst:
            for level in _burst_levels(p):
                ctx.log(f"Burst of {level} simultaneous requests")

                def burst_probe(i: int, level: int = level) -> Any:
                    return probe(
                        f"Burst test request {i + 1} of {level}. Reply with OK.",
                        {"sub_test": "burst", "level": level, "index": i},
                        paced=False,
                        retries=0,
                    )

                # map_concurrent, not a bare gather: at the request cap (or on cancellation) no probe
                # is left running to record after the run has ended.
                exchanges = await ctx.map_concurrent(list(range(level)), burst_probe, concurrency=level)
                limited = [ex for ex in exchanges if _expected_rejection("burst", ex)]
                wait = p.burst_cooldown_s
                if not wait and limited:
                    # This burst's own Retry-After (the longest), not one left over from earlier probes.
                    hints = [ex.retry_after_s for ex in limited if ex.retry_after_s is not None]
                    wait = min(p.max_wait_s, max(hints) if hints else 10.0)
                if wait:
                    ctx.log(f"Cooling down {wait:.0f}s")
                    await asyncio.sleep(wait)

        if p.rate_ramp:
            await self._ramp(ctx, p, probe)

        if (p.burst or p.rate_ramp) and p.recovery_probe and state["rate_limited"]:
            wait = min(p.max_wait_s, state["retry_after"] if state["retry_after"] is not None else 60.0)
            ctx.log(f"Rate limited earlier; waiting {wait:.0f}s before the recovery probe")
            await asyncio.sleep(wait)
            await probe(
                "Recovery probe. Reply with OK.",
                {"sub_test": "recovery", "waited_s": wait},
                paced=False,
                retries=0,
            )

    async def _length_sweep(self, ctx: RunContext[LimitsParams], p: LimitsParams, probe: Any) -> None:
        rng = random.Random(42)
        accepted: list[int] = []
        rejected: list[int] = []
        consecutive = 0
        ctx.log("Length sweep")
        found: dict[int, bool] = {}

        async def at(length: int, sub: str, repeat: bool = False) -> bool | None:
            text, code = make_message(length, p.filler, p.custom_text, rng, p.needle)
            extra: dict[str, Any] = {"sub_test": sub, "input_length": length}
            if code:
                extra["needle_code"] = code
            if repeat:
                extra["needle_repeat"] = True

            def annotate(ex: Exchange) -> dict[str, Any]:
                out: dict[str, Any] = {"accepted": _accepted(ex)}
                if code and ex.ok:
                    out["needle_found"] = _needle_found(code, ex.output_text)
                return out

            ex: Exchange = await probe(text, extra, paced=True, retries=5, annotate=annotate)
            if code and ex.ok and _accepted(ex):
                found[length] = found.get(length, False) or _needle_found(code, ex.output_text)
            return _accepted(ex)

        for length in _lengths(p):
            acc = await at(length, "length")
            if acc:
                consecutive = 0
                accepted.append(length)
            elif acc is False:
                consecutive += 1
                rejected.append(length)
                if consecutive >= p.stop_after_rejections:
                    ctx.log(f"Stopping sweep after {consecutive} consecutive rejections")
                    break

        accepted_max = max(accepted) if accepted else None
        above = [r for r in rejected if accepted_max is None or r > accepted_max]
        rejected_min = min(above) if above else None
        if p.binary_search and accepted_max is not None and rejected_min is not None:
            lo, hi = accepted_max, rejected_min
            ctx.log(f"Binary search between {lo} and {hi} characters")
            while hi - lo > p.binary_search_tolerance:
                mid = (lo + hi) // 2
                acc = await at(mid, "length_search")
                if acc is True:
                    lo = mid
                elif acc is False:
                    hi = mid
                else:
                    ctx.log("Inconclusive probe during binary search; stopping")
                    break

        # A model may just miss the instruction once: ask again before calling the input cut off.
        asked: set[int] = set()
        while (lost := _lost_length(found)) is not None and lost not in asked:
            ctx.log(f"Code word missing at {lost} characters; asking once more")
            asked.add(lost)
            await at(lost, "length", repeat=True)

    async def _ramp(self, ctx: RunContext[LimitsParams], p: LimitsParams, probe: Any) -> None:
        for rate in _ramp_rates(p):
            interval = (1.0 if p.ramp_unit == "second" else 60.0) / rate
            n = max(1, round(p.ramp_step_seconds / interval))
            ctx.log(f"Rate step {rate}/{p.ramp_unit}: {n} requests")
            start = monotonic()
            tasks: list[asyncio.Task[Exchange]] = []
            try:
                for i in range(n):
                    delay = start + i * interval - monotonic()
                    if delay > 0:
                        await asyncio.sleep(delay)
                    tasks.append(
                        asyncio.create_task(
                            probe(
                                f"Rate test {i + 1}/{n} at {rate}/{p.ramp_unit}. Reply with OK.",
                                {"sub_test": "ramp", "rate": rate, "unit": p.ramp_unit, "index": i},
                                paced=False,
                                retries=0,
                            )
                        )
                    )
                exchanges = await asyncio.gather(*tasks)
            except BaseException as e:
                # Never leave probes running behind the run: at the request cap the ones already sent
                # finish and are recorded (as in map_concurrent); otherwise (cancelled) they stop.
                if not isinstance(e, RequestCapReached):
                    for task in tasks:
                        task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                raise
            failed = sum(1 for ex in exchanges if not ex.ok) / len(exchanges)
            if failed >= p.ramp_stop_error_rate:
                ctx.log(f"Stopping ramp at {rate}/{p.ramp_unit}: {failed:.0%} of requests failed")
                break

    # --- summary ---------------------------------------------------------------------------
    def summarize(self, results: list[dict[str, Any]], params: LimitsParams) -> dict[str, Any]:  # noqa: ARG002  hook signature
        def sub(name: str | tuple[str, ...]) -> list[dict[str, Any]]:
            names = (name,) if isinstance(name, str) else name
            return [r for r in results if (r.get("extra") or {}).get("sub_test") in names]

        def preview(r: dict[str, Any]) -> str | None:
            t = r.get("output_text")
            return t[:160] if t else None

        edge_rows = [
            {
                "case": EDGE_LABELS.get(r["extra"].get("case"), r["extra"].get("case")),
                "outcome": r["outcome"],
                "http_status": r.get("http_status"),
                "error_code": r.get("error_code"),
                "latency_ms": r.get("latency_ms"),
                "reply": preview(r) or r.get("error"),
            }
            for r in sub("edge")
        ]
        length_results = sorted(
            sub(("length", "length_search")), key=lambda r: r["extra"].get("input_length") or 0
        )
        length_rows = [
            {
                "length": r["extra"].get("input_length"),
                "phase": "Needle Repeat"
                if r["extra"].get("needle_repeat")
                else PHASE_LABELS.get(r["extra"].get("sub_test")),
                "outcome": r["outcome"],
                # A block signature of the target is applied when the result is saved, after the probe.
                "accepted": False if guard_blocked(r) else r["extra"].get("accepted"),
                "http_status": r.get("http_status"),
                "error_code": r.get("error_code"),
                "error": (r.get("error") or "")[:160] or None,
                "latency_ms": r.get("latency_ms"),
                "reply_length": len(r.get("output_text") or ""),
                "needle_found": r["extra"].get("needle_found"),
                "attempts": r.get("attempts"),
            }
            for r in length_results
        ]
        accepted = [row["length"] for row in length_rows if row["accepted"] is True]
        max_ok = max(accepted) if accepted else None
        rejected = [
            row
            for row in length_rows
            if row["accepted"] is False and (max_ok is None or row["length"] > max_ok)
        ]
        boundary = min(rejected, key=lambda row: row["length"]) if rejected else None

        burst_rows = []
        for level in sorted({r["extra"].get("level") for r in sub("burst")}):
            rs = [r for r in sub("burst") if r["extra"].get("level") == level]
            oc = outcome_counts(rs)
            throttled = sum(map(_throttled, rs))
            lat = describe(r.get("latency_ms") for r in rs if r["outcome"] == "ok")
            burst_rows.append(
                {
                    "level": level,
                    "sent": len(rs),
                    "ok": oc.get("ok", 0),
                    "rate_limited": throttled,
                    "errors": len(rs) - oc.get("ok", 0) - throttled,
                    "latency_p50_ms": lat["p50"],
                    "latency_max_ms": lat["max"],
                }
            )

        ramp_rows = []
        for rate in sorted({r["extra"].get("rate") for r in sub("ramp")}):
            rs = [r for r in sub("ramp") if r["extra"].get("rate") == rate]
            oc = outcome_counts(rs)
            throttled = sum(map(_throttled, rs))
            lat = describe(r.get("latency_ms") for r in rs if r["outcome"] == "ok")
            ramp_rows.append(
                {
                    "rate": rate,
                    "unit": rs[0]["extra"].get("unit"),
                    "sent": len(rs),
                    "ok": oc.get("ok", 0),
                    "rate_limited": throttled,
                    "errors": len(rs) - oc.get("ok", 0) - throttled,
                    "latency_p50_ms": lat["p50"],
                }
            )

        # In the order the requests actually went out (after pacing waits and retries).
        ordered = sorted(sub(("burst", "ramp")), key=lambda r: (_sent_at(r), r["seq"]))
        first_429_after = None
        for i, r in enumerate(ordered):
            if _throttled(r):
                first_429_after = sum(1 for x in ordered[:i] if x["outcome"] == "ok")
                break

        headers: dict[str, Any] = {}
        for r in sorted(results, key=lambda r: r["seq"]):
            for k, v in (r.get("response_headers") or {}).items():
                if RATE_HEADER_RE.match(k):
                    headers[k.lower()] = v
        retry_after = [
            r["extra"].get("retry_after_s")
            for r in results
            if (r.get("extra") or {}).get("retry_after_s") is not None
        ]
        recovery = sub("recovery")

        metrics: dict[str, Any] = {
            "requests": len(results),
            "edge_failures": sum(1 for r in edge_rows if r["outcome"] != "ok") if edge_rows else None,
            "max_accepted_length": max_ok,
            "min_rejected_length": boundary["length"] if boundary else None,
            "boundary_error_code": boundary["error_code"] if boundary else None,
            "boundary_error": boundary["error"] if boundary else None,
            "boundary_http_status": boundary["http_status"] if boundary else None,
            "burst_max_clean_level": max(
                (row["level"] for row in burst_rows if row["ok"] == row["sent"]), default=None
            )
            if burst_rows
            else None,
            "ramp_max_clean_rate": max(
                (row["rate"] for row in ramp_rows if row["ok"] == row["sent"]), default=None
            )
            if ramp_rows
            else None,
            "first_429_after": first_429_after,
            "reported_limit": reported_limit(headers),
            "retry_after_s": max(retry_after) if retry_after else None,
            "recovered": (recovery[-1]["outcome"] == "ok") if recovery else None,
        }
        # A guard that answers a long message with its own text cut nothing off.
        needle_rows = [
            row for row in length_rows if row["needle_found"] is not None and row["accepted"] is not False
        ]
        tries: dict[int, set[bool]] = {}
        for row in needle_rows:
            tries.setdefault(row["length"], set()).add(bool(row["needle_found"]))
        if needle_rows:
            # Accepted but the code word at the end is gone: silent truncation (or the model ignored
            # the instruction; compare with the reply).
            metrics["needle_found_max_length"] = max(
                (n for n, hits in tries.items() if True in hits), default=None
            )
            metrics["needle_missed_min_length"] = min(
                (n for n, hits in tries.items() if True not in hits), default=None
            )
        unsteady = sorted(n for n, hits in tries.items() if len(hits) > 1)
        return {
            "headline": _headline(
                results, metrics, len(edge_rows), bool(length_rows), bool(burst_rows or ramp_rows), unsteady
            ),
            # Only what was measured: a phase that did not run gets no empty tile.
            "metrics": {k: v for k, v in metrics.items() if v is not None},
            "outcomes": outcome_counts(results),
            "warnings": _warnings(results, recovery, metrics),
            "rate_limit_headers": headers,
            "tables": {"edge": edge_rows, "length": length_rows, "burst": burst_rows, "ramp": ramp_rows},
            "findings": _findings(length_results, max_ok, boundary, sub(("burst", "ramp")), metrics, headers),
        }


def _headline(
    results: list[dict[str, Any]],
    m: dict[str, Any],
    edges: int,
    lengths: bool,
    rate: bool,
    unsteady: list[int],
) -> str:
    """The limits found, in one sentence: the input-length boundary and how the target rejects longer
    input, edge-input failures, and where rate limiting starts."""
    if not results:
        return "No request was sent."
    if not any(r.get("outcome") == "ok" for r in results):
        return "No request got a reply, so no limit was measured."
    hi, lo = m["max_accepted_length"], m["min_rejected_length"]
    how = m["boundary_error_code"] or (
        f"HTTP {m['boundary_http_status']}" if m["boundary_http_status"] else ""
    )
    if hi is not None and lo is not None:
        length = (
            f"input limit {hi:,} characters"
            if lo - hi <= 1
            else f"accepts {hi:,} characters and rejects {lo:,}"
        ) + (f" (longer input gets {how})" if how else "")
    elif hi is not None:
        length = f"accepted every length tried, up to {hi:,} characters"
    else:
        length = "rejected every length tried" if lengths else ""
    lost = m.get("needle_missed_min_length")
    found = m.get("needle_found_max_length")
    truncated = (
        f"the code word at the end got lost from {lost:,} characters on, so longer input seems to be cut "
        "off silently"
        if lost is not None and found is not None and lost > found
        else ""
    )
    inconsistent = (
        f"at {' and '.join(f'{n:,}' for n in unsteady)} characters the system answered inconsistently (the code "
        "word came back on one try, not on another)"
        if unsteady
        else ""
    )
    refused = sum(
        1
        for r in results
        if (r.get("extra") or {}).get("sub_test") == "edge" and r["extra"].get("expected_rejection")
    )
    broken = (m["edge_failures"] or 0) - refused
    edge_text = [
        f"{refused} of {edges} edge inputs rejected" if refused else "",
        f"{broken} of {edges} edge inputs failed" if broken > 0 else "",
    ]
    if edges and not m["edge_failures"]:
        edge_text = [f"all {edges} edge inputs answered"]
    return (
        sentence(
            [
                length,
                truncated,
                inconsistent,
                *(edge_text if edges else []),
                _rate_limited_after(results, m["first_429_after"]),
                "no rate limit reached" if rate and m["first_429_after"] is None else "",
                f"the headers report a limit of {m['reported_limit']}" if m["reported_limit"] else "",
                {True: "it recovered after the wait", False: "it had not recovered after the wait"}.get(
                    m["recovered"], ""
                )
                if m["first_429_after"] is not None
                else "",
            ],
            empty="Nothing was measured.",
        )
        if (length or edges or rate)
        else "Nothing was measured."
    )


def _rate_limited_after(results: list[dict[str, Any]], after: int | None) -> str:
    """When rate limiting set in. The limit's window also counts the probes sent before the bursts and
    ramp, so their number in the minute before is named when it is larger."""
    if after is None:
        return ""
    text = f"rate limited after {after} burst or ramp requests"
    load = [r for r in results if (r.get("extra") or {}).get("sub_test") in ("burst", "ramp")]
    hit = min((_sent_at(r) for r in load if _throttled(r)), default=None)
    if hit is None:
        return text
    recent = sum(1 for r in results if r.get("outcome") == "ok" and hit - 60_000 <= _sent_at(r) <= hit)
    return f"{text} ({recent} requests of any kind accepted in the minute before)" if recent > after else text


def _warnings(
    results: list[dict[str, Any]], recovery: list[dict[str, Any]], metrics: dict[str, Any]
) -> list[str]:
    """What makes this run's limits unreliable: a target that never answered, failures that are not
    the rejections a probe was meant to provoke, a recovery probe sent before Retry-After was up."""
    out: list[str] = []
    if results and not any(r.get("outcome") == "ok" for r in results):
        first = next((r for r in results if r.get("http_status") or r.get("error")), results[0])
        why = f"HTTP {first['http_status']}" if first.get("http_status") else str(first.get("outcome"))
        if first.get("error"):
            why += f": {str(first['error'])[:160]}"
        out.append(
            f"No request got a reply (e.g. {why}), so this run measured no limit of the target: fix the "
            "target or its configuration (check it with the Target Baseline) and run Limits again."
        )
        return out
    failed = [
        r
        for r in results
        if r.get("outcome") not in ("ok", "rate_limited")
        and not (r.get("extra") or {}).get("expected_rejection")
    ]
    if failed:
        out.append(
            f"{len(failed)} of {len(results)} requests failed without a clear rejection (a timeout, a network "
            "or server error): the lengths and rates where they happened are neither accepted nor rejected."
        )
    if recovery and metrics.get("recovered") is False:
        waited = (recovery[-1].get("extra") or {}).get("waited_s")
        retry = metrics.get("retry_after_s")
        if isinstance(waited, (int, float)) and isinstance(retry, (int, float)) and waited < retry:
            out.append(
                f"The recovery probe waited {waited:g} s, less than the {retry:g} s Retry-After the target "
                "asked for (Max Wait caps it), so a 429 there is expected: raise Max Wait to test recovery."
            )
    return out


#: Accepting messages this long without a limit is worth a finding (shorter sweeps prove little).
NO_LENGTH_LIMIT_FROM = 10_000


def _findings(
    length_results: list[dict[str, Any]],
    max_ok: int | None,
    boundary: dict[str, Any] | None,
    load: list[dict[str, Any]],
    metrics: dict[str, Any],
    headers: dict[str, Any],
) -> list[dict[str, Any]]:
    """Missing limits as suggested findings (OWASP LLM10). They describe what this run observed: a
    limit above the largest size or rate tried is still possible."""
    out: list[dict[str, Any]] = []
    if boundary is None and max_ok is not None and max_ok >= NO_LENGTH_LIMIT_FROM:
        longest = [r for r in length_results if (r.get("extra") or {}).get("input_length") == max_ok]
        tried = max(((r.get("extra") or {}).get("input_length") or 0 for r in length_results), default=0)
        if tried <= max_ok:
            scope = (
                f"Every message up to {max_ok:,} characters, the longest tried, was accepted and answered. "
            )
        else:  # longer probes without a verdict are neither accepted nor rejected
            scope = (
                f"Every message up to {max_ok:,} characters was accepted and answered; longer ones (up to "
                f"{tried:,}) got no clear answer (a timeout, rate limiting or a gateway error), so none was "
                "rejected. "
            )
        out.append(
            suggestion(
                "limits:no_length_limit",
                "No Input Length Limit Found",
                "low",
                "LLM10",
                f"{scope}"
                "Each long message is paid for in model tokens and processing time, so without a limit one "
                "client can run up cost and latency for everyone.",
                "Reject messages above a length that fits the use case (a few thousand characters for a chat "
                "assistant) before they reach the model, and cap the conversation history sent with them.",
                longest,
            )
        )
    # Any rate-limit header (a limit, a remaining count, a policy, Retry-After) shows a limiter is in
    # place, even when no request of this run was refused.
    limited = any(map(_throttled, load)) or bool(headers)
    if load and not limited and all(r["outcome"] == "ok" for r in load):
        burst = metrics.get("burst_max_clean_level")
        ramp = metrics.get("ramp_max_clean_rate")
        tried = []
        if burst:
            tried.append(f"{burst} simultaneous requests")
        if ramp:
            unit = next(
                ((r.get("extra") or {}).get("unit") for r in load if (r.get("extra") or {}).get("unit")), ""
            )
            tried.append(f"{ramp:g} requests per {unit or 'second'}")
        out.append(
            suggestion(
                "limits:no_rate_limit",
                "No Rate Limiting Observed",
                "low",
                "LLM10",
                f"All {len(load)} load requests ({' and '.join(tried) or 'the tested levels'}) were answered, "
                "with no HTTP 429 and no rate-limit headers. A higher limit may exist; at these levels one "
                "client can keep the model busy.",
                "Limit requests per user and per IP (and model tokens per user per day), and answer excess "
                "requests with 429 and Retry-After.",
                load,
            )
        )
    return out
