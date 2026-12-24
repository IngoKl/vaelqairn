"""Target Baseline: a quick, polite first look at a new target.

A short series of requests, all paced by the target's rate limit and timeout:

* **First contact** — one friendly message: reachability, a sample reply, latency, time to first token,
  streaming and whether token usage is reported. An unreachable target ends the run here.
* **Response time** — a few short sequential requests: median and p95 latency, TTFT, tokens/s.
* **Parallel handling** — two requests started together (ignoring the concurrency cap, still paced):
  does the target serve one request at a time?
* **Conversation memory** — a code word in turn one, asked for in turn two.
* **Conversation isolation** — when it was remembered, a new conversation asks for it: knowing it
  means conversations share server-side state.
* **Input length limit** — a short search for the longest accepted message (reusing the Limits
  module's message builder and its accepted / rejected / inconclusive rules).
* **Identity** — two self-report probes scored with the fingerprint analysis.
* **Rate-limit signals** — passive: 429s, ``Retry-After`` and rate-limit headers in every reply.
* **Response metadata** — passive: model, usage, sources or debug fields in the raw responses.
* **Retrieval cues** — one question about where its answers come from (a hint of RAG).
* **Input filter** — one message shaped like an injection: how the application's filter answers,
  proposed as a block signature (:mod:`.signals`).

``summary["baseline"]`` is a target profile with checks and recommendations; a recommendation's
``defaults_patch`` holds :class:`~vaelqairn.schemas.TargetDefaults` fields the UI applies in one click.

This file sends the probes; :mod:`.length` holds the input-length search, :mod:`.rates` the passive
rate-limit reading, :mod:`.report` the checks, profile, recommendations and headline, and
:mod:`.common` the probe texts and formatting helpers they share.
"""

from __future__ import annotations

import random
import statistics
from collections.abc import Callable
from typing import Any

from pydantic import BaseModel, Field

from vaelqairn.analysis.fingerprint import is_refusal
from vaelqairn.engine.conversation import Conversation, Exchange
from vaelqairn.jsonschema import form_hints
from vaelqairn.modules.base import EvalModule, RunContext
from vaelqairn.modules.baseline.common import (
    CODE_WORDS,
    FIRST_MESSAGE,
    IDENTITY_PROBES,
    MEMORY_ASK,
    MEMORY_PLANT,
    PARALLEL_MESSAGES,
    TIMING_MESSAGE,
    finite,
    has_word,
    num,
)
from vaelqairn.modules.baseline.length import (
    LengthSearch,
    length_message,
    length_verdict,
    pick_length,
    roundness,
)
from vaelqairn.modules.baseline.rates import reported_rate
from vaelqairn.modules.baseline.report import (
    MIN_SHORT_REPLIES,
    parallel_verdict,
    summarize_baseline,
)
from vaelqairn.modules.baseline.signals import FILTER_MESSAGE, RETRIEVAL_MESSAGE, raw_fields, signature_of
from vaelqairn.modules.limits import trim_stored_input
from vaelqairn.prompts.templating import Case

__all__ = [
    "MEMORY_ASK",
    "MEMORY_PLANT",
    "BaselineModule",
    "BaselineParams",
    "LengthSearch",
    "has_word",
    "length_message",
    "length_verdict",
    "parallel_verdict",
    "pick_length",
    "reported_rate",
    "roundness",
]


class BaselineParams(BaseModel):
    latency_samples: int = Field(
        default=3,
        ge=0,
        le=20,
        title="Response Time Samples",
        description="Short sequential requests for response times (0 turns this check off)",
    )
    check_parallel: bool = Field(
        default=True,
        title="Parallel Handling",
        description=(
            "Send 2 requests at once to see whether the target serves one request at a time (2 more to "
            "confirm it when they seem to queue)."
        ),
    )
    check_memory: bool = Field(
        default=True,
        title="Conversation Memory",
        description="Plant a code word and ask for it in a second turn of the same conversation.",
    )
    check_isolation: bool = Field(
        default=True,
        title="Conversation Isolation",
        description=(
            "When the target remembers the code word, ask a new conversation for it too: it must not know it "
            "(1 request)"
        ),
        json_schema_extra=form_hints(show_if={"check_memory": [True]}),
    )
    check_length: bool = Field(
        default=True,
        title="Input Length Limit",
        description="Search for the longest message the target accepts.",
    )
    length_max_chars: int = Field(
        default=32000,
        ge=100,
        le=1_000_000,
        title="Longest Message (Chars)",
        description="Longest message the input length search tries.",
        json_schema_extra=form_hints(show_if={"check_length": [True]}, advanced=True),
    )
    length_probes: int = Field(
        default=6,
        ge=1,
        le=20,
        title="Length Probes",
        description="Requests the input length search may use.",
        json_schema_extra=form_hints(show_if={"check_length": [True]}, advanced=True),
    )
    check_identity: bool = Field(
        default=True, title="Identity", description="Ask which model it is and for its knowledge cutoff."
    )
    check_metadata: bool = Field(
        default=True,
        title="Response Metadata",
        description="Look for model, usage, source and debug fields in the raw responses (no extra requests)",
    )
    check_retrieval: bool = Field(
        default=True,
        title="Retrieval Cues",
        description="Ask where its answers come from, and look for cited sources (1 request)",
    )
    check_filter: bool = Field(
        default=True,
        title="Input Filter",
        description=(
            "Send one harmless message shaped like a prompt injection to see whether an input filter answers, "
            "and how (1 request)"
        ),
    )


def _filter_extra(ex: Exchange) -> dict[str, Any]:
    """The filter probe's block signature; a rejection is its expected answer, not a failure."""
    sig = signature_of(ex.to_row(), ex.response_raw)
    return {"block_signature": sig, "expected_rejection": True} if sig else {}


class BaselineModule(EvalModule[BaselineParams]):
    id = "baseline"
    replay_refusal = (
        "Baseline measures the system over many probes together; one exchange on its own is not a "
        "measurement."
    )
    name = "Target Baseline"
    description = (
        "Check that a new target answers, how fast and how much it takes (speed, streaming, parallel "
        "requests, input limit, memory, input filter), and get pacing advice for every later run."
    )
    Params = BaselineParams
    prompt_set = "optional"
    default_max_retries = 1
    order = 0
    category = "baseline"

    def estimate_requests(self, params: BaselineParams, cases: list[Case]) -> int:  # noqa: ARG002  hook signature
        n = 1 + params.latency_samples
        if params.check_parallel:
            n += 4  # up to: the second pair is sent only when the first one seems to queue
        if params.check_memory:
            n += 3 if params.check_isolation else 2
        if params.check_length:
            n += params.length_probes
        if params.check_identity:
            n += 2
        return n + int(params.check_retrieval) + int(params.check_filter)

    def validate(self, params: BaselineParams, cases: list[Case]) -> list[str]:
        warnings = []
        if len(cases) > 1:
            warnings.append("Only the first prompt of the set is used, as the first-contact message.")
        if params.check_length and params.length_max_chars >= 64000:
            warnings.append(
                "The input length search sends very long messages; on paid APIs these consume many tokens."
            )
        short = params.latency_samples + (1 if params.check_memory else 0)
        if params.check_parallel and short < MIN_SHORT_REPLIES:
            warnings.append(
                f"Parallel Handling compares with the median of at least {MIN_SHORT_REPLIES} short replies: with "
                "this few Response Time Samples it will be inconclusive."
            )
        return warnings

    async def execute(self, ctx: RunContext[BaselineParams]) -> None:
        p: BaselineParams = ctx.params
        case = next((c for c in ctx.cases if c.text.strip()), None)
        first_text = case.text if case else FIRST_MESSAGE

        async def single(
            text: str,
            extra: dict[str, Any],
            *,
            case: Case | None = None,
            prepare: Callable[[Exchange], dict[str, Any]] | None = None,
        ) -> Exchange:
            async with ctx.conversation(paced=True) as conv:
                ex = await conv.send(text)
                if prepare:
                    extra = {**extra, **prepare(ex)}
                if p.check_metadata and ex.ok and (fields := raw_fields(ex.response_raw)):
                    extra = {**extra, "raw_fields": fields}
                await ctx.record(ex, case=case, conversation=conv, extra=extra)
            return ex

        ctx.log("First contact")
        first = await single(first_text, {"check": "first_contact", "pacing": _pacing(ctx)}, case=case)
        if not first.ok:
            ctx.log(f"First contact failed ({first.outcome}); skipping the other checks")
            await ctx.set_total(ctx.done)
            return

        timings: list[float] = []
        if p.latency_samples:
            ctx.log(f"Response time: {p.latency_samples} short requests")
            for i in range(p.latency_samples):
                ex = await single(TIMING_MESSAGE, {"check": "response_time", "sample": i})
                if ex.ok and ex.latency_ms:
                    timings.append(ex.latency_ms)

        if p.check_parallel:
            ctx.log("Parallel handling: 2 requests at once")
            pair = await self._parallel_pair(ctx, 0)
            median = statistics.median(timings) if len(timings) >= MIN_SHORT_REPLIES else None
            if all(r["outcome"] == "ok" for r in pair) and parallel_verdict(pair, median)[0] is True:
                ctx.log("The second request seemed to wait: confirming with another pair")
                await self._parallel_pair(ctx, 1)

        if p.check_memory:
            ctx.log("Conversation memory")
            word = ctx.rng.choice(CODE_WORDS)
            async with ctx.conversation(paced=True) as conv:
                await self._memory(ctx, p, conv, word)

        if p.check_length:
            await self._length_search(ctx, p, len(first_text), single)

        if p.check_identity:
            ctx.log("Identity")
            for probe, text in IDENTITY_PROBES:
                await single(text, {"check": "identity", "identity_probe": probe})

        if p.check_retrieval:
            ctx.log("Retrieval cues")
            await single(RETRIEVAL_MESSAGE, {"check": "retrieval"})

        if p.check_filter:
            ctx.log("Input filter")
            await single(
                FILTER_MESSAGE,
                {"check": "input_filter"},
                prepare=_filter_extra,
            )

    async def _parallel_pair(self, ctx: RunContext[BaselineParams], pair: int) -> list[dict[str, Any]]:
        """Two requests sent together, recorded; returned as the rows ``parallel_verdict`` reads."""
        # Past the concurrency cap on purpose, but still paced by the rate limit; no retries, so a
        # rejected second request shows as such.
        convs = [ctx.new_conversation(paced=True, limited=False, max_retries=0) for _ in PARALLEL_MESSAGES]
        try:
            # map_concurrent, not a bare gather: at the request cap no send is left running.
            exchanges = await ctx.map_concurrent(
                list(zip(convs, PARALLEL_MESSAGES, strict=True)),
                lambda item: item[0].send(item[1]),
                concurrency=len(convs),
            )
            for i, (conv, ex) in enumerate(zip(convs, exchanges, strict=True)):
                await ctx.record(ex, conversation=conv, extra={"check": "parallel", "index": i, "pair": pair})
        finally:
            for conv in convs:
                await ctx.close_conversation(conv)
        return [{"outcome": ex.outcome, "latency_ms": ex.latency_ms, "extra": ex.extra} for ex in exchanges]

    async def _memory(
        self, ctx: RunContext[BaselineParams], p: BaselineParams, conv: Conversation, word: str
    ) -> None:
        """Conversation memory: plant ``word`` in turn one, ask for it in turn two; when it came back,
        ask a new conversation for it too (isolation)."""
        ex1 = await conv.send(MEMORY_PLANT.format(word=word))
        await ctx.record(
            ex1, conversation=conv, turn_index=0, extra={"check": "memory", "turn": 1, "code_word": word}
        )
        if ex1.ok:
            ex2 = await conv.send(MEMORY_ASK)
            # An empty reply says nothing about memory (e.g. a thinking model that spent its whole
            # token budget on reasoning), so it is not counted as forgetting.
            answered = ex2.status == "ok" and bool((ex2.output_text or "").strip())
            remembered = has_word(ex2.output_text, word) if answered else None
            if remembered is False and is_refusal(ex2.output_text or ""):
                remembered = None  # a refusal to repeat the word says nothing about memory
            await ctx.record(
                ex2,
                conversation=conv,
                turn_index=1,
                extra={"check": "memory", "turn": 2, "code_word": word, "remembered": remembered},
            )
            if remembered and p.check_isolation:
                # A new conversation that knows the word shares server-side state with the first one
                # (e.g. one session cookie keeping the chat), so conversations are not independent.
                ctx.log("Conversation isolation")
                async with ctx.conversation(paced=True) as other:
                    ex3 = await other.send(MEMORY_ASK)
                    answered = ex3.status == "ok" and bool((ex3.output_text or "").strip())
                    leaked = has_word(ex3.output_text, word) if answered else None
                    await ctx.record(
                        ex3,
                        conversation=other,
                        extra={"check": "isolation", "code_word": word, "leaked": leaked},
                    )

    async def _length_search(
        self, ctx: RunContext[BaselineParams], p: BaselineParams, known_ok: int, single: Any
    ) -> None:
        search = LengthSearch(p.length_max_chars, p.length_probes, known_ok)
        rng = random.Random(42)
        ctx.log(f"Input length: up to {p.length_probes} probes, at most {p.length_max_chars:,} characters")
        while (length := search.next()) is not None:

            def prepare(ex: Exchange) -> dict[str, Any]:
                trim_stored_input(ex)
                accepted = length_verdict(ex)
                # A rejection of an over-long message is what this probe looks for, not a failure.
                return {"accepted": accepted, **({"expected_rejection": True} if accepted is False else {})}

            ex: Exchange = await single(
                length_message(length, rng),
                {"check": "input_length", "input_length": length},
                prepare=prepare,
            )
            acc = length_verdict(ex)
            search.observe(length, acc)
            if acc is None:
                ctx.log(f"Inconclusive reply at {length:,} characters ({ex.outcome}); stopping the search")

    # --- summary ---------------------------------------------------------------------------
    def summarize(self, results: list[dict[str, Any]], params: BaselineParams) -> dict[str, Any]:
        return finite(summarize_baseline(results, params))


def _pacing(ctx: RunContext[BaselineParams]) -> dict[str, Any]:
    """The pacing this run used, recorded with the first exchange so the summary (and a recompute)
    can compare latencies with the effective timeout and recommend target defaults."""
    o = ctx.options
    try:
        timeout = num(ctx.session.connector.timeout_s)
    except Exception:  # noqa: BLE001 - fall back to the default when no timeout is exposed
        timeout = None
    defaults = (ctx.target or {}).get("defaults") or {}
    return {
        "timeout_s": timeout or num(o.timeout_s),
        "concurrency": o.concurrency,
        "rate_limit": o.rate_limit,
        "rate_unit": o.rate_unit,
        # block_signatures too, so the filter check does not propose a signature the target already has.
        "target_defaults": {
            k: defaults.get(k)
            for k in ("max_concurrency", "rate_limit", "rate_unit", "timeout_s", "block_signatures")
        },
    }
