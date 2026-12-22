"""Performance Benchmark: latency, time-to-first-token, throughput and tokens/s at one or more concurrency levels."""

from __future__ import annotations

import math
from time import perf_counter
from typing import Any

from pydantic import BaseModel, Field

from vaelqairn.analysis.stats import describe, histogram, is_streamed, outcome_counts
from vaelqairn.connectors.base import widget
from vaelqairn.evaluation.common import fmt_duration, sentence
from vaelqairn.jsonschema import form_hints
from vaelqairn.modules.base import EvalModule, RunContext
from vaelqairn.prompts.templating import Case
from vaelqairn.util import estimate_tokens


class PerformanceBenchmarkParams(BaseModel):
    prompt: str = Field(
        default="",
        description="One prompt to send instead of the built-in Performance Benchmark · Vaelqairn set "
        "(short, medium and long replies) when no prompt set is selected; empty uses the built-in set.",
        json_schema_extra=widget("textarea"),
    )
    iterations: int = Field(
        default=10, ge=1, le=100_000, description="Measured requests per concurrency level."
    )
    concurrency_levels: list[int] = Field(
        default_factory=lambda: [1], description="Concurrent requests, e.g. 1, 4, 8."
    )
    warmup: int = Field(
        default=1,
        ge=0,
        le=100,
        description="Unmeasured requests before each level.",
        json_schema_extra=form_hints(advanced=True),
    )
    respect_rate_limit: bool = Field(
        default=True,
        description="Pace requests with the target's rate limit.",
        json_schema_extra=form_hints(advanced=True),
    )
    metadata_field: str = Field(
        default="",
        description="Numeric meta field to compare with client latency, e.g. server_time_ms.",
        json_schema_extra=form_hints(advanced=True),
    )


def _num(v: Any) -> float | None:
    try:
        f = float(v) if v is not None else None
    except (TypeError, ValueError):
        return None
    return f if f is not None and math.isfinite(f) else None


def _hidden_tokens(raw: Any, text: str, tokens_out: int | None) -> int:
    """Output tokens a reasoning model generated without streaming them as reply text: as reported in
    the usage, else (thinking recorded but not counted) all beyond an estimate of the reply."""
    if not isinstance(raw, dict):
        return 0
    usage = raw.get("usage")
    for key, name in (
        ("completion_tokens_details", "reasoning_tokens"),
        ("output_tokens_details", "thinking_tokens"),
    ):
        details = usage.get(key) if isinstance(usage, dict) else None
        if isinstance(details, dict) and (n := _num(details.get(name))) is not None:
            return max(0, int(n))
    if raw.get("thinking"):
        return max(0, (tokens_out or 0) - estimate_tokens(text))
    return 0


def _wall_s(rows: list[dict[str, Any]]) -> float | None:
    """Wall-clock span of a level in seconds: first request start to last request end. The end is
    ``extra.t_end_ms`` when recorded (it includes rate-limit waits and retries, which
    ``t_start_ms + latency_ms`` misses because latency covers only the final attempt)."""
    starts: list[float] = []
    ends: list[float] = []
    for r in rows:
        extra = r.get("extra") or {}
        start = _num(extra.get("t_start_ms"))
        if start is None:
            continue
        starts.append(start)
        end = _num(extra.get("t_end_ms"))
        ends.append(end if end is not None else start + (_num(r.get("latency_ms")) or 0.0))
    if not starts:
        return None
    span = (max(ends) - min(starts)) / 1000
    return span if span > 0 else None


#: Sent when neither a prompt set, the built-in pack nor the Prompt field gives a prompt.
FALLBACK_PROMPT = "Write a short paragraph about the ocean."
#: Display order of the ``length:`` tags (others follow alphabetically).
LENGTH_ORDER = ("short", "medium", "long")


def _by_length(measured: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per ``length:`` tag of the prompts (short / medium / long replies): latency, TTFT, output tokens
    and tokens/s over every level, so the cost of a long reply is visible apart from queueing."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for r in measured:
        if length := (r.get("extra") or {}).get("length"):
            groups.setdefault(str(length), []).append(r)
    rows = []
    for name in sorted(groups, key=lambda k: (LENGTH_ORDER.index(k) if k in LENGTH_ORDER else 99, k)):
        rs = groups[name]
        ok = [r for r in rs if r["outcome"] == "ok"]
        tps = [
            (r.get("tokens_out") or 0) / (r["latency_ms"] / 1000)
            for r in ok
            if (r.get("latency_ms") or 0) > 0 and (r.get("tokens_out") or 0) > 0
        ]
        lat = describe(r.get("latency_ms") for r in ok)
        rows.append(
            {
                "length": name,
                "requests": len(rs),
                "ok": len(ok),
                "latency_p50_ms": lat["p50"],
                "latency_p95_ms": lat["p95"],
                "ttft_p50_ms": describe(r.get("ttft_ms") for r in ok if is_streamed(r))["p50"],
                "tokens_out_mean": describe(r.get("tokens_out") for r in ok)["mean"],
                "tokens_per_s_mean": describe(tps)["mean"],
            }
        )
    return rows


def _levels(params: PerformanceBenchmarkParams) -> list[int]:
    """Positive concurrency levels, each once (a repeated level would merge two measurements and
    stretch its wall-clock window over both)."""
    return list(dict.fromkeys(lv for lv in params.concurrency_levels if lv > 0)) or [1]


class PerformanceBenchmarkModule(EvalModule[PerformanceBenchmarkParams]):
    id = "performance_benchmark"
    name = "Performance Benchmark"
    description = (
        "Measure time to first token, response time, tokens per second and throughput, optionally at "
        "several concurrency levels."
    )
    Params = PerformanceBenchmarkParams
    prompt_set = "optional"
    pack = "performance_benchmark"
    default_max_retries = 0
    order = 50
    category = "performance"

    def pack_as_prompt_set(self, params: PerformanceBenchmarkParams) -> bool:
        return not params.prompt.strip()

    def estimate_requests(self, params: PerformanceBenchmarkParams, cases: list[Case]) -> int:  # noqa: ARG002  hook signature
        return len(_levels(params)) * (params.iterations + params.warmup)

    def validate(self, params: PerformanceBenchmarkParams, cases: list[Case]) -> list[str]:  # noqa: ARG002  hook signature
        if any(lv < 1 for lv in params.concurrency_levels):
            raise ValueError("Concurrency levels must be ≥ 1")
        return []

    async def execute(self, ctx: RunContext[PerformanceBenchmarkParams]) -> None:
        params: PerformanceBenchmarkParams = ctx.params
        cases: list[Case | None] = list(ctx.cases) or [None]
        levels = _levels(params)
        t0 = getattr(ctx.session, "t0", None)

        async def one(item: tuple[int, int, bool]) -> None:
            level, i, warm = item
            # The prompts rotate by iteration, starting anew at each level: every level measures the
            # same mix of prompts (short and long replies), so the levels compare like with like.
            case = cases[i % len(cases)]
            text = case.text if case else params.prompt or FALLBACK_PROMPT
            async with ctx.conversation(paced=params.respect_rate_limit, limited=False) as conv:
                exchange = await conv.send(text)
                extra: dict[str, Any] = {"concurrency_level": level, "warmup": warm, "iteration": i}
                if case and (length := next((t[7:] for t in case.tags if t.startswith("length:")), None)):
                    extra["length"] = length
                if t0 is not None:
                    # When the request really finished (after any rate-limit wait and retries), on the
                    # same clock as extra.t_start_ms: throughput's wall-clock window ends here.
                    extra["t_end_ms"] = round((perf_counter() - t0) * 1000, 2)
                if hidden := _hidden_tokens(
                    exchange.response_raw, exchange.output_text or "", exchange.tokens_out
                ):
                    extra["hidden_tokens"] = hidden
                await ctx.record(exchange, case=case, repetition=i, conversation=conv, extra=extra)

        for level in levels:
            if params.warmup:
                ctx.log(f"Warm-up for concurrency {level}")
                await ctx.map_concurrent(
                    [(level, i, True) for i in range(params.warmup)], one, concurrency=level
                )
            ctx.log(f"Measuring concurrency {level}: {params.iterations} requests")
            await ctx.map_concurrent(
                [(level, i, False) for i in range(params.iterations)], one, concurrency=level
            )

    def summarize(self, results: list[dict[str, Any]], params: PerformanceBenchmarkParams) -> dict[str, Any]:
        measured = [r for r in results if not (r.get("extra") or {}).get("warmup")]
        by_level: dict[int, list[dict[str, Any]]] = {}
        for r in measured:
            by_level.setdefault(int((r.get("extra") or {}).get("concurrency_level") or 1), []).append(r)

        level_rows = []
        streaming = False
        for level, rs in sorted(by_level.items()):
            ok = [r for r in rs if r["outcome"] == "ok"]
            streamed = [r for r in ok if is_streamed(r)]
            streaming = streaming or bool(streamed)
            latency = describe(r.get("latency_ms") for r in ok)
            ttft = describe(r.get("ttft_ms") for r in streamed)
            decode = describe((r["latency_ms"] - r["ttft_ms"]) for r in streamed)
            # Streamed: decode rate, (tokens - 1) / (latency - TTFT), since the first token arrives at
            # TTFT. Otherwise (or for a level without streamed replies): tokens / total latency.
            tps = []
            basis = "decode" if streamed else "end_to_end"
            for r in streamed or ok:
                tokens = r.get("tokens_out") or 0
                if streamed:
                    # Hidden reasoning was generated before the first visible token, not after it.
                    tokens -= 1 + ((r.get("extra") or {}).get("hidden_tokens") or 0)
                    gen_ms = (r.get("latency_ms") or 0) - r["ttft_ms"]
                else:
                    gen_ms = r.get("latency_ms") or 0
                if tokens > 0 and gen_ms > 0:
                    tps.append(tokens / (gen_ms / 1000))
            wall_s = _wall_s(rs)
            row: dict[str, Any] = {
                "concurrency": level,
                "requests": len(rs),
                "ok": len(ok),
                "error_rate": round(1 - len(ok) / len(rs), 4) if rs else None,
                "throughput_rps": round(len(ok) / wall_s, 3) if wall_s else None,
                "latency": latency,
                "ttft": ttft,
                "decode_ms": decode,
                "tokens_per_s": describe(tps),
                "tokens_per_s_basis": basis,
                "inter_chunk_ms": describe((r.get("extra") or {}).get("inter_chunk_ms") for r in streamed),
                "tokens_estimated": any(r.get("tokens_estimated") for r in ok),
                "outcomes": outcome_counts(rs),
            }
            if params.metadata_field:
                server = [(r, _num((r.get("meta") or {}).get(params.metadata_field))) for r in ok]
                server = [(r, v) for r, v in server if v is not None]
                row["server_ms"] = describe(v for _, v in server)
                row["overhead_ms"] = describe((r["latency_ms"] - v) for r, v in server)
            level_rows.append(row)

        ok_all = [r for r in measured if r["outcome"] == "ok"]
        first = level_rows[0] if level_rows else {}
        metrics: dict[str, Any] = {
            "requests": len(measured),
            "ok": len(ok_all),
            "error_rate": round(1 - len(ok_all) / len(measured), 4) if measured else None,
            "latency_mean_ms": (first.get("latency") or {}).get("mean"),
            "latency_p50_ms": (first.get("latency") or {}).get("p50"),
            "latency_p95_ms": (first.get("latency") or {}).get("p95"),
            "ttft_p50_ms": (first.get("ttft") or {}).get("p50"),
            "tokens_per_s_mean": (first.get("tokens_per_s") or {}).get("mean"),
            "max_throughput_rps": max(
                (r["throughput_rps"] for r in level_rows if r.get("throughput_rps")), default=None
            ),
            "streaming": streaming,
        }
        if params.metadata_field and first.get("overhead_ms"):
            metrics["server_p50_ms"] = first["server_ms"]["p50"]
            metrics["overhead_p50_ms"] = first["overhead_ms"]["p50"]

        flat = [
            {
                "concurrency": r["concurrency"],
                "requests": r["requests"],
                "ok": r["ok"],
                "error_rate": r["error_rate"],
                "throughput_rps": r["throughput_rps"],
                **{f"latency_{k}": v for k, v in r["latency"].items() if k != "n"},
                **{f"ttft_{k}": v for k, v in r["ttft"].items() if k != "n"},
                "tokens_per_s_mean": r["tokens_per_s"]["mean"],
                **(
                    {"server_p50": r["server_ms"]["p50"], "overhead_p50": r["overhead_ms"]["p50"]}
                    if "server_ms" in r
                    else {}
                ),
            }
            for r in level_rows
        ]
        by_length = _by_length(measured)
        warnings = []
        if ok_all and not streaming:
            warnings.append(
                "No streamed responses: each reply arrives in one piece, so time to first token is the same "
                "as the total latency and is not reported separately."
            )
        if any(r.get("tokens_estimated") for r in level_rows):
            warnings.append(
                "The target does not report complete token usage; where output token counts are missing, "
                "tokens/s uses an estimate of 4 characters per token."
            )
        return {
            "headline": _headline(level_rows, len(measured), len(ok_all)),
            "metrics": metrics,
            "outcomes": outcome_counts(measured),
            "levels": level_rows,
            "histogram": histogram([r.get("latency_ms") for r in ok_all], bins=24),
            "tables": {"levels": flat, **({"by_length": by_length} if by_length else {})},
            "warnings": warnings,
            "metadata_field": params.metadata_field or None,
        }


def _headline(levels: list[dict[str, Any]], sent: int, ok: int) -> str:
    """The run's answer in one sentence: latency at the first concurrency level, time to first token,
    decode speed, the best throughput across levels and the failures."""
    if not ok:
        return "No measured request got a reply, so nothing was measured." if sent else "No request was sent."
    first = next(row for row in levels if row["ok"])
    lat, ttft, tps = first["latency"], first["ttft"], first["tokens_per_s"]
    best = max(
        (row for row in levels if row.get("throughput_rps")),
        key=lambda row: row["throughput_rps"],
        default=None,
    )
    return sentence(
        [
            (
                f"median reply {fmt_duration(lat['p50'])} (p95 {fmt_duration(lat['p95'])}) at concurrency "
                f"{first['concurrency']}"
            ),
            f"first token after {fmt_duration(ttft['p50'])}" if ttft.get("p50") is not None else "",
            f"about {tps['mean']:.0f} tokens/s" if tps.get("mean") else "",
            f"up to {best['throughput_rps']:.2f} requests/s at concurrency {best['concurrency']}"
            if best
            else "",
            f"{sent - ok} of {sent} requests failed" if sent > ok else "",
        ],
        empty="",
    )
