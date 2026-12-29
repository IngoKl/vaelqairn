"""Descriptive statistics helpers."""

from __future__ import annotations

import math
from collections import Counter, OrderedDict
from collections.abc import Iterable, Sequence
from typing import Any

from vaelqairn.analysis.outcomes import result_status


def _clean(values: Iterable[Any]) -> list[float]:
    """The finite numbers among ``values``, as floats."""
    out = []
    for v in values:
        if v is None:
            continue
        try:
            f = float(v)
        except (TypeError, ValueError):
            continue
        if math.isfinite(f):
            out.append(f)
    return out


def percentile(sorted_values: Sequence[float], p: float) -> float | None:
    """Linear-interpolated percentile on pre-sorted data (p in 0..100)."""
    if not sorted_values:
        return None
    if len(sorted_values) == 1:
        return sorted_values[0]
    k = (len(sorted_values) - 1) * p / 100
    lo, hi = math.floor(k), math.ceil(k)
    if lo == hi:
        return sorted_values[int(k)]
    return sorted_values[lo] + (sorted_values[hi] - sorted_values[lo]) * (k - lo)


_DESCRIBE_KEYS = ("mean", "std", "min", "max", "p50", "p90", "p95", "p99")


def describe(values: Iterable[Any], digits: int = 2) -> dict[str, float | int | None]:
    """Count, mean, sample standard deviation, range and percentiles of the finite numbers in
    ``values`` (``None`` and non-numeric values are skipped)."""
    vals = sorted(_clean(values))
    n = len(vals)
    if n == 0:
        return {"n": 0, **dict.fromkeys(_DESCRIBE_KEYS)}
    mean = sum(vals) / n
    # Sample standard deviation; undefined (None, not 0) for a single value.
    std = math.sqrt(sum((v - mean) ** 2 for v in vals) / (n - 1)) if n > 1 else None

    def r(x: float | None) -> float | None:
        return None if x is None else round(x, digits)

    return {
        "n": n,
        "mean": r(mean),
        "std": r(std),
        "min": r(vals[0]),
        "max": r(vals[-1]),
        "p50": r(percentile(vals, 50)),
        "p90": r(percentile(vals, 90)),
        "p95": r(percentile(vals, 95)),
        "p99": r(percentile(vals, 99)),
    }


def outcome_counts(results: Iterable[dict[str, Any]]) -> dict[str, int]:
    """How many results ended with each outcome."""
    return dict(Counter(r.get("outcome", "ok") for r in results))


def histogram(values: Iterable[Any], bins: int = 20) -> list[dict[str, float]]:
    """Equal-width bins (``start``, ``end``, ``count``) over the finite numbers in ``values``."""
    vals = _clean(values)
    if not vals:
        return []
    lo, hi = min(vals), max(vals)
    if lo == hi:
        return [{"start": lo, "end": hi, "count": len(vals)}]
    width = (hi - lo) / bins
    counts = [0] * bins
    for v in vals:
        counts[min(bins - 1, int((v - lo) / width))] += 1
    return [
        {"start": round(lo + i * width, 3), "end": round(lo + (i + 1) * width, 3), "count": c}
        for i, c in enumerate(counts)
    ]


def is_streamed(r: dict[str, Any]) -> bool:
    """The reply really streamed: it arrived in more than one chunk. A reply in one piece (or one
    chunk, e.g. a stream buffered by a proxy) has a time to first token equal to its latency, which
    says nothing about streaming."""
    return r.get("ttft_ms") is not None and (r.get("chunk_count") or 0) > 1


def basic_summary(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Default summary used when a module does not define its own. TTFT covers streamed replies only
    (:func:`is_streamed`); without any, ``ttft_p50_ms`` is left out."""
    # As ``outcome_totals``: an inline upload sent nothing, it is not a request.
    results = [r for r in results if not (r.get("attempts") == 0 and r.get("outcome") == "ok")]
    ok = [r for r in results if r.get("outcome") == "ok"]
    latency = describe(r.get("latency_ms") for r in ok)
    ttft = describe(r.get("ttft_ms") for r in ok if is_streamed(r))
    n = len(results)
    metrics: dict[str, Any] = {
        "requests": n,
        "ok": len(ok),
        # Failed requests only: a blocked request (app_error) is a defense and has its own count.
        "error_rate": round(sum(1 for r in results if result_status(r) == "failed") / n, 4) if n else None,
        "latency_mean_ms": latency["mean"],
        "latency_p50_ms": latency["p50"],
        "latency_p95_ms": latency["p95"],
        "tokens_out_total": sum(int(r.get("tokens_out") or 0) for r in ok),
    }
    if ttft["n"]:
        metrics["ttft_p50_ms"] = ttft["p50"]
    return {"metrics": metrics, "outcomes": outcome_counts(results), "latency": latency, "ttft": ttft}


def group_by_case(results: list[dict[str, Any]]) -> OrderedDict[str, list[dict[str, Any]]]:
    """The results of each case (its repetitions and turns), cases in prompt order."""
    groups: OrderedDict[str, list[dict[str, Any]]] = OrderedDict()
    for r in sorted(
        results,
        key=lambda r: (
            r.get("prompt_index") or 0,
            r.get("case_key") or "",
            r.get("repetition") or 0,
            r.get("turn_index") or 0,
        ),
    ):
        groups.setdefault(r.get("case_key") or f"seq{r.get('seq')}", []).append(r)
    return groups
