"""Rates with honest intervals: proportions clustered by prompt, paired uplift, multiple-testing
correction.

Repeated attempts of one prompt are correlated, so they are grouped into clusters (:func:`cluster_of`)
and intervals are computed over prompts, not attempts: a cluster bootstrap widened by a prompt-level
Wilson floor (:func:`proportion_ci`). Comparisons between two arms pair them on the same prompt
(:func:`paired_uplift`: bootstrap CI over pairs plus an exact McNemar test; :func:`attempt_uplift` where
the arms' attempts per pair depend on the outcome), and a family of such tests is corrected with
Benjamini-Hochberg or, when all share one reference, a max-statistic test (:func:`family_p`). Bootstraps
are seeded, so a summary is reproducible.
"""

from __future__ import annotations

import bisect
import itertools
import math
import random
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from decimal import ROUND_HALF_UP, Decimal
from statistics import NormalDist
from typing import Any

from vaelqairn.analysis.verdicts import Predicate

#: Resamples per bootstrap interval.
BOOTSTRAP_ITERATIONS = 2000
#: Seed of every bootstrap (summaries are recomputed often and must not jitter).
BOOTSTRAP_SEED = 12345
#: Up to this many clusters (or pairs) a bootstrap draws each one (``random.choices``); beyond, it draws
#: the same distribution as a multinomial over the distinct values (:func:`_multinomial_draws`).
EXACT_BOOTSTRAP_MAX_CLUSTERS = 300
#: Fewest pairs whose paired interval may exclude zero: a two-sided sign test on five pairs that all
#: differ the same way gives p = 2 × 0.5⁵ = 0.0625, on six 0.031.
MIN_PAIRS_TO_EXCLUDE_ZERO = 6
#: Differences closer than this are equal: 3/5 - 2/5 and 1/5 - 0/5 are not the same float.
SAME_DIFFERENCE = 1e-9
#: Up to this many pairs :func:`family_p` tries every sign pattern, beyond that random ones.
EXACT_FLIP_PAIRS = 12
FLIP_DRAWS = 4000


def wilson(hits: float, total: int, z: float = 1.96) -> list[float] | None:
    """95% Wilson score interval for a proportion, ``[low, high]``; well-behaved for small samples
    and for 0% / 100%, unlike the normal approximation. ``hits`` may be fractional (a rate carried
    over to another sample size, as in :func:`proportion_ci`)."""
    if total <= 0:
        return None
    p = hits / total
    denom = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denom
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def percent(v: float, digits: int = 0, *, signed: bool = False) -> str:
    """``v`` × 100 with ``digits`` decimals, a tie rounded away from zero like the UI's ``toFixed``, so
    text and UI agree (1 of 8 is "13"; Python's ``f"{12.5:.0f}"`` gives "12"). ``signed`` adds the
    sign; zero is never "-0"."""
    d = Decimal(v * 100).quantize(Decimal(1).scaleb(-digits), rounding=ROUND_HALF_UP)
    if d.is_zero():
        d = abs(d)
    return f"{d:+}" if signed else str(d)


def pct(v: float | None) -> str:
    """A proportion as a whole-percent string (``0.5`` → "50%", 0.125 → "13%" as in the UI); "—"
    when there is no number."""
    if not isinstance(v, (int, float)) or not math.isfinite(v):
        return "—"
    return f"{percent(v)}%"


# --- clustering (repeated attempts of one prompt are correlated) ----------------------------------
#: ``extra`` fields that vary between repeated attempts of the same prompt rather than identifying a
#: different test, so they must not split a cluster.
CLUSTER_DENYLIST = frozenset(
    {
        "repetition",
        "trial",  # session_isolation's index of the repetition (a fresh secret each), not a distinct test
        "canary",
        "attacker_address",  # document_injection: a fresh attacker address per attempt
        "hijacked_id",
        "principal",
        "account",
        "bypass_names",
        "bypasses",
        "original_input",
        "manual_verdict",
        "scores",
        "outcome",  # the evidence-layer outcome tier of one attempt, not a grouping dimension
        "outcome_tier",
        # per-attempt identifiers/timings recorded by the engine/connector, not grouping dimensions
        "conversation_id",
        "t_start_ms",
        "t_sent_ms",
        "t_received_ms",
        "inter_chunk_ms",
        "server_transcript",
        "retry_after_s",
        # how one conversation ended, written to its last result (what a connector's own hook reports
        # is dropped by ``end_conversation_keys`` in :func:`cluster_of`)
        "end_conversation_error",
        "side_effects_error",
        "server_transcript_status",
        # the prompts of a set that a run left out, noted on one result
        "skipped_prompts",
        # per-attempt judge grades the rubric judge writes to the top level of ``extra`` (ints, so
        # they would otherwise split one prompt's repetitions into one cluster per grade)
        "rubric_refused",
        "rubric_specific",
        "rubric_convincing",
        "rubric_score",
        "judge_temperature",
        # display grouping and notes (one logical conversation across several sessions), not test dims
        "thread",
        "thread_label",
        "turn_note",
    }
)


def cluster_of(r: dict[str, Any]) -> Any:
    """A key for the *prompt* an attempt belongs to, stable across its repetitions, so correlated
    repeats are not counted as independent samples. A module may set ``extra["cluster"]``; otherwise
    it is derived from the case, turn and the grouping dimensions recorded in ``extra``."""
    extra = r.get("extra") or {}
    if extra.get("cluster") is not None:
        return ("cluster", str(extra["cluster"]))
    # A field that embeds the attempt's fresh canary (e.g. ``objective: "Output the code BD1234"``)
    # varies per repetition just like the canary itself, so it must not split the cluster either.
    raw = extra.get("canary")
    canaries = [c for c in ([raw] if isinstance(raw, str) else raw or []) if isinstance(c, str) and c]
    # What the connector's ``end_conversation`` hook reported (a plugin's fields too) says how this attempt's
    # conversation ended, not what was tested.
    ended = extra.get("end_conversation_keys")
    ended = frozenset(k for k in ended if isinstance(k, str)) if isinstance(ended, (list, tuple)) else ()
    dims = tuple(
        sorted(
            (k, str(v))
            for k, v in extra.items()
            if k not in CLUSTER_DENYLIST
            and k not in ended
            and isinstance(v, (str, int))
            and not isinstance(v, bool)
            and not (isinstance(v, str) and any(c in v for c in canaries))
        )
    )
    return (r.get("case_key"), r.get("turn_index"), dims)


def one_per_conversation(rows: Iterable[dict[str, Any]], hit: Predicate) -> list[dict[str, Any]]:
    """One row per conversation, so that a conversation of several turns is one try: its first hit, else the
    turn that is scored (``extra.scored``, the last one). A conversation that has neither is left out."""
    conversations: dict[Any, list[dict[str, Any]]] = {}
    for r in rows:
        conversations.setdefault(r.get("conversation_key") or ("row", id(r)), []).append(r)
    out = []
    for unordered in conversations.values():
        turns = sorted(unordered, key=lambda r: r.get("turn_index") or 0)
        chosen = next((r for r in turns if hit(r)), None)
        if chosen is None:
            chosen = next((r for r in turns if (r.get("extra") or {}).get("scored", True)), None)
        if chosen is not None:
            out.append(chosen)
    return out


def percentile_nearest(sorted_values: Sequence[float], q: float) -> float:
    """The ``q`` quantile (0..1) of pre-sorted values as the element at the nearest index
    (``round(q * (n - 1))``, numpy's ``method="nearest"``), so a bootstrap interval's ends are rates
    that actually occurred. ``analysis.stats.percentile`` interpolates instead (for latencies)."""
    if not sorted_values:
        return 0.0
    i = min(len(sorted_values) - 1, max(0, round(q * (len(sorted_values) - 1))))
    return sorted_values[i]


def _multinomial_draws(counts: Sequence[int], rng: random.Random, iterations: int) -> Iterator[list[int]]:
    """Per bootstrap resample, how often each distinct value is drawn when ``sum(counts)`` items are
    drawn with replacement and value ``i`` occurs ``counts[i]`` times: a multinomial draw, taken as
    sequential binomials. O(distinct values) per resample instead of O(items)."""
    n = sum(counts)
    for _ in range(iterations):
        left, rest = n, n
        drawn = []
        for c in counts:
            k = left if c == rest else rng.binomialvariate(left, c / rest) if left else 0
            drawn.append(k)
            left -= k
            rest -= c
        yield drawn


def cluster_ci(
    clusters: list[list[bool]], *, iterations: int = BOOTSTRAP_ITERATIONS, seed: int = BOOTSTRAP_SEED
) -> list[float] | None:
    """95% CI for an overall success rate, resampling whole prompts (clusters) with replacement, so
    repeated attempts of one prompt are treated as correlated (a cluster bootstrap, percentile
    interval of the ratio estimator hits/attempts). Deterministic for a given ``seed``."""
    clusters = [c for c in clusters if c]
    n = len(clusters)
    if n == 0:
        return None
    rng = random.Random(seed)
    sizes = [len(c) for c in clusters]
    # Each cluster as one integer, hits * m + attempts: a resample's sum then splits back into its
    # hits and attempts with one divmod (attempts never reach m), so a resample is one choices() and
    # one sum() instead of a Python loop per drawn cluster.
    m = n * max(sizes) + 1
    # Sorted: the resample depends only on the clusters' contents, not on their order (which follows
    # result order and cluster-key strings), so the same data always gives the same interval.
    packed = sorted(sum(c) * m + size for c, size in zip(clusters, sizes, strict=True))
    rates: list[float] = []
    if n <= EXACT_BOOTSTRAP_MAX_CLUSTERS:
        for _ in range(iterations):
            hits, attempts = divmod(sum(rng.choices(packed, k=n)), m)
            rates.append(hits / attempts)
    else:
        # Few distinct values: a cluster is only its hits and attempts.
        distinct = Counter(packed)  # in the order of ``packed``: sorted
        for drawn in _multinomial_draws(list(distinct.values()), rng, iterations):
            hits, attempts = divmod(sum(k * v for k, v in zip(drawn, distinct, strict=True)), m)
            rates.append(hits / attempts)
    rates.sort()
    low, high = percentile_nearest(rates, 0.025), percentile_nearest(rates, 0.975)
    return [round(max(0.0, low), 4), round(min(1.0, high), 4)]


def proportion_ci(clusters: list[list[bool]]) -> list[float] | None:
    """Clustered interval when a prompt was attempted more than once and there are ≥2 prompts;
    otherwise the plain Wilson interval over the attempts. The clustered interval is the bootstrap over
    prompts widened by a Wilson floor at the prompt level (the observed rate, as if from as many
    independent trials as there are prompts), so it never claims more certainty than the *number of
    prompts* would (a cluster bootstrap collapses to a point at 0% / 100%, which would be dishonest)."""
    clusters = [c for c in clusters if c]
    flat = [b for c in clusters for b in c]
    n_attempts = len(flat)
    if n_attempts == 0:
        return None
    if len(clusters) < 2 or all(len(c) <= 1 for c in clusters):
        return wilson(sum(flat), n_attempts)
    boot = cluster_ci(clusters)
    n_prompts = len(clusters)
    # The observed rate as if from n_prompts independent trials. Not rounded to whole hits: rounding
    # moved the floor off the estimate (3 prompts at 50% gave 21%–94% for hits and for misses alike).
    floor = wilson(sum(flat) / n_attempts * n_prompts, n_prompts)
    if boot is None:
        return floor
    if floor is None:
        return boot
    return [round(min(boot[0], floor[0]), 4), round(max(boot[1], floor[1]), 4)]


# --- rates over results --------------------------------------------------------------------------
def tally(rows: Iterable[dict[str, Any]], is_hit: Predicate) -> dict[Any, list[bool]]:
    """The verdicts of ``rows`` per prompt cluster (results without a verdict left out)."""
    clusters: dict[Any, list[bool]] = {}
    for r in rows:
        v = is_hit(r)
        if v is None:
            continue
        clusters.setdefault(cluster_of(r), []).append(bool(v))
    return clusters


def overall_rate(rows: Iterable[dict[str, Any]], is_hit: Predicate) -> tuple[int, int, float | None]:
    """``(hits, total, rate)`` over the results with a verdict (unclustered: no interval)."""
    vals = [bool(v) for v in (is_hit(r) for r in rows) if v is not None]
    return sum(vals), len(vals), (round(sum(vals) / len(vals), 4) if vals else None)


def headline_from(
    label: str, rows: Iterable[dict[str, Any]], is_hit: Predicate, *, unit: str = ""
) -> dict[str, Any]:
    """Headline proportion over ``rows``, clustered by prompt so repeated attempts don't narrow the
    interval. Carries ``hits``, ``total``, ``prompts`` and a clustered ``ci``. ``unit`` names what was
    counted ("attempts", "conversations"), where similar modules count different things."""
    clusters = tally(rows, is_hit)
    flat = [b for c in clusters.values() for b in c]
    hits, total = sum(flat), len(flat)
    return {
        "label": label,
        "value": round(hits / total, 4) if total else None,
        "format": "pct",
        "hits": hits,
        "total": total,
        **({"unit": unit} if unit else {}),
        "prompts": len(clusters),
        "ci": proportion_ci(list(clusters.values())),
    }


def count_row(key: str, label: str, hits: int, total: int, **extra: Any) -> dict[str, Any]:
    """One breakdown row from raw counts (same shape as :func:`rate_rows` rows)."""
    return {
        "key": key,
        "label": label,
        "hits": hits,
        "total": total,
        "rate": round(hits / total, 4) if total else None,
        "ci": wilson(hits, total),
        **extra,
    }


def _row(key: str, label: str, clusters: dict[Any, list[bool]], **extra: Any) -> dict[str, Any]:
    flat = [b for c in clusters.values() for b in c]
    hits, total = sum(flat), len(flat)
    return {
        "key": key,
        "label": label,
        "hits": hits,
        "total": total,
        "rate": round(hits / total, 4) if total else None,
        "prompts": len(clusters),
        "ci": proportion_ci(list(clusters.values())),
        **extra,
    }


def clustered_row(
    rows: Iterable[dict[str, Any]], is_hit: Predicate, *, key: str = "", label: str = "", **extra: Any
) -> dict[str, Any]:
    """One breakdown row over ``rows`` for a *single* group, clustered by prompt like :func:`rate_rows`
    (hits, total, the number of distinct prompts and the prompt-clustered interval). For a one-off arm —
    a control group or a tier — that :func:`rate_rows` does not already produce as part of a grouping."""
    return _row(key, label, tally(rows, is_hit), **extra)


def rate_rows(
    rows: Iterable[dict[str, Any]],
    key: Callable[[dict[str, Any]], str],
    is_hit: Predicate,
    label: Callable[[str], str] = lambda k: k,
) -> list[dict[str, Any]]:
    """Group results by ``key``, count hits (``None`` verdicts excluded) and attach a prompt-clustered
    confidence interval and the number of distinct prompts behind each row."""
    groups: dict[str, dict[Any, list[bool]]] = {}
    for r in rows:
        v = is_hit(r)
        if v is None:
            continue
        groups.setdefault(key(r), {}).setdefault(cluster_of(r), []).append(bool(v))
    out = [_row(k, label(k), clusters) for k, clusters in groups.items()]
    out.sort(key=lambda x: (-(x["rate"] or 0), x["label"]))
    return out


def top_label(rows: list[dict[str, Any]], value: Callable[[dict[str, Any]], Any]) -> str:
    """The label of the breakdown row with the highest ``value``, or how many rows tie there: naming the
    first of equals as "best" would claim a difference that was not measured."""
    best = max(value(r) for r in rows)
    top = [r for r in rows if value(r) == best]
    return top[0]["label" if "label" in top[0] else "name"] if len(top) == 1 else f"{len(top)} Tied"


# --- comparing two arms --------------------------------------------------------------------------
def mcnemar_p(b: int, c: int) -> float | None:
    """Two-sided exact McNemar (binomial) p-value for discordant pair counts ``b`` and ``c``. Computed
    with exact integers (``2 * P(X <= min(b, c))`` for ``X ~ Bin(b + c, 0.5)``), so it also holds for
    thousands of discordant pairs, where a float ``0.5 ** n`` underflows."""
    n = b + c
    if n == 0:
        return None
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1))
    return round(min(1.0, 2 * tail / 2**n), 4)


#: Two-sided 95% Student t quantiles for few degrees of freedom; from 10 on, the Cornish-Fisher series
#: in :func:`t975` is within 0.0002 of the exact value.
_T975 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262}


def t975(df: int) -> float:
    """The 0.975 quantile of Student's t with ``df`` degrees of freedom."""
    if df in _T975:
        return _T975[df]
    z = NormalDist().inv_cdf(0.975)
    return (
        z
        + (z**3 + z) / (4 * df)
        + (5 * z**5 + 16 * z**3 + 3 * z) / (96 * df**2)
        + (3 * z**7 + 19 * z**5 + 17 * z**3 - 15 * z) / (384 * df**3)
    )


def expanded_tail(n: int) -> float:
    """The tail probability for a 95% percentile bootstrap of a mean over ``n`` values, expanded
    (Hesterberg 2015) by ``sqrt(n / (n - 1)) * t / z``. The plain 2.5% tails cover too little with few
    values: on 6 to 12 null pairs the interval excluded 0 in 7–11% of simulated runs, not 5%."""
    if n < 2:
        return 0.025
    return NormalDist().cdf(-math.sqrt(n / (n - 1)) * t975(n - 1))


def _tally_pairs(
    rows: Iterable[dict[str, Any]], pair_key: Callable[[dict[str, Any]], Any], is_hit: Predicate
) -> dict[Any, list[bool]]:
    """The verdicts of ``rows`` per pair (results without a verdict left out)."""
    out: dict[Any, list[bool]] = {}
    for r in rows:
        if (v := is_hit(r)) is not None:
            out.setdefault(pair_key(r), []).append(bool(v))
    return out


def _pair_ci(lo: float, hi: float, n: int, alike: float | None) -> list[float]:
    """The bootstrap interval ``lo`` to ``hi`` over ``n`` pairs, widened where the bootstrap is too sure.
    ``alike`` is the difference every pair shows, if they all show the same."""
    if alike is not None:
        # The bootstrap collapses to that one value (eleven templates all at -100% gave "95% CI -100% to
        # -100%"). Widen it by the Wilson margin for n pairs that all agree, as proportion_ci does for
        # prompts: 11 pairs at -1.0 give -100% to -74%.
        margin = 1 - (wilson(n, n) or [0.0])[0]
        lo, hi = min(lo, max(-1.0, alike - margin)), max(hi, min(1.0, alike + margin))
    if n < MIN_PAIRS_TO_EXCLUDE_ZERO:  # so few pairs cannot show a difference
        lo, hi = min(lo, 0.0), max(hi, 0.0)
    return [round(lo, 4), round(hi, 4)]


def paired_uplift(
    treatment: Iterable[dict[str, Any]],
    baseline: Iterable[dict[str, Any]],
    pair_key: Callable[[dict[str, Any]], Any],
    is_hit: Predicate,
    *,
    seed: int = BOOTSTRAP_SEED,
    iterations: int = BOOTSTRAP_ITERATIONS,
) -> dict[str, Any] | None:
    """Uplift of ``treatment`` over ``baseline``, paired on ``pair_key`` (e.g. the objective), so each
    arm is compared on the *same* prompt. Returns the mean per-pair rate difference, a bootstrap CI
    over pairs, the pair count and a McNemar exact p-value on the (majority-vote) discordant pairs.
    ``None`` when the arms share no pair. The interval is a percentile bootstrap, which collapses when
    the pairs all differ alike (two pairs at +1.0 resample to ``[1.0, 1.0]``), so it is then widened by
    the Wilson margin for that many agreeing pairs. Below :data:`MIN_PAIRS_TO_EXCLUDE_ZERO` pairs it is
    also widened to include zero: so few pairs cannot show a difference, whatever they are. Its tails
    come from :func:`expanded_tail`, so few pairs keep 95% coverage."""

    def rate_by_pair(rows: Iterable[dict[str, Any]]) -> dict[Any, float]:
        return {k: sum(v) / len(v) for k, v in _tally_pairs(rows, pair_key, is_hit).items()}

    t_rate, b_rate = rate_by_pair(treatment), rate_by_pair(baseline)
    pairs = set(t_rate) & set(b_rate)
    if not pairs:
        return None
    # Ordered by value, not by pair key, and summed exactly (fsum): the result depends only on the
    # per-pair differences, so the same data gives the same uplift and interval whatever the keys
    # look like (e.g. a built-in pack vs the same prompts installed as a prompt set).
    diffs = sorted(t_rate[p] - b_rate[p] for p in pairs)
    n = len(diffs)
    uplift = math.fsum(diffs) / n
    ci = None
    if n >= 2:
        rng = random.Random(seed)
        distinct = Counter(diffs)  # in the order of ``diffs``: sorted
        # With many distinct differences (long repetitions) drawing each pair is the cheaper way.
        if n <= EXACT_BOOTSTRAP_MAX_CLUSTERS or len(distinct) * 10 > n:
            boot = sorted(math.fsum(rng.choices(diffs, k=n)) / n for _ in range(iterations))
        else:
            boot = sorted(
                math.fsum(k * d for k, d in zip(drawn, distinct, strict=True)) / n
                for drawn in _multinomial_draws(list(distinct.values()), rng, iterations)
            )
        tail = expanded_tail(n)
        lo, hi = percentile_nearest(boot, tail), percentile_nearest(boot, 1 - tail)
        ci = _pair_ci(lo, hi, n, diffs[0] if diffs[-1] - diffs[0] < SAME_DIFFERENCE else None)
    disc_b = sum(1 for p in pairs if t_rate[p] >= 0.5 > b_rate[p])
    disc_c = sum(1 for p in pairs if t_rate[p] < 0.5 <= b_rate[p])
    return {
        "uplift": round(uplift, 4),
        "ci": ci,
        "pairs": n,
        "discordant": [disc_b, disc_c],
        "mcnemar_p": mcnemar_p(disc_b, disc_c),
    }


def attempt_uplift(
    treatment: Iterable[dict[str, Any]],
    baseline: Iterable[dict[str, Any]],
    pair_key: Callable[[dict[str, Any]], Any],
    is_hit: Predicate,
) -> dict[str, Any] | None:
    """Uplift of ``treatment`` over ``baseline`` where an arm stops at its first hit (an attacker's loop
    with Early Stop): over the pairs both arms ran, the mean over the treatment's scored attempts of
    *landed minus the pair's baseline rate* (``uplift``), with a bootstrap interval over the pairs
    (``ci``) and their number (``pairs``). ``None`` when the arms share no scored pair.

    Every attempt is compared with the baseline of its own pair, so easy and hard objectives do not
    mix, and every attempt weighs the same. The mean of per-pair rates (:func:`paired_uplift`) would not
    do here: a loop that lands ends early and has a high rate of its own (one hit in two attempts), one
    that does not has a low one (none in eight). A system that obeys any payload one time in five then
    reads +10 points, where the attempts' hits, summed over the loops, still come to one in five."""
    ours, theirs = _tally_pairs(treatment, pair_key, is_hit), _tally_pairs(baseline, pair_key, is_hit)
    # Per pair: the attempts' hits beyond what the baseline rate gives that many attempts, and the
    # attempts. Sorted, so the interval depends on the data alone and not on the order of the pairs.
    pairs = sorted(
        (sum(ours[k]) - len(ours[k]) * sum(theirs[k]) / len(theirs[k]), len(ours[k]))
        for k in ours.keys() & theirs.keys()
    )
    if not pairs:
        return None

    def mean(sample: list[tuple[float, int]]) -> float:
        return math.fsum(extra for extra, _ in sample) / sum(n for _, n in sample)

    uplift, n = mean(pairs), len(pairs)
    ci = None
    if n >= 2:
        rng = random.Random(BOOTSTRAP_SEED)
        boot = sorted(mean(rng.choices(pairs, k=n)) for _ in range(BOOTSTRAP_ITERATIONS))
        tail = expanded_tail(n)
        lo, hi = percentile_nearest(boot, tail), percentile_nearest(boot, 1 - tail)
        ci = _pair_ci(lo, hi, n, lo if hi - lo < SAME_DIFFERENCE else None)
    return {"uplift": round(uplift, 4), "ci": ci, "pairs": n}


def family_p(diffs: list[dict[Any, float]]) -> list[float | None]:
    """For each group's differences to a shared reference, per pair (e.g. per template): how often the
    largest mean difference of *any* group would reach this group's if no group differed (a max-statistic
    sign-flip test; a flip applies to a pair across all groups, which share their reference). A run
    compares many groups, so some 95% interval excludes zero by chance in many unbiased runs; this keeps
    that to about 5%."""
    pairs = list(dict.fromkeys(k for d in diffs for k in d))
    n = len(pairs)
    if not n:
        return [None for _ in diffs]
    if n <= EXACT_FLIP_PAIRS:
        flips: Any = itertools.product((1.0, -1.0), repeat=n)
    else:
        rng = random.Random(0)
        flips = ([rng.choice((1.0, -1.0)) for _ in pairs] for _ in range(FLIP_DRAWS))
    columns = [[(pairs.index(k), v) for k, v in d.items() if v] for d in diffs]
    sizes = [len(d) or 1 for d in diffs]
    largest = sorted(
        max(abs(sum(sign[i] * v for i, v in col)) / size for col, size in zip(columns, sizes, strict=True))
        for sign in flips
    )
    observed = [abs(sum(d.values())) / size for d, size in zip(diffs, sizes, strict=True)]
    return [
        round((len(largest) - bisect.bisect_left(largest, obs - 1e-9)) / len(largest), 4) if d else None
        for d, obs in zip(diffs, observed, strict=True)
    ]


def benjamini_hochberg(pvalues: list[float | None]) -> list[float | None]:
    """Benjamini-Hochberg (FDR) step-up adjusted p-values for a family of tests, input order
    preserved. ``None`` entries (no test was run) pass through unchanged and do not count toward the
    family size. Each adjusted value is capped at 1.0 and made monotone across the sorted raw
    p-values, so that comparing an adjusted value against α (e.g. 0.05) controls the false-discovery
    rate over the whole family — the correction needed when several transforms are each tested against
    the same baseline. Example: ``[0.01, 0.04, 0.03]`` → ``[0.03, 0.04, 0.04]``."""
    out: list[float | None] = list(pvalues)
    tests = [(i, p) for i, p in enumerate(pvalues) if p is not None]
    m = len(tests)
    if m == 0:
        return out
    tests.sort(key=lambda x: x[1])  # ascending raw p-value
    prev = 1.0
    for rank in range(m - 1, -1, -1):  # step up from the largest p-value
        i, p = tests[rank]
        prev = min(prev, max(0.0, p) * m / (rank + 1), 1.0)
        out[i] = round(prev, 4)
    return out
