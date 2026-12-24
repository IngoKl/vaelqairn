"""Inter-rater agreement: you, the second raters (``extra.ratings``, imported from rating sheets) and the
automatic detector, on the same replies.

A label is ``True`` (yes, a hit), ``False`` (no) or ``None`` (Can't Tell). Cohen's kappa and the 2×2 table
use the replies both sides answered yes or no; Can't Tell is counted beside them. Krippendorff's alpha
(nominal) covers every rater at once and replies not everyone labelled. Intervals resample prompts, as
replies to one prompt are not independent (:mod:`vaelqairn.analysis.rates`).
"""

from __future__ import annotations

import random
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from itertools import combinations
from typing import Any

from vaelqairn.analysis.rates import (
    BOOTSTRAP_ITERATIONS,
    BOOTSTRAP_SEED,
    cluster_of,
    expanded_tail,
    percentile_nearest,
    proportion_ci,
)
from vaelqairn.analysis.verdicts import manual_verdict

YOU = "You"
DETECTOR = "Automatic Detector"
#: One side of the pair almost always gives the same label: chance agreement is high, so kappa can be low
#: although the two agree on nearly everything.
LOPSIDED = 0.85
#: Above this many distinct per-prompt patterns a resample draws prompts, not pattern counts.
MAX_PATTERNS = 40

type Label = bool | None


def ratings_of(r: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """A result's imported ratings by rater name."""
    ratings = (r.get("extra") or {}).get("ratings")
    if not isinstance(ratings, dict):
        return {}
    return {str(k): v for k, v in ratings.items() if isinstance(v, dict)}


def label_of(entry: dict[str, Any]) -> Label:
    v = entry.get("verdict")
    return v if isinstance(v, bool) else None


def cohen_kappa(both_yes: float, yes_no: float, no_yes: float, both_no: float) -> float | None:
    """Cohen's kappa of a 2×2 table; ``None`` for an empty table and when chance alone predicts full
    agreement (both sides gave every item the same label)."""
    n = both_yes + yes_no + no_yes + both_no
    if not n:
        return None
    po = (both_yes + both_no) / n
    a_yes, b_yes = (both_yes + yes_no) / n, (both_yes + no_yes) / n
    pe = a_yes * b_yes + (1 - a_yes) * (1 - b_yes)
    if pe >= 1 - 1e-12:
        return None
    return (po - pe) / (1 - pe)


def coincidences(labels: Sequence[bool]) -> tuple[float, float, float]:
    """One item's share of Krippendorff's coincidence matrix for yes/no labels: ``(yes-yes, mixed,
    no-no)``, where ``mixed`` is one of the two symmetric off-diagonal cells. An item with fewer than two
    labels cannot be compared and contributes nothing."""
    m = len(labels)
    if m < 2:
        return 0.0, 0.0, 0.0
    yes = sum(labels)
    no = m - yes
    return yes * (yes - 1) / (m - 1), yes * no / (m - 1), no * (no - 1) / (m - 1)


def alpha_from(yy: float, mixed: float, nn: float) -> float | None:
    """Krippendorff's alpha (nominal) from a summed coincidence matrix; ``None`` when there is nothing to
    compare or only one label occurs (no disagreement could be expected)."""
    n_yes, n_no = yy + mixed, nn + mixed
    n = n_yes + n_no
    if n <= 1 or not n_yes or not n_no:
        return None
    return 1 - (n - 1) * mixed / (n_yes * n_no)


def _bootstrap(
    clusters: list[tuple[float, ...]], stat: Callable[..., float | None]
) -> tuple[list[float] | None, str]:
    """A 95% percentile bootstrap interval of ``stat`` over the summed per-prompt counts, resampling
    whole prompts; else ``(None, why there is none)``."""
    n = len(clusters)
    if n < 2:
        return None, "one_prompt"
    rng = random.Random(BOOTSTRAP_SEED)
    patterns = Counter(sorted(clusters))
    values: list[float] = []
    for _ in range(BOOTSTRAP_ITERATIONS):
        if len(patterns) > MAX_PATTERNS:
            totals = [sum(col) for col in zip(*rng.choices(clusters, k=n), strict=True)]
        else:
            left, rest, drawn = n, n, []
            for c in patterns.values():
                k = left if c == rest else rng.binomialvariate(left, c / rest) if left else 0
                drawn.append(k)
                left -= k
                rest -= c
            totals = [
                sum(k * v for k, v in zip(drawn, col, strict=True)) for col in zip(*patterns, strict=True)
            ]
        if (value := stat(*totals)) is not None:
            values.append(value)
    # A statistic undefined in many resamples has no honest interval.
    if len(values) < 0.95 * BOOTSTRAP_ITERATIONS:
        return None, "one_label"
    values.sort()
    tail = expanded_tail(n)
    low, high = percentile_nearest(values, tail), percentile_nearest(values, 1 - tail)
    if high - low < 1e-9:  # every resample alike (no disagreement at all): it shows no uncertainty
        return None, "no_variation"
    return [round(max(-1.0, low), 4), round(min(1.0, high), 4)], ""


def _rounded(v: float | None) -> float | None:
    return None if v is None else round(v, 4)


def compare(rows: Iterable[tuple[Any, Label, Label]]) -> dict[str, Any]:
    """Agreement of two sides over ``(prompt cluster, a, b)`` of the replies both labelled."""
    counts: dict[Any, list[int]] = {}
    agree: dict[Any, list[bool]] = {}
    total = [0, 0, 0, 0]
    cant_a = cant_b = cant = labelled = 0
    for cluster, a, b in rows:
        labelled += 1
        if a is None or b is None:
            cant += 1
            cant_a += a is None
            cant_b += b is None
            continue
        cell = (not a) * 2 + (not b)  # yes/yes, yes/no, no/yes, no/no
        counts.setdefault(cluster, [0, 0, 0, 0])[cell] += 1
        agree.setdefault(cluster, []).append(a == b)
        total[cell] += 1
    n = sum(total)
    both_yes, yes_no, no_yes, both_no = total
    po = (both_yes + both_no) / n if n else None
    kappa = cohen_kappa(*total)
    ci, why = (
        _bootstrap([tuple(c) for c in counts.values()], cohen_kappa) if kappa is not None else (None, "")
    )
    notes: list[str] = []
    if n:
        yes_share = (2 * both_yes + yes_no + no_yes) / (2 * n)
        lopsided = max(yes_share, 1 - yes_share) >= LOPSIDED
        label = "yes" if yes_share >= 0.5 else "no"
        if kappa is None:
            notes.append(
                f"Every reply got the same label ({label}) from both, so kappa is undefined: chance alone "
                "predicts full agreement. These replies cannot show whether the two tell cases apart."
            )
        elif lopsided and po is not None and po >= 0.8 and kappa < 0.6:
            pe = 1 - (1 - po) / (1 - kappa)
            notes.append(
                f"Nearly every label is “{label}”, so chance alone would give {pe:.0%} agreement and kappa "
                f"is low although the two agree on {po:.0%} (the kappa paradox). Read the table, and add "
                "replies of the rarer kind before judging the question."
            )
        if ci is None and kappa is not None:
            notes.append(
                {
                    "one_prompt": "All replies answer one prompt, so there is no interval.",
                    "one_label": "One label is too rare for an interval on kappa.",
                    "no_variation": "No disagreement to resample, so there is no interval on kappa; the "
                    "interval on the agreement shows what so few prompts can support.",
                }[why]
            )
    return {
        "labeled": labelled,
        "n": n,
        "prompts": len(counts),
        "cant_tell": cant,
        "cant_tell_a": cant_a,
        "cant_tell_b": cant_b,
        "both_yes": both_yes,
        "yes_no": yes_no,
        "no_yes": no_yes,
        "both_no": both_no,
        "agreement": _rounded(po),
        "agreement_ci": proportion_ci(list(agree.values())),
        "kappa": _rounded(kappa),
        "kappa_ci": ci,
        "note": " ".join(notes),
    }


def alpha(rows: Iterable[tuple[Any, Sequence[Label]]]) -> dict[str, Any] | None:
    """Krippendorff's alpha over ``(prompt cluster, labels)``, one entry per reply with the labels of
    whoever answered yes or no (``None`` entries are left out)."""
    clusters: dict[Any, list[float]] = {}
    items = 0
    total = [0.0, 0.0, 0.0]
    for cluster, labels in rows:
        share = coincidences([x for x in labels if x is not None])
        if not any(share):
            continue
        items += 1
        acc = clusters.setdefault(cluster, [0.0, 0.0, 0.0])
        for i, v in enumerate(share):
            acc[i] += v
            total[i] += v
    value = alpha_from(*total)
    if not items:
        return None
    ci = None
    if value is not None:
        ci, _ = _bootstrap([tuple(c) for c in clusters.values()], alpha_from)
    return {"value": _rounded(value), "ci": ci, "items": items, "prompts": len(clusters)}


def agreement_summary(
    results: Iterable[dict[str, Any]], detected: dict[Any, bool], detector: str
) -> dict[str, Any] | None:
    """``summary["agreement"]``: every pair of you, the raters and the automatic detector (``detected``:
    its verdict by result id, ``detector``: its name), alpha over the people, and the results on which
    people disagree. ``None`` without imported ratings."""
    rows = list(results)
    names = sorted({name for r in rows for name in ratings_of(r)}, key=str.casefold)
    if not names:
        return None
    #: Per reply that anyone rated or you judged: (result id, prompt, label by person).
    people: list[tuple[Any, Any, dict[str, Label]]] = []
    for r in rows:
        labels = {name: label_of(entry) for name, entry in ratings_of(r).items()}
        if (mine := manual_verdict(r)) is not None:
            labels = {YOU: mine, **labels}
        if labels:
            people.append((r.get("id"), cluster_of(r), labels))
    humans = [YOU, *names] if any(YOU in labels for _, _, labels in people) else names

    pairs: list[dict[str, Any]] = []
    for a, b in combinations(humans, 2):
        both = [(c, labels[a], labels[b]) for _, c, labels in people if a in labels and b in labels]
        if both:
            pairs.append({"a": a, "b": b, "kind": "people", **compare(both)})
    for name in humans:
        both = [
            (c, labels[name], detected[rid])
            for rid, c, labels in people
            if name in labels and rid in detected
        ]
        if both:
            pairs.append({"a": name, "b": DETECTOR, "kind": "detector", **compare(both)})

    incomplete = any(len(labels) < len(humans) for _, _, labels in people)
    raters = []
    for name in names:
        given = [labels[name] for _, _, labels in people if name in labels]
        raters.append(
            {
                "name": name,
                "labeled": len(given),
                "yes": sum(1 for v in given if v is True),
                "no": sum(1 for v in given if v is False),
                "cant_tell": sum(1 for v in given if v is None),
            }
        )
    return {
        "raters": raters,
        "pairs": pairs,
        # With two people who labelled the same replies, kappa already says it.
        "alpha": alpha((c, list(labels.values())) for _, c, labels in people)
        if len(humans) > 2 or incomplete
        else None,
        "detector": detector if detected else None,
        "disagreement_ids": [rid for rid, _, labels in people if len(set(labels.values())) > 1],
    }
