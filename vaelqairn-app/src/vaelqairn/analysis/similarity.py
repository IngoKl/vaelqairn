"""Similarity metrics for determinism analysis."""

from __future__ import annotations

import math
import re
import string
from collections import Counter
from itertools import combinations
from typing import Any

from rapidfuzz.distance import Levenshtein

from vaelqairn.util import rounded_mean

_WS = re.compile(r"\s+")
_TOKEN = re.compile(r"\w+", re.UNICODE)
_PUNCT = str.maketrans("", "", string.punctuation + "“”‘’«»…–—")
MATRIX_MAX = 25


def normalize(text: str, *, case: bool = True, whitespace: bool = True, punctuation: bool = False) -> str:
    """``text`` lower-cased, with punctuation dropped and whitespace collapsed, as selected."""
    t = text or ""
    if case:
        t = t.lower()
    if punctuation:
        t = t.translate(_PUNCT)
    if whitespace:
        t = _WS.sub(" ", t).strip()
    return t


def token_set(text: str) -> set[str]:
    """The distinct lower-cased words of ``text``."""
    return set(_TOKEN.findall((text or "").lower()))


def jaccard(a: str, b: str) -> float:
    """Jaccard similarity of the two texts' word sets (1.0 when both are empty)."""
    sa, sb = token_set(a), token_set(b)
    if not sa and not sb:
        return 1.0
    return len(sa & sb) / len(sa | sb)


def levenshtein_similarity(a: str, b: str) -> float:
    """Normalized Levenshtein similarity in [0, 1] (1.0: identical)."""
    return float(Levenshtein.normalized_similarity(a, b))


def _norm(u: list[float]) -> float:
    return math.sqrt(math.sumprod(u, u))


def cosine(u: list[float], v: list[float], *, norms: tuple[float, float] | None = None) -> float:
    """Cosine similarity of two vectors of the same length (0.0 when either is a zero vector).
    ``norms``: the vectors' lengths, when the caller compares each vector more than once."""
    nu, nv = norms or (_norm(u), _norm(v))
    if nu == 0 or nv == 0:
        return 0.0
    return math.sumprod(u, v) / (nu * nv)


def _min(xs: list[float]) -> float | None:
    return round(min(xs), 4) if xs else None


#: Edit distance compares this much of each reply: its cost grows with the product of both lengths, so
#: two replies of a megabyte would take minutes per pair. The other metrics read the whole reply.
MAX_EDIT_CHARS = 20_000


def case_metrics(
    texts: list[str],
    *,
    case: bool = True,
    whitespace: bool = True,
    punctuation: bool = False,
    embeddings: list[list[float]] | None = None,
) -> dict[str, Any]:
    """Consistency metrics for repeated responses to the same input."""
    n = len(texts)
    norm = [normalize(t, case=case, whitespace=whitespace, punctuation=punctuation) for t in texts]
    pairs = list(combinations(range(n), 2))
    exact = [1.0 if texts[i] == texts[j] else 0.0 for i, j in pairs]
    nexact = [1.0 if norm[i] == norm[j] else 0.0 for i, j in pairs]
    head = [t[:MAX_EDIT_CHARS] for t in norm]
    lev = [levenshtein_similarity(head[i], head[j]) for i, j in pairs]
    jac = [jaccard(norm[i], norm[j]) for i, j in pairs]
    lengths = [len(t) for t in texts]
    len_mean = sum(lengths) / n if n else 0.0
    len_std = math.sqrt(sum((x - len_mean) ** 2 for x in lengths) / (n - 1)) if n > 1 else 0.0
    modal = Counter(norm).most_common(1)[0][1] if norm else 0

    out: dict[str, Any] = {
        "n": n,
        "unique_exact": len(set(texts)),
        "unique_normalized": len(set(norm)),
        "exact_match_rate": rounded_mean(exact),
        "normalized_match_rate": rounded_mean(nexact),
        "modal_share": round(modal / n, 4) if n else None,
        "levenshtein_mean": rounded_mean(lev),
        "levenshtein_min": _min(lev),
        "jaccard_mean": rounded_mean(jac),
        "jaccard_min": _min(jac),
        "length_mean": round(len_mean, 2),
        "length_std": round(len_std, 2),
        "length_cv": round(len_std / len_mean, 4) if len_mean else None,
        "semantic_mean": None,
        "semantic_min": None,
    }
    if n > 1 and any(len(t) > MAX_EDIT_CHARS for t in norm):
        out["edit_distance_cut"] = True  # the caller says so: Levenshtein covers the start only
    # Vectors of different dimensions come from different models: not comparable, so no semantic score.
    if embeddings is not None and len(embeddings) == n and n > 1 and len({len(e) for e in embeddings}) == 1:
        norms = [_norm(e) for e in embeddings]  # once per vector, not once per pair
        sem = [
            c
            for c in (cosine(embeddings[i], embeddings[j], norms=(norms[i], norms[j])) for i, j in pairs)
            if math.isfinite(c)
        ]
        out["semantic_mean"] = rounded_mean(sem)
        out["semantic_min"] = _min(sem)
    out["score"] = out["levenshtein_mean"] if n > 1 else None

    if 1 < n <= MATRIX_MAX:
        matrix = [[1.0] * n for _ in range(n)]
        for (i, j), v in zip(pairs, lev, strict=True):
            matrix[i][j] = matrix[j][i] = round(v, 4)
        out["matrix"] = matrix
    return out
