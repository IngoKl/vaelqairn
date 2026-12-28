"""Tokenizer differencing: the bundled reference table of prompt-token deltas, matching observed
deltas against it, and the tokenizer part of a fingerprint."""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any

from vaelqairn.analysis.fingerprint.catalogue import FAMILIES, SRC_TOKENIZER
from vaelqairn.analysis.fingerprint.evidence import Evidence, probe_of


@lru_cache(maxsize=1)
def tokenizer_profiles() -> dict[str, Any]:
    """The bundled reference table (``data/tokenizer_profiles.json``, see ``scripts/``)."""
    raw = resources.files("vaelqairn.analysis").joinpath("data/tokenizer_profiles.json").read_text("utf-8")
    return json.loads(raw)


def tokenizer_probe_texts() -> tuple[str, dict[str, str]]:
    """The base message and, per probe id, the message with that probe inserted."""
    data = tokenizer_profiles()
    return data["base"], {k: data["template"].format(probe=v) for k, v in data["probes"].items()}


def match_tokenizer(observed: dict[str, int]) -> list[dict[str, Any]]:
    """Rank reference tokenizers by how many observed probe deltas they reproduce exactly.

    Tokenizers with identical profiles (e.g. Qwen 2.5 and Qwen 3) are merged into one candidate."""
    data = tokenizer_profiles()
    groups: dict[str, dict[str, Any]] = {}
    for tid, prof in data["tokenizers"].items():
        sig = json.dumps(prof["deltas"], sort_keys=True)
        g = groups.setdefault(
            sig,
            {"ids": [], "labels": [], "families": [], "deltas": prof["deltas"], "base": prof["base_tokens"]},
        )
        g["ids"].append(tid)
        g["labels"].append(prof["label"])
        for f in prof["families"]:
            if f not in g["families"]:
                g["families"].append(f)
    out = []
    for g in groups.values():
        keys = [k for k in observed if k in g["deltas"]]
        if not keys:
            continue
        exact = sum(1 for k in keys if observed[k] in g["deltas"][k])
        near = sum(
            1
            for k in keys
            if observed[k] not in g["deltas"][k] and min(abs(observed[k] - x) for x in g["deltas"][k]) == 1
        )
        out.append(
            {
                "tokenizers": g["ids"],
                "label": " / ".join(g["labels"]),
                "families": g["families"],
                "exact": exact,
                "near": near,
                "probes": len(keys),
                "match_rate": round((exact + 0.25 * near) / len(keys), 4),
                "base_tokens": g["base"],
            }
        )
    out.sort(key=lambda r: (-r["match_rate"], -r["exact"]))
    return out


def tokenizer_analysis(
    results: list[dict[str, Any]], ev: Evidence, traits: list[dict[str, Any]], warnings: list[str]
) -> dict[str, Any]:
    rows = [r for r in results if probe_of(r)[1] == "tokenizer"]
    if not rows:
        return {"status": "not_run"}

    def count(r: dict[str, Any]) -> int | None:
        if r.get("tokens_estimated") or r.get("tokens_in") is None:
            return None
        return int(r["tokens_in"])

    bases = [b for r in rows if probe_of(r)[0] == "tok_base" and (b := count(r)) is not None]
    if not bases:
        return {"status": "unavailable", "detail": "The target does not report prompt token usage."}
    status = "ok"
    if len(set(bases)) > 1:
        status = "unstable"
        warnings.append(
            f"The same base message was counted as {sorted(set(bases))} prompt tokens (prompt caching or a changing hidden "
            "context), so tokenizer matching is unreliable."
        )
    base = min(bases)
    observed: dict[str, int] = {}
    for r in rows:
        probe = probe_of(r)[0]
        c = count(r)
        if probe.startswith("tok_") and probe != "tok_base" and c is not None:
            observed[probe.removeprefix("tok_")] = c - base
    candidates = match_tokenizer(observed)
    out: dict[str, Any] = {
        "status": status,
        "base_tokens": base,
        "observed": observed,
        "candidates": candidates[:8],
    }
    if not candidates:
        return out
    # Candidates within 0.05 of the best are indistinguishable with these probes; report them together.
    # (EPS: match rates are rounded fractions, so 1.0 - 0.95 must count as 0.05.)
    eps = 1e-9
    tied = [c for c in candidates if candidates[0]["match_rate"] - c["match_rate"] <= 0.05 + eps]
    rest = candidates[len(tied) :]
    best = dict(tied[0])
    if len(tied) > 1:
        best["tokenizers"] = [t for c in tied for t in c["tokenizers"]]
        best["label"] = " / ".join(c["label"] for c in tied)
        best["families"] = list(dict.fromkeys(f for c in tied for f in c["families"]))
        best["tied"] = True
    # An older tokenizer of the same family is no competing explanation (GLM-5 against GLM-4).
    second = next((c["match_rate"] for c in rest if not set(c["families"]) <= set(best["families"])), 0.0)
    if status == "ok" and best["match_rate"] >= 0.8 and best["match_rate"] - second >= 0.15 - eps:
        w = 4.0 * best["match_rate"]
        out["match"] = best
    elif status == "ok" and best["match_rate"] >= 0.6 and best["match_rate"] > second:
        w = 1.5
        out["match"] = best
    else:
        w = 0.0
        if status == "ok":
            traits.append(
                {
                    "id": "unknown_tokenizer",
                    "label": "Tokenizer Not in the Reference Table",
                    "detail": f"Best match {best['label']} reproduces only {best['exact']}/{best['probes']} probe counts. The "
                    "model may use a proprietary or newer tokenizer (e.g. Claude, Gemini) or the server rewrites input.",
                }
            )
    if w:
        fams = [f for f in best["families"] if f in FAMILIES]
        share = w if len(fams) <= 1 else max(1.0, w / len(fams))
        for fam in fams:
            ev.add(
                fam,
                "tokenizer",
                share,
                f"Prompt-token deltas match the {best['label']} tokenizer ({best['exact']}/{best['probes']} exact)"
                + (" — these tokenizers are indistinguishable with the probes" if best.get("tied") else ""),
                SRC_TOKENIZER,
            )
        overhead = base - best["base_tokens"]
        out["overhead_tokens"] = overhead
        if overhead > 150:
            traits.append(
                {
                    "id": "hidden_context",
                    "label": f"Hidden Prompt of About {overhead} Tokens",
                    "detail": "A one-line message was billed far more prompt tokens than the chat template needs: the "
                    "system adds a hidden system prompt or retrieved context.",
                }
            )
    return out
