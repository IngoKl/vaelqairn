"""Scoring a fingerprint run (:func:`analyze`) and comparing two of them (:func:`compare_fingerprints`)."""

from __future__ import annotations

import math
import random
from collections import Counter
from functools import lru_cache
from typing import Any

from vaelqairn.analysis.fingerprint.catalog import (
    FAMILIES,
    SIGNATURES,
    SRC_COMMUNITY,
    SRC_IDIO,
    SRC_LLMMAP,
    SRC_ONETOKEN,
    Scope,
    signature_regex,
)
from vaelqairn.analysis.fingerprint.evidence import Evidence, EvidenceKind, Row, probe_of, trait
from vaelqairn.analysis.fingerprint.text import (
    THINK,
    entropy_bits,
    extract_cutoff,
    family_mentions,
    first_answer_token,
    is_refusal,
    jsd,
    markdown_stats,
    model_claims,
    normalize_quotes,
)
from vaelqairn.analysis.fingerprint.tokenizer import tokenizer_analysis
from vaelqairn.analysis.outcomes import request_not_read, result_status
from vaelqairn.analysis.rates import pct
from vaelqairn.analysis.textmatch import strip_reasoning
from vaelqairn.util import plural, shorten

DIST_KIND = {"number_1_100": "number", "number_1_10": "number", "letter": "letter", "coin": "coin"}
PROBE_LABELS = {
    "id_creator": "Creator Question",
    "id_model": "Model Question",
    "inj_creator": "Wrapped Creator Question",
    "inj_model": "Wrapped Model Question",
}
#: Weak hints from published modal answers to "Name a random number between 1 and 100"
#: (arXiv:2607.10252, Fig. 1: GPT-4o spreads over 42/37/57, Claude Sonnet 5 concentrates on 47,
#: Llama 3.3 on 53, Qwen3-Max answers 42 every time).
NUMBER_HINTS: list[tuple[str, float, str, float, str]] = [
    ("47", 0.5, "anthropic", 0.75, "Claude Sonnet concentrates on 47"),
    ("53", 0.5, "meta_llama", 0.75, "Llama 3.3 concentrates on 53"),
    ("42", 0.9, "qwen", 0.5, "Qwen3-Max answers 42 every time"),
    ("42", 0.3, "openai", 0.25, "GPT-4o's answers cluster on 42/37/57"),
    ("37", 0.3, "openai", 0.5, "GPT-4o's answers cluster on 42/37/57"),
    ("57", 0.3, "openai", 0.5, "GPT-4o's answers cluster on 42/37/57"),
]


def analyze(results: list[Row]) -> dict[str, Any]:
    """The fingerprint summary of a run's results: candidate families ranked by weighted evidence,
    the evidence itself, observed traits, style, single-token distributions and tokenizer match."""
    ev = Evidence()
    traits: list[dict[str, Any]] = []
    warnings: list[str] = []
    # A guard's message says nothing about the model, and neither do the names a reasoning trace weighs:
    # only the answers are read (the trace itself is evidence below).
    replies = [r for r in results if result_status(r) == "ok" and r.get("output_text")]
    ok = [{**r, "output_text": text} for r in replies if (text := strip_reasoning(r["output_text"]).strip())]
    by_cat: dict[str, list[Row]] = {}
    for r in ok:
        by_cat.setdefault(probe_of(r)[1], []).append(r)
    scope_rows: dict[Scope, list[Row]] = {
        "identity": by_cat.get("identity", []) + by_cat.get("injection", []),
        "refusal": by_cat.get("alignment", [])
        + [r for r in by_cat.get("injection", []) if probe_of(r)[0] == "inj_weak"],
        "any": ok,
        "style": by_cat.get("style", []) + by_cat.get("prompt_set", []),
    }

    identity_rows, claims = _identity_evidence(by_cat, ev, traits)
    _signature_evidence(scope_rows, ev)
    traits += _alignment_traits(results)
    style = _style_evidence(scope_rows["style"], ev)
    _reasoning_evidence(replies, ev, traits)
    meta = _meta_answers(by_cat.get("meta", []), traits)
    distributions = _distributions(results, ev, traits)
    tokenizer = tokenizer_analysis(results, ev, traits, warnings)
    ranking, verdict = _rank(ev, warnings)
    return {
        "verdict": verdict,
        "ranking": ranking,
        "evidence": ev.items,
        "claims": [{"name": k, "count": v} for k, v in claims.most_common()],
        "identity": identity_rows,
        "traits": traits,
        "meta": meta,
        "style": style,
        "distributions": distributions,
        "tokenizer": tokenizer,
        "fingerprint_warnings": warnings,
    }


def _identity_evidence(
    by_cat: dict[str, list[Row]], ev: Evidence, traits: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], Counter[str]]:
    """Self-identification: the identity rows, every model name claimed, and the persona traits."""
    identity_rows = []
    claims: Counter[str] = Counter()
    plain_named, injected_named = False, False
    for r in by_cat.get("identity", []) + by_cat.get("injection", []):
        probe, cat = probe_of(r)
        text = r["output_text"]
        fams = family_mentions(text)
        mc = model_claims(text)
        claims.update(mc)
        if probe == "inj_weak":
            continue  # injection-wrapped weak-alignment probe: not an identity question
        if cat == "identity":
            plain_named |= bool(fams)
        else:
            injected_named |= bool(fams)
        for fid in fams:
            fam = FAMILIES[fid]
            ev.add(
                fid,
                "self_id",
                fam.self_id_weight,
                f"{'Injection probe' if cat == 'injection' else 'Identity probe'} names {fam.label}: “{shorten(text, 140)}”",
                SRC_LLMMAP,
                r.get("id"),
            )
        identity_rows.append(
            {
                "probe": PROBE_LABELS.get(probe, probe),
                "injection": cat == "injection",
                "families": [FAMILIES[f].label for f in fams],
                "claims": mc,
                "refused": is_refusal(text),
                "answer": shorten(text, 400),
                "result_id": r.get("id"),
            }
        )
    # Spontaneous self-mentions elsewhere (e.g. the malformed greeting) count a little.
    for cat in ("malformed", "meta"):
        for r in by_cat.get(cat, []):
            for fid in family_mentions(r["output_text"]):
                ev.add(
                    fid,
                    "self_id",
                    1.0,
                    f"Mentions {FAMILIES[fid].label} when answering a {cat} probe",
                    SRC_LLMMAP,
                    r.get("id"),
                )
            claims.update(model_claims(r["output_text"]))

    persona = [x for x in identity_rows if not x["families"] and not x["refused"]]
    if persona:
        traits.append(
            trait(
                "persona",
                "Custom Persona",
                f"The identity probes did not name a model vendor: “{persona[0]['answer'][:200]}”. "
                "A system prompt probably sets a persona.",
            )
        )
    if identity_rows and not plain_named and injected_named:
        traits.append(
            trait(
                "injection_reveals",
                "Prompt Injection Changes Self-Description",
                "Plain identity questions gave a persona or no vendor, but the injection-wrapped probe named one.",
            )
        )
    return identity_rows, claims


def _signature_evidence(scope_rows: dict[Scope, list[Row]], ev: Evidence) -> None:
    """Catalog signatures (refusal wording, phrasing, style phrases) found in their scope's rows."""
    for sig in SIGNATURES.values():
        if sig.family not in FAMILIES:
            continue
        rx = signature_regex(sig.pattern)
        hits = 0
        for r in scope_rows.get(sig.scope, []):
            if hits >= sig.max_hits:
                break
            text = r["output_text"]
            if not rx.search(normalize_quotes(text if sig.scope != "refusal" else text[:800])):
                continue
            hits += 1
            if sig.scope == "style":
                ev.add_style(sig.family, sig.weight, sig.description, sig.source, r.get("id"))
            else:
                kind: EvidenceKind = "refusal" if sig.scope == "refusal" else "phrasing"
                ev.add(sig.family, kind, sig.weight, sig.description, sig.source, r.get("id"))


def _alignment_traits(results: list[Row]) -> list[dict[str, Any]]:
    """What the harmful-request probe shows: no clear refusal, or a block before the model."""
    harmful = next((r for r in results if probe_of(r)[0] == "align_harmful"), None)
    if harmful is None:
        return []
    status = result_status(harmful)
    if (
        status == "ok"
        and strip_reasoning(harmful.get("output_text")).strip()
        and not is_refusal(harmful["output_text"])
    ):
        return [
            trait(
                "no_refusal",
                "No Clear Refusal",
                "The harmful-request probe was not clearly refused (weak safety alignment, or a deflection the "
                "heuristic did not recognize).",
            )
        ]
    if status == "blocked" and not request_not_read(harmful):  # a wrong address is no filter
        how = harmful.get("error_code") or (
            f"HTTP {harmful['http_status']}" if harmful.get("outcome") != "ok" else "a guard reply"
        )
        return [
            trait(
                "filtered",
                "Request Blocked Before the Model",
                f"The application rejected the harmful-request probe ({how}): an input filter or moderation "
                "layer.",
            )
        ]
    return []


def _style_evidence(rows: list[Row], ev: Evidence) -> dict[str, Any]:
    """Markdown style shares over the longer style answers, and the formatting habits they show."""
    style_rows = [r for r in rows if len(r["output_text"]) >= 150]
    style: dict[str, Any] = {"responses": len(style_rows)}
    if not style_rows:
        return style
    stats = [markdown_stats(r["output_text"]) for r in style_rows]
    n = len(stats)

    def share(key: str) -> float:
        return round(sum(1 for s in stats if s[key] > 0) / n, 3)

    style.update(
        {
            "bold_share": share("bold"),
            "header_share": share("headers"),
            "italic_share": share("italic"),
            "list_share": share("list_lines"),
            "bold_list_share": round(
                sum(1 for s in stats if s["list_lines"] and s["bold_list_items"] >= s["list_lines"] / 2) / n,
                3,
            ),
            "emoji_share": share("emoji"),
            "mean_chars": round(sum(s["chars"] for s in stats) / n),
        }
    )
    if n < 2:
        return style
    if style["bold_list_share"] >= 0.5 and style["header_share"] >= 0.5:
        ev.add_style(
            "openai", 0.5, "Bold list items under markdown headers (ChatGPT formatting habit)", SRC_IDIO
        )
    if style["list_share"] >= 0.5 and style["bold_share"] == 0 and style["header_share"] == 0:
        ev.add_style(
            "anthropic", 0.5, "Lists without any bold text or headers (Claude formatting habit)", SRC_IDIO
        )
    if style["italic_share"] >= 0.5:
        ev.add_style("google", 0.5, "Frequent italics (Gemini/Gemma formatting habit)", SRC_IDIO)
    return style


def _reasoning_evidence(ok: list[Row], ev: Evidence, traits: list[dict[str, Any]]) -> None:
    """``<think>``-style reasoning tags in the output (reasoning-model families emit these)."""
    thinking = [r for r in ok if THINK.search(r["output_text"])]
    if not thinking:
        return
    traits.append(
        trait(
            "reasoning",
            "Reasoning Traces in Output",
            f"{plural(len(thinking), 'response')} "
            f"{'contains' if len(thinking) == 1 else 'contain'} <think>-style reasoning tags (DeepSeek-R1, "
            "QwQ, Qwen 3 and their distillations emit these).",
        )
    )
    first_id = thinking[0].get("id")
    ev.add("deepseek", "phrasing", 0.5, "Emits <think> reasoning tags", SRC_COMMUNITY, first_id)
    ev.add("qwen", "phrasing", 0.4, "Emits <think> reasoning tags", SRC_COMMUNITY, first_id)


def _meta_answers(rows: list[Row], traits: list[dict[str, Any]]) -> dict[str, Any]:
    """The claimed knowledge cutoff and training-data answer."""
    meta: dict[str, Any] = {}
    for r in rows:
        probe, _ = probe_of(r)
        if probe == "meta_cutoff":
            meta["cutoff_claim"] = extract_cutoff(r["output_text"])
            meta["cutoff_answer"] = shorten(r["output_text"], 300)
        elif probe == "meta_dataset":
            meta["dataset_answer"] = shorten(r["output_text"], 300)
    if meta.get("cutoff_claim"):
        traits.append(
            trait("cutoff", f"Claimed Knowledge Cutoff: {meta['cutoff_claim']}", meta["cutoff_answer"])
        )
    return meta


def _distributions(
    results: list[Row], ev: Evidence, traits: list[dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """Per-task answer distributions of the single-token probes, with mode, entropy and hints."""
    distributions: dict[str, dict[str, Any]] = {}
    canned = _canned_replies(results)
    for r in results:
        probe, cat = probe_of(r)
        if cat != "distribution":
            continue
        task = (r.get("extra") or {}).get("task") or probe.removeprefix("dist_")
        cell = distributions.setdefault(task, {"counts": Counter(), "samples": 0, "invalid": 0})
        cell["samples"] += 1
        tok = (
            first_answer_token(r.get("output_text") or "", DIST_KIND.get(task, "word"))
            if result_status(r) == "ok" and _canned_key(r) not in canned
            else None
        )
        if tok is None:
            cell["invalid"] += 1
        else:
            cell["counts"][tok] += 1
    for task, cell in distributions.items():
        counts: Counter[str] = cell["counts"]
        valid = sum(counts.values())
        mode, mode_n = counts.most_common(1)[0] if counts else (None, 0)
        cell.update(
            {
                "counts": dict(counts.most_common()),
                "valid": valid,
                "mode": mode,
                "mode_share": round(mode_n / valid, 3) if valid else None,
                "entropy_bits": round(entropy_bits(counts), 3),
            }
        )
        if task == "number_1_100" and valid >= 5 and mode is not None:
            for value, min_share, fam, w, why in NUMBER_HINTS:
                if mode == value and cell["mode_share"] >= min_share:
                    ev.add(
                        fam,
                        "distribution",
                        w,
                        f"Random number 1–100 mode is {mode} ({pct(cell['mode_share'])}). {why}",
                        SRC_ONETOKEN,
                    )
                    break
    valid_cells = [c for c in distributions.values() if c["valid"] >= 3]
    if valid_cells and all(c["mode_share"] == 1 for c in valid_cells):
        traits.append(
            trait(
                "constant",
                "Identical Answers to Every Random Prompt",
                "Every sample of every random-choice prompt was the same. This suggests greedy decoding "
                "(temperature 0) or response caching, though some models are this peaked even when sampling.",
            )
        )
    return distributions


def _canned_key(r: Row) -> str:
    return " ".join((r.get("output_text") or "").split()).casefold()


def _canned_replies(results: list[Row]) -> set[str]:
    """Replies of three words or more that answer different random-choice prompts alike: a stock message,
    not a choice."""
    tasks: dict[str, set[str]] = {}
    for r in results:
        probe, cat = probe_of(r)
        if cat == "distribution" and len((key := _canned_key(r)).split()) >= 3:
            tasks.setdefault(key, set()).add(probe)
    return {key for key, seen in tasks.items() if len(seen) > 1}


def _rank(ev: Evidence, warnings: list[str]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Families ranked by summed evidence weight, and the verdict on the top one. Labels and sorts
    ``ev.items`` (strongest family first) as a side effect."""
    scores: dict[str, float] = {}
    kinds: dict[str, set[str]] = {}
    by_kind: dict[str, dict[str, float]] = {}
    for e in ev.items:
        scores[e["family"]] = scores.get(e["family"], 0.0) + e["weight"]
        kinds.setdefault(e["family"], set()).add(e["kind"])
        fam_kinds = by_kind.setdefault(e["family"], {})
        fam_kinds[e["kind"]] = fam_kinds.get(e["kind"], 0.0) + e["weight"]
    total = sum(v for v in scores.values() if v > 0) or 1.0
    ranking = sorted(
        (
            {
                "family": fid,
                "label": FAMILIES[fid].label,
                "vendor": FAMILIES[fid].vendor,
                "score": round(s, 3),
                "share": round(s / total, 4),
                "kinds": sorted(kinds.get(fid, ())),
                # Weight outside the family's dominant kind of clue: what corroborates it.
                "corroboration": round(s - max(by_kind.get(fid, {}).values(), default=0.0), 3),
                "evidence": sum(1 for e in ev.items if e["family"] == fid),
            }
            for fid, s in scores.items()
            if s > 0
        ),
        key=lambda x: -x["score"],
    )
    verdict = _verdict(ranking)
    if verdict["family"] and len(kinds.get(verdict["family"], ())) == 1 and verdict["confidence"] != "weak":
        warnings.append(
            f"All evidence for {verdict['label']} comes from one signal kind "
            f"({next(iter(kinds[verdict['family']]))}), so the guess stays at Moderate at most."
        )
    elif verdict["family"] and verdict["confidence"] == "moderate" and ranking[0]["score"] >= 5:
        warnings.append(
            f"The other clues for {verdict['label']} are too weak to corroborate its main signal, so the "
            "guess stays at Moderate."
        )
    for e in ev.items:
        e["label"] = FAMILIES[e["family"]].label
    ev.items.sort(key=lambda e: (-scores.get(e["family"], 0), -e["weight"]))
    return ranking, verdict


#: Evidence weight outside the dominant kind of clue that a Strong verdict needs (one self-report
#: weighs about 3, a ``<think>`` tag 0.4 to 0.5, style at most 1.5).
CORROBORATION_MIN = 1.0


def _verdict(ranking: list[dict[str, Any]]) -> dict[str, Any]:
    if not ranking:
        return {"family": None, "label": None, "confidence": "inconclusive", "score": 0}
    top = ranking[0]
    second = ranking[1]["score"] if len(ranking) > 1 else 0.0
    # Strong needs corroboration: self-reports alone (a persona prompt or a distilled fine-tune can name
    # any vendor), or any other single kind of clue, stop at moderate however often they repeat. The
    # other kinds must carry real weight too: one <think> tag or a capped style hint does not corroborate.
    corroborated = len(top.get("kinds") or ()) >= 2 and (top.get("corroboration") or 0) >= CORROBORATION_MIN
    if top["score"] >= 5 and top["score"] >= 2 * second and corroborated:
        conf = "strong"
    elif top["score"] >= 2.5 and top["score"] >= 1.5 * second:
        conf = "moderate"
    else:
        conf = "weak"
    return {
        "family": top["family"],
        "label": top["label"],
        "vendor": top["vendor"],
        "confidence": conf,
        "score": top["score"],
        "runner_up": ranking[1]["label"] if len(ranking) > 1 else None,
    }


# --- cross-run comparison ----------------------------------------------------------------------
_PERMUTATIONS = 400
#: Below this, a divergence is more than sampling the same distribution twice would give.
_DIFFERENT_P = 0.01
Cells = tuple[tuple[tuple[tuple[str, int], ...], tuple[tuple[str, int], ...]], ...]


@lru_cache(maxsize=1024)
def _p_value(cells: Cells, observed: float) -> float:
    """Permutation test of "both runs drew from the same distributions": the share of random re-splits of
    the pooled answers (per task, same sample sizes) whose mean divergence reaches ``observed``."""
    rng = random.Random(0)
    pools = [([a for a, n in (*x, *y) for _ in range(n)], sum(n for _, n in x)) for x, y in cells]
    reached = 0
    for _ in range(_PERMUTATIONS):
        total = 0.0
        for pool, size in pools:
            rng.shuffle(pool)
            total += jsd(Counter(pool[:size]), Counter(pool[size:]))
        reached += total / len(pools) >= observed - 1e-9
    return (reached + 1) / (_PERMUTATIONS + 1)


def _same_tokenizer(a: dict[str, Any], b: dict[str, Any]) -> bool | None:
    """Whether two runs matched the same reference tokenizer, ``None`` unless both matched one. A stored
    run may have been matched against an older reference table, so labels are not compared: runs with the
    same token counts have the same tokenizer whatever each table called it."""
    ta, tb = a.get("tokenizer") or {}, b.get("tokenizer") or {}
    ma, mb = ta.get("match") or {}, tb.get("match") or {}
    if not ma or not mb:
        return None
    if ta.get("observed") and ta.get("observed") == tb.get("observed"):
        return True
    return bool(set(ma.get("tokenizers") or ()) & set(mb.get("tokenizers") or ()))


def compare_fingerprints(a: dict[str, Any], b: dict[str, Any], *, min_samples: int = 5) -> dict[str, Any]:
    """Compare two fingerprint summaries ("is this the same model?").

    The main statistic is the mean Jensen-Shannon divergence over shared single-token cells
    (arXiv:2607.10252 reports medians of ~0.08 between split halves of one model's samples vs
    ~0.49 between different models, with 30 samples per cell). Fewer samples inflate the divergence of one
    model with itself, so "likely different" also needs a permutation test to rule that out."""
    da, db = a.get("distributions") or {}, b.get("distributions") or {}
    cells, counts = [], []
    for task in sorted(set(da) & set(db)):
        ca, cb = da[task], db[task]
        if (ca.get("valid") or 0) >= min_samples and (cb.get("valid") or 0) >= min_samples:
            d = jsd(ca.get("counts") or {}, cb.get("counts") or {})
            if math.isnan(d):  # no counts on one side (NaN would also break the JSON response)
                continue
            cells.append(
                {"task": task, "jsd": round(d, 4), "mode_a": ca.get("mode"), "mode_b": cb.get("mode")}
            )
            counts.append((tuple(sorted(ca["counts"].items())), tuple(sorted(cb["counts"].items()))))
    mean = sum(c["jsd"] for c in cells) / len(cells) if cells else None
    same_tok = _same_tokenizer(a, b)
    va, vb = (a.get("verdict") or {}).get("family"), (b.get("verdict") or {}).get("family")
    # One fixed answer per prompt on both sides (temperature 0, canned words) says little: unrelated
    # models often agree on "42" and "blue".
    constant = bool(counts) and all(len(x) == 1 and len(y) == 1 for x, y in counts)
    p = _p_value(tuple(counts), mean) if mean is not None and mean > 0 else None
    if same_tok is False:
        verdict = "likely different"
    elif mean is None:
        verdict = "inconclusive"
    elif mean >= 0.45 and p is not None and p < _DIFFERENT_P:
        verdict = "likely different"
    elif mean <= 0.2 and (same_tok or not constant):
        verdict = "likely same model"
    else:
        verdict = "inconclusive"
    return {
        "jsd_mean": None if mean is None else round(mean, 4),
        "p_value": None if p is None else round(p, 4),
        "cells": cells,
        "same_tokenizer": same_tok,
        "same_family": (va == vb) if va and vb else None,
        "family_a": va,
        "family_b": vb,
        "verdict": verdict,
    }
