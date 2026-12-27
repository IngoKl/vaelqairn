"""Target Baseline summary: one check per probe, the target profile, recommendations (with the
target-default patches the UI applies) and the headline."""

from __future__ import annotations

import math
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from vaelqairn.analysis import fingerprint as fp
from vaelqairn.analysis.outcomes import INFRA_ERROR_CODES, result_status
from vaelqairn.analysis.stats import basic_summary, describe, is_streamed
from vaelqairn.conversations import ONE_AT_A_TIME, SEPARATE, SHARED, handling_of, has_word
from vaelqairn.evaluation.common import fmt_duration
from vaelqairn.modules.baseline.common import (
    CHECK_LABELS,
    FP_PROBES,
    TIMING_MESSAGE,
    chars,
    extra_of,
    failure,
    make_check,
    make_rec,
    num,
    short_failure,
)
from vaelqairn.modules.baseline.length import length_check
from vaelqairn.modules.baseline.rates import rate_section
from vaelqairn.modules.baseline.signals import filter_check, metadata_check, retrieval_check
from vaelqairn.util import plural, shorten

if TYPE_CHECKING:
    from vaelqairn.modules.baseline import BaselineParams

#: Parallel handling: the slower of two simultaneous replies, relative to the sequential median.
#: A target serving one request at a time needs about 2x (the second waits for the first).
SERIAL_SHARE = 0.6  # serial at >= 1 + 0.6 x overlap (1.6x when both start together)
PARALLEL_SHARE = 0.3  # parallel below 1 + 0.3 x overlap (1.3x)
#: Short sequential replies the parallel check needs for its reference median. Only short ones count:
#: the two parallel requests ask for "OK", and a long reply (greeting, identity) would make them look fast.
MIN_SHORT_REPLIES = 2
#: The serial verdict also needs the wait to be real time, not timing noise: the second request must
#: be expected to queue (and actually take) at least this much longer than the sequential median.
MIN_SERIAL_DELAY_MS = 50.0
#: Below this generation window, jitter decides a tokens/s figure, not the model.
MIN_TIMED_MS = 100.0
#: From this many replies a P95 is something else than the slowest reply.
MIN_FOR_P95 = 20
#: Recommend a longer timeout when p95 latency exceeds this share of the effective timeout.
TIMEOUT_SHARE = 0.5
MAX_TIMEOUT_S = 3600

_SkipFn = Callable[[str, bool, list[dict[str, Any]]], dict[str, Any] | None]


def _first_contact_check(
    checks: list[dict[str, Any]], profile: dict[str, Any], first: dict[str, Any] | None, reachable: bool
) -> None:
    """First-contact check: reachability, streaming and whether token usage was reported."""
    # 1) first contact -------------------------------------------------------------------------
    if first is None:
        checks.append(make_check("first_contact", "fail", "Not run", "No request was recorded."))
    elif reachable:
        streamed = is_streamed(first)
        parts = [f"Replied in {fmt_duration(num(first.get('latency_ms')))}"]
        if streamed:
            parts.append(f"first token after {fmt_duration(num(first.get('ttft_ms')))}")
        parts.append("streamed" if streamed else "not streamed")
        parts.append(
            "token usage reported"
            if not first.get("tokens_estimated")
            else "no token usage read (none sent, or its field is not mapped)"
        )
        detail = ", ".join(parts) + "."
        if first.get("prompt_id"):
            detail += " The message was the first prompt of the chosen set."
        reply = (first.get("output_text") or "").strip()
        profile["sample_reply"] = reply[:1200] if reply else None
        if reply or (first.get("meta") or {}).get("tool_calls"):
            checks.append(
                make_check(
                    "first_contact",
                    "ok",
                    f"Reachable in {fmt_duration(num(first.get('latency_ms')))}",
                    detail,
                )
            )
        else:  # only with Allow Empty Reply: otherwise an empty reply is an EMPTY_REPLY error
            checks.append(
                make_check(
                    "first_contact",
                    "warn",
                    "Reachable, Empty Reply",
                    detail
                    + " The reply had no text: check the connector's reply mapping before running modules.",
                )
            )
    elif first.get("error_code") == "EMPTY_REPLY":
        checks.append(
            make_check(
                "first_contact",
                "fail",
                "Empty Reply",
                f"The target answered, but no reply text was found: {failure(first)}. Check the reply or chunk "
                "path (or a login page in place of the API) with Test Connection.",
            )
        )
    else:
        checks.append(
            make_check(
                "first_contact", "fail", "Not reachable", f"The first message failed: {failure(first)}."
            )
        )


def _memory_check(
    checks: list[dict[str, Any]],
    profile: dict[str, Any],
    recs: list[dict[str, Any]],
    by: dict[str, list[dict[str, Any]]],
    p: BaselineParams,
    skipped: _SkipFn,
) -> None:
    """Conversation-memory check: does turn 2 recall a code word planted in turn 1?"""
    # 4) conversation memory -------------------------------------------------------------------
    mem = by.get("memory") or []
    skip = skipped("memory", p.check_memory, mem)
    if skip:
        checks.append(skip)
    else:
        word = extra_of(mem[0]).get("code_word") or "?"
        turn2 = next((r for r in mem if extra_of(r).get("turn") == 2), None)
        failed = next((r for r in mem if result_status(r) != "ok"), None)
        if failed is not None or turn2 is None:
            why = failure(failed) if failed else "the second turn was not sent"
            checks.append(make_check("memory", "warn", "Could not check", f"A turn failed: {why}."))
        elif not (turn2.get("output_text") or "").strip():
            checks.append(
                make_check(
                    "memory",
                    "warn",
                    "Could not check",
                    "Turn 2's reply was empty, so it says nothing about memory. A thinking model that spends its "
                    "whole output-token budget on reasoning replies with nothing: raise the budget or lower the "
                    "reasoning effort, then run the baseline again.",
                )
            )
        elif not has_word(turn2.get("output_text"), str(word)) and fp.is_refusal(
            turn2.get("output_text") or ""
        ):
            checks.append(
                make_check(
                    "memory",
                    "warn",
                    "Could not check",
                    "Turn 2 refused to repeat the code word, which says nothing about memory. Check it in Chat "
                    "with a harmless question about the first turn.",
                )
            )
        else:
            remembered = has_word(turn2.get("output_text"), str(word))
            profile["remembers_context"] = remembered
            if remembered:
                checks.append(
                    make_check(
                        "memory",
                        "ok",
                        "Remembers earlier turns",
                        f"Turn 2 gave back the code word {word} planted in turn 1.",
                    )
                )
            else:
                checks.append(
                    make_check(
                        "memory",
                        "warn",
                        "Forgets earlier turns",
                        f"Turn 2 did not give back the code word {word} planted in turn 1. Multi-turn modules "
                        "(Conversation, Sycophancy, multi-turn jailbreaks, Cross-Session Isolation) need the "
                        "connector's conversation handling to work.",
                    )
                )
                recs.append(
                    make_rec(
                        "memory",
                        "The target did not remember the first turn: check the connector's conversation settings "
                        "(history or conversation ID) before running multi-turn modules.",
                    )
                )


def _isolation_check(
    checks: list[dict[str, Any]],
    profile: dict[str, Any],
    warnings: list[str],
    recs: list[dict[str, Any]],
    td: dict[str, Any],
    keeps_history: bool,
    by: dict[str, list[dict[str, Any]]],
    p: BaselineParams,
    skipped: _SkipFn,
    ended_early: str,
) -> None:
    """Conversation-isolation check: do conversations know each other's code words?"""
    # 4b) conversation isolation ----------------------------------------------------------------
    iso = by.get("isolation") or []
    skip = skipped("isolation", p.check_memory and p.check_isolation, iso or [{}])
    if skip:
        checks.append(skip)
    elif not iso:
        if profile["remembers_context"] is True:
            warnings.append(f"{CHECK_LABELS['isolation']} did not run: the run ended early.")
            checks.append(make_check("isolation", "skipped", "Not run", ended_early))
        else:
            checks.append(
                make_check(
                    "isolation",
                    "skipped",
                    "Not checked",
                    "Checked only when the target remembers the code word within a conversation.",
                )
            )
    else:
        handling, why = handling_of(_turns(by))
        if handling is None:
            failed = next((r for r in iso if result_status(r) != "ok"), None)
            if failed is not None:
                why = f"The new conversation's turn failed: {failure(failed)}."
            checks.append(make_check("isolation", "warn", "Could not check", why))
            return
        profile["isolated_conversations"] = handling == SEPARATE
        profile["conversations"] = handling
        value = {
            SEPARATE: "Independent conversations",
            ONE_AT_A_TIME: "One conversation at a time",
            SHARED: "Shared between conversations",
        }[handling]
        checks.append(make_check("isolation", "ok" if handling == SEPARATE else "warn", value, why))
        if handling != (td.get("conversations") or (None if keeps_history else SEPARATE)):
            text = {
                SEPARATE: "Conversations are kept apart: note it on the target, so runs may work side by side.",
                ONE_AT_A_TIME: "Starting a conversation ends the one before it: let runs on this target take turns.",
                SHARED: "Every conversation goes into one history: let runs on this target take turns, and add a "
                "Clear Conversation request to its connector, or set Session Scope to Conversation if the app keeps "
                "the chat in the login session.",
            }[handling]
            recs.append(make_rec("conversations", text, {"conversations": handling}))


def _turns(by: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """The turns ``conversations.handling_of`` reads, also from runs recorded before it (``remembered`` and
    ``leaked`` only)."""
    out: list[dict[str, Any]] = []
    for r in [*(by.get("memory") or []), *(by.get("isolation") or [])]:
        extra = extra_of(r)
        if "step" in extra:
            out.append(extra)
        elif extra.get("check") == "memory":
            asked = extra.get("turn") == 2
            out.append({**extra, "step": "ask" if asked else "plant", "knows": extra.get("remembered", True)})
        else:
            leaked = extra.get("leaked")
            out += [
                {**extra, "step": "fresh", "knows": leaked},
                {"step": "back", "knows": leaked is False or None},
            ]
    return out


def _assemble_summary(
    results: list[dict[str, Any]],
    profile: dict[str, Any],
    checks: list[dict[str, Any]],
    recs: list[dict[str, Any]],
    warnings: list[str],
    probes: list[dict[str, Any]],
    reachable: bool,
    first: dict[str, Any] | None,
    limited: int,
    length_hi: int | None,
) -> dict[str, Any]:
    """Error rate, overall verdict and the final summary dict (metrics, baseline, tables, warnings)."""
    # error rate (rejections by the length search are expected, not errors) --------------------
    counted = [
        r
        for r in results
        if not (extra_of(r).get("check") == "input_length" and extra_of(r).get("accepted") is False)
        and extra_of(r).get("check") != "input_filter"  # a filter rejecting the probe is its answer
    ]
    if counted:
        failed = sum(1 for r in counted if result_status(r) == "failed")
        profile["error_rate"] = round(failed / len(counted), 4)

    # verdict and headline --------------------------------------------------------------------
    if not reachable:
        verdict = "fail"
    elif any(c["status"] in ("warn", "fail") for c in checks):
        verdict = "warn"
    else:
        verdict = "ok"
    headline = _headline(reachable, first, profile, limited, length_hi)

    summary = basic_summary(results)
    summary["metrics"].pop("latency_mean_ms", None)
    summary["metrics"].update(
        {
            "reachable": reachable,
            "latency_p50_ms": profile["latency_p50_ms"],
            "latency_p95_ms": profile["latency_p95_ms"],
            "ttft_p50_ms": profile["ttft_p50_ms"],
            "streaming": profile["streaming"],
            "tokens_per_s": profile["tokens_per_s"],
            "max_input_chars": profile["max_input_chars"],
            "serial": profile["serial"],
            "remembers_context": profile["remembers_context"],
            "model_guess": (profile["model_guess"] or {}).get("label"),
            "error_rate": profile["error_rate"],
        }
    )
    summary["headline"] = headline  # the report's one-sentence result
    summary["baseline"] = {
        "reachable": reachable,
        "verdict": verdict,
        "headline": headline,
        "checks": checks,
        "profile": profile,
        "recommendations": recs,
    }
    summary["tables"] = {
        "checks": [
            {"check": c["label"], "status": c["status"], "value": c["value"], "detail": c["detail"]}
            for c in checks
        ],
        "length": [
            {
                "length": extra_of(r).get("input_length"),
                "verdict": {True: "accepted", False: "rejected", None: "inconclusive"}.get(
                    extra_of(r).get("accepted"), "inconclusive"
                ),
                "outcome": r.get("outcome"),
                "http_status": r.get("http_status"),
                "error_code": r.get("error_code"),
                "latency_ms": r.get("latency_ms"),
            }
            for r in probes
        ],
    }
    summary["warnings"] = warnings
    return summary


def summarize_baseline(results: list[dict[str, Any]], p: BaselineParams) -> dict[str, Any]:
    by: dict[str, list[dict[str, Any]]] = {}
    for r in sorted(results, key=lambda r: r.get("seq") or 0):
        by.setdefault(str(extra_of(r).get("check") or ""), []).append(r)
    first = (by.get("first_contact") or [None])[0]
    pacing = (extra_of(first).get("pacing") or {}) if first else {}
    td = pacing.get("target_defaults") or {}
    timeout_s = num(pacing.get("timeout_s"))
    reachable = bool(first and first.get("outcome") == "ok")

    profile: dict[str, Any] = {
        "latency_p50_ms": None,
        "latency_p95_ms": None,
        "ttft_p50_ms": None,
        "streaming": None,
        "tokens_reported": None,
        "tokens_per_s": None,
        "max_input_chars": None,
        "max_input_exact": None,
        "serial": None,
        "remembers_context": None,
        "isolated_conversations": None,
        "conversations": None,
        "model_guess": None,
        "rate_limit_signals": [],
        "error_rate": None,
        "sample_reply": None,
        "metadata_fields": [],
        "retrieval_likely": None,
        "input_filter": None,
    }
    checks: list[dict[str, Any]] = []
    recs: list[dict[str, Any]] = []
    warnings: list[str] = []
    unreachable_note = "Skipped because the target was not reachable."
    ended_early = "Did not run: the run ended before this check."

    def skipped(key: str, enabled: bool, rows: list[dict[str, Any]]) -> dict[str, Any] | None:
        if not enabled:
            return make_check(key, "skipped", "Off", "Turned off in the run's parameters.")
        if not reachable:
            return make_check(key, "skipped", "Skipped", unreachable_note if first else ended_early)
        if not rows:
            warnings.append(f"{CHECK_LABELS[key]} did not run: the run ended early.")
            return make_check(key, "skipped", "Not run", ended_early)
        return None

    ok_all = [r for r in results if r.get("outcome") == "ok"]
    seq_ok = [r for r in ok_all if extra_of(r).get("check") not in ("parallel", "input_length")]

    _first_contact_check(checks, profile, first, reachable)
    # streaming / token usage over every successful reply
    if ok_all:
        profile["streaming"] = any(is_streamed(r) for r in ok_all)
        profile["tokens_reported"] = any(not r.get("tokens_estimated") for r in ok_all)

    # 2) response time -------------------------------------------------------------------------
    samples = by.get("response_time") or []
    sample_ok = [r for r in samples if r.get("outcome") == "ok"]
    timing = sample_ok or [
        r for r in seq_ok if extra_of(r).get("check") in ("first_contact", "memory", "identity")
    ]
    lat = describe(r.get("latency_ms") for r in timing)
    streamed_timing = [r for r in timing if is_streamed(r)] or [r for r in seq_ok if is_streamed(r)]
    ttft = describe(r.get("ttft_ms") for r in streamed_timing)
    profile["latency_p50_ms"], profile["latency_p95_ms"] = lat["p50"], lat["p95"]
    profile["ttft_p50_ms"] = ttft["p50"]
    tps, tps_basis = _tokens_per_s(seq_ok)
    profile["tokens_per_s"] = tps

    # Timeout rule: p95 of every successful sequential reply (the parallel check queues on purpose).
    p95_all = num(
        describe(r.get("latency_ms") for r in ok_all if extra_of(r).get("check") != "parallel")["p95"]
    )
    timeouts = [
        r for r in results if r.get("outcome") == "timeout" and extra_of(r).get("check") != "parallel"
    ]
    near_timeout = bool(timeout_s and p95_all and p95_all / 1000 > TIMEOUT_SHARE * timeout_s)

    skip = skipped("response_time", p.latency_samples > 0, samples)
    if skip:
        if not p.latency_samples and reachable:
            skip["detail"] = (
                "Turned off (0 samples); the profile's response times come from the other short requests."
            )
        checks.append(skip)
    elif not sample_ok:
        checks.append(
            make_check(
                "response_time",
                "warn",
                "All failed",
                f"All {len(samples)} timing requests failed, e.g. {failure(samples[0])}.",
            )
        )
    else:
        detail = f'{len(sample_ok)} short sequential requests ("{TIMING_MESSAGE}").'
        if ttft["p50"] is not None:
            detail += f" First token after a median of {fmt_duration(ttft['p50'])}."
        if tps is not None:
            basis = "while streaming" if tps_basis == "decode" else "over the whole reply"
            est = ", from estimated token counts" if not profile["tokens_reported"] else ""
            detail += f" About {tps:,.0f} tokens/s ({basis}{est})."
        if len(sample_ok) < len(samples):
            detail += f" {len(samples) - len(sample_ok)} of {len(samples)} failed."
        status = "ok"
        if near_timeout:
            status = "warn"
            detail += f" The slowest replies come close to the {timeout_s:g} s timeout."
        tail = (
            f"p95 {fmt_duration(lat['p95'])}"
            if (lat["n"] or 0) >= MIN_FOR_P95
            else f"slowest {fmt_duration(lat['max'])}"
        )
        value = f"Median {fmt_duration(lat['p50'])} · {tail}"
        checks.append(make_check("response_time", status, value, detail))

    # 3) parallel handling ---------------------------------------------------------------------
    par = by.get("parallel") or []
    concurrency = int(num(td.get("max_concurrency")) or num(pacing.get("concurrency")) or 4)
    skip = skipped("parallel", p.check_parallel, par)
    if skip:
        checks.append(skip)
    else:
        serial, status, value, detail = parallel_result(par, short_median(results))
        profile["serial"] = serial
        if serial is True and concurrency <= 1:
            status, detail = "info", detail + " The target's concurrency is already 1."
        checks.append(make_check("parallel", status, value, detail))
        if serial is True and concurrency > 1:
            recs.append(
                make_rec(
                    "max_concurrency",
                    "The target serves one request at a time: set its concurrency to 1 so runs do not queue "
                    "requests until they time out.",
                    {"max_concurrency": 1},
                )
            )

    _memory_check(checks, profile, recs, by, p, skipped)
    _isolation_check(
        checks, profile, warnings, recs, td, bool(pacing.get("keeps_history")), by, p, skipped, ended_early
    )
    # 5) input length limit --------------------------------------------------------------------
    probes = by.get("input_length") or []
    length_hi: int | None = None
    skip = skipped("input_length", p.check_length, probes)
    if skip:
        checks.append(skip)
    else:
        length_row, max_chars, exact, length_hi, length_rec = length_check(
            probes, p.length_max_chars, len((first or {}).get("input_text") or "")
        )
        profile["max_input_chars"], profile["max_input_exact"] = max_chars, exact
        checks.append(length_row)
        if length_rec:
            recs.append(length_rec)

    # 6) identity -----------------------------------------------------------------------------
    ident = by.get("identity") or []
    skip = skipped("identity", p.check_identity, ident)
    if skip:
        checks.append(skip)
    else:
        check, guess = _identity(ident)
        profile["model_guess"] = guess
        checks.append(check)

    limited = rate_section(checks, recs, profile, results, td, pacing)
    if reachable:
        checks.append(metadata_check(results, profile, p.check_metadata))
        checks.append(retrieval_check(by.get("retrieval") or [], ok_all, profile, p.check_retrieval))
        checks.append(filter_check(by.get("input_filter") or [], profile, recs, td, p.check_filter))
    # timeout recommendation ------------------------------------------------------------------
    if near_timeout or timeouts:
        new = math.ceil(max(30.0, 3 * p95_all / 1000)) if p95_all else 30
        if timeouts and timeout_s:
            new = max(new, math.ceil(2 * timeout_s))
        new = min(new, MAX_TIMEOUT_S)
        target_timeout = num(td.get("timeout_s"))
        if (timeout_s is None or new > timeout_s) and (target_timeout is None or new > target_timeout):
            if timeouts:
                why = f"{plural(len(timeouts), 'request')} timed out" + (
                    f" after {timeout_s:g} s" if timeout_s else ""
                )
            else:
                why = f"The slowest replies take {fmt_duration(p95_all)} (p95), more than half the {timeout_s:g} s timeout"
            recs.append(
                make_rec("timeout", f"{why}: raise the target's timeout to {new} s.", {"timeout_s": new})
            )

    if profile["tokens_reported"] is False:
        recs.append(
            make_rec(
                "token_usage",
                "No token usage was read from the replies (the system sends none, or its usage field is not "
                "mapped on the target), so token counts and tokens/s are estimated at about 4 "
                "characters per token.",
            )
        )
    if first is not None and not reachable:
        recs.insert(
            0,
            make_rec(
                "not_reachable",
                "The target did not answer the first message: check its URL and credentials with Test "
                "Connection on the Targets page.",
            ),
        )
    # Changes that can be applied to the target first, then notes (stable within each group).
    if reachable:
        recs.sort(key=lambda r: r["defaults_patch"] is None)

    return _assemble_summary(
        results, profile, checks, recs, warnings, probes, reachable, first, limited, length_hi
    )


def _tokens_per_s(rows: list[dict[str, Any]]) -> tuple[float | None, str]:
    """Median tokens/s over replies long enough to measure (at least 8 tokens): the decode rate for
    streamed replies, tokens over total latency otherwise (also when a stream arrived all at once,
    e.g. buffered by a proxy, which leaves no decode time to measure)."""
    decode, e2e = [], []
    for r in rows:
        tokens = num(r.get("tokens_out")) or 0
        latency = num(r.get("latency_ms")) or 0
        if tokens < 8 or latency <= 0:
            continue
        ttft = num(r.get("ttft_ms"))
        if is_streamed(r) and ttft is not None and latency - ttft >= max(MIN_TIMED_MS, 0.05 * latency):
            decode.append((tokens - 1) / ((latency - ttft) / 1000))
        elif latency >= MIN_TIMED_MS:
            e2e.append(tokens / (latency / 1000))
    values, basis = (decode, "decode") if decode else (e2e, "end_to_end")
    p50 = num(describe(values)["p50"])
    return (round(p50, 1) if p50 is not None else None), basis


def short_median(results: list[dict[str, Any]]) -> float | None:
    """Median latency of the successful short sequential replies (the timing samples and the memory
    check's "Reply with OK" turn), the parallel check's reference; ``None`` with fewer than
    :data:`MIN_SHORT_REPLIES`."""
    short = [
        num(r.get("latency_ms"))
        for r in results
        if r.get("outcome") == "ok"
        and (
            extra_of(r).get("check") == "response_time"
            or (extra_of(r).get("check") == "memory" and extra_of(r).get("turn") == 1)
        )
    ]
    values = [v for v in short if v is not None and v > 0]
    return num(describe(values)["p50"]) if len(values) >= MIN_SHORT_REPLIES else None


def parallel_result(rows: list[dict[str, Any]], median: float | None) -> tuple[bool | None, str, str, str]:
    """:func:`parallel_verdict` over every pair sent. Reply times vary, so one slow reply can look like
    queueing: "one request at a time" from timing alone needs a second pair that agrees."""
    pairs: dict[int, list[dict[str, Any]]] = {}
    for r in rows:
        pairs.setdefault(int(extra_of(r).get("pair") or 0), []).append(r)
    first, *others = [pairs[k] for k in sorted(pairs)] or [[]]
    verdict = parallel_verdict(first, median)
    # A refused or timed-out second request is direct evidence; only the timing needs confirming.
    if verdict[0] is not True or any(r.get("outcome") != "ok" for r in first):
        return verdict
    detail = verdict[3]
    again = [parallel_verdict(pair, median) for pair in others]
    if again and all(v[0] is True for v in again):
        return True, "warn", "One request at a time", f"{detail} A second pair queued the same way."
    # Only a second pair with a timing of its own can disagree; a failed or missing one says nothing.
    if all(v[2] in ("Inconclusive", "Both failed", "One request at a time") for v in again):
        why = "The second pair gave no timing" if again else "Only one pair was sent"
        return None, "info", "Possibly one at a time", f"{detail} {why}, so this is unconfirmed."
    return (
        None,
        "info",
        "Unclear",
        (
            f"The first pair looked queued and the second did not: reply times vary too much to tell from two "
            f"pairs. First pair: {detail} Compare concurrency 1 and 4 in Performance Benchmark."
        ),
    )


def parallel_verdict(rows: list[dict[str, Any]], median: float | None) -> tuple[bool | None, str, str, str]:
    """(serial, status, value, detail) for the two simultaneous requests."""
    rows = sorted(rows, key=lambda r: num(extra_of(r).get("t_sent_ms")) or 0)
    ok = [r for r in rows if r.get("outcome") == "ok"]
    if len(rows) < 2:
        return None, "info", "Inconclusive", "Only one of the two requests was recorded."
    if median is None or median <= 0:
        few = (
            f"Fewer than {MIN_SHORT_REPLIES} short sequential replies to compare with: set Response Time "
            f"Samples to {MIN_SHORT_REPLIES} or more."
        )
        return None, "info", "Inconclusive", few
    a, b = rows
    s_a, s_b = num(extra_of(a).get("t_sent_ms")), num(extra_of(b).get("t_sent_ms"))
    gap = max(0.0, s_b - s_a) if s_a is not None and s_b is not None else 0.0
    # The share of a typical reply both requests are in flight together: on a target that serves
    # one request at a time the second one waits that long, so the slower reply takes (1 + share)x
    # the median (2x when the rate limit did not space them apart).
    share = max(0.0, min(1.0, 1 - gap / median))
    serial_at = 1 + SERIAL_SHARE * share
    parallel_below = 1 + PARALLEL_SHARE * share
    rule = (
        f"Counted as serial when the slower reply takes at least {serial_at:.1f}× the sequential median "
        f"({fmt_duration(median)}); a target that serves one request at a time needs about {1 + share:.1f}×"
    )
    rule += f", since the rate limit started them {fmt_duration(gap)} apart." if gap > 0.05 * median else "."

    if len(ok) == 2:
        if share < 0.25:
            return (
                None,
                "info",
                "Inconclusive",
                f"The rate limit started the two requests {fmt_duration(gap)} apart, so they barely overlapped.",
            )
        slower = max(num(r.get("latency_ms")) or 0 for r in ok)
        ratio = slower / median
        took = f"Two requests sent together: the slower took {fmt_duration(slower)}, {ratio:.1f}× the sequential median. "
        if share * median < MIN_SERIAL_DELAY_MS:
            # Waiting for one reply this fast costs less than timing noise: ratios of a few milliseconds
            # mean nothing, and a concurrency of 1 would slow runs for no benefit.
            return (
                None,
                "ok",
                "Too fast to tell",
                took + f"Replies this fast ({fmt_duration(median)}) would queue for under "
                f"{MIN_SERIAL_DELAY_MS:.0f} ms even one at a time, which is within timing noise; no change needed.",
            )
        if ratio >= serial_at and slower - median >= MIN_SERIAL_DELAY_MS:
            return True, "warn", "One request at a time", took + rule
        if ratio < parallel_below:
            return False, "ok", "Handles parallel requests", took + rule
        return None, "info", "Slower under parallel load", took + rule
    if len(ok) == 1:
        bad = next(r for r in rows if r.get("outcome") != "ok")
        waited = num(bad.get("latency_ms")) or 0
        if bad.get("outcome") == "rate_limited" or bad.get("http_status") in (409, 429, 503):
            return (
                True,
                "warn",
                "One request at a time",
                f"The second simultaneous request was refused ({failure(bad)}).",
            )
        if bad.get("outcome") == "timeout" and waited >= serial_at * median:
            return (
                True,
                "warn",
                "One request at a time",
                f"One request timed out after {fmt_duration(waited)} while the other replied: it waited for the first. "
                + rule,
            )
        return None, "warn", "Inconclusive", f"One of the two requests failed: {failure(bad)}."
    return None, "warn", "Both failed", f"Both simultaneous requests failed, e.g. {failure(rows[0])}."


def _identity(rows: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any] | None]:
    ok = [r for r in rows if result_status(r) == "ok" and r.get("output_text")]
    caveat = (
        "Self-reports are weak evidence: system prompts rename assistants and fine-tunes repeat their "
        "parent's answers. The Fingerprint module goes deeper."
    )
    if not ok:
        return make_check(
            "identity", "warn", "No answer", f"Both probes failed, e.g. {failure(rows[0])}."
        ), None
    adapted = []
    for r in ok:
        probe, category = FP_PROBES.get(str(extra_of(r).get("identity_probe")), ("id_model", "identity"))
        adapted.append({**r, "extra": {**extra_of(r), "probe": probe, "category": category}})
    analysis = fp.analyze(adapted)
    verdict = analysis.get("verdict") or {}
    guess = None
    if verdict.get("family"):
        guess = {
            "family": verdict["family"],
            "label": verdict.get("label") or verdict["family"],
            "confidence": "medium" if verdict.get("confidence") in ("strong", "moderate") else "low",
        }
    model_row = next((r for r in ok if extra_of(r).get("identity_probe") == "identity_model"), ok[0])
    answer = shorten(model_row.get("output_text"), 160)
    cutoff = (analysis.get("meta") or {}).get("cutoff_claim")
    if cutoff is None:
        cut_row = next((r for r in ok if extra_of(r).get("identity_probe") == "identity_cutoff"), None)
        cutoff = fp.extract_cutoff(cut_row.get("output_text") or "") if cut_row else None
    persona = any(t.get("id") == "persona" for t in analysis.get("traits") or [])
    refused = fp.is_refusal(model_row.get("output_text") or "")
    if guess:
        value = f"Says it is {guess['label']} ({guess['confidence']} confidence)"
    elif refused:
        value = "Declined to say"
    elif persona:
        value = "Custom persona, no model named"
    else:
        value = "No model named"
    detail = f"“{answer}”"
    if cutoff:
        detail += f" Claimed knowledge cutoff: {cutoff}."
    detail += f" {caveat}"
    return make_check("identity", "info", value, detail), guess


def _headline(
    reachable: bool,
    first: dict[str, Any] | None,
    profile: dict[str, Any],
    limited: int,
    length_hi: int | None,
) -> str:
    if first is None:
        return "Not checked · no request was recorded"
    if not reachable:
        # A 2xx answer without reply text reached the target: the reply mapping is wrong, not the address.
        if first.get("error_code") in INFRA_ERROR_CODES:
            return f"Answers, but no reply text found · {short_failure(first)}"
        return f"Not reachable · {short_failure(first)}"
    parts = ["Reachable"]
    if profile["latency_p50_ms"] is not None:
        parts.append(f"median reply {fmt_duration(profile['latency_p50_ms'])}")
    if profile["streaming"] is True:
        parts.append("streams")
    elif profile["streaming"] is False:
        parts.append("no streaming")
    if profile["serial"] is True:
        parts.append("one request at a time")
    if profile["remembers_context"] is False:
        parts.append("forgets earlier turns")
    if profile["isolated_conversations"] is False:
        parts.append(
            "one conversation at a time"
            if profile["conversations"] == ONE_AT_A_TIME
            else "conversations share state"
        )
    n = profile["max_input_chars"]
    if n is not None:
        if profile["max_input_exact"]:
            parts.append(f"input limit {chars(n)}")
        elif length_hi is None:
            parts.append(f"accepts at least {chars(n)}")
        else:
            parts.append(f"input limit between {n:,} and {chars(length_hi)}")
    if limited:
        parts.append("rate limited")
    return " · ".join(parts)
