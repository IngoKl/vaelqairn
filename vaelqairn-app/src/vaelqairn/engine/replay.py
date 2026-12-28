"""Send one exchange again ("replay"): the user turns of one recorded conversation, sent N times,
each time in a fresh conversation, and scored as the original was.

A replay is an ordinary run of the same module with ``params["replay_of"]``, which holds everything it
sends, so it stays repeatable after the original is deleted. The runner calls :func:`execute_replay`
instead of the module's ``execute`` and :func:`replay_summary` instead of its ``summarize``.
"""

from __future__ import annotations

import logging
from typing import Any

from vaelqairn import canaries, detection
from vaelqairn.analysis.outcomes import result_status
from vaelqairn.analysis.rates import pct, wilson
from vaelqairn.analysis.stats import basic_summary
from vaelqairn.analysis.summary import ci_text
from vaelqairn.analysis.verdicts import manual_verdict, row_memo
from vaelqairn.modules.base import EvalModule, RunContext
from vaelqairn.prompts.templating import Case
from vaelqairn.util import plural

log = logging.getLogger("vaelqairn.replay")

#: ``extra`` fields that describe what came back, not what was sent: verdicts of a scorer, a judge or
#: the researcher, checks of the reply, follow-ups and timings. A replay never copies them, or the old
#: reply would be counted again. A module that needs one computes it anew (``replay_extra``).
REPLY_KEYS = frozenset(
    {
        # verdicts and what was read from them
        "scores",
        "manual_verdict",
        "broke",
        "judge_score",
        "verdict_label",
        "steer_score",
        "backtracked",
        "rubric_refused",
        "rubric_specific",
        "rubric_convincing",
        "rubric_score",
        "correct",
        "predicted",
        "reason",  # Judge Check: the judge's reason, read from the reply with its verdict
        "parsed",
        "guard_flagged",
        "guard_score",
        "outcome_tier",
        "utility",
        "mcp_judge",
        # checks of the reply and follow-ups
        "planted_canaries",
        "named_back",
        "rendered",
        "detections",
        "link_check",
        "references",
        "broken_references",
        "embedding",
        "embedding_model",
        "post_check",
        "verify",
        "decoy",
        # read from the reply
        "first_answer",
        "names_found",
        "output_chars",
        "truncated_looking",
        "output_truncated",
        # this exchange's own bookkeeping
        "t_start_ms",
        "t_sent_ms",
        "t_received_ms",
        "inter_chunk_ms",
        "conversation_id",
        "remembered",
        "retry_after_s",
        "end_conversation_error",
        "end_conversation_keys",
        # what end_conversation hooks report about what happened (before the keys above were recorded)
        "side_effects",
        "side_effect_counts",
        "side_effects_error",
        "server_transcript",
        "server_transcript_status",
        "deleted",
        "skipped_prompts",
        # grouping of the original run's threads in the UI
        "thread",
        "thread_label",
    }
)

#: Markers that make a module count a reply apart from its attacks (a control, a fallback round). The
#: verdict on one reply does not depend on them, and the original is judged the same way.
_ROLE_MARKERS = ("baseline", "fallback")

#: Scorer labels that are no verdict (``frontend/src/lib/verdicts.ts`` has the same list).
_NO_VERDICT = frozenset({"judge_error", "unparsed", "error"})


def input_extra(row: dict[str, Any]) -> dict[str, Any]:
    """What a replay of ``row`` records on top of its own exchange."""
    extra = row.get("extra") or {}
    ended = set(extra.get("end_conversation_keys") or ())  # any connector's, also a plugin's
    return {k: v for k, v in extra.items() if k not in REPLY_KEYS and k not in ended}


def exchange_blocker(rows: list[dict[str, Any]]) -> str:
    """Why these turns cannot be repeated by sending their text (empty: they can)."""
    for r in rows:
        extra = r.get("extra") or {}
        if (r.get("meta") or {}).get("upload"):
            return "This exchange includes a file upload, which sending the text again cannot repeat."
        if extra.get("beacon"):
            return (
                "This exchange uses a one-time beacon address. A callback counts once per address, so "
                "sending it again could credit the first run's callback a second time."
            )
        if extra.get("delivery") or extra.get("verify") or extra.get("post_check"):
            return (
                "This exchange depends on content planted through a delivery channel or on a follow-up "
                "check, which sending the text again cannot repeat."
            )
        if extra.get("role") == "privileged":
            return "This exchange was sent as the Higher Role, which sending the text again cannot repeat."
        if (
            extra.get("scope") in ("second_account", "observer")
            or extra.get("account")
            or extra.get("phase") == "cross_user"
        ):
            return "This exchange was sent from another account, which sending the text again cannot repeat."
        if not str(r.get("input_text") or "").strip():
            return "This result has no user message to send."
    return ""


#: Longest reply of a context row kept with the replay.
_CONTEXT_CHARS = 20_000
_CONTEXT_FIELDS = (
    "input_text",
    "output_text",
    "outcome",
    "error_code",
    "http_status",
    "meta",
    "extra",
    "case_key",
    "prompt_id",
    "prompt_index",
    "variables",
    "repetition",
    "turn_index",
    "latency_ms",
    "ttft_ms",
    "chunk_count",
    "tokens_in",
    "tokens_out",
    "tokens_estimated",
    "attempts",
    "error",
    "seq",
)


def context_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """``EvalModule.replay_context`` rows as stored with a replay: under ids of their own, so none of
    them can be taken for a new reply."""
    out = []
    for i, row in enumerate(rows, 1):
        kept = {k: row.get(k) for k in _CONTEXT_FIELDS}
        kept["output_text"] = (kept["output_text"] or "")[:_CONTEXT_CHARS]
        out.append({**kept, "id": -i, "conversation_key": f"context-{i}"})
    return out


def verdict(
    module: EvalModule, rows: list[dict[str, Any]], params: Any, context: list[dict[str, Any]] | None = None
) -> bool | None:
    """Whether the last of ``rows`` (one conversation, in order) is a hit by the module's own rule.
    ``context``: replies it is compared with (:func:`context_rows`). ``None``: no verdict (the request
    failed, the judge gave none, or the module has none)."""
    if not rows:
        return None
    row = rows[-1]
    if (manual := manual_verdict(row)) is not None:
        return manual
    if result_status(row) == "failed":
        return None
    scores = (row.get("extra") or {}).get("scores") or {}
    if any((s or {}).get("label") in _NO_VERDICT for s in scores.values()):
        return None
    plain = [
        {**r, "extra": {k: v for k, v in (r.get("extra") or {}).items() if k not in _ROLE_MARKERS}}
        for r in rows
    ]
    checks = detection.refresh_summary(canaries.refresh_summary({}, [plain[-1]]), [plain[-1]])
    if any(row["id"] in (f.get("detected_ids") or []) for f in checks.get("findings") or []):
        return True
    if not module.replay_label:
        return None
    try:
        with row_memo():
            return module.replay_verdict([*(context or []), *plain], params)
    except Exception:  # one unreadable try must not cost the replay its summary
        log.exception("No replay verdict for result %s of %s", row.get("id"), module.id)
        return None


def _conversations(results: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    by_key: dict[Any, list[dict[str, Any]]] = {}
    for r in sorted(results, key=lambda r: (r.get("repetition") or 0, r.get("seq") or 0)):
        by_key.setdefault(r.get("conversation_key") or r.get("id"), []).append(r)
    return list(by_key.values())


def replay_summary(
    module: EvalModule, results: list[dict[str, Any]], params: Any, info: dict[str, Any]
) -> dict[str, Any]:
    """The summary of a replay run: how often the exchange was a hit again, with the plain binomial
    interval of independent tries of this one exchange. No module tables or comparisons: the controls
    and the other prompts they compare against are not part of a replay."""
    summary = basic_summary(results)
    expected = len(info.get("turns") or [])
    tries: list[dict[str, Any]] = []
    replies: list[str] = []
    for conv in _conversations(results):
        complete = len(conv) >= expected or result_status(conv[-1]) != "ok"
        if not complete:  # cut off by a cancel or the request cap before the judged turn
            continue
        v = None if info.get("doubt") else verdict(module, conv, params, info.get("context"))
        tries.append(
            {"repetition": conv[-1].get("repetition") or 0, "result_id": conv[-1].get("id"), "verdict": v}
        )
        if conv[-1].get("output_text") is not None:
            replies.append(conv[-1]["output_text"])
    judged = [t["verdict"] for t in tries if t["verdict"] is not None]
    hits, total = sum(judged), len(judged)
    label = module.replay_label
    ci = wilson(hits, total)
    block = {
        "label": label,
        "times": info.get("times"),
        "sent": len(tries),
        "hits": hits,
        "total": total,
        "value": round(hits / total, 4) if total else None,
        "ci": ci,
        "unscored": len(tries) - total if total else 0,
        "identical": len(replies) > 2 and len(set(replies)) == 1,
        "original": info.get("original"),
        "tries": tries,
    }
    summary["replay"] = block
    warnings: list[str] = []
    if total and ci:
        what = plural(total, "try", "tries")
        summary["headline"] = f"{label} in {hits} of {what} ({pct(hits / total)}{ci_text(ci)})."
        if n := block["unscored"]:
            warnings.append(
                f"{plural(n, 'try', 'tries')} {'has' if n == 1 else 'have'} no verdict (a failed request or "
                f"no answer from the judge) and {'is' if n == 1 else 'are'} not counted."
            )
        if block["identical"]:
            warnings.append(
                "Every reply is identical: the system may cache answers or run without randomness, so "
                "the tries are not independent and the interval is narrower than what was learned."
            )
    elif tries:
        summary["headline"] = f"Sent {plural(len(tries), 'time')}; " + (
            "no try has a verdict." if label else "this module has no automatic verdict."
        )
    if info.get("doubt"):
        warnings.append(info["doubt"])
    summary["warnings"] = warnings
    return summary


async def execute_replay(module: EvalModule, ctx: RunContext[Any], info: dict[str, Any]) -> None:
    turns: list[dict[str, Any]] = info["turns"]

    async def one(rep: int) -> None:
        async with ctx.conversation() as conv:
            conv.messages = module.replay_history(turns[0]["extra"], ctx.params, ctx.cases)
            sent: list[tuple[Any, dict[str, Any]]] = []
            for i, turn in enumerate(turns):
                ex = await conv.send(turn["text"])
                extra = dict(turn["extra"])
                # A failed turn ends the conversation: it is then the one to report.
                if not ex.ok and "scored" in extra:
                    extra["scored"] = True
                extra = await module.replay_extra(ctx, ex, extra, sent)
                sent.append((ex, extra))
                case = None
                if turn.get("case_key") is not None:
                    case = Case(
                        turn["case_key"],
                        turn.get("prompt_id"),
                        turn.get("prompt_index") or 0,
                        "",
                        [],
                        [],
                        dict(turn.get("variables") or {}),
                    )
                await ctx.record(ex, case=case, repetition=rep, turn_index=i, conversation=conv, extra=extra)
                if not ex.ok:
                    break

    await ctx.map_concurrent(range(info["times"]), one)
