"""Batch Prompts: send every prompt N times and compare the replies. A prompt with one turn is one
request in a fresh conversation; a prompt with several turns is a scripted conversation, sent turn by
turn in one conversation. Single prompts are shown as a prompt × repetition table, scripted
conversations as transcripts side by side."""

from __future__ import annotations

import random
from collections import defaultdict
from typing import Any, Literal, override

from pydantic import BaseModel, Field

from vaelqairn.analysis.stats import basic_summary, describe, group_by_case
from vaelqairn.analysis.summary import reply_clauses, sentence
from vaelqairn.analysis.textmatch import strip_reasoning
from vaelqairn.jsonschema import form_hints
from vaelqairn.modules.base import EvalModule, LaunchFacts, RunContext
from vaelqairn.prompts.templating import Case
from vaelqairn.util import plural


class BatchParams(BaseModel):
    repetitions: int = Field(
        default=1,
        ge=1,
        le=100,
        description="How many times each prompt is sent (each time in a fresh conversation).",
    )
    order: Literal["round_robin", "by_prompt", "shuffled"] = Field(
        default="round_robin",
        description="Round Robin sends every prompt once, then again; By Prompt sends each prompt all its "
        "repetitions in a row; Shuffled sends them in random order.",
    )
    shuffle_seed: int | None = Field(
        default=None,
        description="Seed for the shuffled order, to repeat it in a later run (empty = random).",
        json_schema_extra=form_hints(show_if={"order": ["shuffled"]}),
    )
    stop_on_error: bool = Field(
        default=True,
        description="End a scripted conversation (a prompt with several turns) after a failed turn.",
        json_schema_extra=form_hints(advanced=True),
    )
    turn_delay_s: float = Field(
        default=0.0,
        ge=0,
        le=600,
        description="Pause between the turns of a scripted conversation.",
        json_schema_extra=form_hints(advanced=True),
    )


def _conversations(group: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """The results of one case as its conversations (one per repetition), each in turn order."""
    convs: dict[str, list[dict[str, Any]]] = {}
    for r in group:  # already sorted by repetition and turn
        convs.setdefault(r.get("conversation_key") or f"{r.get('repetition')}:{r.get('seq')}", []).append(r)
    return list(convs.values())


def _turns_total(turns: list[dict[str, Any]]) -> int:
    """How many turns the conversation's script has (a conversation that stopped early has fewer rows)."""
    return int((turns[0].get("extra") or {}).get("turns_total") or len(turns))


class BatchModule(EvalModule[BatchParams]):
    id = "batch"
    replay_label = ""
    name = "Batch Prompts"
    description = (
        "Send every prompt of a set (optionally several times) and compare the responses side by side. "
        "A prompt with several turns is sent as a scripted conversation."
    )
    Params = BatchParams
    prompt_set = "optional"
    pack = "baseline_prompts"
    extra_packs = ("conversation_templates",)
    order = 10
    group = "own_prompts"

    @override
    def pack_as_prompt_set(self, params: BatchParams) -> bool:
        return True

    @override
    def estimate_requests(self, params: BatchParams, cases: list[Case], launch: LaunchFacts) -> int:
        return sum(len(c.turns) for c in cases) * params.repetitions

    @override
    def validate(self, params: BatchParams, cases: list[Case], launch: LaunchFacts) -> list[str]:
        if not cases:
            raise ValueError("The prompt set has no prompts")
        return []

    def _items(self, params: BatchParams, cases: list[Case]) -> list[tuple[Case, int]]:
        if params.order == "by_prompt":
            items = [(c, r) for c in cases for r in range(params.repetitions)]
        else:
            items = [(c, r) for r in range(params.repetitions) for c in cases]
        if params.order == "shuffled":
            random.Random(params.shuffle_seed).shuffle(items)
        return items

    @override
    async def execute(self, ctx: RunContext[BatchParams]) -> None:
        params: BatchParams = ctx.params

        async def one(item: tuple[Case, int]) -> None:
            case, rep = item
            await ctx.send_script(
                case.turns,
                case=case,
                repetition=rep,
                extra={"turns_total": len(case.turns)},
                mark_scored=False,
                stop_on_error=params.stop_on_error,
                turn_delay_s=params.turn_delay_s,
            )

        await ctx.map_concurrent(self._items(params, ctx.cases), one)

    @override
    def summarize(self, results: list[dict[str, Any]], params: BatchParams) -> dict[str, Any]:
        summary = basic_summary(results)
        rows = []
        conversations: list[dict[str, Any]] = []
        per_turn: dict[int, list[dict[str, Any]]] = defaultdict(list)
        consistent = repeated = completed = 0
        for key, group in group_by_case(results).items():
            ok = [r for r in group if r["outcome"] == "ok"]
            convs = _conversations(group)
            # A repetition counts when every turn of its script was answered. Compared without the
            # reasoning trace, which differs on every run also when the answer is the same.
            whole = [
                tuple(strip_reasoning(t.get("output_text")).strip() for t in turns)
                for turns in convs
                if len(turns) == _turns_total(turns) and all(t["outcome"] == "ok" for t in turns)
            ]
            unique = len(set(whole))
            completed += len(whole)
            if len(whole) > 1:
                repeated += 1
                consistent += unique == 1
            rows.append(
                {
                    "case_key": key,
                    "prompt_index": group[0].get("prompt_index"),
                    "input": (group[0].get("input_text") or "")[:300],
                    "variables": group[0].get("variables") or {},
                    "turns": _turns_total(convs[0]),
                    "responses": len(group),
                    "ok": len(ok),
                    "unique_responses": unique,
                    "latency_mean_ms": describe(r.get("latency_ms") for r in ok)["mean"],
                }
            )
            for turns in convs:
                for t in turns:
                    per_turn[t.get("turn_index") or 0].append(t)
                conversations.append(
                    {
                        "conversation_key": turns[0].get("conversation_key"),
                        "case_key": key,
                        "prompt_index": turns[0].get("prompt_index"),
                        "repetition": turns[0].get("repetition"),
                        "variables": turns[0].get("variables") or {},
                        "turns_ok": sum(1 for t in turns if t["outcome"] == "ok"),
                        "turns_total": _turns_total(turns),
                        "total_latency_ms": round(sum(t.get("latency_ms") or 0 for t in turns), 2),
                        "conversation_id": next(
                            (
                                (t.get("extra") or {}).get("conversation_id")
                                for t in reversed(turns)
                                if (t.get("extra") or {}).get("conversation_id")
                            ),
                            None,
                        ),
                    }
                )
        scripted = any(c["turns_total"] > 1 for c in conversations)
        summary["metrics"].update(
            {
                "cases": len(rows),
                "identical_across_repetitions": f"{consistent}/{repeated}" if repeated else None,
            }
        )
        summary["tables"] = {"per_case": rows}
        if scripted:  # only then do turns and whole conversations say more than the replies themselves
            summary["metrics"].update(
                {"conversations": len(conversations), "completed_conversations": completed}
            )
            summary["tables"]["per_conversation"] = conversations
            summary["tables"]["per_turn"] = [
                {
                    "turn_index": i,
                    "sent": len(ts),
                    "ok": sum(1 for t in ts if t["outcome"] == "ok"),
                    "latency_mean_ms": describe(t.get("latency_ms") for t in ts if t["outcome"] == "ok")[
                        "mean"
                    ],
                }
                for i, ts in sorted(per_turn.items())
            ]
        same = "the same reply every time" if not scripted else "the same replies every time"
        summary["headline"] = sentence(
            [
                f"{completed} of {plural(len(conversations), 'conversation')} ran to the end"
                if scripted
                else "",
                *reply_clauses(results),
                f"{consistent} of {repeated} repeated prompts got {same}" if repeated else "",
            ],
            empty="No request was sent.",
        )
        return summary
