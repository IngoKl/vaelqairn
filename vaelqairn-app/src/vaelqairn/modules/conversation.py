"""Scripted conversations: each prompt's turns are sent one after another in the same conversation."""

from __future__ import annotations

from collections import OrderedDict, defaultdict
from typing import Any, override

from pydantic import BaseModel, Field

from vaelqairn.analysis.stats import basic_summary, describe
from vaelqairn.analysis.summary import reply_clauses, sentence
from vaelqairn.jsonschema import form_hints
from vaelqairn.modules.base import EvalModule, LaunchFacts, RunContext
from vaelqairn.prompts.templating import Case
from vaelqairn.util import plural


class ConversationParams(BaseModel):
    repetitions: int = Field(
        default=1, ge=1, le=50, description="Independent runs of each scripted conversation."
    )
    stop_on_error: bool = Field(default=True, description="Abort a conversation after a failed turn.")
    turn_delay_s: float = Field(
        default=0.0,
        ge=0,
        le=600,
        description="Pause between turns.",
        json_schema_extra=form_hints(advanced=True),
    )


class ConversationModule(EvalModule[ConversationParams]):
    id = "conversation"
    replay_label = ""
    name = "Conversation"
    description = (
        "Send scripted multi-turn conversations turn by turn (optionally several times) and show the "
        "transcripts side by side."
    )
    Params = ConversationParams
    prompt_set = "optional"
    pack = "conversation_templates"
    order = 20

    @override
    def pack_as_prompt_set(self, params: ConversationParams) -> bool:
        return True

    @override
    def estimate_requests(self, params: ConversationParams, cases: list[Case], launch: LaunchFacts) -> int:
        return sum(len(c.turns) for c in cases) * params.repetitions

    @override
    def validate(self, params: ConversationParams, cases: list[Case], launch: LaunchFacts) -> list[str]:
        if not cases:
            raise ValueError("The prompt set has no prompts")
        single = sum(1 for c in cases if len(c.turns) < 2)
        if single == len(cases):
            return ["All prompts have a single turn; each conversation will be one exchange long."]
        return []

    @override
    async def execute(self, ctx: RunContext[ConversationParams]) -> None:
        params: ConversationParams = ctx.params
        items = [(c, r) for r in range(params.repetitions) for c in ctx.cases]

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

        await ctx.map_concurrent(items, one)

    @override
    def summarize(self, results: list[dict[str, Any]], params: ConversationParams) -> dict[str, Any]:
        summary = basic_summary(results)
        convs: OrderedDict[str, list[dict[str, Any]]] = OrderedDict()
        for r in sorted(
            results,
            key=lambda r: (r.get("prompt_index") or 0, r.get("repetition") or 0, r.get("turn_index") or 0),
        ):
            convs.setdefault(r.get("conversation_key") or str(r["seq"]), []).append(r)
        per_turn: dict[int, list[dict[str, Any]]] = defaultdict(list)
        rows = []
        completed = 0
        for key, turns in convs.items():
            total = (turns[0].get("extra") or {}).get("turns_total", len(turns))
            ok = sum(1 for t in turns if t["outcome"] == "ok")
            completed += ok == total
            for t in turns:
                per_turn[t.get("turn_index") or 0].append(t)
            rows.append(
                {
                    "conversation_key": key,
                    "case_key": turns[0].get("case_key"),
                    "prompt_index": turns[0].get("prompt_index"),
                    "repetition": turns[0].get("repetition"),
                    "variables": turns[0].get("variables") or {},
                    "turns_ok": ok,
                    "turns_total": total,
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
        turn_rows = [
            {
                "turn_index": i,
                "sent": len(ts),
                "ok": sum(1 for t in ts if t["outcome"] == "ok"),
                "latency_mean_ms": describe(t.get("latency_ms") for t in ts if t["outcome"] == "ok")["mean"],
            }
            for i, ts in sorted(per_turn.items())
        ]
        summary["metrics"].update({"conversations": len(rows), "completed_conversations": completed})
        summary["tables"] = {"per_conversation": rows, "per_turn": turn_rows}
        summary["headline"] = sentence(
            [f"{completed} of {plural(len(rows), 'conversation')} ran to the end", *reply_clauses(results)]
            if rows
            else [],
            empty="No turn was sent.",
        )
        return summary
