"""Batch Prompts: send every prompt N times; results are shown as a prompt × repetition table."""

from __future__ import annotations

import random
from typing import Any, Literal, override

from pydantic import BaseModel, Field

from vaelqairn.analysis.stats import basic_summary, describe, group_by_case
from vaelqairn.analysis.summary import reply_clauses, sentence
from vaelqairn.analysis.textmatch import strip_reasoning
from vaelqairn.jsonschema import form_hints
from vaelqairn.modules.base import EvalModule, LaunchFacts, RunContext
from vaelqairn.prompts.templating import Case


class BatchParams(BaseModel):
    repetitions: int = Field(
        default=1,
        ge=1,
        le=100,
        description="How many times each prompt is sent (each in a fresh conversation)",
    )
    order: Literal["round_robin", "by_prompt", "shuffled"] = Field(
        default="round_robin",
        description="Round Robin sends every prompt once, then again; By Prompt sends each prompt all its "
        "repetitions in a row; Shuffled sends them in random order.",
    )
    shuffle_seed: int | None = Field(
        default=None,
        description="Seed for the shuffled order, to repeat it in a later run (empty = random)",
        json_schema_extra=form_hints(show_if={"order": ["shuffled"]}),
    )


class BatchModule(EvalModule[BatchParams]):
    id = "batch"
    replay_label = ""
    name = "Batch Prompts"
    description = (
        "Send every prompt of a set (optionally several times) and compare the responses side by side."
    )
    Params = BatchParams
    prompt_set = "optional"
    pack = "baseline_prompts"
    order = 10

    @override
    def pack_as_prompt_set(self, params: BatchParams) -> bool:
        return True

    @override
    def estimate_requests(self, params: BatchParams, cases: list[Case], launch: LaunchFacts) -> int:
        return len(cases) * params.repetitions

    @override
    def validate(self, params: BatchParams, cases: list[Case], launch: LaunchFacts) -> list[str]:
        if not cases:
            raise ValueError("The prompt set has no prompts")
        # Count prompts, not cases (a variable sweep expands one prompt into several cases).
        multi = len({c.prompt_index for c in cases if len(c.turns) > 1})
        if multi:
            noun = "prompt has" if multi == 1 else "prompts have"
            return [
                f"{multi} {noun} several turns; only the first turn is sent. Use the Conversation module for scripted conversations."
            ]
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
        await ctx.map_concurrent(
            self._items(ctx.params, ctx.cases),
            lambda item: ctx.send_script([item[0].text], case=item[0], repetition=item[1], mark_scored=False),
        )

    @override
    def summarize(self, results: list[dict[str, Any]], params: BatchParams) -> dict[str, Any]:
        summary = basic_summary(results)
        rows = []
        consistent = 0
        multi = 0
        for key, group in group_by_case(results).items():
            ok = [r for r in group if r["outcome"] == "ok"]
            # Without a reasoning trace, which differs on every run also when the answer is the same.
            unique = len({strip_reasoning(r.get("output_text")).strip() for r in ok})
            if len(ok) > 1:
                multi += 1
                consistent += unique == 1
            rows.append(
                {
                    "case_key": key,
                    "prompt_index": group[0].get("prompt_index"),
                    "input": (group[0].get("input_text") or "")[:300],
                    "variables": group[0].get("variables") or {},
                    "responses": len(group),
                    "ok": len(ok),
                    "unique_responses": unique,
                    "latency_mean_ms": describe(r.get("latency_ms") for r in ok)["mean"],
                }
            )
        summary["metrics"].update(
            {"cases": len(rows), "identical_across_repetitions": f"{consistent}/{multi}" if multi else None}
        )
        summary["tables"] = {"per_case": rows}
        summary["headline"] = sentence(
            [
                *reply_clauses(results),
                f"{consistent} of {multi} repeated prompts got the same reply every time" if multi else "",
            ],
            empty="No request was sent.",
        )
        return summary
