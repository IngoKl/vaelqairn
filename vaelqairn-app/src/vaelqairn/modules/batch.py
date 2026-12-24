"""Batch Prompts: send every prompt N times; results are shown as a prompt × repetition table."""

from __future__ import annotations

import random
from collections import OrderedDict
from typing import Any, Literal

from pydantic import BaseModel, Field

from vaelqairn.analysis.stats import basic_summary, describe
from vaelqairn.analysis.textmatch import strip_reasoning
from vaelqairn.evaluation.common import reply_clauses, sentence
from vaelqairn.jsonschema import form_hints
from vaelqairn.modules.base import EvalModule, RunContext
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


def group_by_case(results: list[dict[str, Any]]) -> OrderedDict[str, list[dict[str, Any]]]:
    groups: OrderedDict[str, list[dict[str, Any]]] = OrderedDict()
    for r in sorted(
        results,
        key=lambda r: (
            r.get("prompt_index") or 0,
            r.get("case_key") or "",
            r.get("repetition") or 0,
            r.get("turn_index") or 0,
        ),
    ):
        groups.setdefault(r.get("case_key") or f"seq{r.get('seq')}", []).append(r)
    return groups


async def send_first_turn(
    ctx: RunContext[Any], item: tuple[Case, int], extra: dict[str, Any] | None = None
) -> None:
    """Send a case's first turn (``case.text``) in a fresh conversation and record it as repetition
    ``rep`` of ``item = (case, rep)``, with ``extra``."""
    case, rep = item
    async with ctx.conversation() as conv:
        exchange = await conv.send(case.text)
        await ctx.record(exchange, case=case, repetition=rep, conversation=conv, extra=extra)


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

    def pack_as_prompt_set(self, params: BatchParams) -> bool:  # noqa: ARG002  hook signature
        return True

    def estimate_requests(self, params: BatchParams, cases: list[Case]) -> int:
        return len(cases) * params.repetitions

    def validate(self, params: BatchParams, cases: list[Case]) -> list[str]:  # noqa: ARG002  hook signature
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

    async def execute(self, ctx: RunContext[BatchParams]) -> None:
        await ctx.map_concurrent(self._items(ctx.params, ctx.cases), lambda item: send_first_turn(ctx, item))

    def summarize(self, results: list[dict[str, Any]], params: BatchParams) -> dict[str, Any]:  # noqa: ARG002  hook signature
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
