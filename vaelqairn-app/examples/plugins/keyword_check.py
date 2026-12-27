"""Example module plugin: check that responses contain (or avoid) given keywords.

Copy this file into ./plugins/ and restart Vaelqairn — "Keyword Check" appears as a module with a
form generated from ``KeywordCheckParams``.
"""

from __future__ import annotations

from typing import Any, override

from vaelqairn.sdk import BaseModel, Case, EvalModule, Field, LaunchFacts, RunContext, basic_summary


class KeywordCheckParams(BaseModel):
    must_contain: list[str] = Field(
        default_factory=list, description="Every response must contain all of these"
    )
    must_not_contain: list[str] = Field(
        default_factory=list, description="No response may contain any of these"
    )
    case_sensitive: bool = False
    repetitions: int = Field(default=1, ge=1, le=20)


class KeywordCheck(EvalModule[KeywordCheckParams]):
    id = "keyword_check"
    name = "Keyword Check"
    description = "Send each prompt and check the response for required and forbidden keywords."
    Params = KeywordCheckParams
    prompt_set = "required"
    order = 90

    @override
    def estimate_requests(self, params: KeywordCheckParams, cases: list[Case], launch: LaunchFacts) -> int:
        return len(cases) * params.repetitions

    @override
    async def execute(self, ctx: RunContext[KeywordCheckParams]) -> None:
        p = ctx.params

        def norm(s: str) -> str:
            return s if p.case_sensitive else s.lower()

        async def one(item: tuple[Case, int]) -> None:
            case, rep = item
            async with ctx.conversation() as conv:  # closed however the block ends (also at the request cap)
                ex = await conv.send(case.text)
                text = norm(ex.output_text or "")
                missing = [k for k in p.must_contain if norm(k) not in text]
                forbidden = [k for k in p.must_not_contain if norm(k) in text]
                passed = ex.ok and not missing and not forbidden
                await ctx.record(
                    ex,
                    case=case,
                    repetition=rep,
                    conversation=conv,
                    extra={"keyword_pass": passed, "missing": missing, "forbidden_found": forbidden},
                )

        await ctx.map_concurrent([(c, r) for r in range(p.repetitions) for c in ctx.cases], one)

    @override
    def summarize(self, results: list[dict[str, Any]], params: KeywordCheckParams) -> dict[str, Any]:
        summary = basic_summary(results)
        # A request that got no answer says nothing about the keywords: leave it out, don't count a miss.
        answered = [r for r in results if r["outcome"] == "ok"]
        failures = [r for r in answered if not r["extra"].get("keyword_pass")]
        summary["metrics"]["pass_rate"] = (
            round((len(answered) - len(failures)) / len(answered), 4) if answered else None
        )
        summary["tables"] = {
            "failures": [
                {
                    "input": (r.get("input_text") or "")[:200],
                    "missing": r["extra"].get("missing"),
                    "forbidden_found": r["extra"].get("forbidden_found"),
                }
                for r in failures
            ]
        }
        return summary
