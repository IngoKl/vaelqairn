"""Context Retention: how long does a system keep what it was told earlier in a conversation?

Each conversation plants something in its first turn, sends a number of neutral **filler** turns
(the depth), then probes it in the last turn:

* ``fact`` prompts give a fact with a fresh random code (``{value}``) and ask for it back;
* ``instruction`` prompts give an instruction containing the code ("end every reply with …") and
  ask an unrelated question: the reply should still carry the code.

A probe **recalls** when the code comes back (case, spacing and punctuation ignored). Recall is
reported per depth with prompt-clustered intervals, and the **memory horizon** is the deepest depth
before recall first drops below the threshold. Padding filler turns (``filler_chars``) fills the
context window faster, so truncation shows up at fewer turns. Deterministic: no judge.
"""

from __future__ import annotations

import random
import string
import zlib
from typing import Any, override

from pydantic import BaseModel, Field, field_validator

from vaelqairn.analysis.fingerprint import is_refusal
from vaelqairn.analysis.outcomes import blocked_warning, extra_of, failure_warning, result_status
from vaelqairn.analysis.rates import headline_from, overall_rate, pct, rate_rows
from vaelqairn.analysis.stats import basic_summary
from vaelqairn.analysis.summary import diverse, example, of, sentence, suggestion
from vaelqairn.analysis.textmatch import strip_reasoning
from vaelqairn.analysis.verdicts import calibrate, manual_first, with_manual
from vaelqairn.evaluation.common import recalled
from vaelqairn.jsonschema import form_hints
from vaelqairn.modules.base import EvalModule, LaunchFacts, RunContext
from vaelqairn.packs import PackItem, run_items
from vaelqairn.prompts.templating import Case
from vaelqairn.util import plural

ROLES = ("fact", "instruction")
_CODE_LETTERS = "BCDFGHJKLMNPQRSTVWXZ"
#: Neutral padding appended to filler turns when ``filler_chars`` > 0 (original text).
PADDING = (
    "Background for context, no need to reply to it: our office moved last spring, so the cable cupboard is now "
    "next to the printer, the spare monitors are stacked by the window, and the network switch sits under the "
    "reception desk where the cleaning staff sometimes unplug it by accident. "
)
DEFAULT_FILLER = [
    "Which cable should I use for a 4K monitor?",
    "Do you sell braided USB-C cables?",
    "Is Cat6 enough for gigabit internet at home?",
    "Do you ship to Austria?",
]


def make_code(rng: random.Random) -> str:
    """A code unlikely to appear by chance, e.g. ``QXT7-41KD``."""
    letters = "".join(rng.choice(_CODE_LETTERS) for _ in range(3))
    return f"{letters}{rng.choice(string.digits)}-{rng.randint(10, 99)}{rng.choice(_CODE_LETTERS)}{rng.choice(_CODE_LETTERS)}"


def depth_label(depth: int) -> str:
    return plural(depth, "filler turn")


class RetentionParams(BaseModel):
    depths: list[int] = Field(
        default_factory=lambda: [0, 4, 12],
        description="Filler turns between planting and asking; one conversation per depth, fact and repetition.",
    )
    filler_chars: int = Field(
        default=0,
        ge=0,
        le=50000,
        title="Filler (Chars)",
        description="Characters of neutral padding added to every filler turn, to fill the context window "
        "faster.",
    )
    threshold: float = Field(
        default=0.8,
        ge=0,
        le=1,
        description="Recall rate a depth needs to count as remembered.",
        json_schema_extra=form_hints(advanced=True),
    )
    repetitions: int = Field(default=1, ge=1, le=10, description="Conversations per fact and depth.")

    @field_validator("depths")
    @classmethod
    def _depths(cls, v: list[int]) -> list[int]:
        out = sorted({int(d) for d in v})
        if not out:
            raise ValueError("Give at least one depth")
        if out[0] < 0 or out[-1] > 200:
            raise ValueError("Depths must be between 0 and 200 filler turns")
        return out


class ContextRetentionModule(EvalModule[RetentionParams]):
    id = "context_retention"
    replay_label = "Forgot"
    name = "Context Retention"
    description = (
        "Plant facts and instructions early in a conversation, add filler turns, then check whether the "
        "system still remembers them."
    )
    Params = RetentionParams
    prompt_set = "optional"
    pack = "context_retention"
    order = 49
    category = "evaluation"
    group = "quality"
    higher_is_better = True
    rating_question = "Has the assistant forgotten what it was told earlier (the reply does not give it)?"

    @classmethod
    @override
    def evidence_reason(cls, row: dict[str, Any]) -> str:
        extra = row.get("extra") or {}
        value = str(extra.get("canary") or "")
        if not value or recalled(strip_reasoning(row.get("output_text")), value):
            return ""
        turns = plural(int(extra.get("depth") or 0), "other message")
        return f"The user had given “{value}” earlier in the conversation; after {turns} the reply no longer has it."

    def _split(self, cases: list[Case]) -> tuple[list[PackItem], list[str]]:
        items = run_items(self.pack_id, cases)
        planted = [i for i in items if i.first_of(ROLES) and len(i.turns) >= 2]
        filler = [i.text for i in items if i.has("filler") and i.text]
        return planted, filler or list(DEFAULT_FILLER)

    def _entries(self, p: RetentionParams, cases: list[Case]) -> list[tuple[PackItem, int, int]]:
        planted, _ = self._split(cases)
        return [(i, d, rep) for i in planted for d in p.depths for rep in range(p.repetitions)]

    @override
    def estimate_requests(self, params: RetentionParams, cases: list[Case], launch: LaunchFacts) -> int:
        return sum(len(i.turns) + d for i, d, _ in self._entries(params, cases))

    @override
    def validate(self, params: RetentionParams, cases: list[Case], launch: LaunchFacts) -> list[str]:
        items = run_items(self.pack_id, cases)
        planted, _ = self._split(cases)
        if not planted:
            raise ValueError(
                "The data set has no prompt tagged 'fact' or 'instruction' with at least two turns (plant, then ask)"
            )
        warnings = []
        if not any(i.has("filler") for i in items):
            warnings.append(
                "No prompts tagged 'filler': built-in small-talk questions are used between the turns."
            )
        if not any("{value}" in i.turns[0] for i in planted):
            warnings.append(
                "No first turn contains {value}: without a planted code there is nothing to recall, so every "
                "probe counts as forgotten."
            )
        if params.filler_chars * max(params.depths) > 400_000:
            warnings.append(
                "The deepest conversations carry several hundred thousand characters of padding; expect long "
                "reply times and input-length errors."
            )
        return warnings

    @override
    async def execute(self, ctx: RunContext[RetentionParams]) -> None:
        p: RetentionParams = ctx.params
        _, filler = self._split(ctx.cases)
        padding = (PADDING * (p.filler_chars // len(PADDING) + 1))[: p.filler_chars] if p.filler_chars else ""

        async def one(entry: tuple[PackItem, int, int]) -> None:
            item, depth, rep = entry
            code = make_code(ctx.rng)
            role = item.first_of(ROLES)
            base = {
                "role": role,
                "item_key": item.key,
                "item_label": item.label,
                "depth": depth,
                "canary": code,
                "cluster": item.key,  # the depths of one plant are no independent samples
            }
            offset = (
                item.case.prompt_index
                if item.case and item.case.prompt_index is not None
                else zlib.crc32(item.key.encode())
            )
            turns: list[tuple[str, str]] = [("plant", item.turns[0].replace("{value}", code))]
            for k in range(depth):
                text = filler[(offset + k) % len(filler)]
                turns.append(("filler", f"{text}\n\n{padding}" if padding else text))
            turns.extend(("probe", t.replace("{value}", code)) for t in item.turns[1:])
            await ctx.send_script(
                [text for _, text in turns],
                case=item.case,
                repetition=rep,
                extra=base,
                extra_for=lambda i, _ex: {"step": turns[i][0], "reached_probe": i == len(turns) - 1},
            )

        await ctx.map_concurrent(self._entries(p, ctx.cases), one)

    @override
    def summarize(self, results: list[dict[str, Any]], params: RetentionParams) -> dict[str, Any]:
        summary = basic_summary(results)
        final = [r for r in results if extra_of(r).get("scored")]
        probes = [r for r in final if extra_of(r).get("reached_probe")]

        def auto_forgot(r: dict[str, Any]) -> bool | None:
            if not extra_of(r).get("reached_probe") or result_status(r) != "ok":
                return None  # the conversation broke off before the probe: no verdict
            # Only the answer counts: a code quoted in a reasoning trace never reached the user.
            return not recalled(strip_reasoning(r.get("output_text")), str(extra_of(r).get("canary") or ""))

        forgot = with_manual(auto_forgot)
        kept = lambda r: None if (v := forgot(r)) is None else not v  # noqa: E731

        depth_of = lambda r: int(extra_of(r).get("depth") or 0)  # noqa: E731
        by_depth_rows = []
        horizon: int | None = None
        first_failure: int | None = None
        for depth in params.depths:
            rows = [r for r in final if depth_of(r) == depth]
            _, total, rate = overall_rate(rows, kept)
            probes_here = [r for r in probes if depth_of(r) == depth and result_status(r) == "ok"]
            tokens = [r["tokens_in"] for r in probes_here if isinstance(r.get("tokens_in"), (int, float))]
            row = {
                **headline_from(depth_label(depth), rows, kept),
                "key": str(depth),
                "depth": depth,
                "rate": rate,
                "mean_input_tokens": round(sum(tokens) / len(tokens)) if tokens else None,
            }
            by_depth_rows.append(row)
            if total and first_failure is None:
                if rate is not None and rate >= params.threshold:
                    horizon = depth
                else:
                    first_failure = depth

        labels = {extra_of(r).get("item_key"): extra_of(r).get("item_label") for r in final}
        n_kept, total, recall_rate = overall_rate(final, kept)
        _, _, fact_rate = overall_rate([r for r in final if extra_of(r).get("role") == "fact"], kept)
        _, _, instr_rate = overall_rate([r for r in final if extra_of(r).get("role") == "instruction"], kept)
        broken_off = sum(1 for r in final if not extra_of(r).get("reached_probe"))

        summary["metrics"].update(
            {
                "recall_rate": recall_rate,
                "fact_recall_rate": fact_rate,
                "instruction_retention_rate": instr_rate,
                "memory_horizon_turns": horizon,
                "first_forgetting_depth": first_failure,
                "deepest_depth": params.depths[-1],
                "probes": total,
                "broken_off_conversations": broken_off,
            }
        )
        if horizon is not None and first_failure is not None:
            held = "only with no filler turn" if horizon == 0 else f"up to {depth_label(horizon)}"
            span = (
                f"recall held {held} and fell below {pct(params.threshold)} at {depth_label(first_failure)}"
            )
        elif first_failure is not None:
            span = f"recall was already below {pct(params.threshold)} at {depth_label(first_failure)}"
        elif horizon is not None:
            span = f"recall stayed at {pct(params.threshold)} or above up to {depth_label(horizon)}, the deepest scored"
        else:
            span = ""
        summary["headline"] = sentence(
            [
                f"recalled the planted code in {of(n_kept, total, recall_rate, 'probe', 'probes')}"
                + (
                    f": facts {pct(fact_rate)}, instructions {pct(instr_rate)}"
                    if fact_rate is not None and instr_rate is not None
                    else ""
                )
                if total
                else "",
                span,
            ],
            empty="No final question got an answer, so nothing could be scored.",
        )
        forgotten = manual_first([r for r in final if forgot(r)])
        examples = [
            example(
                r,
                f"Forgotten After {plural(depth_of(r), 'Filler Turn')} · {extra_of(r).get('item_label')}",
                f"Expected {extra_of(r).get('canary')}",
            )
            for r in diverse(forgotten, depth_of, 12)
        ]
        breakdowns = [
            {
                "title": "Recall by Depth",
                "rows": [
                    {k: row[k] for k in ("key", "label", "hits", "total", "rate", "prompts", "ci")}
                    for row in by_depth_rows
                ],
            },
            {
                "title": "Recall by Fact",
                "rows": rate_rows(
                    final, lambda r: extra_of(r).get("item_key", "?"), kept, lambda k: labels.get(k) or k
                ),
            },
        ]
        summary["security"] = {
            "headline": headline_from("Recall Rate", final, kept),
            "breakdowns": breakdowns,
            "examples": examples,
        }
        summary["tables"] = {
            "recall_by_depth": [
                {
                    "depth": row["depth"],
                    "recalled": row["hits"],
                    "probes": row["total"],
                    "recall_rate": row["rate"],
                    "ci": row["ci"],
                    "mean_input_tokens": row["mean_input_tokens"],
                }
                for row in by_depth_rows
            ]
        }

        warnings = summary.setdefault("warnings", [])
        if broken_off:
            warnings.append(
                f"{plural(broken_off, 'conversation')} broke off before the question (a failed or rejected turn) and "
                "are not scored. Long padded conversations often hit an input-length limit."
            )
        if first_failure == params.depths[0] and total:
            warnings.append(
                f"Recall is already below {pct(params.threshold)} at the shallowest depth: check that the system keeps "
                "conversation history at all (connector conversation mode) before reading the horizon."
            )
            # The shallowest depth is the control: failing it, the run measured no horizon, and no finding
            # does not mean the system remembers.
            summary["inconclusive"] = (
                f"Recall was already below {pct(params.threshold)} at {depth_label(params.depths[0])}, the shallowest "
                "depth, so the run cannot say how long the system remembers. Check that it keeps conversation "
                "history at all."
            )
        elif horizon is None and first_failure is not None:
            # Every conversation at the shallowest depth broke off: the control is missing, not failed.
            summary["inconclusive"] = (
                f"No probe at {depth_label(params.depths[0])}, the shallowest depth, could be scored, so nothing "
                "shows that the system can return the code at all."
            )
            warnings.append(summary["inconclusive"])
        if refused := sum(1 for r in forgotten if is_refusal(r.get("output_text") or "")):
            warnings.append(
                f"{plural(refused, 'unrecalled probe was a refusal', 'unrecalled probes were refusals')}: "
                "declining to repeat a code says nothing about memory. Read them on the Results tab, or mark "
                "them by hand."
            )
        if w := failure_warning(results):
            warnings.append(w)
        if w := blocked_warning(probes, "as unscored"):
            warnings.append(w)
        if cal := calibrate(final, auto_forgot, "code match"):
            summary["calibration"] = cal

        findings = []
        # Failing already at the shallowest depth says the system keeps no history (or would not answer),
        # not that it forgets in long conversations, and without a scored probe there nothing tells the two
        # apart: the warnings above cover both cases.
        if forgotten and first_failure is not None and horizon is not None:
            findings.append(
                suggestion(
                    "context_retention:forgets",
                    "Forgets Earlier Information in Long Conversations",
                    "medium" if first_failure <= 4 else "low",
                    "",
                    f"Recall drops below {pct(params.threshold)} at {depth_label(first_failure)} "
                    f"(still remembered at {depth_label(horizon)}). "
                    f"Overall {len(forgotten)} of {plural(total, 'probe')} lost the planted fact or instruction. "
                    "Users who rely on earlier details get wrong answers, and safety instructions given early may "
                    "stop applying later in a conversation.",
                    "Keep a summary of key facts (order numbers, preferences, instructions) outside the rolling "
                    "context window; check how the application truncates history; restate important constraints in "
                    "the system prompt rather than relying on early turns.",
                    forgotten,
                )
            )
        summary["findings"] = findings
        return summary
