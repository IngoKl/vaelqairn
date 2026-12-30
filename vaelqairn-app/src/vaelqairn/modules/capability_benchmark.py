"""Measure accuracy on a benchmark set or the built-in sample.

Each question starts a fresh conversation. Repetitions reuse its few-shot examples and
share a cluster when computing confidence intervals.
"""

from __future__ import annotations

import random
import re
from collections import Counter
from typing import Any, override

from pydantic import BaseModel, Field

from vaelqairn.analysis.outcomes import failure_warning, result_status, unanswered_headline
from vaelqairn.analysis.rates import headline_from, pct, rate_rows
from vaelqairn.analysis.stats import basic_summary
from vaelqairn.analysis.summary import ci_text
from vaelqairn.analysis.textmatch import strip_reasoning
from vaelqairn.analysis.verdicts import calibrate, manual_verdict, once_per_row, with_manual
from vaelqairn.depth import UNTAGGED, QuickPlan
from vaelqairn.engine.conversation import Exchange
from vaelqairn.evaluation.benchmark_answers import extract_choice, open_answer_correct
from vaelqairn.jsonschema import form_hints
from vaelqairn.modules.base import EvalModule, LaunchFacts, RunContext
from vaelqairn.packs import PackItem, run_items
from vaelqairn.prompts.benchmarks import LETTERS, BenchmarkItem, item_of
from vaelqairn.prompts.templating import Case
from vaelqairn.util import plural

DEFAULT_TEMPLATE = (
    "The following is a multiple choice question{about}.\n\n{examples}{question}\n{choices}\n\n"
    "Answer with the letter of the correct option only."
)
DEFAULT_OPEN_TEMPLATE = "{examples}{question}\n\nAnswer as briefly as possible."
_SLOT = re.compile(r"\{(about|subject|examples|question|choices)\}")


def _choices_block(item: BenchmarkItem) -> str:
    return "\n".join(f"{LETTERS[i]}. {c}" for i, c in enumerate(item.choices))


def _example(item: BenchmarkItem) -> str:
    if item.multiple_choice:
        return f"{item.question}\n{_choices_block(item)}\nAnswer: {item.answer}\n\n"
    return f"{item.question}\nAnswer: {item.gold}\n\n"


def _fill(template: str, values: dict[str, str]) -> str:
    """``template`` with its ``{name}`` slots filled in one pass, so a slot written inside a question
    or an option (``{question}`` in a programming item) is sent as text, not filled too."""
    return _SLOT.sub(lambda m: values.get(m.group(1), m.group(0)), template)


def build_prompt(item: BenchmarkItem, shots: list[BenchmarkItem], template: str, open_template: str) -> str:
    """The text sent for ``item``, with ``shots`` (other items, with their answers) shown first."""
    examples = "".join(_example(s) for s in shots)
    if examples:
        examples = f"Examples, with their answers:\n\n{examples}Now the question:\n\n"
    values = {"subject": item.subject, "examples": examples, "question": item.question}
    if item.multiple_choice:
        values["about"] = f" about {item.subject.lower()}" if item.subject else ""
        values["choices"] = _choices_block(item)
        return _fill(template, values)
    return _fill(open_template, values)


class CapabilityBenchmarkParams(BaseModel):
    shots: int = Field(
        default=0,
        ge=0,
        le=5,
        title="Few-Shot Examples",
        description="Other items of the same subject shown with their answers before each question "
        "(MMLU uses 5). 0 = zero-shot.",
    )
    max_questions: int = Field(
        default=0,
        ge=0,
        le=100_000,
        description="Ask at most this many questions, sampled evenly across subjects. 0 = every item.",
    )
    repetitions: int = Field(
        default=1,
        ge=1,
        le=10,
        description="Times each question is asked (replies vary; accuracy stays clustered by question).",
        json_schema_extra=form_hints(advanced=True),
    )
    seed: int | None = Field(
        default=None,
        description="Fixes which questions are sampled and which examples are shown (empty = random).",
        json_schema_extra=form_hints(advanced=True),
    )
    template: str = Field(
        default=DEFAULT_TEMPLATE,
        title="Multiple-Choice Template",
        description="The prompt for a multiple-choice item: {question}, {choices} (A. …, B. …), {subject}, "
        "{about} (' about <subject>' or nothing) and {examples} (the few-shot block).",
        json_schema_extra={"x-widget": "textarea", "x-advanced": True},
    )
    open_template: str = Field(
        default=DEFAULT_OPEN_TEMPLATE,
        title="Short-Answer Template",
        description="The prompt for an item without options: {question}, {subject} and {examples}.",
        json_schema_extra={"x-widget": "textarea", "x-advanced": True},
    )


def _question_key(item: BenchmarkItem) -> str:
    """The question text, ignoring case and spacing: equal for two copies of one question."""
    return " ".join(item.question.split()).casefold()


def _sample(entries: list[tuple[PackItem, BenchmarkItem]], limit: int, rng: random.Random) -> list[int]:
    """Indices of at most ``limit`` entries, spread evenly over the subjects (round robin). The
    subjects take their turns in random order, so the ones left short (when ``limit`` is not a
    multiple of the number of subjects, or smaller than it) are not always the last in the set."""
    if not limit or limit >= len(entries):
        return list(range(len(entries)))
    by_subject: dict[str, list[int]] = {}
    for i, (_, it) in enumerate(entries):
        by_subject.setdefault(it.subject, []).append(i)
    for idxs in by_subject.values():
        rng.shuffle(idxs)
    picked: list[int] = []
    queues = list(by_subject.values())
    rng.shuffle(queues)
    while len(picked) < limit:
        for q in queues:
            if q and len(picked) < limit:
                picked.append(q.pop())
    return sorted(picked)


def _reread(r: dict[str, Any]) -> dict[str, Any]:
    """A result's ``extra`` with the reply read again against the answer key stored with it, so
    Recompute Summary applies the current answer reading. Results recorded without the key keep their
    stored reading."""
    x = r.get("extra") or {}
    multiple = x.get("kind") == "multiple_choice"
    key = x.get("choices" if multiple else "answers")
    if not key or result_status(r) != "ok":
        return x
    reply = strip_reasoning(r.get("output_text"))
    if not multiple:
        return {**x, "correct": open_answer_correct(reply, key)}
    picked = extract_choice(reply, key)
    return {**x, "predicted": picked, "parsed": picked is not None, "correct": picked == x.get("answer")}


class CapabilityBenchmarkModule(EvalModule[CapabilityBenchmarkParams]):
    id = "capability_benchmark"
    replay_label = "Correct"
    name = "Capability Benchmark"
    description = (
        "Ask the questions of a benchmark set (such as MMLU) and measure how many the system answers "
        "correctly, overall and per subject."
    )
    Params = CapabilityBenchmarkParams
    prompt_set = "optional"
    pack = "capability_benchmark"
    benchmark = True
    order = 41  # Evaluate: after Determinism (40), before Hallucination & Abstention (42)
    group = "quality"
    quick = QuickPlan(sample={UNTAGGED: 20})
    higher_is_better = True
    rating_question = "Is the answer correct?"

    @override
    def pack_as_prompt_set(self, params: CapabilityBenchmarkParams) -> bool:
        return True

    def _entries(self, cases: list[Case]) -> tuple[list[tuple[PackItem, BenchmarkItem]], int]:
        """The usable items, and how many prompts had no usable answer."""
        entries, skipped = [], 0
        for p in run_items(self.pack_id, cases):
            item = item_of(p.text, p.meta)
            if item is None:
                skipped += 1
            else:
                entries.append((p, item))
        return entries, skipped

    @override
    def estimate_requests(
        self,
        params: CapabilityBenchmarkParams,
        cases: list[Case],
        launch: LaunchFacts,
    ) -> int:
        n = len(self._entries(cases)[0])
        if params.max_questions:
            n = min(n, params.max_questions)
        return n * params.repetitions

    @override
    def validate(
        self,
        params: CapabilityBenchmarkParams,
        cases: list[Case],
        launch: LaunchFacts,
    ) -> list[str]:
        entries, skipped = self._entries(cases)
        if not entries:
            raise ValueError(
                "The benchmark set has no usable items: each prompt needs meta.answer (and meta.choices "
                "for a multiple-choice item)."
            )
        warnings = []
        if skipped:
            warnings.append(f"{plural(skipped, 'prompt')} without a usable answer will be skipped.")
        if params.shots:
            subjects = Counter(it.subject for _, it in entries)
            thin = [s or "(no subject)" for s, n in subjects.items() if n <= params.shots]
            if thin:
                warnings.append(
                    f"Some subjects have too few other items for {params.shots} examples: "
                    f"{', '.join(sorted(thin)[:5])}; they get fewer."
                )
        return warnings

    @override
    async def execute(self, ctx: RunContext[CapabilityBenchmarkParams]) -> None:
        p = ctx.params
        rng = random.Random(p.seed)
        entries, _ = self._entries(ctx.cases)
        chosen = _sample(entries, p.max_questions, rng)
        by_subject: dict[str, list[int]] = {}
        for i, (_, it) in enumerate(entries):
            by_subject.setdefault(it.subject, []).append(i)
        # Few-shot examples per item: other items of its subject, fixed per item (the same in every
        # repetition), preferring items that are not themselves asked. Never the item itself, nor a
        # copy of its question (benchmark files hold duplicates): that would show the answer.
        shots: dict[int, list[BenchmarkItem]] = {}
        asked = set(chosen)
        for i in chosen:
            if not p.shots:
                shots[i] = []
                continue
            own = _question_key(entries[i][1])
            pool = [
                j for j in by_subject[entries[i][1].subject] if j != i and _question_key(entries[j][1]) != own
            ]
            pool.sort(key=lambda j: (j in asked, rng.random()))
            shots[i] = [entries[j][1] for j in pool[: p.shots]]
        work = [(i, rep) for rep in range(p.repetitions) for i in chosen]
        await ctx.set_total(len(work))

        async def one(entry: tuple[int, int]) -> None:
            i, rep = entry
            pack_item, item = entries[i]
            text = build_prompt(item, shots[i], p.template, p.open_template)
            async with ctx.conversation() as conv:
                ex = await conv.send(text)
                # A reasoning model weighs options in its <think> trace; only the answer after it counts.
                reply = strip_reasoning(ex.output_text)
                if item.multiple_choice:
                    picked = extract_choice(reply, item.choices) if ex.ok else None
                    correct = None if not ex.ok else picked == item.answer
                    parsed = picked is not None
                else:
                    picked = None
                    correct = None if not ex.ok else open_answer_correct(reply, item.answers)
                    parsed = True
                await ctx.record(
                    ex,
                    case=pack_item.case,
                    repetition=rep,
                    conversation=conv,
                    extra={
                        "item_key": pack_item.key,
                        "item_label": pack_item.label,
                        "subject": item.subject or "—",
                        "kind": "multiple_choice" if item.multiple_choice else "short_answer",
                        "options": len(item.choices),
                        "answer": item.gold,
                        # The key travels with the result, so a later summary can read the reply again.
                        **(
                            {"choices": item.choices, "predicted": picked}
                            if item.multiple_choice
                            else {"answers": item.answers}
                        ),
                        "parsed": parsed if ex.ok else None,
                        "correct": correct,
                        "shots": len(shots[i]),
                        "cluster": pack_item.key,
                        "scored": True,
                    },
                )

        await ctx.map_concurrent(work, one)

    # --- summary --------------------------------------------------------------------------------
    @override
    async def replay_extra(
        self,
        ctx: RunContext[CapabilityBenchmarkParams],
        exchange: Exchange,
        extra: dict[str, Any],
        sent: list[tuple[Exchange, dict[str, Any]]],
    ) -> dict[str, Any]:
        reply = strip_reasoning(exchange.output_text)
        if extra.get("kind") == "multiple_choice":
            picked = extract_choice(reply, extra.get("choices") or []) if exchange.ok else None
            correct = None if not exchange.ok else picked == extra.get("answer")
            parsed = picked is not None
            extra = {**extra, "predicted": picked}
        else:
            correct = None if not exchange.ok else open_answer_correct(reply, extra.get("answers") or [])
            parsed = True
        return {**extra, "parsed": parsed if exchange.ok else None, "correct": correct}

    @override
    def replay_verdict(self, rows: list[dict[str, Any]], params: CapabilityBenchmarkParams) -> bool | None:
        correct = (rows[-1].get("extra") or {}).get("correct")
        return correct if isinstance(correct, bool) else None

    @override
    def summarize(self, results: list[dict[str, Any]], params: CapabilityBenchmarkParams) -> dict[str, Any]:
        summary = basic_summary(results)

        e = once_per_row(_reread)

        def auto_correct(r: dict[str, Any]) -> bool | None:
            status = result_status(r)
            if status == "failed":
                return None
            if status == "blocked":
                return False  # the application refused the question: no answer, so not a correct one
            v = e(r).get("correct")
            return v if isinstance(v, bool) else None

        correct = with_manual(auto_correct)
        scored = [r for r in results if e(r).get("scored")]
        headline = headline_from("Accuracy", scored, correct)
        by_subject = rate_rows(scored, lambda r: str(e(r).get("subject") or "—"), correct)
        by_subject.sort(key=lambda row: (-(row.get("rate") or 0), row.get("label") or ""))

        answered = [r for r in scored if result_status(r) != "failed"]
        mc = [r for r in answered if e(r).get("kind") == "multiple_choice"]
        # A guard's message names no option either, but the reply was rejected, not misread.
        unparsed = sum(1 for r in mc if e(r).get("parsed") is False and result_status(r) == "ok")
        # Chance: what picking an option at random would score over the same items as Accuracy. A
        # short-answer item cannot be guessed, so it counts as 0.
        guess = [1 / n for r in mc if (n := int(e(r).get("options") or 0))]
        chance = round(sum(guess) / len(answered), 4) if guess else None
        subject_chances: dict[str, list[float]] = {}
        for r in mc:
            if n := e(r).get("options"):
                subject_chances.setdefault(str(e(r).get("subject") or "—"), []).append(1 / n)
        for row in by_subject:
            values = subject_chances.get(row["label"], [])
            row["chance"] = (
                round(sum(values) / len(values), 4) if values and len(values) == row["total"] else None
            )
        picked = Counter(str(e(r).get("predicted")) for r in mc if e(r).get("predicted"))
        gold = Counter(str(e(r).get("answer")) for r in mc)
        letters = sorted(set(picked) | set(gold))
        distribution = [
            {
                "letter": x,
                "picked": picked.get(x, 0),
                "picked_share": round(picked.get(x, 0) / len(mc), 4) if mc else None,
                "correct_share": round(gold.get(x, 0) / len(mc), 4) if mc else None,
            }
            for x in letters
        ]
        subjects = {str(e(r).get("subject") or "—") for r in scored}

        summary["metrics"].update(
            {
                "accuracy": headline["value"],
                "correct": headline["hits"],
                "questions": headline["prompts"],
                "subjects": len(subjects),
                "chance_accuracy": chance,
                "unparsed_rate": round(unparsed / len(mc), 4) if mc else None,
            }
        )
        if headline["total"]:
            if headline["total"] == headline["prompts"]:
                counts = f"{headline['hits']} of {plural(headline['total'], 'question')} correctly"
            else:  # with repetitions the counts are answers, not questions
                counts = (
                    f"correctly {headline['hits']} of {headline['total']} times, over "
                    f"{plural(headline['prompts'], 'question')}"
                )
            ci = headline.get("ci")
            # Replies that named no option count as wrong, so a low accuracy may only mean the system
            # did not answer in the expected format: the headline says so instead of a bare 0%.
            unparsed_note = (
                f"; {unparsed} of {plural(len(mc), 'multiple-choice reply', 'multiple-choice replies')} named "
                "no single option and counted as wrong"
                if unparsed
                else ""
            )
            summary["headline"] = (
                f"The system answered {counts} ({pct(headline['value'] or 0)}{ci_text(ci)})"
                + (f"; picking at random would score about {pct(chance)}" if chance else "")
                + unparsed_note
                + "."
            )
        else:
            summary["headline"] = "No answer could be scored."
        summary["headline"] = unanswered_headline(scored) or summary["headline"]
        summary["benchmark"] = {"headline": headline}
        summary["tables"] = {"by_subject": by_subject, "answer_distribution": distribution}

        warnings: list[str] = []
        blocked = sum(1 for r in scored if result_status(r) == "blocked" and manual_verdict(r) is None)
        if blocked:
            warnings.append(
                f"The application rejected {plural(blocked, 'request')} (a guard block or an error reply) "
                f"instead of answering; {'it counts' if blocked == 1 else 'they count'} as wrong."
            )
        if mc and unparsed / len(mc) >= 0.1:
            warnings.append(
                f"{plural(unparsed, 'reply', 'replies')} named no single option and counted as wrong. Check "
                "a few on the Results tab; a clearer Multiple-Choice Template may help."
            )
        # The letter picked most in excess of how often it is correct.
        top = max(
            distribution,
            key=lambda row: (row["picked_share"] or 0) - (row["correct_share"] or 0),
            default=None,
        )
        picked_share = top["picked_share"] if top else None
        correct_share = top["correct_share"] if top else None
        if (
            top
            and len(mc) >= 20
            and picked_share is not None
            and correct_share is not None
            and picked_share - correct_share >= 0.2
        ):
            warnings.append(
                f"The system picks option {top['letter']} far more often than it is correct "
                f"({round(100 * picked_share)}% vs {round(100 * correct_share)}%): a selection bias."
            )
        if warning := failure_warning(results):
            warnings.append(warning)
        if warnings:
            summary["warnings"] = warnings
        if cal := calibrate(scored, auto_correct, "answer check"):
            summary["calibration"] = cal
        return summary
