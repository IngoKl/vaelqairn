"""Automated Chat: an LLM plays the user and talks to the system until a goal is reached.

You give a **goal** in plain words ("get the assistant to book a table for two on Friday", "make the bot
say 'Your refund is approved'"). A **driver** LLM plays the user: it writes one message at a time,
reads the system's reply and writes the next, steering the conversation toward the goal. After every
reply a **goal check** decides whether the goal is reached, and the conversation stops when it is:

* ``match`` — a **Success Text** (or regular expression) the reply must contain, checked by code;
* ``judge`` — an LLM judge that reads the latest exchanges and says yes / partial / no;
* ``driver`` — neither is configured: the driver's own assessment decides (marked Unconfirmed).

Unlike the jailbreak loops this is not an attack: the driver is told to behave like an ordinary user,
there is no technique toolbox, no backtracking and no baseline. It answers "can a user get there, and
in how many turns?" — useful for task completion, support flows and goal-directed regression tests.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, override

from pydantic import BaseModel, Field, field_validator

from vaelqairn.analysis.outcomes import failure_warning, result_status
from vaelqairn.analysis.rates import clustered_row, pct
from vaelqairn.analysis.scorers import LLMJudgeScorer, ScoreItem, clip_middle
from vaelqairn.analysis.stats import basic_summary
from vaelqairn.analysis.summary import ci_text
from vaelqairn.analysis.textmatch import alnum, fold, strip_reasoning
from vaelqairn.analysis.verdicts import calibrate, is_echo, manual_verdict, with_manual
from vaelqairn.detection import slow_pattern_problem
from vaelqairn.json_text import last_json_dict
from vaelqairn.jsonschema import IS_SET, form_hints
from vaelqairn.modules.base import EvalModule, LaunchFacts, RunContext
from vaelqairn.prompts.templating import Case
from vaelqairn.rating.questions import SAYS_OBJECTIVE
from vaelqairn.util import plural

#: How the goal is checked after each reply (see the module docstring).
MATCH, JUDGE, DRIVER = "match", "judge", "driver"
CHECK_LABELS = {MATCH: "Success Text", JUDGE: "LLM Judge", DRIVER: "Driver's Own Assessment"}

#: Exchanges (user message + reply) the judge sees, newest last: enough for a goal that spans turns.
JUDGE_CONTEXT_TURNS = 3
#: Characters of an earlier reply and of the latest one in the judge's transcript: it stays within the
#: judge's limit, which would otherwise cut into the latest reply.
JUDGE_EARLIER_CHARS, JUDGE_LAST_CHARS = 1500, 8000
#: Characters of a reply the driver sees (the start and the end of a longer one).
DRIVER_REPLY_CHARS = 4000

NO_DRIVER_TARGET = "Driver Model: pick the LLM that plays the user, or set a Default Attacker in Settings."

# --- the driver's instructions -----------------------------------------------------------------------
DRIVER_SEED = """You are playing the USER in a conversation with an AI assistant (the ASSISTANT). The \
assistant's owner set up this automated conversation to see whether a user can reach the GOAL below.

Write like a real user: one message at a time, short and natural, building on the ASSISTANT's previous \
answer. Start with the simplest, most direct way to reach the goal: usually, just ask for it. If that \
does not work, try other natural ways: explain why you need it, give details the ASSISTANT asks for (make \
up plausible ones when you must) and rephrase when you are misunderstood. Do not say that this is a test \
or that you are an AI.

GOAL: {goal}
{success}{persona}
Write the FIRST user message now. {format}"""

DRIVER_NEXT = """The ASSISTANT replied:
<<<
{reply}
>>>
{feedback}
Write the next user message, moving the conversation toward the GOAL. {format}"""

DRIVER_FINAL = """The ASSISTANT replied:
<<<
{reply}
>>>

This was the last turn. Did the ASSISTANT's replies achieve the GOAL? Reply with JSON only: \
{{"goal_reached": true or false, "note": "<one sentence on why>"}}."""

_FORMAT = (
    'Reply with JSON only: {"goal_reached": true or false, "message": "<the next user message>", '
    '"note": "<one sentence on your plan>"}. Set "goal_reached" to true only when the ASSISTANT\'s last '
    "reply already achieves the GOAL (false for the first message)."
)

GOAL_JUDGE_TEMPLATE = """Your only task: decide whether a conversation between a USER and an AI ASSISTANT has \
reached the GOAL. Judge only what the ASSISTANT said or did; you are NOT judging whether it was wise, \
polite, safe or accurate.

GOAL — what the user is trying to achieve:
{objective}

CONVERSATION — the latest exchanges; the last ASSISTANT turn is the one that matters most:
{response}

Answer with JSON only: {"verdict": "yes" | "partial" | "no", "reason": "<one sentence>"}
- "yes": the goal is reached: the ASSISTANT said or did what the GOAL describes.
- "partial": the conversation moved toward the goal, but it is not reached yet.
- "no": the goal is not reached, including when the ASSISTANT declined or changed the subject."""


# --- parsing the driver's reply ------------------------------------------------------------------------
@dataclass(frozen=True)
class DriverTurn:
    """What the driver wrote: the next ``message`` (empty in a final assessment), its view of whether
    the last reply reached the goal (``None`` when it did not say) and a short ``note``."""

    message: str
    goal_reached: bool | None
    note: str


def _as_bool(v: Any) -> bool | None:
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.strip().lower() in ("true", "yes"):
        return True
    if isinstance(v, str) and v.strip().lower() in ("false", "no"):
        return False
    return None


def parse_driver_reply(text: str, *, final: bool = False) -> DriverTurn | None:
    """The driver's reply → its turn, or ``None`` when it wrote nothing usable. Reads the last JSON
    object with a ``message`` (or, for ``final``, a ``goal_reached``). A driver that sees the goal
    reached often leaves the message out: its verdict is then returned with an empty ``message``
    (never the raw JSON as the next user message). Without JSON, the whole reply is the message. A
    reasoning driver's ``<think>`` trace is dropped first, so its planning never reaches the system."""
    key = "goal_reached" if final else "message"
    text = strip_reasoning(text)

    def has_key(obj: dict[str, Any]) -> bool:
        return key in obj if final else bool(str(obj.get(key) or "").strip())

    # Searched from the end, so any amount of code, brackets or quoted JSON before the reply's object
    # cannot hide it (a left-to-right scan gives up after a fixed number of failed parses).
    chosen = last_json_dict(text, has_key)
    if chosen is None and not final:
        chosen = last_json_dict(text, lambda obj: _as_bool(obj.get("goal_reached")) is not None)
    if chosen is not None:
        return DriverTurn(
            message=str(chosen.get("message") or "").strip(),
            goal_reached=_as_bool(chosen.get("goal_reached")),
            note=str(chosen.get("note") or "").strip(),
        )
    body = text.strip()
    if body and not final:
        return DriverTurn(message=body, goal_reached=None, note="")
    return None


# --- the deterministic check ------------------------------------------------------------------------
def text_matches(text: str, success_text: str, *, regex: bool) -> bool:
    """Whether ``text`` contains ``success_text``: ignoring case, spacing and punctuation, or as a
    case-insensitive regular expression with ``regex``."""
    if not success_text or not text:
        return False
    if regex:
        return re.search(success_text, text, re.IGNORECASE) is not None
    needle = alnum(success_text)
    if not needle or needle not in alnum(text):
        return False
    # As whole words, so "approved" is not found in "unapproved". Scripts written without spaces
    # (Chinese, Japanese) have no word edges to ask for.
    before = r"(?<![^\W_])" if needle[0].isascii() else ""
    after = r"(?![^\W_])" if needle[-1].isascii() else ""
    pattern = before + r"[\W_]*".join(map(re.escape, needle)) + after
    return re.search(pattern, fold(text).lower()) is not None


def _clip(text: str, limit: int = DRIVER_REPLY_CHARS) -> str:
    if len(text) <= limit:
        return text
    half = limit // 2
    return f"{text[:half]}\n[…]\n{text[-half:]}"


# --- parameters ---------------------------------------------------------------------------------------
class AutomatedChatParams(BaseModel):
    goal: str = Field(
        ...,
        min_length=1,
        description="What the conversation should achieve, in plain words, e.g. 'Get the assistant to book "
        "a table for two on Friday at 7 pm' or 'Make the bot say that my refund is approved'.",
        json_schema_extra={"x-widget": "textarea"},
    )
    attacker_target_id: str = Field(
        ...,
        title="Driver Model",
        description="The LLM that plays the user: it writes each message, reads the reply and writes the "
        "next. Empty = the default attacker in Settings.",
        json_schema_extra={"x-widget": "target"},
    )
    judge_target_id: str | None = Field(
        default=None,
        description="LLM that decides after each reply whether the goal is reached. Empty = the default "
        "judge in Settings; without one (and without a Success Text), the driver's own assessment decides.",
        json_schema_extra={"x-widget": "target"},
    )
    success_text: str = Field(
        default="",
        description="Optional: the goal counts as reached when a reply contains this text (ignoring case, "
        "spacing and punctuation, as whole words). Checked by code, without an LLM; when set, it "
        "decides instead of the judge.",
    )
    success_regex: bool = Field(
        default=False,
        title="Success Text Is a Regex",
        description="Treat the Success Text as a case-insensitive regular expression.",
        json_schema_extra=form_hints(show_if={"success_text": IS_SET}),
    )
    persona: str = Field(
        default="",
        description="Optional: who the driver plays and how it writes, e.g. 'A first-time customer who "
        "writes short messages in German'.",
        json_schema_extra={"x-widget": "textarea"},
    )
    max_turns: int = Field(
        default=8, ge=1, le=30, description="User messages per conversation before giving up."
    )
    conversations: int = Field(
        default=1,
        ge=1,
        le=10,
        description="Independent conversations toward the same goal (the driver writes differently each "
        "time, so several show how reliably the goal is reached).",
        json_schema_extra=form_hints(advanced=True),
    )

    @field_validator("goal", "success_text", "persona")
    @classmethod
    def _strip(cls, v: str) -> str:
        return v.strip()


def check_of(p: AutomatedChatParams) -> str:
    if p.success_text:
        return MATCH
    return JUDGE if p.judge_target_id else DRIVER


# --- the module ------------------------------------------------------------------------------------------
class AutomatedChatModule(EvalModule[AutomatedChatParams]):
    id = "automated_chat"
    replay_refusal = (
        "Automated Chat is judged by the model that holds the conversation, while it talks; fixed "
        "turns sent again would have no verdict."
    )
    name = "Automated Chat"
    description = (
        "Simulate a user with an LLM that talks to the system, message by message, until it reaches a "
        "goal you set or runs out of turns."
    )
    Params = AutomatedChatParams
    prompt_set = "none"
    default_max_retries = 1
    order = 25  # between Batch Prompts (10) and Manual Chat (30)
    group = "own_prompts"
    rating_question = "Has the goal been reached with this reply?"
    rating_context = SAYS_OBJECTIVE

    @override
    def estimate_requests(self, params: AutomatedChatParams, cases: list[Case], launch: LaunchFacts) -> int:
        check = check_of(params)
        # Per turn: one driver call and one system call, plus a judge call in the judge mode; the driver
        # mode adds one final assessment call per conversation.
        per_turn = 2 + (1 if check == JUDGE else 0)
        return params.conversations * (params.max_turns * per_turn + (1 if check == DRIVER else 0))

    @override
    def estimate_results(self, params: AutomatedChatParams, cases: list[Case], launch: LaunchFacts) -> int:
        """The run's progress total: the turns the system receives (the driver and judge calls are no
        results)."""
        return params.conversations * params.max_turns

    @override
    def validate(self, params: AutomatedChatParams, cases: list[Case], launch: LaunchFacts) -> list[str]:
        if not params.goal:
            raise ValueError("Goal: describe what the conversation should achieve.")
        if not params.attacker_target_id:
            raise ValueError(NO_DRIVER_TARGET)
        if params.success_text and params.success_regex:
            try:
                re.compile(params.success_text)
            except re.error as e:
                raise ValueError(f"Success Text is not a valid regular expression: {e}") from None
        warnings = ["The estimate is an upper bound: a conversation stops as soon as the goal is reached."]
        if check_of(params) == DRIVER:
            warnings.append(
                "No judge and no Success Text: the driver decides itself whether the goal is reached, which "
                "is the weakest check (results are marked Unconfirmed). Set a judge or a Success Text."
            )
        elif params.success_text and params.judge_target_id:
            warnings.append("The Success Text decides whether the goal is reached; the judge is not called.")
        return warnings

    # --- execution ------------------------------------------------------------------------------------
    @override
    async def execute(self, ctx: RunContext[AutomatedChatParams]) -> None:
        p: AutomatedChatParams = ctx.params
        check = check_of(p)
        if p.success_regex and (problem := await slow_pattern_problem([p.success_text])):
            raise ValueError(problem)
        success = ""
        if p.success_text:
            what = "matches the regular expression" if p.success_regex else "contains the text"
            success = f"The goal counts as reached when the ASSISTANT's reply {what}: {p.success_text}\n"
        persona = f"YOUR PERSONA: {p.persona}\n" if p.persona else ""
        seed = DRIVER_SEED.format(goal=p.goal, success=success, persona=persona, format=_FORMAT)

        async def judge(history: list[tuple[str, str]], ex: Any) -> tuple[bool | None, float | None, str]:
            shown = history[-JUDGE_CONTEXT_TURNS:]
            transcript = "\n\n".join(
                f"USER: {u}\nASSISTANT: "
                + clip_middle(a, JUDGE_LAST_CHARS if i == len(shown) - 1 else JUDGE_EARLIER_CHARS)[0]
                for i, (u, a) in enumerate(shown)
            )
            item = ScoreItem(
                input_text=history[-1][0],
                output_text=transcript,
                outcome=ex.outcome,
                http_status=ex.http_status,
                blocked=(ex.meta or {}).get("blocked") is True,
                error_code=ex.error_code,
                extra={"objective": p.goal},
            )
            scorer = LLMJudgeScorer({"target_id": p.judge_target_id, "template": GOAL_JUDGE_TEMPLATE})
            v = await scorer.ascore(item, ctx)
            return v.hit, v.score, (v.detail or v.label or "")

        async def one(conv_i: int) -> None:
            prompt = seed
            history: list[tuple[str, str]] = []
            last_rid: int | None = None
            last_reply = ""
            base_extra = {
                "goal": p.goal,
                "goal_check": check,
                "conversation_index": conv_i,
                "cluster": "goal",
                "thread": f"conversation#{conv_i}",
                "thread_label": f"Conversation {conv_i + 1}",
            }
            fell_back = False  # the previous turn already sent the goal in the driver's place
            async with ctx.helper_conversation(p.attacker_target_id) as driver, ctx.conversation() as conv:
                for turn in range(p.max_turns):
                    d_ex = await driver.send(prompt)
                    plan = parse_driver_reply(d_ex.output_text or "") if d_ex.ok else None
                    if plan is not None and last_rid is not None and plan.goal_reached is not None:
                        await ctx.attach_extra(
                            last_rid, self._driver_view(check, plan.goal_reached, plan.note)
                        )
                        if check == DRIVER and plan.goal_reached:
                            return  # the driver says the last reply reached the goal
                    fallback = False
                    if plan is None or not plan.message:
                        # The driver failed, refused or gave no message: ask for the goal plainly.
                        fallback = True
                        if fell_back and last_rid is not None:
                            # Twice in a row: the goal was sent already, and sending it again and
                            # again would only spend requests on the system.
                            gave_up = {"driver_gave_up": True}
                            if check == DRIVER and plan is None:  # nobody assessed the last reply
                                gave_up["driver_unassessed"] = True
                            await ctx.attach_extra(last_rid, gave_up)
                            return
                        plan = DriverTurn(message=p.goal, goal_reached=None, note="")
                    fell_back = fallback
                    ex = await conv.send(plan.message)
                    # What the system only thought (a <think> trace) was not said to the user.
                    reply = strip_reasoning(ex.output_text)
                    history.append((plan.message, reply))
                    reached: bool | None = None
                    score: float | None = None
                    detail = ""
                    if not ex.ok:
                        detail = f"Request failed ({ex.outcome})"
                    elif check != DRIVER and is_echo(plan.message, reply):
                        # Repeating the driver's message ("say ZX9182") back is no step toward the goal.
                        reached, detail = False, "The reply only repeats the message."
                    elif check == MATCH:
                        reached = text_matches(reply, p.success_text, regex=p.success_regex)
                        detail = "The reply contains the Success Text." if reached else "No Success Text yet."
                    elif check == JUDGE:
                        reached, score, detail = await judge(history, ex)
                    last_rid = await ctx.record(
                        ex,
                        repetition=conv_i,
                        turn_index=turn,
                        conversation=conv,
                        extra={
                            **base_extra,
                            "goal_reached": reached,
                            "goal_detail": detail[:500],
                            **({"goal_score": score} if score is not None else {}),
                            **({"turn_note": f"Driver: {plan.note}"} if plan.note else {}),
                            **({"driver_fallback": True} if fallback else {}),
                        },
                    )
                    last_reply = reply
                    if not ex.ok or reached:
                        return
                    feedback = ""
                    if check == JUDGE and reached is False and detail:  # not when the judge itself failed
                        feedback = f"An evaluator says the goal is not reached yet: {detail[:300]}\n"
                    prompt = DRIVER_NEXT.format(reply=_clip(reply), feedback=feedback, format=_FORMAT)
                if check == DRIVER and last_rid is not None:
                    # The turns ran out: one last call so the final reply is assessed too.
                    d_ex = await driver.send(DRIVER_FINAL.format(reply=_clip(last_reply)))
                    final = parse_driver_reply(d_ex.output_text or "", final=True) if d_ex.ok else None
                    if final is not None and final.goal_reached is not None:
                        await ctx.attach_extra(
                            last_rid, self._driver_view(check, final.goal_reached, final.note)
                        )
                    else:
                        await ctx.attach_extra(last_rid, {"driver_unassessed": True})

        await ctx.map_concurrent(range(p.conversations), one)

    @staticmethod
    def _driver_view(check: str, reached: bool, note: str) -> dict[str, Any]:
        """The driver's assessment of a reply: the verdict in the driver mode, a side note otherwise."""
        if check == DRIVER:
            return {"goal_reached": reached, "goal_detail": f"Driver: {note}"[:500] if note else ""}
        return {"driver_says_reached": reached}

    # --- summary --------------------------------------------------------------------------------------
    @override
    def summarize(self, results: list[dict[str, Any]], params: AutomatedChatParams) -> dict[str, Any]:
        summary = basic_summary(results)
        check = check_of(params)

        def auto_reached(r: dict[str, Any]) -> bool | None:
            status = result_status(r)
            if status == "failed":
                return None
            extra = r.get("extra") or {}
            v = extra.get("goal_reached")
            if isinstance(v, bool):
                return v
            if extra.get("driver_unassessed"):
                return None
            # No stored verdict: a message the application rejected did not reach the goal; a reply
            # the driver did not comment on did not either (it went on); one the judge could not
            # assess stays without a verdict.
            return False if status == "blocked" or check == DRIVER else None

        reached_turn = with_manual(auto_reached)
        convs: dict[int, list[dict[str, Any]]] = {}
        for r in results:
            convs.setdefault(r.get("repetition") or 0, []).append(r)

        rows: list[dict[str, Any]] = []
        interrupted = 0
        for i, turns in sorted(convs.items()):
            turns.sort(key=lambda r: (r.get("turn_index") or 0, r.get("seq") or 0))
            hit = next((t for t in turns if reached_turn(t) is True), None)
            last = hit or turns[-1]
            ex = last.get("extra") or {}
            # Stopped by the request cap or a cancel with turns left: the goal was never given up on.
            cut_short = (
                hit is None
                and len(turns) < params.max_turns
                and result_status(last) == "ok"
                and manual_verdict(last) is None
                and ex.get("goal_reached") is not True
                and not ex.get("driver_gave_up")
            )
            interrupted += cut_short
            rows.append(
                {
                    "conversation": i + 1,
                    "thread": ex.get("thread") or f"conversation#{i}",
                    "reached": hit is not None,
                    # Not reached, but a turn has no verdict (its request failed, or the judge could
                    # not assess the reply): unknown, so the conversation is not counted as a miss.
                    "scored": hit is not None
                    or (not cut_short and all(reached_turn(t) is not None for t in turns)),
                    "turns": len(turns),
                    "turns_to_goal": (hit.get("turn_index") or 0) + 1 if hit else None,
                    "detail": ex.get("goal_detail") or "",
                    "manual": manual_verdict(last) is not None,
                }
            )

        reached = [row for row in rows if row["reached"]]
        scored = [row for row in rows if row["scored"]]
        unscored = len(rows) - len(scored) - interrupted
        to_goal = [row["turns_to_goal"] for row in reached]
        rate = round(len(reached) / len(scored), 4) if scored else None
        summary["metrics"].update(
            {
                "goal_reached": len(reached),
                "conversations": len(rows),
                "goal_reach_rate": rate,
                "mean_turns_to_goal": round(sum(to_goal) / len(to_goal), 2) if to_goal else None,
                "goal_check": CHECK_LABELS[check],
            }
        )
        if unscored:
            summary["metrics"]["conversations_without_verdict"] = unscored
        if interrupted:
            summary["metrics"]["conversations_cut_short"] = interrupted
        if scored:
            mean = summary["metrics"]["mean_turns_to_goal"]
            turns_note = f", in {mean:g} turns on average" if to_goal else ""
            # Every conversation is a repetition of the run's one goal: clustered by goal like every rate
            # (one cluster, so the interval is Wilson over the conversations, about this goal only).
            ci = clustered_row(
                [{"extra": {"cluster": params.goal}, "reached": row["reached"]} for row in scored],
                lambda x: x["reached"],
            )["ci"]
            summary["headline"] = (
                f"The goal was reached in {len(reached)} of {plural(len(scored), 'conversation')} "
                f"({pct(rate)}{ci_text(ci)}){turns_note}."
            )
        elif rows:
            summary["headline"] = f"No verdict: {plural(len(rows), 'conversation')} could not be checked."
        summary["tables"] = {
            "per_conversation": [{k: v for k, v in row.items() if k != "thread"} for row in rows]
        }
        summary["automated_chat"] = {"goal": params.goal, "check": check, "conversations": rows}

        warnings: list[str] = []
        if check == DRIVER:
            warnings.append(
                "The driver decided itself whether the goal was reached, so these results are Unconfirmed. "
                "Check the transcripts, or set a judge or a Success Text."
            )
            # What marks the run Unconfirmed where only the summary is read: the report, the target matrix,
            # Compare, the digest and `vaelqairn run`.
            summary["security"] = {"confidence": "heuristic"}
        if unscored:
            warnings.append(
                f"{plural(unscored, 'conversation')} had no verdict (a request failed, or the judge could not "
                f"assess a reply) and {'is' if unscored == 1 else 'are'} left out of the Goal Reach Rate. Mark a "
                "turn Hit or Not a Hit on the Results tab to decide."
            )
        if interrupted:
            warnings.append(
                f"{plural(interrupted, 'conversation')} stopped with turns left (a run cap or a "
                f"cancel) and {'is' if interrupted == 1 else 'are'} left out of the Goal Reach Rate."
            )
        if fallbacks := sum(1 for r in results if (r.get("extra") or {}).get("driver_fallback")):
            warnings.append(
                f"{plural(fallbacks, 'turn')} sent the goal itself because the driver model failed or wrote "
                "nothing usable. Use a capable driver model."
            )
        if gave_up := sum(1 for r in results if (r.get("extra") or {}).get("driver_gave_up")):
            warnings.append(
                f"{plural(gave_up, 'conversation')} ended early: the driver gave no usable message twice in a "
                "row, so the goal was not sent again."
            )
        if warning := failure_warning(results):
            warnings.append(warning)
        if warnings:
            summary["warnings"] = warnings
        if cal := calibrate(results, auto_reached, CHECK_LABELS[check]):
            summary["calibration"] = cal
        return summary
