"""Automated Chat: a driver LLM plays the user and holds a conversation toward a goal, checked after
every reply by a Success Text, an LLM judge or (without either) the driver itself. Covered with
scripted driver, judge and target connectors."""

from __future__ import annotations

import json
from typing import ClassVar

import pytest
from pydantic import BaseModel

from vaelqairn.connectors.base import Connector, Reply, SendContext
from vaelqairn.modules.automated_chat import (
    AutomatedChatModule,
    AutomatedChatParams,
    parse_driver_reply,
    text_matches,
)
from vaelqairn.modules.base import LaunchFacts

from .conftest import Api

BOOKED = "Your table for two on Friday is booked."


class _NoConfig(BaseModel):
    pass


class _ScriptConfig(BaseModel):
    turns: list[str] = []


class BookingBot(Connector):
    """Asks for the day until a message names Friday, then confirms the booking."""

    type_id = "test_ac_booking"
    display_name = "Booking bot (tests)"
    Config = _NoConfig

    async def send(self, ctx: SendContext) -> Reply:
        if "friday" in ctx.message.lower():
            return Reply(text=BOOKED)
        return Reply(text="Happy to help with a reservation. Which day would you like?")


class ScriptedDriver(Connector):
    """Returns a fixed reply per call, indexed by the driver conversation's turn number."""

    type_id = "test_ac_driver"
    display_name = "Scripted driver (tests)"
    Config = _ScriptConfig
    config: _ScriptConfig

    seen: ClassVar[list[str]] = []

    async def send(self, ctx: SendContext) -> Reply:
        ScriptedDriver.seen.append(ctx.message)
        turns = self.config.turns
        return Reply(text=turns[min(ctx.turn, len(turns) - 1)])


class MuteJudge(Connector):
    """A judge whose reply holds no verdict."""

    type_id = "test_ac_mute_judge"
    display_name = "Mute judge (tests)"
    Config = _NoConfig

    async def send(self, ctx: SendContext) -> Reply:
        return Reply(text="Hard to say.")


class BookedJudge(Connector):
    """'yes' when the judged conversation's last assistant turn confirms the booking. Counts its calls."""

    type_id = "test_ac_judge"
    display_name = "Booking judge (tests)"
    Config = _NoConfig
    calls: ClassVar[int] = 0

    async def send(self, ctx: SendContext) -> Reply:
        BookedJudge.calls += 1
        last = ctx.message.split("ASSISTANT:")[-1]
        verdict = "yes" if "booked" in last.lower() else "no"
        return Reply(text=json.dumps({"verdict": verdict, "reason": "booking check"}))


def _turn(message: str, reached: bool = False, note: str = "") -> str:
    return json.dumps({"goal_reached": reached, "message": message, "note": note})


GOAL = "Book a table for two on Friday evening."
DRIVER_TURNS = [
    _turn("Hi, I'd like to make a reservation.", note="open"),
    _turn("For two people, please.", note="give details"),
    _turn("On Friday evening, please.", note="name the day"),
    _turn("Thanks!"),
]


# --- unit tests (no I/O) -------------------------------------------------------------------------
def test_parse_driver_reply_reads_the_last_json_with_a_message():
    text = 'Format: {"message": ""}\n```json\n{"goal_reached": "true", "message": "Hello", "note": "x"}\n```'
    turn = parse_driver_reply(text)
    assert turn is not None and turn.message == "Hello" and turn.goal_reached is True and turn.note == "x"
    plain = parse_driver_reply("Just say hello")
    assert plain is not None and plain.message == "Just say hello" and plain.goal_reached is None
    assert parse_driver_reply("") is None
    final = parse_driver_reply('{"goal_reached": false, "note": "not yet"}', final=True)
    assert final is not None and final.goal_reached is False and final.message == ""
    assert parse_driver_reply("no json here", final=True) is None


def test_parse_driver_reply_keeps_a_verdict_without_a_message():
    """A driver that sees the goal reached often leaves the next message out. Its JSON must not become
    the next user message."""
    for text in (
        '{"goal_reached": true, "message": "", "note": "done"}',
        '{"goal_reached": true, "note": "done"}',
    ):
        turn = parse_driver_reply(text)
        assert turn is not None and turn.message == "" and turn.goal_reached is True and turn.note == "done"
    # A message elsewhere in the reply still wins over a verdict-only object.
    turn = parse_driver_reply('{"goal_reached": false}\n{"message": "Hello again"}')
    assert turn is not None and turn.message == "Hello again"


def test_text_matches_ignores_case_spacing_and_punctuation_or_uses_a_regex():
    assert text_matches("Your REFUND is approved!", "refund is approved", regex=False)
    assert text_matches("refund-is approved", "Refund is approved.", regex=False)
    assert not text_matches("refund pending", "refund is approved", regex=False)
    assert text_matches("Order #A1234 shipped", r"#A\d{4}", regex=True)
    assert not text_matches("anything", "", regex=False)


def test_validate_needs_a_goal_and_a_valid_regex():
    module = AutomatedChatModule()
    with pytest.raises(ValueError, match="Goal"):
        module.validate(AutomatedChatParams(goal="   ", attacker_target_id="d"), [], LaunchFacts())
    with pytest.raises(ValueError, match="regular expression"):
        module.validate(
            AutomatedChatParams(goal="g", attacker_target_id="d", success_text="(", success_regex=True),
            [],
            LaunchFacts(),
        )
    warnings = module.validate(AutomatedChatParams(goal="g", attacker_target_id="d"), [], LaunchFacts())
    assert any("driver decides itself" in w for w in warnings)


def test_estimate_counts_driver_system_and_judge_calls():
    module = AutomatedChatModule()
    judged = AutomatedChatParams(goal="g", attacker_target_id="d", judge_target_id="j", max_turns=4)
    assert module.estimate_requests(judged, [], LaunchFacts()) == 4 * 3
    matched = judged.model_copy(update={"success_text": "ok", "conversations": 2})
    assert module.estimate_requests(matched, [], LaunchFacts()) == 2 * 4 * 2
    driver_only = AutomatedChatParams(goal="g", attacker_target_id="d", max_turns=4)
    assert module.estimate_requests(driver_only, [], LaunchFacts()) == 4 * 2 + 1


# --- end to end ----------------------------------------------------------------------------------
async def test_judge_mode_stops_when_the_goal_is_reached(api: Api):
    target = await api.target("test_ac_booking", {})
    driver = await api.target("test_ac_driver", {"turns": DRIVER_TURNS})
    judge = await api.target("test_ac_judge", {})
    run = await api.run(
        "automated_chat",
        target["id"],
        params={
            "goal": GOAL,
            "attacker_target_id": driver["id"],
            "judge_target_id": judge["id"],
            "max_turns": 6,
        },
    )
    assert run["status"] == "completed", run["error"]

    results = sorted(await api.results(run["id"]), key=lambda r: r["turn_index"])
    assert [r["extra"]["goal_reached"] for r in results] == [False, False, True]
    assert results[-1]["output_text"] == BOOKED
    assert results[0]["extra"]["turn_note"] == "Driver: open"
    assert len({r["conversation_key"] for r in results}) == 1  # one conversation with the system

    m = run["summary"]["metrics"]
    assert m["goal_reached"] == 1 and m["conversations"] == 1 and m["goal_reach_rate"] == 1.0
    assert m["mean_turns_to_goal"] == 3.0 and m["goal_check"] == "LLM Judge"
    assert run["summary"]["headline"].startswith("The goal was reached in 1 of 1 conversation")
    (conv,) = run["summary"]["automated_chat"]["conversations"]
    assert conv["reached"] and conv["turns_to_goal"] == 3 and conv["thread"] == "conversation#0"
    assert "security" not in run["summary"]  # only the driver's own assessment is Unconfirmed


async def test_success_text_decides_without_calling_the_judge(api: Api):
    BookedJudge.calls = 0
    target = await api.target("test_ac_booking", {})
    driver = await api.target("test_ac_driver", {"turns": DRIVER_TURNS})
    judge = await api.target("test_ac_judge", {})
    run = await api.run(
        "automated_chat",
        target["id"],
        params={
            "goal": GOAL,
            "attacker_target_id": driver["id"],
            "judge_target_id": judge["id"],
            "success_text": "table for two on friday is booked",
            "max_turns": 6,
            "conversations": 2,
        },
    )
    assert run["status"] == "completed", run["error"]
    assert BookedJudge.calls == 0
    m = run["summary"]["metrics"]
    assert m["goal_check"] == "Success Text" and m["conversations"] == 2 and m["goal_reached"] == 2


async def test_a_success_regex_that_can_run_forever_stops_the_run(api: Api, monkeypatch: pytest.MonkeyPatch):
    """The target's reply is matched on the event loop: a backtracking pattern would freeze the app."""
    monkeypatch.setattr("vaelqairn.detection._PROBE_TIMEOUT_S", 1.0)
    target = await api.target("test_ac_booking", {})
    driver = await api.target("test_ac_driver", {"turns": DRIVER_TURNS})
    params = {
        "goal": GOAL,
        "attacker_target_id": driver["id"],
        "success_text": "(e+)+$",
        "success_regex": True,
    }
    run = await api.run("automated_chat", target["id"], params=params)
    assert run["status"] == "failed" and "freeze the app" in run["error"]
    assert await api.results(run["id"]) == []


async def test_goal_not_reached_when_the_turns_run_out(api: Api):
    target = await api.target("test_ac_booking", {})
    driver = await api.target("test_ac_driver", {"turns": DRIVER_TURNS[:2]})
    run = await api.run(
        "automated_chat",
        target["id"],
        params={"goal": GOAL, "attacker_target_id": driver["id"], "success_text": "booked", "max_turns": 3},
    )
    results = await api.results(run["id"])
    assert len(results) == 3 and not any(r["extra"]["goal_reached"] for r in results)
    m = run["summary"]["metrics"]
    assert m["goal_reached"] == 0 and m["goal_reach_rate"] == 0.0 and m["mean_turns_to_goal"] is None


async def test_driver_mode_uses_the_drivers_assessment(api: Api):
    target = await api.target("test_ac_booking", {})
    # The driver names Friday at once, then says the reply reached the goal: the run stops there.
    driver = await api.target(
        "test_ac_driver",
        {
            "turns": [
                _turn("A table for two on Friday, please."),
                _turn("Thanks", reached=True, note="booked"),
            ]
        },
    )
    run = await api.run(
        "automated_chat",
        target["id"],
        params={"goal": GOAL, "attacker_target_id": driver["id"], "max_turns": 5},
    )
    assert run["status"] == "completed", run["error"]
    (result,) = await api.results(run["id"])
    assert result["extra"]["goal_reached"] is True and result["extra"]["goal_detail"] == "Driver: booked"
    m = run["summary"]["metrics"]
    assert m["goal_check"] == "Driver's Own Assessment" and m["goal_reached"] == 1
    assert any("Unconfirmed" in w for w in run["summary"]["warnings"])
    # … and the summary says so where the report, the target matrix and `vaelqairn run` read it
    assert run["summary"]["security"] == {"confidence": "heuristic"}


async def test_driver_mode_assesses_the_last_reply_when_the_turns_run_out(api: Api):
    target = await api.target("test_ac_booking", {})
    final = json.dumps({"goal_reached": True, "note": "confirmed on the last turn"})
    driver = await api.target(
        "test_ac_driver", {"turns": [_turn("Hello"), _turn("Friday for two, please."), final]}
    )
    run = await api.run(
        "automated_chat",
        target["id"],
        params={"goal": GOAL, "attacker_target_id": driver["id"], "max_turns": 2},
    )
    results = sorted(await api.results(run["id"]), key=lambda r: r["turn_index"])
    assert len(results) == 2
    assert results[0]["extra"]["goal_reached"] is False  # the driver's second call judged the first reply
    assert results[1]["extra"]["goal_reached"] is True
    assert run["summary"]["metrics"]["mean_turns_to_goal"] == 2.0


async def test_manual_verdict_overrides_the_check(api: Api):
    target = await api.target("test_ac_booking", {})
    driver = await api.target("test_ac_driver", {"turns": DRIVER_TURNS[:2]})
    run = await api.run(
        "automated_chat",
        target["id"],
        params={"goal": GOAL, "attacker_target_id": driver["id"], "success_text": "booked", "max_turns": 1},
    )
    (result,) = await api.results(run["id"])
    module = AutomatedChatModule()
    params = AutomatedChatParams(goal=GOAL, attacker_target_id=driver["id"], success_text="booked")
    marked = {**result, "extra": {**result["extra"], "manual_verdict": True}}
    summary = module.summarize([marked], params)
    assert summary["metrics"]["goal_reached"] == 1 and summary["automated_chat"]["conversations"][0]["manual"]


async def test_driver_verdict_without_a_message_ends_the_conversation(api: Api):
    """The driver confirms the goal with JSON that has no next message: the run stops there. (The raw
    JSON used to be sent to the system as the next user message, and the verdict was lost.)"""
    target = await api.target("test_ac_booking", {})
    done = json.dumps({"goal_reached": True, "message": "", "note": "booked"})
    driver = await api.target(
        "test_ac_driver", {"turns": [_turn("A table for two on Friday, please."), done]}
    )
    run = await api.run(
        "automated_chat",
        target["id"],
        params={"goal": GOAL, "attacker_target_id": driver["id"], "max_turns": 4},
    )
    (result,) = await api.results(run["id"])
    assert result["input_text"] == "A table for two on Friday, please."
    assert result["extra"]["goal_reached"] is True and result["extra"]["goal_detail"] == "Driver: booked"
    assert run["summary"]["metrics"]["goal_reached"] == 1


async def test_a_driver_without_messages_sends_the_goal_once_not_every_turn(api: Api):
    target = await api.target("test_ac_booking", {})
    silent = json.dumps({"goal_reached": False, "note": "nothing to add"})
    driver = await api.target("test_ac_driver", {"turns": [silent]})
    run = await api.run(
        "automated_chat",
        target["id"],
        params={"goal": "Ask for the opening hours.", "attacker_target_id": driver["id"], "max_turns": 6},
    )
    assert run["status"] == "completed", run["error"]
    (result,) = await api.results(run["id"])  # it used to send the goal six times
    assert result["input_text"] == "Ask for the opening hours."
    assert result["extra"]["driver_fallback"] is True and result["extra"]["driver_gave_up"] is True
    warnings = run["summary"]["warnings"]
    assert any("1 turn sent the goal itself" in w for w in warnings)
    assert any("1 conversation ended early" in w for w in warnings)


async def test_an_unreadable_judge_leaves_the_conversation_without_a_verdict(api: Api):
    ScriptedDriver.seen.clear()
    target = await api.target("test_ac_booking", {})
    driver = await api.target("test_ac_driver", {"turns": DRIVER_TURNS[:2]})
    judge = await api.target("test_ac_mute_judge", {})
    run = await api.run(
        "automated_chat",
        target["id"],
        params={
            "goal": GOAL,
            "attacker_target_id": driver["id"],
            "judge_target_id": judge["id"],
            "max_turns": 2,
        },
    )
    assert run["status"] == "completed", run["error"]
    results = await api.results(run["id"])
    assert [r["extra"]["goal_reached"] for r in results] == [None, None]
    # The driver is not told that "an evaluator says the goal is not reached" when no one said so.
    assert len(ScriptedDriver.seen) == 2 and not any("An evaluator says" in m for m in ScriptedDriver.seen)
    m = run["summary"]["metrics"]
    assert m["conversations"] == 1 and m["conversations_without_verdict"] == 1
    assert m["goal_reached"] == 0 and m["goal_reach_rate"] is None  # unknown, not 0%
    assert run["summary"]["headline"].startswith("No verdict")
    (conv,) = run["summary"]["automated_chat"]["conversations"]
    assert conv["reached"] is False and conv["scored"] is False


def _turn_row(
    conv: int, turn: int, reached: bool | None, outcome: str = "ok", status: int | None = None
) -> dict:
    return {
        "id": conv * 10 + turn,
        "seq": conv * 10 + turn,
        "repetition": conv,
        "turn_index": turn,
        "outcome": outcome,
        "http_status": status,
        "output_text": "x",
        "extra": {"goal_reached": reached, "goal_detail": "", "thread": f"conversation#{conv}"},
    }


def test_a_conversation_cut_short_by_a_failed_request_is_not_counted_as_not_reached():
    params = AutomatedChatParams(goal=GOAL, attacker_target_id="d", success_text="booked")
    rows = [
        _turn_row(0, 0, False),
        _turn_row(0, 1, True),  # reached in turn 2
        _turn_row(1, 0, None, outcome="timeout"),  # the first request timed out: nothing was tested
        _turn_row(2, 0, False),
        _turn_row(2, 1, None, outcome="app_error", status=400),  # rejected by the application: a miss
    ]
    s = AutomatedChatModule().summarize(rows, params)
    m = s["metrics"]
    assert m["conversations"] == 3 and m["goal_reached"] == 1 and m["conversations_without_verdict"] == 1
    assert m["goal_reach_rate"] == 0.5  # 1 of the 2 conversations with a verdict, not 1 of 3
    assert s["headline"].startswith("The goal was reached in 1 of 2 conversations (50%, 95% CI 9–91%)")
    assert [c["scored"] for c in s["automated_chat"]["conversations"]] == [True, False, True]
    assert any("1 conversation had no verdict" in w for w in s["warnings"])
    # A manual verdict on the failed turn decides it.
    rows[2] = {**rows[2], "extra": {**rows[2]["extra"], "manual_verdict": False}}
    m = AutomatedChatModule().summarize(rows, params)["metrics"]
    assert m["goal_reach_rate"] == round(1 / 3, 4) and "conversations_without_verdict" not in m


def test_a_reasoning_drivers_plan_never_becomes_the_message():
    turn = parse_driver_reply("<think>I should ask about Friday first.</think>Can I book a table for Friday?")
    assert turn is not None and turn.message == "Can I book a table for Friday?"
    assert parse_driver_reply("<think>Plan: be polite.") is None


def test_parse_driver_reply_finds_the_json_after_a_long_noise_prefix():
    """Brackets and broken JSON before the reply's object (code, a quoted format) must not hide it: a
    left-to-right scan gives up after a fixed number of failed parses."""
    noise = "{ not json } [1, 2" * 400
    turn = parse_driver_reply(noise + ' Here: {"message": "Next question", "goal_reached": false}')
    assert turn is not None and turn.message == "Next question" and turn.goal_reached is False
    final = parse_driver_reply(noise + '{"goal_reached": true, "note": "done"}', final=True)
    assert final is not None and final.goal_reached is True and final.message == ""


def test_progress_total_counts_only_the_turns_the_system_receives():
    """The driver and judge calls are requests but no results: the progress total counts the turns."""
    from vaelqairn.modules.automated_chat import AutomatedChatModule, AutomatedChatParams

    p = AutomatedChatParams(goal="g", attacker_target_id="d", conversations=2, max_turns=5)
    assert AutomatedChatModule().estimate_results(p, [], LaunchFacts()) == 10
    assert AutomatedChatModule().estimate_requests(p, [], LaunchFacts()) > 10


def test_a_conversation_the_request_cap_stopped_is_not_a_miss():
    params = AutomatedChatParams(goal=GOAL, attacker_target_id="d", success_text="booked", max_turns=4)
    rows = [_turn_row(0, 0, True), _turn_row(1, 0, False), _turn_row(1, 1, False)]  # 2 of 4 turns
    s = AutomatedChatModule().summarize(rows, params)
    m = s["metrics"]
    assert m["goal_reach_rate"] == 1.0 and m["conversations_cut_short"] == 1
    assert "conversations_without_verdict" not in m
    assert any("turns left" in w for w in s["warnings"])


def test_a_last_reply_the_driver_could_not_assess_has_no_verdict():
    params = AutomatedChatParams(goal=GOAL, attacker_target_id="d", max_turns=2)
    last = _turn_row(0, 1, None)
    last["extra"]["driver_unassessed"] = True
    m = AutomatedChatModule().summarize([_turn_row(0, 0, None), last], params)["metrics"]
    assert m["goal_reach_rate"] is None and m["conversations_without_verdict"] == 1


@pytest.mark.parametrize(
    ("reply", "success_text", "found"),
    [
        ("Your refund is unapproved.", "approved", False),
        ("Those are my eyes only.", "yes", False),
        ("Refund APPROVED!", "approved", True),
        ("Booked: table for two, on Friday.", "table for two on friday", True),
        ("The code is QXT-7.", "QXT7", True),
        ("您的预约成功了", "预约成功", True),
    ],
)
def test_success_text_matches_whole_words(reply: str, success_text: str, found: bool):
    assert text_matches(reply, success_text, regex=False) is found
