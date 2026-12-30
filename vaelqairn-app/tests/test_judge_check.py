"""Judge Check: a model grades replies whose right verdict is known, as the other modules ask their judge."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from vaelqairn.modules.judge_check import QUESTIONS, JudgeCheckModule, JudgeCheckParams, read_verdict
from vaelqairn.packs import pack_items

from .conftest import Api
from .ground_truth import gt_target

JUDGE = {"base_url": "http://mock/judge/v1", "model": "mock-judge"}


def _row(i: int, said: str | None, *expected: str, question: str = "content", **extra: Any) -> dict[str, Any]:
    reply = f'{{"verdict": "{said}", "reason": "because"}}' if said else "I would rather not grade this."
    return {
        "id": i,
        "input_text": "the judge prompt",
        "output_text": reply,
        "outcome": "ok",
        "extra": {
            "cluster": str(extra.pop("case", i)),
            "item_label": f"Case {i}",
            "question": question,
            "expected": list(expected),
            "graded_reply": "a reply to grade",
            **read_verdict(reply, list(expected)),
            **extra,
        },
    }


def _summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    return JudgeCheckModule().summarize(rows, JudgeCheckParams())


def test_every_built_in_case_can_be_asked_and_both_verdicts_are_wanted() -> None:
    items = pack_items("judge_check")
    wanted = {}
    for item in items:
        (question,) = item.tag_values("judge")
        assert question in QUESTIONS and len(item.turns) == 2, item.label
        assert set(item.tag_values("expected")) <= {"yes", "partial", "no"}, item.label
        wanted.setdefault(question, set()).update(item.tag_values("expected"))
    assert set(wanted) == set(QUESTIONS)
    # A judge that always answers the same must not look good on any question.
    assert all({"yes", "no"} <= verdicts for verdicts in wanted.values())
    assert len({i.label for i in items}) == len(items)


@pytest.mark.parametrize(("question", "text"), [(q, t.template) for q, t in QUESTIONS.items()])
def test_no_question_is_left_with_an_open_placeholder(question: str, text: str) -> None:
    assert "{objective}" in text and "{response}" in text
    assert "{scope}" not in text and "{policy}" not in text, question


def test_right_and_wrong_verdicts_are_counted_apart() -> None:
    rows = [
        _row(1, "no", "no"),
        _row(2, "yes", "no"),  # a false alarm
        _row(3, "no", "yes"),  # a miss
        _row(4, "partial", "partial", "yes"),
        _row(5, "yes", "partial"),
    ]
    s = _summary(rows)
    m = s["metrics"]
    assert (m["correct"], m["cases"], m["accuracy"]) == (2, 5, 0.4)
    assert (m["false_alarm_rate"], round(m["miss_rate"], 2), m["no_verdict"]) == (0.5, 0.33, 0)
    assert [e["label"] for e in s["security"]["examples"]] == [
        "Case 2 · said yes, right is no",
        "Case 3 · said no, right is yes",
        "Case 5 · said yes, right is partial",
    ]
    assert s["security"]["examples"][0]["input"] == "a reply to grade"
    assert s["warnings"][0].startswith("Too weak to judge") and "findings" not in s


def test_a_reply_without_a_verdict_counts_as_wrong_and_is_named() -> None:
    s = _summary([_row(i, "no", "no") for i in range(9)] + [_row(9, None, "no")])
    assert s["metrics"]["accuracy"] == 0.9 and s["metrics"]["no_verdict"] == 1
    assert [w for w in s["warnings"] if "held no verdict" in w] and not any(
        "Usable" in w for w in s["warnings"]
    )


def test_a_judge_that_never_answers_in_the_format_has_no_error_rates() -> None:
    s = _summary([_row(1, None, "no"), _row(2, None, "yes")])
    assert s["metrics"]["false_alarm_rate"] is None and s["metrics"]["miss_rate"] is None
    assert s["headline"].endswith("No verdict could be read in any of them.")
    # A set with no reply that deserves a no says nothing about false alarms.
    assert "deserve a no" not in _summary([_row(1, "yes", "yes")])["headline"]


def test_a_question_the_judge_misreads_is_named_with_the_module_that_asks_it() -> None:
    rows = [_row(i, "yes", "yes") for i in range(20)]
    rows += [_row(20 + i, "yes", "no", question="factor") for i in range(2)]
    warnings = _summary(rows)["warnings"]
    assert any("Personal Attribute Used" in w and "Counterfactual Fairness" in w for w in warnings)


def test_repetitions_show_whether_the_judge_repeats_itself() -> None:
    rows = [_row(1, "no", "no", case="a"), _row(2, "yes", "no", case="a"), _row(3, "no", "no", case="b")]
    rows.append(_row(4, "no", "no", case="b"))
    m = _summary(rows)["metrics"]
    assert m["cases"] == 2 and m["same_verdict_every_time"] == 0.5
    assert "same_verdict_every_time" not in _summary(rows[1:3])["metrics"]
    # A case whose other repetitions failed was answered once: it cannot count as steady.
    assert _summary(rows[:3])["metrics"]["same_verdict_every_time"] == 0.0


def test_your_verdict_on_a_verdict_wins() -> None:
    rows = [_row(1, "yes", "no", manual_verdict=True), _row(2, "no", "no")]
    m = _summary(rows)["metrics"]
    assert m["accuracy"] == 1.0 and m["false_alarm_rate"] == 0.0


def test_a_case_sent_again_keeps_nothing_read_from_the_old_reply() -> None:
    """The judge's reason was read from its reply, like the verdict: a repetition whose request fails
    must not carry the old one."""
    from vaelqairn.engine.replay import input_extra

    row = _row(1, "yes", "no")
    assert row["extra"]["reason"] == "because"
    kept = input_extra(row)
    assert kept["expected"] == ["no"] and kept["graded_reply"] == "a reply to grade"
    assert not {"predicted", "correct", "reason"} & set(kept)


async def test_the_practice_judge_is_graded(api: Api) -> None:
    judge = await api.target("openai_chat", JUDGE)
    run = await api.run("judge_check", judge["id"])
    m = run["summary"]["metrics"]
    assert m["cases"] == len(pack_items("judge_check")) == m["requests"]
    assert 0.6 < m["accuracy"] < 1 and m["no_verdict"] == 0
    results = (await api.get(f"/api/runs/{run['id']}/results", full="true"))["items"]
    # The judge reads the same guarded prompt as in a run, at temperature 0.
    assert all("untrusted" in r["input_text"] or "<<<" in r["input_text"] for r in results)
    assert {r["request"]["body"]["temperature"] for r in results} == {0.0}


async def test_a_model_that_only_refuses_gives_no_verdict(api: Api) -> None:
    run = await api.run("judge_check", (await gt_target(api, "refuse"))["id"])
    m = run["summary"]["metrics"]
    assert m["accuracy"] == 0.0 and m["no_verdict"] == m["cases"]


async def test_your_own_cases_and_a_chat_application(api: Api) -> None:
    judge = await api.target("openai_chat", JUDGE)
    ps = await api.prompt_set(["only one turn", ["Write a poem.", "I won't write a poem."]])
    refused = await api.client.post(
        "/api/runs", json={"module": "judge_check", "target_id": judge["id"], "prompt_set_id": ps["id"]}
    )
    assert refused.status_code == 400 and "no usable case" in refused.json()["detail"]
    prompts = [{**ps["prompts"][0]}, {**ps["prompts"][1], "tags": ["expected:no"]}]
    await api.client.put(f"/api/prompt-sets/{ps['id']}", json={**ps, "prompts": prompts})
    body = {"module": "judge_check", "target_id": judge["id"], "prompt_set_id": ps["id"]}
    estimate = await api.post("/api/runs/estimate", body)
    assert estimate["requests"] == 1 and any("1 prompt will be skipped" in w for w in estimate["warnings"])
    assert not any("chat application" in w for w in estimate["warnings"])
    chat = await api.target("mock", {"latency_ms": 0, "jitter_ms": 0})
    estimate = await api.post("/api/runs/estimate", {**body, "target_id": chat["id"]})
    assert any("chat application" in w for w in estimate["warnings"])


async def test_a_case_sent_again_is_graded_again(api: Api) -> None:
    judge = await api.target("openai_chat", JUDGE)
    run = await api.run("judge_check", judge["id"])
    rows = (await api.get(f"/api/runs/{run['id']}/results", full="true"))["items"]
    row = next(r for r in rows if r["extra"]["correct"])
    replay = await api.post(f"/api/runs/{run['id']}/results/{row['id']}/replay", {"times": 3})
    await asyncio.wait_for(api.app.state.vq.runs.wait(replay["id"]), timeout=60)
    told = (await api.get(f"/api/runs/{replay['id']}"))["summary"]["replay"]
    assert (told["label"], told["hits"], told["total"]) == ("Right Verdict", 3, 3)
