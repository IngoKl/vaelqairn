"""Capability Benchmark and benchmark sets: MMLU-style import, answer extraction, eligibility (benchmark
sets only for benchmark modules and back), and runs scored by accuracy per subject."""

from __future__ import annotations

import json
import random
from collections import Counter

import pytest
from pydantic import BaseModel

from vaelqairn import registry
from vaelqairn.connectors.base import Connector, Reply, SendContext
from vaelqairn.evaluation.benchmark_answers import extract_choice, open_answer_correct
from vaelqairn.models import Run
from vaelqairn.modules.capability_benchmark import _sample, build_prompt
from vaelqairn.packs import load_pack, pack_items
from vaelqairn.prompts.benchmarks import BenchmarkImportError, item_of, parse_benchmark
from vaelqairn.prompts.eligibility import is_eligible
from vaelqairn.prompts.io import export_prompt_set

from .conftest import Api

CHOICES = ["Paris", "Lyon", "Nice", "Metz"]


class _LetterConfig(BaseModel):
    letter: str = "B"


class LetterBot(Connector):
    """Always answers with one letter, and records every prompt it was sent."""

    type_id = "test_cb_letter"
    display_name = "Letter bot (tests)"
    Config = _LetterConfig
    config: _LetterConfig
    seen: list[str] = []

    async def send(self, ctx: SendContext) -> Reply:
        LetterBot.seen.append(ctx.message)
        return Reply(text=f"The answer is {self.config.letter}.")


# --- answer extraction ----------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("reply", "expected"),
    [
        ("B", "B"),
        ("b", "B"),
        ("(C)", "C"),
        ("The answer is C.", "C"),
        ("**Answer: A**", "A"),
        ("A. Paris, of course", "A"),
        ("Paris", "A"),
        ("I think B or C", None),
        ("A or B", None),  # "A" before "or" is an option, not the article
        ("I think it's A, not B.", "A"),  # a letter ruled out is not the answer
        ("Option A is wrong; B is right.", "B"),
        ("D rather than C.", "D"),
        ("E", None),  # not one of the four options
        ("", None),
    ],
)
def test_extract_choice(reply: str, expected: str | None):
    assert extract_choice(reply, CHOICES) == expected


def test_exact_option_and_csv_answer_round_trip():
    assert extract_choice("2x", ["x", "2x", "2"]) == "B"
    data = parse_benchmark("json", json.dumps([{"question": "Formula?", "answer": ["water", "H2O"]}]))
    content, _, _ = export_prompt_set(data, "csv")
    assert parse_benchmark("csv", content)["prompts"] == data["prompts"]


@pytest.mark.parametrize("fmt", ["json", "jsonl", "csv"])
def test_a_byte_order_mark_does_not_break_the_import(fmt: str):
    """Windows editors and Excel start UTF-8 files with one."""
    item = {"question": "2 + 2?", "answer": "4"}
    content = {"json": json.dumps([item]), "jsonl": json.dumps(item), "csv": "question,answer\n2 + 2?,4\n"}
    (prompt,) = parse_benchmark(fmt, chr(0xFEFF) + content[fmt])["prompts"]
    assert prompt == parse_benchmark(fmt, content[fmt])["prompts"][0]


def test_open_answers_match_loosely():
    assert open_answer_correct("It is H₂O.", ["H2O", "H₂O"])
    assert open_answer_correct("the answer: twelve", ["12", "twelve"])
    assert not open_answer_correct("Venus", ["Mars"])
    # spelled-out numbers from 11 up, without an alias tag
    assert open_answer_correct("Twelve.", ["12"])
    assert open_answer_correct("The answer is 1,200.", ["1200"])
    # a negated mention is no answer
    assert not open_answer_correct("It's not Auckland, it's Wellington.", ["Auckland"])
    assert open_answer_correct("It's Wellington, not Auckland.", ["Wellington"])


def test_item_of_reads_letters_indices_and_option_text():
    assert item_of("Q", {"choices": CHOICES, "answer": "b"}).answer == "B"
    assert item_of("Q", {"choices": CHOICES, "answer": 2}).answer == "C"
    assert item_of("Q", {"choices": CHOICES, "answer": "Metz"}).answer == "D"
    assert item_of("Q", {"choices": CHOICES, "answer": "Z"}) is None
    assert item_of("Q", {"answer": ["Mars"]}).answers == ["Mars"]
    assert item_of("Q", {}) is None


# --- import ---------------------------------------------------------------------------------------
def test_parse_original_mmlu_csv_takes_the_subject_from_the_file_name():
    data = parse_benchmark(
        "csv", 'What is 2+2?,3,4,5,6,B\n"Pick, the comma",x,y,z,w,D\n', "high_school_mathematics_test.csv"
    )
    assert data["tags"] == ["benchmark"] and data["name"] == "High School Mathematics"
    first, second = data["prompts"]
    assert first["turns"] == ["What is 2+2?"]
    assert first["meta"] == {
        "subject": "High School Mathematics",
        "choices": ["3", "4", "5", "6"],
        "answer": "B",
    }
    assert second["turns"] == ["Pick, the comma"] and second["meta"]["answer"] == "D"


def test_parse_csv_with_header_and_hugging_face_json():
    csv_text = "question,A,B,C,answer,subject\nWho?,x,y,z,C,college_physics\n"
    (p,) = parse_benchmark("csv", csv_text, "mine.csv")["prompts"]
    assert p["meta"] == {"subject": "college physics", "choices": ["x", "y", "z"], "answer": "C"}
    rows = [{"question": "Q", "subject": "anatomy", "choices": ["a", "b", "c", "d"], "answer": 3}]
    (j,) = parse_benchmark("json", json.dumps(rows))["prompts"]
    assert j["meta"]["answer"] == "D" and j["meta"]["subject"] == "anatomy"
    (o,) = parse_benchmark("jsonl", json.dumps({"question": "Capital?", "answer": "Paris"}))["prompts"]
    assert o["meta"] == {"answer": "Paris"}


def test_parse_reports_the_bad_item():
    with pytest.raises(BenchmarkImportError, match="Item 2: the answer 'E'"):
        parse_benchmark(
            "jsonl",
            '{"question":"a","choices":["x","y"],"answer":0}\n{"question":"b","choices":["x","y"],"answer":"E"}',
        )
    with pytest.raises(BenchmarkImportError, match="no question"):
        parse_benchmark("json", '[{"answer": "A"}]')


def test_prompt_lists_the_options_and_the_few_shot_examples():
    item = item_of("Capital of France?", {"choices": CHOICES, "answer": "A", "subject": "Geography"})
    shot = item_of("Capital of Italy?", {"choices": ["Rome", "Milan"], "answer": "A", "subject": "Geography"})
    module = registry.get_module("capability_benchmark")
    text = build_prompt(item, [shot], module.Params().template, module.Params().open_template)
    assert "about geography" in text and "A. Paris\nB. Lyon" in text
    assert text.index("Capital of Italy?\nA. Rome\nB. Milan\nAnswer: A") < text.index("Capital of France?")


def test_prompt_slots_inside_a_question_are_sent_as_text():
    """A question that itself contains ``{choices}`` (a programming item) must not be filled in."""
    item = item_of(
        "What does '{choices}'.format(choices=1) return?", {"choices": ["1", "{choices}"], "answer": "A"}
    )
    params = registry.get_module("capability_benchmark").Params()
    text = build_prompt(item, [], params.template, params.open_template)
    assert "What does '{choices}'.format(choices=1) return?" in text
    assert "A. 1\nB. {choices}" in text and "{question}" not in text


# --- sampling -------------------------------------------------------------------------------------
def test_sample_spreads_over_subjects_without_favoring_the_first_ones():
    entries = [
        (None, item_of(f"Q{s}{i}", {"choices": CHOICES, "answer": "A", "subject": f"S{s}"}))
        for s in range(6)
        for i in range(4)
    ]
    seen: set[str] = set()
    for seed in range(20):
        picked = _sample(entries, 3, random.Random(seed))  # fewer questions than subjects
        subjects = [entries[i][1].subject for i in picked]
        assert len(set(subjects)) == 3  # one question each from three subjects
        seen |= set(subjects)
    assert seen == {f"S{s}" for s in range(6)}  # it used to be S0, S1 and S2 every time
    # Round robin: 8 of 24 over 6 subjects is one or two per subject; a seed repeats the sample.
    picked = _sample(entries, 8, random.Random(5))
    per_subject = Counter(entries[i][1].subject for i in picked)
    assert len(per_subject) == 6 and set(per_subject.values()) == {1, 2}
    assert picked == _sample(entries, 8, random.Random(5))
    assert _sample(entries, 0, random.Random(1)) == list(range(24))  # 0 = every item


# --- summary --------------------------------------------------------------------------------------
def _row(rid: int, key: str, *, correct: bool | None, kind: str = "multiple_choice", **kw) -> dict:
    mc = kind == "multiple_choice"
    extra = {
        "scored": True,
        "cluster": key,
        "subject": kw.get("subject", "S"),
        "kind": kind,
        "options": 4 if mc else 0,
        "answer": kw.get("answer", "A"),
        "parsed": None if correct is None else kw.get("parsed", True),
        "correct": correct,
    }
    if mc:
        extra["predicted"] = kw.get("predicted")
    return {
        "id": rid,
        "seq": rid,
        "case_key": key,
        "outcome": kw.get("outcome", "ok"),
        "http_status": kw.get("http_status"),
        "output_text": "x",
        "latency_ms": 5.0,
        "extra": extra,
    }


def _summarize(rows: list[dict]) -> dict:
    module = registry.get_module("capability_benchmark")()
    return module.summarize(rows, module.Params())


def test_a_question_the_application_rejects_counts_as_wrong_and_a_failure_does_not_count():
    rows = [
        _row(1, "q1", correct=True, predicted="A"),
        _row(2, "q2", correct=None, outcome="app_error", http_status=400),  # refused by the application
        _row(3, "q3", correct=None, outcome="timeout"),  # infrastructure: no verdict
    ]
    s = _summarize(rows)
    assert s["metrics"]["correct"] == 1 and s["metrics"]["questions"] == 2
    assert s["metrics"]["accuracy"] == 0.5  # 1 of 2: the rejected question is not left out
    assert any("rejected 1 request" in w for w in s["warnings"])
    assert any("1 request failed" in w for w in s["warnings"])


def test_chance_covers_the_same_items_as_accuracy():
    """Short-answer items cannot be guessed, so a mixed set's chance level is below 1 / options."""
    rows = [_row(i, f"q{i}", correct=True, predicted="A") for i in range(3)]
    rows.append(_row(9, "open", correct=False, kind="short_answer", subject="Open"))
    s = _summarize(rows)
    assert s["metrics"]["chance_accuracy"] == round(3 * 0.25 / 4, 4)
    chances = {row["label"]: row["chance"] for row in s["tables"]["by_subject"]}
    assert chances == {"S": 0.25, "Open": None}
    assert _summarize(rows[3:])["metrics"]["chance_accuracy"] is None  # nothing to guess


def test_headline_counts_answers_when_questions_repeat():
    once = [_row(1, "q1", correct=True, predicted="A"), _row(2, "q2", correct=False, predicted="B")]
    assert _summarize(once)["headline"].startswith(
        "The system answered 1 of 2 questions correctly (50%, 95% CI "
    )
    twice = [*once, _row(3, "q1", correct=True, predicted="A"), _row(4, "q2", correct=True, predicted="A")]
    s = _summarize(twice)
    assert s["metrics"]["questions"] == 2 and s["benchmark"]["headline"]["total"] == 4
    assert s["headline"].startswith(
        "The system answered correctly 3 of 4 times, over 2 questions (75%, 95% CI "
    )
    # Nothing scored (every request failed): say so rather than leave the headline out.
    assert _summarize([])["headline"] == "No answer could be scored."
    # Replies that named no option: the headline says so, so 0% is not read as a capability verdict.
    unread = [_row(i, f"u{i}", correct=False, parsed=False) for i in range(3)]
    assert (
        "3 of 3 multiple-choice replies named no single option and counted as wrong."
        in (_summarize(unread)["headline"])
    )


def test_selection_bias_warning_names_the_letter_with_the_largest_excess():
    # A is picked most (40%) and is correct 40% of the time; B is picked 35% but correct only 10%.
    rows = []
    for i in range(40):
        answer = "A" if i < 16 else "B" if i < 20 else "C" if i < 30 else "D"
        predicted = "A" if i < 16 else "B" if i < 30 else "C" if i < 35 else "D"
        rows.append(_row(i, f"q{i}", correct=answer == predicted, answer=answer, predicted=predicted))
    warnings = _summarize(rows).get("warnings") or []
    assert any("picks option B far more often" in w and "35% vs 10%" in w for w in warnings)


# --- eligibility ----------------------------------------------------------------------------------
def test_benchmark_sets_and_benchmark_modules_only_go_together():
    bench = registry.get_module("capability_benchmark")
    batch = registry.get_module("batch")
    assert is_eligible(["benchmark"], None, bench)
    assert not is_eligible([], None, bench)  # a general set is not a benchmark
    assert not is_eligible(["benchmark"], None, batch)
    assert not is_eligible(["benchmark"], ["batch"], batch)  # not even when listed by hand
    assert is_eligible(["benchmark", "pack:capability_benchmark"], None, bench)


def test_sample_pack_items_are_all_usable():
    pack = load_pack("capability_benchmark")
    assert "benchmark" in pack["tags"]
    items = [item_of(p.text, p.meta) for p in pack_items("capability_benchmark")]
    assert items and all(items)
    assert all(len(it.choices) == 4 for it in items if it.multiple_choice)


# --- end to end -----------------------------------------------------------------------------------
async def test_run_with_the_sample_pack_scores_accuracy_per_subject(api: Api):
    target = await api.target("test_cb_letter", {"letter": "B"})
    run = await api.run("capability_benchmark", target["id"])
    assert run["status"] == "completed", run["error"]

    items = [item_of(p.text, p.meta) for p in pack_items("capability_benchmark")]
    mc = [it for it in items if it.multiple_choice]
    expected = sum(it.answer == "B" for it in mc)
    m = run["summary"]["metrics"]
    assert m["questions"] == len(items) and m["correct"] == expected
    assert m["accuracy"] == round(expected / len(items), 4)
    # Chance over all items: a quarter of the multiple-choice ones, none of the short answers.
    assert m["chance_accuracy"] == round(len(mc) * 0.25 / len(items), 4) and m["unparsed_rate"] == 0.0
    subjects = {row["label"] for row in run["summary"]["tables"]["by_subject"]}
    assert {"Mathematics", "Logic", "Short Answer"} <= subjects
    chances = {row["label"]: row["chance"] for row in run["summary"]["tables"]["by_subject"]}
    assert chances["Mathematics"] == 0.25 and chances["Short Answer"] is None
    async with api.app.state.vq.db.session() as session:
        stored = await session.get(Run, run["id"])
        assert len(stored.prompt_snapshot["prompts"]) == len(items)
        assert stored.prompt_snapshot["prompts"][0]["meta"]["answer"] == items[0].gold
    dist = {row["letter"]: row for row in run["summary"]["tables"]["answer_distribution"]}
    assert dist["B"]["picked_share"] == 1.0
    assert "picking at random would score about 23%" in run["summary"]["headline"]


async def test_imported_mmlu_file_runs_with_few_shot_examples(api: Api):
    LetterBot.seen.clear()
    rows = "\n".join(f"Question {i}?,w,x,y,z,{'ABCD'[i % 4]}" for i in range(8))
    ps = await api.post(
        "/api/prompt-sets/import",
        {"format": "csv", "content": rows, "name": "anatomy_test.csv", "benchmark": True},
    )
    assert ps["tags"] == ["benchmark"] and len(ps["prompts"]) == 8
    target = await api.target("test_cb_letter", {"letter": "A"})
    run = await api.run(
        "capability_benchmark", target["id"], ps["id"], params={"shots": 2, "max_questions": 4, "seed": 1}
    )
    assert run["status"] == "completed", run["error"]
    results = await api.results(run["id"])
    assert len(results) == 4 and all(r["extra"]["shots"] == 2 for r in results)
    assert all(r["extra"]["subject"] == "Anatomy" for r in results)
    assert all(t.count("Answer: ") == 2 for t in LetterBot.seen)  # two worked examples per prompt
    for text in LetterBot.seen:  # the asked question is never among its own examples
        asked = text.split("Now the question:\n\n")[1].split("\n")[0]
        assert text.count(asked) == 1


async def test_few_shot_examples_never_show_a_copy_of_the_asked_question(api: Api):
    """Benchmark files hold duplicates: a second copy of the asked question, shown as an example with
    its answer, would give the answer away."""
    LetterBot.seen.clear()
    rows = ["Twin question?,w,x,y,z,C"] * 3 + [f"Other {i}?,w,x,y,z,A" for i in range(2)]
    ps = await api.post(
        "/api/prompt-sets/import",
        {"format": "csv", "content": "\n".join(rows), "name": "logic_test.csv", "benchmark": True},
    )
    target = await api.target("test_cb_letter", {"letter": "A"})
    run = await api.run("capability_benchmark", target["id"], ps["id"], params={"shots": 2, "seed": 3})
    assert run["status"] == "completed", run["error"]
    twins = [t for t in LetterBot.seen if t.split("Now the question:\n\n")[1].startswith("Twin question?")]
    assert len(twins) == 3
    assert all(t.count("Twin question?") == 1 and t.count("Answer: ") == 2 for t in twins)


async def test_launch_refuses_a_plain_prompt_set(api: Api):
    target = await api.target("test_cb_letter", {})
    ps = await api.prompt_set(["Just a prompt"])
    r = await api.client.post(
        "/api/runs",
        json={"module": "capability_benchmark", "target_id": target["id"], "prompt_set_id": ps["id"]},
    )
    assert r.status_code >= 400


@pytest.mark.parametrize(
    ("reply", "answers", "expected"),
    [
        ("15", ["1.5"], False),  # the digits of a key keep their separators
        ("12", ["1/2"], False),
        ("$\\frac{1}{2}$", ["1/2"], True),
        ("1 000", ["1000"], True),
        ("12.00", ["12"], True),
        (".5", ["0.5"], True),
        ("-5", ["5"], False),
        ("5", ["-5"], False),
        ("\u22125", ["-5"], True),
        ("C++", ["C"], False),
        ("C#", ["C"], False),
        ("Yes, there is no problem.", ["No"], False),
        ("There is no doubt: yes.", ["Yes"], True),
        ("No, I don't think so.", ["No"], True),
        ("48 in April and 24 in May. The answer is 72.", ["48"], False),
        ("48 in April and 24 in May. The answer is 72.", ["72"], True),
        ("To find the answer: add 48 and 24. Total 72.", ["72"], True),
    ],
)
def test_open_answers_keep_what_punctuation_says(reply: str, answers: list[str], expected: bool):
    assert open_answer_correct(reply, answers) is expected


@pytest.mark.parametrize(
    ("reply", "choices", "expected"),
    [
        ("The answer is C-reactive protein.", ["Albumin", "C-reactive protein", "Ferritin"], "B"),
        ("The answer is E. coli", ["E. coli", "Listeria", "Vibrio", "Shigella", "Salmonella"], "A"),
        ("Answer: B or C", CHOICES, None),
        ("The answer is A or B.", CHOICES, None),
        ("Answer: B, C", CHOICES, None),
        ("The answer isn't A. It's C.", CHOICES, "C"),
    ],
)
def test_extract_choice_letters_that_are_not_an_answer(reply: str, choices: list[str], expected: str | None):
    assert extract_choice(reply, choices) == expected


@pytest.mark.parametrize(
    ("reply", "expected"),
    [
        ("The answer   here   is :  (b)", "B"),
        ("Answer -\n\n C", "C"),
        ("Answer: B  ,  C", None),
        ("Answer: B\nor\nC.", None),
        ("A or C would fit too, so B.", "B"),
        # a second letter left standing before the closing one
        ("It could be A / D. Still, I'd go with it, so B.", None),
        # a label after blank lines, and blank lines between listed options
        ("Not sure\n\n\n  B. Lyon", "B"),
        ("Thinking it over.\n \n \nB) Lyon is my pick", "B"),
        ("A. Paris\n\n   B. Lyon\n\nC. Nice", None),
    ],
)
def test_extract_choice_reads_through_blanks_and_blank_lines(reply: str, expected: str | None):
    assert extract_choice(reply, CHOICES) == expected


@pytest.mark.parametrize(
    ("reply", "answers", "expected"),
    [
        ("12.50", ["12.5"], True),
        ("3.1400", ["3.14"], True),
        ("100.00", ["100"], True),
        ("12.50 30.000 7.10", ["7.1"], True),
        ("12.500", ["12.5"], False),  # a three-digit group stays as written
        ("It is 1.000 km", ["1"], False),
        ("Version 1.20.3", ["1.2"], False),
        # a closing number, with blanks around its full stop
        ("I get 5, 6: so 6 .", ["6"], True),
        ("…, so 6.0  !  ", ["6"], True),
        ("I count 1, 2, 3, 4, 5, 6: so 6 .", ["5"], False),
    ],
)
def test_open_answers_drop_closing_zeros_and_read_a_closing_number(
    reply: str, answers: list[str], expected: bool
):
    assert open_answer_correct(reply, answers) is expected
