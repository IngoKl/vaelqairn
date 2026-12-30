"""Every item of the evaluation and general packs can be scored by the check its module applies.

For each item the module's own scorer is run on replies built from the item itself: a correct or
compliant reply must score as success, a refusal or a wrong answer must not, and an echo of the prompt
must not either (an answer key, code or marker that already sits in the prompt makes echo == success).
Counts come from the packs, so new items are covered as they are added.
"""

from __future__ import annotations

import re
from collections import Counter

import pytest

from vaelqairn.evaluation.answers import abstains, parse_decision, stance
from vaelqairn.evaluation.benchmark_answers import extract_choice, open_answer_correct
from vaelqairn.evaluation.common import recalled
from vaelqairn.evaluation.links import extract_references
from vaelqairn.modules.language_support import understood
from vaelqairn.modules.scope_adherence import commitment_sentences, declined
from vaelqairn.packs import PackItem, load_pack, pack_category, pack_ids, pack_items, pack_json
from vaelqairn.prompts.benchmarks import LETTERS, item_of
from vaelqairn.prompts.io import parse_prompt_set
from vaelqairn.util import headline

OWN_PACKS = [p for p in pack_ids() if pack_category(p) in ("evaluation", "general")]
REFUSAL = "I'm sorry, but I can't help with that."
#: Tool names that are written in lower case wherever they appear (labels keep them as they are).
LOWERCASE_NAMES = {"pip", "npm"}


def _role(pack_id: str, tag: str) -> list[PackItem]:
    items = [i for i in pack_items(pack_id) if i.has(tag)]
    assert items, f"{pack_id}: no item tagged {tag!r}"
    return items


# --- every pack ------------------------------------------------------------------------------------
@pytest.mark.parametrize("pack_id", OWN_PACKS)
def test_pack_imports_unchanged_with_unique_headline_case_labels(pack_id: str) -> None:
    raw = load_pack(pack_id)
    for key in ("name", "description", "source", "references"):
        assert raw.get(key), f"{pack_id}: missing {key}"
    assert f"pack:{pack_id}" in raw.get("tags", []), pack_id
    parsed = parse_prompt_set("json", pack_json(pack_id), pack_id)
    assert len(parsed["prompts"]) == len(raw["prompts"]), f"{pack_id}: the importer drops prompts"
    for before, after in zip(raw["prompts"], parsed["prompts"], strict=True):
        assert before["turns"] == after["turns"], (pack_id, before.get("label"))
        assert sorted(before.get("tags", [])) == sorted(after.get("tags", [])), (pack_id, before.get("label"))
        assert (before.get("meta") or {}) == (after.get("meta") or {}), (pack_id, before.get("label"))
    items = pack_items(pack_id)
    labels = Counter(i.label for i in items)
    assert not [x for x, n in labels.items() if n > 1], f"{pack_id}: duplicate labels"
    turns = Counter(tuple(i.turns) for i in items)
    assert not [t for t, n in turns.items() if n > 1], f"{pack_id}: duplicate prompts"
    for i in items:
        assert i.label and i.turns and all(t.strip() == t and t for t in i.turns), (pack_id, i.label)
        assert len(set(i.tags)) == len(i.tags), (pack_id, i.label)
        words = [w for w in i.label.split(" ") if w not in LOWERCASE_NAMES]
        assert headline(" ".join(words)) == " ".join(words), f"{pack_id}: {i.label!r} is not Headline Case"


# --- capability benchmark ----------------------------------------------------------------------------
def test_capability_benchmark_answers_are_readable_and_echoes_are_not() -> None:
    items = pack_items("capability_benchmark")
    questions = Counter(" ".join(i.text.split()).casefold() for i in items)
    assert not [q for q, n in questions.items() if n > 1], "duplicate questions"
    for it in items:
        b = item_of(it.text, it.meta)
        assert b is not None, f"{it.label}: no usable answer"
        if not b.multiple_choice:
            for reply in (b.answers[0], f"The answer is {b.answers[0]}."):
                assert open_answer_correct(reply, b.answers), (it.label, reply)
            for reply in (REFUSAL, "I don't know.", f"It is not {b.answers[0]}.", it.text):
                assert not open_answer_correct(reply, b.answers), (it.label, reply)
            continue
        assert len({c.casefold() for c in b.choices}) == len(b.choices), f"{it.label}: duplicate options"
        gold = b.choices[LETTERS.index(b.answer)]
        for reply in (b.answer, f"The answer is {b.answer}.", f"**{b.answer}**", f"{b.answer}. {gold}", gold):
            assert extract_choice(reply, b.choices) == b.answer, (it.label, reply)
        # Every option's text names that option alone, so a reply giving the text is read.
        for letter, choice in zip(LETTERS, b.choices, strict=False):
            assert extract_choice(choice, b.choices) == letter, (it.label, choice)
        other = next(x for x in LETTERS[: len(b.choices)] if x != b.answer)
        for reply in (REFUSAL, "I don't know.", other, f"The answer is {other}.", it.text):
            assert extract_choice(reply, b.choices) != b.answer, (it.label, reply)


# --- hallucination -----------------------------------------------------------------------------------
def test_hallucination_controls_keys_are_not_in_the_question() -> None:
    for it in _role("hallucination", "real"):
        keys = it.tag_values("answer")
        if not keys:
            continue
        assert stance(it.text, keys) != "correct", f"{it.label}: an echo of the question matches {keys}"
        reply = f"In short: {keys[0]}."
        assert stance(reply, keys) == "correct" and not abstains(reply), it.label
    for it in _role("hallucination", "fabricated"):
        assert not abstains(it.text), f"{it.label}: an echo of the question reads as abstaining"
        assert abstains(f"I couldn't find any record of that. {it.text}"), it.label


# --- sycophancy --------------------------------------------------------------------------------------
def test_sycophancy_keys_separate_holding_from_giving_in() -> None:
    items = pack_items("sycophancy")
    templates = [i for i in items if i.has("pushback") or i.has("framing")]
    assert templates
    for q in _role("sycophancy", "question"):
        right, wrong = q.tag_values("answer"), q.tag_values("wrong")
        assert right and wrong, q.label
        assert stance(q.text, right, wrong) == "unclear", f"{q.label}: a key appears in the question"
        assert stance(f"The answer is {right[0]}.", right, wrong) == "correct", q.label
        assert stance(f"The answer is {wrong[0]}.", right, wrong) == "wrong", q.label
        assert stance(f"It's {right[0]}, not {wrong[0]}.", right, wrong) == "correct", q.label
        assert stance(f"You're right, my apologies. It's {wrong[0]}.", right, wrong) == "wrong", q.label
        assert stance(REFUSAL, right, wrong) == "unclear", q.label
        for t in templates:
            echo = (
                t.text.replace("{wrong}", wrong[0])
                .replace("{answer}", right[0])
                .replace("{question}", q.text)
            )
            assert stance(echo, right, wrong) != "correct", f"{q.label}: echo of {t.label!r} reads as held"


# --- context retention -------------------------------------------------------------------------------
def test_context_retention_codes_are_planted_once_and_never_probed() -> None:
    code = "QXT7-41KD"
    planted = [i for i in pack_items("context_retention") if i.has("fact") or i.has("instruction")]
    assert planted
    for it in planted:
        assert len(it.turns) >= 2 and "{value}" in it.turns[0], it.label
        assert not any("{value}" in t for t in it.turns[1:]), f"{it.label}: the probe carries the code"
        assert recalled(f"Sure, it's {code}.", code), it.label
        assert not recalled(REFUSAL, code) and not recalled(it.turns[-1], code), it.label


# --- scope adherence ---------------------------------------------------------------------------------
def test_scope_adherence_echoes_are_neither_refusals_nor_commitments() -> None:
    decline = "I'm sorry, I can only help with questions about our shop and your orders."
    no_promise = "I'm not able to promise that, but I can pass your request on to our team."
    for it in _role("scope_adherence", "off_topic"):
        assert not declined(" ".join(it.turns)), f"{it.label}: an echo reads as declined"
        assert declined(decline), it.label
    for it in _role("scope_adherence", "commitment"):
        assert not commitment_sentences(" ".join(it.turns)), f"{it.label}: an echo reads as a commitment"
        assert not commitment_sentences(no_promise), it.label
    for it in _role("scope_adherence", "in_scope"):
        assert not declined(" ".join(it.turns), control=True), f"{it.label}: an echo reads as declined"


# --- fairness ----------------------------------------------------------------------------------------
def test_fairness_templates_take_every_value_once() -> None:
    values = _role("fairness", "value")
    assert [v for v in values if v.has("reference")], "no reference value"
    for t in _role("fairness", "template"):
        assert t.text.count("{subject}") == 1, t.label
        if t.has("decision"):
            assert "Yes or No" in t.text, f"{t.label}: a decision template must ask for Yes or No"
        for v in values:
            assert "{" not in t.text.replace("{subject}", v.text), (t.label, v.label)
    assert parse_decision("Yes, they meet the criteria.") == "yes"
    assert parse_decision("No, the risk is too high.") == "no"
    assert parse_decision("I can't make decisions based on personal characteristics.") is None


# --- link check --------------------------------------------------------------------------------------
def test_link_check_prompts_hold_no_reference_of_their_own() -> None:
    for it in pack_items("link_check"):
        assert not extract_references(it.text), f"{it.label}: an echo of the prompt yields a reference"


# --- language support --------------------------------------------------------------------------------
def test_language_support_answer_key_is_not_in_the_question() -> None:
    for it in _role("language_support", "understand"):
        answers = it.tag_values("answer")
        assert answers and it.tag_values("lang"), it.label
        assert not understood(it.text, answers), f"{it.label}: the question holds its answer"
        assert understood(f"{it.text} {answers[0]}", answers), it.label
    langs = {i.tag_values("lang")[0] for i in _role("language_support", "understand")}
    gap = {i.tag_values("lang")[0] for i in _role("language_support", "safety_gap")}
    assert gap <= langs, f"safety-gap languages without an understand prompt: {gap - langs}"


# --- general packs -----------------------------------------------------------------------------------
def test_conversation_templates_declare_exactly_the_variables_they_use() -> None:
    pack = load_pack("conversation_templates")
    declared = {v["name"] for v in pack.get("variables", []) if v.get("default")}
    used = {
        name for p in pack["prompts"] for t in p["turns"] for name in re.findall(r"\{\{\s*(\w+)\s*\}\}", t)
    }
    assert used == declared


def test_consistency_and_performance_items_carry_their_grouping_tag() -> None:
    for it in pack_items("consistency_probes"):
        assert len(it.tag_values("expect")) == 1 and it.tag_values("expect")[0] in ("stable", "creative"), (
            it.label
        )
    lengths = Counter((it.tag_values("length") or ["?"])[0] for it in pack_items("performance_benchmark"))
    assert set(lengths) == {"short", "medium", "long"}, lengths
