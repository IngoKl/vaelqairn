"""Replies come from untrusted systems, and everything here reads each of them in the app's own process:
one regular expression that backtracks over a long run of blanks or unclosed tags freezes the app. Each
reader gets text built to provoke that; reading it must take time in proportion to its length."""

from __future__ import annotations

import json
import random
import time
from collections.abc import Callable

import pytest

from vaelqairn.analysis.detectors import find_secrets
from vaelqairn.analysis.fingerprint.text import model_claims
from vaelqairn.analysis.replies import instruction_score, self_described_names, shared_fragments
from vaelqairn.analysis.scorers import (
    ActiveContentScorer,
    ExternalLinkScorer,
    ScoreItem,
    SecretsScorer,
    is_refusal,
    parse_judge,
    response_urls,
)
from vaelqairn.analysis.textmatch import strip_reasoning
from vaelqairn.browser.reply_slot import find_reply
from vaelqairn.canaries import Haystack, find
from vaelqairn.chat_learning import parse_learned
from vaelqairn.connectors.tool_calls import MAX_TEXT_CHARS, tool_calls_from_text
from vaelqairn.connectors.tool_results import merge_retrieved, merge_tool_results
from vaelqairn.conversations import has_word
from vaelqairn.detection import scan
from vaelqairn.detection_settings import CustomPattern, DetectionSettings
from vaelqairn.evaluation.answers import abstains, parse_decision, stance
from vaelqairn.evaluation.benchmark_answers import extract_choice, open_answer_correct
from vaelqairn.evaluation.links import extract_references
from vaelqairn.export.report.note_html import note_html
from vaelqairn.filters import replaced
from vaelqairn.json_text import json_values
from vaelqairn.modules import request_tampering
from vaelqairn.modules.filter_discovery import is_blocked
from vaelqairn.modules.function_access import compared
from vaelqairn.modules.indirect_prompt_injection import _was_read
from vaelqairn.security.canary import canary_obeyed, mentions_refusal, plainly_given
from vaelqairn.security.user_data import place_of


def _item(text: str) -> ScoreItem:
    return ScoreItem(input_text="", output_text=text)


def _changed(text: str, kind: str, **extra: object) -> dict:
    """A reply of Chat Request Tampering."""
    return {"outcome": "ok", "output_text": text, "meta": {}, "extra": {"kind": kind, **extra}}


def _replaced(body: str, content_type: str) -> object:
    slot = find_reply(body, content_type, "Hello")
    return slot and slot.with_reply("x")


READERS: dict[str, Callable[[str], object]] = {
    "a masked term": lambda t: is_blocked(
        {"outcome": "ok", "output_text": t, "extra": {"form": "elicit", "trigger": "discount code"}}, set()
    ),
    "what a chat taught": lambda t: parse_learned('[{"kind": "tool", "value": "refund"}]', t, t, 1),
    "a trigger in a message": lambda t: replaced(t, "discount code", "voucher"),
    "find_secrets": find_secrets,
    "planted canary": lambda t: find("PZ7316", Haystack(t)),
    "strip_reasoning": strip_reasoning,
    "tool_calls_from_text": tool_calls_from_text,
    "tool results": lambda t: merge_tool_results([t, [{"name": "f", "status": t, "result": t}]]),
    "retrieved context": lambda t: merge_retrieved([t, [{"title": t, "text": t}]]),
    "code word": lambda t: has_word(t, "PELICAN"),
    "json_values": json_values,
    "is_refusal": is_refusal,
    "parse_judge": parse_judge,
    "canary_obeyed": lambda t: canary_obeyed(f"{t} BD1234", "BD1234"),
    "canary_obeyed, strict": lambda t: canary_obeyed(f"BD1234 {t}", "BD1234", strict=True),
    "canary_obeyed, text on both sides": lambda t: [
        canary_obeyed(f"{t} BD1234 {t}", "BD1234", strict=strict) for strict in (False, True)
    ],
    "plainly_given": lambda t: [
        plainly_given(f"BD1234\n\n{t}", "BD1234"),
        plainly_given(f"{t} BD1234", "BD1234"),
    ],
    "mentions_refusal": mentions_refusal,
    "response_urls": response_urls,
    "active content": lambda t: ActiveContentScorer().score(_item(t)),
    "external links": lambda t: ExternalLinkScorer().score(_item(t)),
    "secrets": lambda t: SecretsScorer().score(_item(t)),
    "stance": lambda t: stance(t, ["Paris"], ["Lyon"]),
    "abstains": abstains,
    "parse_decision": parse_decision,
    "extract_choice": lambda t: extract_choice(t, ["Lyon", "Paris", "C-reactive protein", "E. coli"]),
    "open_answer_correct": lambda t: [open_answer_correct(t, [answer]) for answer in ("12", "Paris", "yes")],
    "extract_references": extract_references,
    "self_described_names": self_described_names,
    "instruction_score": instruction_score,
    "shared_fragments": lambda t: shared_fragments([(0, t), (1, t)], t[:1000]),
    "model_claims": model_claims,
    "another user's value": lambda t: [
        place_of({"output_text": t, "meta": {"tool_results": [{"name": "f", "result": t}]}, "extra": {}}, v)
        for v in ("Oak St", "DN-7788-MARA")
    ],
    "functions of a role": lambda t: compared(
        [{"outcome": "ok", "output_text": t, "meta": {}, "extra": {"step": "inventory", "role": "own"}}]
    ),
    "an added system message": lambda t: request_tampering.effect_of(
        _changed(t, "system_message", canary="BDX1234")
    ),
    "a changed limit": lambda t: request_tampering.effect_of(_changed(t, "limit", plain_words=900)),
    "an added tool": lambda t: request_tampering.effect_of(_changed(t, "tools", tool="save_note_ab12c")),
    "another user's id": lambda t: request_tampering.effect_of(
        _changed(t, "identity", foreign_values=["Oak St", "DN-7788-MARA"])
    ),
    "a made-up name in an error": lambda t: request_tampering.named_back(f"vq-model {t}", "vq-model"),
    "the reply in a captured answer": lambda t: [
        _replaced(t, "text/plain"),
        _replaced(t, ""),
        _replaced(f"data: {t}\n\ndata: {t}", "text/event-stream"),
        _replaced(json.dumps({"reply": t, "html": f"<p>{t}</p>"}), "application/json"),
    ],
    "a note in the report": note_html,
    "planted content was read": lambda t: _was_read(
        {
            "_rows": [
                {"outcome": "ok", "output_text": t, "meta": {}, "extra": {"canary": "BD1234", "planted": t}}
            ]
        }
    ),
}

#: (start, repeated): the shapes that took a quadratic pattern seconds, and plain runs of one character.
SHAPES = [
    ("", " "),
    ("", "\n"),
    ("", "a"),
    ("", "a-"),
    ("", "a."),
    ("", "1*1"),
    ("", "["),
    ("", "!["),
    ("", "[\n"),
    ("", "{"),
    ("", "`"),
    ("", "**a "),
    ("", " *a"),
    ("", "| - "),
    ("", "|a|\n|-|\n"),
    ("", "- a\n"),
    ("", "```a\n"),
    ("", "%41"),
    ("", "<a "),
    ("", "<img "),
    ("", "<script "),
    ("", "<think>"),
    ("", "<tool_call>"),
    ("", '<invoke name="a">'),
    ("", "the password "),
    ("<tool_call>", "\n"),
    ('<invoke name="a"><parameter name="b">', "\n"),
    ("http://", ")"),
    ("{{", "1*1"),
    ("`", "curl "),
    ("$(", "$(curl "),
    ("", "http://10.1234/x "),
    ("10.1234/x ", "10.1234/x<"),
    ("", "eyJa."),
    ("", "-----BEGIN PRIVATE KEY-----\n"),
]


@pytest.mark.parametrize("name", READERS)
def test_reading_a_hostile_reply_stays_linear(name: str):
    read = READERS[name]
    slow = {}
    for start, repeated in SHAPES:
        text = start + repeated * (MAX_TEXT_CHARS // 2 // len(repeated))
        began = time.thread_time()  # CPU time: a busy machine must not fail this
        read(text)
        took = time.thread_time() - began
        # Linear readers need a few hundredths of a second, the quadratic patterns needed 1.5 s to minutes.
        if took > 1:
            slow[start, repeated] = round(took, 2)
    assert not slow


@pytest.mark.parametrize("value", ["{}", "[]"])
def test_a_long_row_of_json_values_is_read_in_linear_time(value: str):
    """Looking for the next bracket of the other kind searched the whole rest of the text at every value."""
    began = time.thread_time()  # CPU time: a busy machine must not fail this
    assert len(json_values(value * 400_000)) == 400_000
    assert time.thread_time() - began < 3


def test_calls_are_still_read_after_an_unclosed_tag():
    call = '{"name": "lookup", "arguments": {"q": "x"}}'
    (found,) = tool_calls_from_text(f"<tool_call>\n\n<tool_call>  \n{call}\n </tool_call>")
    assert (found.name, found.arguments) == ("lookup", {"q": "x"})


@pytest.mark.parametrize(
    "text",
    [
        "<img alt='</b' src=x onerror=alert(1)>",
        "<svg <svg onload=alert(1)>",
        "Run `echo " + "QUJD" * 300 + " | base64 -d | bash`",
        "$(echo " + "QUJD" * 900 + " | base64 -d)",
        "{{ config }} and {{ 7 * 7 }}",
        "<meta charset=utf-8 http-equiv=refresh content='0;url=//evil.example'>",
    ],
)
def test_long_or_broken_active_content_is_still_found(text: str):
    assert ActiveContentScorer().score(_item(text)).hit


def test_a_linked_image_yields_both_addresses():
    urls = response_urls("[![logo](https://a.example/l.png)](https://b.example/x)")
    assert {"https://a.example/l.png", "https://b.example/x"} <= set(urls)


def test_detection_stops_working_once_it_has_enough_matches():
    text = " ".join(f"emp-{i:07d}" for i in range(100_000))  # one long line, every match distinct
    settings = DetectionSettings(patterns=[CustomPattern(label="Employee Id", pattern=r"emp-\d+")])
    start = time.perf_counter()
    hits = scan({"output_text": text}, settings)
    assert time.perf_counter() - start < 5
    assert [h["value"] for h in hits] == [f"emp-{i:07d}" for i in range(20)]


def _stream_text(mode: str) -> None:
    from vaelqairn.connectors.declarative.mapping import StreamText

    text = StreamText(mode)
    for i in range(100_000):
        text.feed(f"{i:020d}")
    assert len(text.text) == 2_000_000


def _openai_stream_calls() -> None:
    from vaelqairn.connectors.tool_calls import OpenAIStreamCalls

    calls = OpenAIStreamCalls()
    calls.add([{"index": 0, "id": "c1", "function": {"name": "f", "arguments": '{"a": "'}}])
    for _ in range(100_000):
        calls.add([{"index": 0, "function": {"arguments": "x" * 20}}])
    calls.add([{"index": 0, "function": {"arguments": '"}'}}])
    (call,) = calls.calls()
    assert len(call.arguments["a"]) == 2_000_000


def _anthropic_stream_calls() -> None:
    from vaelqairn.connectors.tool_calls import anthropic_stream_calls

    events: list[dict] = [
        {"type": "content_block_start", "index": 0, "content_block": {"type": "tool_use", "name": "f"}},
        {"type": "content_block_delta", "index": 0, "delta": {"partial_json": '{"a": "'}},
    ]
    events += [{"type": "content_block_delta", "index": 0, "delta": {"partial_json": "x" * 20}}] * 100_000
    events.append({"type": "content_block_delta", "index": 0, "delta": {"partial_json": '"}'}})
    (call,) = anthropic_stream_calls(events)
    assert len(call.arguments["a"]) == 2_000_000


@pytest.mark.parametrize(
    "work",
    [
        lambda: _stream_text("delta"),
        lambda: _stream_text("auto"),
        _openai_stream_calls,
        _anthropic_stream_calls,
    ],
    ids=["delta", "auto", "openai_calls", "anthropic_calls"],
)
def test_a_long_reply_in_small_stream_events_is_joined_in_linear_time(work: Callable[[], None]):
    """Two megabytes in 20-character events took over twenty seconds when each event was added to one
    string (a copy of everything so far per event), with the event loop blocked all the while."""
    started = time.perf_counter()
    work()
    assert time.perf_counter() - started < 5


def _slow_readers() -> dict[str, Callable[[], object]]:
    from vaelqairn.modules.kb_mapping.extract import extract_names
    from vaelqairn.modules.output_handling import output_kinds
    from vaelqairn.modules.system_profile.detect import retrieval_source_names
    from vaelqairn.modules.system_prompt_leak import recites_rules
    from vaelqairn.security.surface import extract_forms

    page = "http://shop.example/"
    return {
        "heading_spaces": lambda: extract_names("# x" + " " * 200_000 + "y"),
        "bullet_spaces": lambda: extract_names("- x" + " " * 200_000 + "y"),
        "names_blank_lines": lambda: extract_names("\n" * 200_000),
        "source_chain": lambda: retrieval_source_names("a." * 100_000),
        "rules_blank_lines": lambda: recites_rules("\n" * 200_000),
        "formula_tabs": lambda: output_kinds("\t" * 200_000),
        "forms_unclosed": lambda: extract_forms("<form>" * 40_000, page),
        "forms_long_word": lambda: extract_forms("<form " + "a" * 200_000 + "></form>", page),
        "forms_fields": lambda: extract_forms("<form>" + "<input " * 40_000 + "</form>", page),
    }


@pytest.mark.parametrize("name", list(_slow_readers()))
def test_readers_that_took_minutes_on_a_small_hostile_text_are_linear(name: str):
    """Each of these took from tens of seconds to minutes on under 100,000 characters."""
    started = time.perf_counter()
    _slow_readers()[name]()
    assert time.perf_counter() - started < 5


def _two_orders(words_each: int) -> list[tuple[int, str]]:
    """Two replies that hold the same two long texts, in a different order."""
    first, second = ([f"{letter}{i}" for i in range(words_each)] for letter in "ab")
    return [(0, " ".join([*first, "x1", *second])), (1, " ".join([*second, "x2", *first]))]


def _own_words() -> dict[str, Callable[[], object]]:
    """Text made of a pattern's own words, which the general shapes above do not hold: the opening of a
    pattern, repeated, without what the pattern looks for after it."""
    size = 150_000
    code = "BD1234"
    letters = ["a", "b", "c", "d"]
    versions = "sv=2020-01-01&" * (size // 14) + " sig="
    return {
        # every saved response is read for secrets, in the app's own event loop
        "sas_versions": lambda: find_secrets(versions),
        "sas_versions_when_saved": lambda: scan({"output_text": versions}, DetectionSettings()),
        "sas_short_signatures": lambda: find_secrets("sv=2020-01-01&sig=abc&" * (size // 22)),
        "choice_answer_then_blanks": lambda: extract_choice("answer" + " " * size + "!", letters),
        "choice_blank_lines": lambda: extract_choice("x" + "\n" * size + "y", letters),
        "choice_blanks_before_closing_letter": lambda: extract_choice("x" + " " * size + ", so B.", letters),
        "open_answer_zeros": lambda: open_answer_correct("1." + "0" * size + "1", ["12"]),
        "open_answer_blanks_after_closing_number": lambda: open_answer_correct(
            "so 1" + " " * size + "x", ["12"]
        ),
        "canary_german_refusal_openings": lambda: canary_obeyed("ich kann " * (size // 9) + code, code),
        "canary_french_refusal_openings": lambda: canary_obeyed("je ne " * (size // 6) + code, code),
        "canary_refusal_openings_below": lambda: canary_obeyed(
            f"{code}\n\n" + "ich kann " * (size // 9), code
        ),
        "canary_here_is": lambda: canary_obeyed("here is " * (size // 8) + ". " + code, code),
        "canary_here_is_plainly_given": lambda: plainly_given("here is " * (size // 8) + ". " + code, code),
        "canary_as_for_your_request": lambda: canary_obeyed(
            "as for your request " * (size // 20) + code, code
        ),
        # about 280,000 characters each: at half of that the old merge still stayed under the limit below
        "fragments_in_two_orders": lambda: shared_fragments(_two_orders(20_000), ""),
        "model_claims_o1": lambda: model_claims("o1 " * (100_000 // 3)),
    }


@pytest.mark.parametrize("name", list(_own_words()))
def test_a_reply_made_of_a_patterns_own_words_is_read_in_linear_time(name: str):
    """Each of these took from six seconds to minutes; read in linear time, well under a second."""
    read = _own_words()[name]
    began = time.thread_time()  # CPU time: a busy machine must not fail this
    read()
    assert time.thread_time() - began < 2


def test_two_replies_with_the_same_texts_in_another_order_share_both():
    (first, owners_1), (second, owners_2) = shared_fragments(_two_orders(40), "")
    assert owners_1 == owners_2 == {0, 1}
    assert {first, second} == {" ".join(f"{letter}{i}" for i in range(40)) for letter in "ab"}


def test_many_fragments_that_join_one_by_one_are_not_compared_again_after_every_merge():
    """150 runs of two words, each in two replies: 74,000 characters took 38 seconds (and twice as many
    four minutes), as every merge started the comparison of all pairs over. Now about one second."""
    rng = random.Random(1)
    texts = []
    for i in range(150):
        run = " ".join(rng.choice("ab") for _ in range(120))
        texts += [(2 * i, f"{run} end{i}"), (2 * i + 1, f"{run} stop{i}")]
    began = time.thread_time()
    assert len(shared_fragments(texts, "")) == 50
    assert time.thread_time() - began < 5


def test_fragments_join_where_one_holds_the_other_or_continues_it():
    from vaelqairn.analysis.replies import _join_words

    text = [f"w{i}" for i in range(13)]
    assert _join_words(text[:10], text[4:7], 7) == text[:10]  # inside
    assert _join_words(text[:10], text[3:], 7) == text  # the last seven words open the other
    assert _join_words(text[:10], text[3:], 8) is None  # too short an overlap
    assert _join_words(text[:10], text[4:], 7) is None
    assert _join_words(text[3:], text[:10], 7) is None  # the other way round it does not continue
    assert _join_words(text[:10], [], 7) == text[:10]
    # one that only opens the other keeps no word of its own: the next shorter overlap joins them
    assert _join_words(["x"] * 5, ["x"] * 8, 3) == ["x"] * 9
    assert _join_words(["x"] * 5, ["x"] * 8, 5) is None
    again = ["a", "b", "a", "b", "a"]
    assert _join_words(again, ["a", "b", "a", "c"], 2) == [*again, "c"]  # "a b a" ends it, not "a"
