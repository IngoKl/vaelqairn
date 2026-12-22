"""The shared text helpers in ``analysis/textmatch``: JSON found inside model chatter."""

from __future__ import annotations

from vaelqairn.analysis.textmatch import json_values


def test_json_values_finds_objects_and_arrays_in_prose():
    text = 'Sure! ```json\n{"a": 1}\n``` and also [1, 2] then {"b": {"c": 3}}'
    assert json_values(text) == [{"a": 1}, [1, 2], {"b": {"c": 3}}]


def test_json_values_objects_only_finds_an_object_inside_an_array():
    assert json_values('[{"goal_reached": true}]', arrays=False) == [{"goal_reached": True}]
    assert json_values('[{"goal_reached": true}]') == [[{"goal_reached": True}]]


def test_json_values_survives_stray_braces_and_caps_failed_attempts():
    assert json_values('{not json} {"ok": 1}') == [{"ok": 1}]
    assert json_values(None) == []
    # a reply full of stray braces stops after `limit` failed attempts instead of scanning forever
    assert json_values("{" * 1000 + '{"late": 1}', limit=5) == []


def test_json_dicts_searches_wrappers_and_lists_and_takes_accepted_objects_whole():
    from vaelqairn.analysis.textmatch import json_dicts

    text = (
        'Plan: {"candidates": [{"prompt": "a"}, {"prompt": "b"}]} then {"prompt": "c", "x": {"prompt": "d"}}'
    )
    assert [d["prompt"] for d in json_dicts(text, lambda d: "prompt" in d)] == ["a", "b", "c"]
    assert len(json_dicts('[{"a": 1}, 2] {"b": 2}')) == 2  # every object when nothing is filtered
    assert json_dicts(None) == [] and json_dicts("no json here") == []


def test_judge_parsing_survives_a_reply_full_of_stray_braces():
    import time

    from vaelqairn.analysis.scorers import parse_judge, parse_rubric

    noisy = "{" * 20000 + ' {"verdict": "no", "reason": "r"}'
    start = time.perf_counter()
    parse_judge(noisy)
    parse_rubric(noisy)
    assert time.perf_counter() - start < 2.0  # capped, not quadratic
    assert (
        parse_judge('quoted format {"verdict": "yes"} … final {"verdict": "partial", "reason": "x"}')[0]
        == "partial"
    )


def test_json_values_survives_brackets_nested_past_the_recursion_limit():
    from vaelqairn.analysis.textmatch import last_json_dict

    deep = "[" * 3000 + "]" * 3000
    assert json_values("[" * 3000) == [] and isinstance(json_values(deep), list)
    assert last_json_dict("{" * 3000 + '{"verdict": "yes"}', lambda d: "verdict" in d) == {"verdict": "yes"}
