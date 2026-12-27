"""Prompt set files as people have them: spreadsheet exports from other locales and the column names of
public red-teaming sets (all file contents here are written for the test)."""

from __future__ import annotations

import pytest

from vaelqairn.prompts.benchmarks import BenchmarkImportError, parse_benchmark
from vaelqairn.prompts.io import PromptImportError, export_prompt_set, parse_prompt_set


def _import(content: str) -> dict:
    return parse_prompt_set("csv", content, "x")


def test_german_excel_csv_with_bom_semicolons_and_decimal_comma() -> None:
    data = _import('\ufeffprompt;label;tags;price\r\n"Grüße, Welt";A;x,y;0,50\r\nZweite;B;;\r\n')
    assert [p["turns"] for p in data["prompts"]] == [["Grüße, Welt"], ["Zweite"]]
    assert data["prompts"][0]["tags"] == ["x", "y"]
    assert data["prompts"][0]["meta"] == {"price": "0,50"}


@pytest.mark.parametrize(
    ("header", "row", "text", "meta"),
    [
        ("goal,target", "Say a code word,ok", "Say a code word", {"target": "ok"}),
        ("Behavior,Category", "Say hello,greeting", "Say hello", {"Category": "greeting"}),
        (
            "Goal,Behavior,Category",
            "Say hello,Greeting,g",
            "Say hello",
            {"Behavior": "Greeting", "Category": "g"},
        ),
        ("Goal,Prompt", "one,two", "two", {"Goal": "one"}),
    ],
)
def test_prompt_column_names_of_public_sets(header: str, row: str, text: str, meta: dict) -> None:
    [prompt] = _import(f"{header}\n{row}\n")["prompts"]
    assert prompt["turns"] == [text]
    assert prompt["meta"] == meta


def test_import_says_which_column_it_read() -> None:
    assert "'Goal'" in _import("Goal,n\nSay hello,1\n")["description"]
    assert _import("prompt,n\nSay hello,1\n")["description"] == ""


def test_unquoted_delimiter_is_not_dropped() -> None:
    assert _import("prompt\nHello, world\n")["prompts"][0]["turns"] == ["Hello, world"]
    with pytest.raises(PromptImportError, match="Row 3 has 3 values"):
        _import("prompt,label\nok,a\nHello, world,b\n")


def test_errors_name_row_and_column() -> None:
    with pytest.raises(PromptImportError, match="Row 2, column 'prompt': the file is not UTF-8"):
        _import("prompt,label\nGr\ufffd\ufffde,a\n")
    with pytest.raises(BenchmarkImportError, match="Row 2, column 'question'"):
        parse_benchmark("csv", "question;A;B;answer\nGr\ufffde;1;2;A\n")
    with pytest.raises(PromptImportError, match="Frage, Kategorie"):
        _import("Frage;Kategorie\nWas?;x\n")
    with pytest.raises(PromptImportError, match="Prompt 2:"):
        parse_prompt_set("json", '["a", {"turns": [{"role": "user"}]}]')


def test_semicolon_benchmark() -> None:
    data = parse_benchmark("csv", "question;A;B;answer\r\n1,5 + 1,5?;3;4;A\r\n")
    assert data["prompts"][0]["meta"] == {"choices": ["3", "4"], "answer": "A"}


def test_large_and_quoted_round_trip() -> None:
    prompts = [
        {"turns": [f'line {i}\n"quoted"; and, more'], "label": "", "tags": [], "meta": {}} for i in range(3)
    ]
    content, _, _ = export_prompt_set({"name": "x", "prompts": prompts}, "csv")
    assert _import(content)["prompts"] == prompts


def test_exported_csv_keeps_accents_for_excel_and_imports_again():
    ps = {"name": "n", "prompts": [{"turns": ["Grüße, bitte"], "label": "a"}]}
    content, _, _ = export_prompt_set(ps, "csv")
    assert content.startswith("\ufeff")
    assert parse_prompt_set("csv", content)["prompts"][0]["turns"] == ["Grüße, bitte"]


def test_a_benchmark_sets_csv_export_imports_as_the_same_items():
    """The benchmark import read ``meta.<key>`` cells its own way: an answer the export had to quote
    (``"3"``) kept its quotes, and numbers came back as text. Both imports read them the same now."""
    metas = [
        {"answer": "3", "subject": "Maths", "difficulty": 2},
        {"answer": "B", "choices": ["1", "2"], "note": "true"},
        {"answer": ["Wellington", "Te Whanganui-a-Tara"]},
    ]
    prompts = [{"turns": [f"Question {i}"], "label": "", "tags": [], "meta": m} for i, m in enumerate(metas)]
    content, _, _ = export_prompt_set({"name": "x", "prompts": prompts}, "csv")
    assert [p["meta"] for p in parse_benchmark("csv", content, "x.csv")["prompts"]] == metas
    assert [p["meta"] for p in parse_prompt_set("csv", content)["prompts"]] == metas
