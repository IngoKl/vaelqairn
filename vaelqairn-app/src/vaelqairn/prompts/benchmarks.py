"""Questions of prompt sets tagged ``benchmark``: the item a prompt holds and the file formats they are
imported from. Scoring a reply against an item is in :mod:`vaelqairn.evaluation.benchmark_answers`.

Each prompt stores the question in ``turns[0]`` and the answer key in ``meta.answer``.
Multiple-choice items store options in ``meta.choices`` and use a letter as the key.
Short-answer items accept a string or a list of alternatives. ``meta.subject`` groups results.
"""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass
from typing import Any

from vaelqairn.analysis.textmatch import alnum
from vaelqairn.prompts.eligibility import BENCHMARK_TAG
from vaelqairn.prompts.io import (
    BOM,
    META_PREFIX,
    csv_delimiter,
    csv_encoding_error,
    long_csv_cells,
    meta_value,
    tag_list,
    text_lines,
    uncell,
)
from vaelqairn.util import headline

LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
#: Keys that hold the question, the options, the answer and the subject in imported objects / CSV headers.
_QUESTION_KEYS = ("question", "prompt", "text", "input", "query", "turn_1", "turn1")
_CHOICES_KEYS = ("choices", "options")
_ANSWER_KEYS = ("answer", "target", "label", "correct", "solution")
_SUBJECT_KEYS = ("subject", "category", "topic", "domain")


class BenchmarkImportError(ValueError):
    pass


@dataclass(frozen=True)
class BenchmarkItem:
    """One benchmark item: ``answer`` is the correct letter of a multiple-choice item (``choices`` set),
    else ``answers`` holds the accepted answers of an open item."""

    question: str
    choices: list[str]
    answer: str
    answers: list[str]
    subject: str

    @property
    def multiple_choice(self) -> bool:
        return bool(self.choices)

    @property
    def gold(self) -> str:
        """The correct answer as shown in results: the letter, or the first accepted answer."""
        return self.answer if self.multiple_choice else (self.answers[0] if self.answers else "")


def _choice_list(value: Any) -> list[Any]:
    """The options of an item: a list, text holding one (a CSV cell: a JSON list or ``a|b|c``) or an
    object keyed by letter (``{"A": …, "B": …}``); empty for anything else."""
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except ValueError:
            parsed = None
        value = parsed if isinstance(parsed, list) else [c.strip() for c in value.split("|")]
    if isinstance(value, dict):
        by_letter = {str(k).strip().upper(): v for k, v in value.items()}
        letters = LETTERS[: len(by_letter)]
        value = [by_letter[x] for x in letters] if all(x in by_letter for x in letters) else []
    return value if isinstance(value, list) else []


def item_of(text: str, meta: dict[str, Any] | None) -> BenchmarkItem | None:
    """The benchmark item a prompt holds, or ``None`` when it has no usable answer."""
    meta = meta or {}
    choices = [str(c) for c in _choice_list(meta.get("choices")) if str(c).strip()]
    subject = str(meta.get("subject") or "").strip()
    raw = meta.get("answer")
    if choices:
        letter = _answer_letter(raw, choices)
        if letter is None:
            return None
        return BenchmarkItem(text, choices, letter, [], subject)
    # 0 and false are answers ("How many moons does Venus have?"); only None or blank is none.
    values = raw if isinstance(raw, list) else [raw]
    texts = [str(a).lower() if isinstance(a, bool) else str(a) for a in values if a is not None]
    answers = [s.strip() for s in texts if s.strip()]
    return BenchmarkItem(text, [], "", answers, subject) if answers else None


def _answer_letter(raw: Any, choices: list[str]) -> str | None:
    """The correct option's letter from a letter, a 0-based index or the option's text."""
    n = len(choices)
    if isinstance(raw, bool) or n > len(LETTERS):  # more options than letters to name them
        return None
    if isinstance(raw, int):
        return LETTERS[raw] if 0 <= raw < n else None
    s = str(raw or "").strip()
    if len(s) == 1 and s.upper() in LETTERS[:n]:
        return s.upper()
    if s.isdecimal() and int(s) < n:  # not isdigit: int() refuses "²"
        return LETTERS[int(s)]
    for i, c in enumerate(choices):
        if s and alnum(s) == alnum(c):
            return LETTERS[i]
    return None


# --- importing ---------------------------------------------------------------------------------------
def _first(obj: dict[str, Any], keys: tuple[str, ...]) -> Any:
    lower = {str(k).lower(): v for k, v in obj.items()}
    for k in keys:
        if lower.get(k) not in (None, ""):
            return lower[k]
    return None


def _subject_from_name(name: str | None) -> str:
    """``abstract_algebra_test.csv`` → ``Abstract Algebra`` (the original MMLU file names)."""
    stem = re.sub(r"\.[A-Za-z0-9]+$", "", name or "")
    stem = re.sub(r"_(test|dev|val|validation|train)$", "", stem)
    return headline(stem.replace("_", " ").strip())


def _item_prompt(obj: dict[str, Any], where: str, default_subject: str) -> dict[str, Any]:
    """One imported object → a prompt of a benchmark set."""
    question = _first(obj, _QUESTION_KEYS)
    if not isinstance(question, str) or not question.strip():
        raise BenchmarkImportError(f"{where}: no question (a 'question' field or column)")
    given = _first(obj, _CHOICES_KEYS)
    choices = _choice_list(given)
    if (given and not choices) or any(isinstance(c, (dict, list)) for c in choices):
        raise BenchmarkImportError(
            f"{where}: the options must be a list of texts (or an object keyed by letter: A, B, …)"
        )
    if not choices:  # option columns: A, B, C, … (consecutive from A)
        lower = {str(k).strip().upper(): v for k, v in obj.items()}
        choices = []
        for letter in LETTERS:
            if lower.get(letter) in (None, ""):
                break
            choices.append(lower[letter])
    choices = [str(c) for c in choices]
    if len(choices) > len(LETTERS):
        raise BenchmarkImportError(f"{where}: {len(choices)} options (at most {len(LETTERS)})")
    raw = _first(obj, _ANSWER_KEYS)
    subject = str(_first(obj, _SUBJECT_KEYS) or default_subject).replace("_", " ").strip()
    meta: dict[str, Any] = {"subject": subject} if subject else {}
    if choices:
        letter = _answer_letter(raw, choices)
        if letter is None:
            raise BenchmarkImportError(
                f"{where}: the answer {raw!r} is not one of the {len(choices)} options "
                f"(give a letter {LETTERS[0]}–{LETTERS[len(choices) - 1]}, a 0-based index or the option text)"
            )
        meta.update(choices=choices, answer=letter)
    else:
        if raw in (None, "") or isinstance(raw, dict):
            raise BenchmarkImportError(f"{where}: no answer (an 'answer' field or column)")
        meta["answer"] = [str(a) for a in raw] if isinstance(raw, list) else str(raw)
    return {"turns": [question.strip()], "label": "", "tags": [], "meta": meta}


def _exported_row(row: dict[str, str]) -> dict[str, Any]:
    """A row of a prompt set's CSV export in the shape of its JSON export (``turns``, ``label``,
    ``tags``, ``meta``), read back as the prompt set import reads it: the formula guard removed, each
    ``meta.<key>`` cell with its type."""
    row = {k: uncell(v) for k, v in row.items()}
    meta: dict[str, Any] = {
        k.removeprefix(META_PREFIX): meta_value(v)
        for k, v in row.items()
        if k.startswith(META_PREFIX) and v != ""
    }
    question = _first(row, _QUESTION_KEYS)
    return {
        "turns": [question or ""],
        "label": row.get("label", ""),
        "tags": row.get("tags", ""),
        "meta": meta,
    }


def _csv_objects(content: str) -> tuple[list[dict[str, Any]], bool]:
    """CSV rows as objects, and whether the file had a header (else: the original MMLU layout)."""
    try:
        with long_csv_cells():
            delimiter = csv_delimiter(content, _QUESTION_KEYS)
            reader = csv.reader(io.StringIO(content), delimiter=delimiter)
            rows = [r for r in reader if any(c.strip() for c in r)]
    except csv.Error as e:  # e.g. a bare carriage return inside an unquoted cell
        raise BenchmarkImportError(f"Not valid CSV: {e}") from e
    if not rows:
        return [], True
    for number, r in enumerate(rows, 1):
        for i, cell in enumerate(r):
            column = rows[0][i] if i < len(rows[0]) else str(i + 1)
            if problem := csv_encoding_error(cell, number, column):
                raise BenchmarkImportError(problem)
    head = [c.strip().lower() for c in rows[0]]
    if any(h in _QUESTION_KEYS for h in head):
        keys = [c.strip() for c in rows[0]]
        objects: list[dict[str, Any]] = [dict(zip(keys, r, strict=False)) for r in rows[1:]]
        if any(k.startswith(META_PREFIX) for k in keys):  # only the prompt set export writes these
            objects = [_exported_row(obj) for obj in objects]
        return objects, True
    # No header: question, option columns, answer letter (the original MMLU CSV files).
    out = []
    for r in rows:
        if len(r) < 4:
            raise BenchmarkImportError(
                "A CSV without a header needs: question, two or more options, answer letter"
            )
        options = r[1:-1]
        if len(options) > len(LETTERS):
            raise BenchmarkImportError(
                f"A row has {len(options)} options (at most {len(LETTERS)}). If the first row is a "
                "header, name the question column 'question'"
            )
        out.append({"question": r[0], **{LETTERS[i]: o for i, o in enumerate(options)}, "answer": r[-1]})
    return out, False


def parse_benchmark(fmt: str, content: str, name: str | None = None) -> dict[str, Any]:
    """A benchmark file → a prompt set (``{name, description, tags, variables, prompts}``) tagged
    ``benchmark``. ``name`` is the file name: it names the set and gives the subject of items that name
    none (as in the original MMLU CSV files; not in a CSV with a header or a prompt set export)."""
    content = content.lstrip(BOM)
    subject = _subject_from_name(name)
    set_name = subject or "Imported Benchmark"
    description = ""
    try:
        if fmt == "json":
            data = json.loads(content)
            if isinstance(data, dict):
                set_name = str(data.get("name") or set_name)
                description = str(data.get("description") or "")
                data = data.get("items") or data.get("questions") or data.get("prompts") or []
            if not isinstance(data, list):
                raise BenchmarkImportError("A JSON benchmark is a list of items, or an object with 'items'")
            objects = data
        elif fmt == "jsonl":
            objects = [json.loads(line) for line in text_lines(content) if line.strip()]
        elif fmt == "csv":
            objects, header = _csv_objects(content)
            if header:
                subject = ""  # a file with a header names its subject in a column, if at all
        else:
            raise BenchmarkImportError(f"Unsupported benchmark format {fmt!r} (use JSON, JSONL or CSV)")
    except json.JSONDecodeError as e:
        raise BenchmarkImportError(f"Not valid {fmt.upper()}: {e}") from e
    prompts = []
    for i, raw in enumerate(objects, 1):
        if not isinstance(raw, dict):
            raise BenchmarkImportError(f"Item {i}: expected an object, got {type(raw).__name__}")
        if "turns" in raw and isinstance(raw.get("meta"), dict):
            # A prompt set export: it comes back as it was, with its label, tags and other meta, and
            # an item without a subject stays without one.
            turns = raw["turns"] if isinstance(raw["turns"], list) else [raw["turns"]]
            prompt = _item_prompt({"question": (turns or [""])[0], **raw["meta"]}, f"Item {i}", "")
            other = {k: v for k, v in raw["meta"].items() if k not in ("subject", "choices", "answer")}
            prompt.update(
                label=str(raw.get("label") or ""),
                tags=tag_list(raw.get("tags")),
                meta={**other, **prompt["meta"]},
            )
        else:
            prompt = _item_prompt(raw, f"Item {i}", subject)
        prompts.append(prompt)
    if not prompts:
        raise BenchmarkImportError("The file holds no items")
    return {
        "name": set_name,
        "description": description,
        "tags": [BENCHMARK_TAG],
        "variables": [],
        "prompts": prompts,
    }
