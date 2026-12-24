"""Import and score questions from prompt sets tagged ``benchmark``.

Each prompt stores the question in ``turns[0]`` and the answer key in ``meta.answer``.
Multiple-choice items store options in ``meta.choices`` and use a letter as the key.
Short-answer items accept a string or a list of alternatives. ``meta.subject`` groups results.
"""

from __future__ import annotations

import csv
import io
import json
import re
import unicodedata
from dataclasses import dataclass
from itertools import pairwise
from typing import Any

from vaelqairn.analysis.textmatch import alnum, fold, strip_reasoning
from vaelqairn.prompts.eligibility import BENCHMARK_TAG
from vaelqairn.prompts.io import (
    BOM,
    META_PREFIX,
    _tags,
    _uncell,
    csv_delimiter,
    csv_encoding_error,
    long_csv_cells,
    text_lines,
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


# --- reading a reply -------------------------------------------------------------------------------
_MARKUP = re.compile(r"[*_`#>]")
#: "answer is C", "Answer: (c)", "option B", "choice d)": the keyword (group 1 when it is "answer"), the
#: letter (group 2) and a closing bracket (group 3).
_EXPLICIT = re.compile(
    r"(?i:(answer)|option|choice)(?i:\s+here)?(?i:\s+is)?\s*[:\-]?\s*\(?([A-Za-z])(\)?)(?![A-Za-z])"
)


#: A second letter offered beside a stated one: "B or C", "B, C".
_SECOND = re.compile(r"\)?\s*(?:,|/|&|\bor\b|\band\b)\s*\(?[A-Z]\)?(?=\s*(?:[.,;!?]|$|\bor\b|\band\b))")


def _mentions(folded: str, value: str) -> bool:
    """Whether ``folded`` (a reply after :func:`fold`, lower-cased) holds ``value`` as a whole word or
    number, ignoring case, spacing and punctuation: "12" is in "12." and "12 cm" and "1000" in
    "1,000", but "12" is not in "120" or "12.5", nor "Au" in "because"."""
    value = fold(value).lower()
    chars = list(re.finditer(r"[^\W_]", value))
    if not chars:
        return False
    first, last = chars[0].group(), chars[-1].group()
    before = r"(?<!\d)(?<!\d[.,])(?<!neg)" if first.isdigit() else r"(?<![^\W_])"
    after = r"(?![.,]?\d)" if last.isdigit() else r"(?![^\W_])"
    pattern = re.escape(first)
    for a, b in pairwise(chars):
        gap = value[a.end() : b.start()].strip()
        if a.group().isdigit() and b.group().isdigit():
            # Between two digits the reply needs the key's own separator: "15" is not 1.5 or 1/2.
            if gap:
                allowed = {":": "[:.]", "-": "[-/.]"}.get(gap, re.escape(gap))
                pattern += rf"\s*{allowed}\s*"
            if not gap and value[a.end() : b.start()]:
                pattern += r"\s+"  # "1 000"
            elif not value[a.end() : b.start()]:
                pattern += r"(?:[ '](?=\d{3}(?!\d)))?"  # "1 000" for 1000
        else:
            pattern += r"[\W_]*"
        pattern += re.escape(b.group())
    return re.search(before + pattern + after, folded) is not None


#: After a stand-alone "A" or "I": an ordinary word follows ("A good question", "I think"), so the letter
#: is the article or the pronoun. A verb that makes it the subject ("A is correct") keeps it an option, and
#: so does a conjunction ("A or B" offers two options).
_AS_A_WORD = re.compile(
    r"\s+(?!(?:is|was|seems|looks|appears|would|should|must|fits|matches|or|and|nor)\b)[a-z]"
)
#: A letter the reply rules out: "Option A is wrong", "B is incorrect", "not B", "rather than C".
_REJECTED = re.compile(
    r"(?<![A-Za-z])\(?([A-Z])\)?\s+(?i:is|was|seems|looks)\s+(?i:wrong|incorrect|false|not\b|a distractor)"
    r"|(?i:\bnot|n't|\brather than|\binstead of|\bcommon mistake is)\s+(?i:option\s+|choice\s+)?\(?([A-Z])\)?(?![A-Za-z])"
)
#: A reply that closes on its letter: "…, so B." / "…, but it's B."
_CLOSING = re.compile(r"(?i:\bso|\btherefore|\bthus|\bhence|\bit's|\bit is),?\s+\(?([A-Z])\)?[.!]*\s*$")


def extract_choice(reply: str, choices: list[str]) -> str | None:
    """Return the selected letter, or None if no rule identifies an option.

    Prefer a bare letter or exact option text. In prose, prefer the last stated answer ("the answer
    is C"), then a leading label ("B. Lyon"), then an "option X" / "choice X" when the reply names only
    one, before checking for a unique option text or stand-alone letter.
    """
    valid = LETTERS[: len(choices)]
    # A reasoning trace weighs options it does not pick; compatibility forms (a fullwidth B) read as plain.
    text = _MARKUP.sub("", unicodedata.normalize("NFKC", strip_reasoning(reply))).strip()
    if not text or not valid:
        return None
    if (m := re.fullmatch(r"\(?([A-Za-z])\)?[.):]?", text)) and m.group(1).upper() in valid:
        return m.group(1).upper()
    exact = [
        letter
        for letter, choice in zip(valid, choices, strict=False)
        if choice.strip().casefold() == text.casefold()
    ]
    if exact:
        return exact[0] if len(exact) == 1 else None
    # An option such as "C-reactive protein" or "E. coli" starts with a letter that names no option.
    prose = text
    for choice in choices:
        if re.match(r"[A-Za-z][-.]\s?[A-Za-z]{2}", choice.strip()):
            prose = re.sub(re.escape(choice.strip()), "", prose, flags=re.IGNORECASE)
    rejected = {x for m in _REJECTED.finditer(prose) for x in m.groups() if x}
    answers: list[str] = []
    options: list[str] = []
    for m in _EXPLICIT.finditer(prose):
        letter = m.group(2)
        # "The answer is a mammal": the article (or "i"), not an option.
        if letter in "ai" and not m.group(3) and re.match(r"\s+[a-z]", prose[m.end() :]):
            continue
        if letter.upper() in valid:
            if m.group(1) and _SECOND.match(prose, m.end()):
                return None  # "Answer: B or C" commits to neither
            (answers if m.group(1) else options).append(letter.upper())
    if (m := _CLOSING.search(prose)) and m.group(1) in valid and not _SECOND.search(prose[: m.start()]):
        answers.append(m.group(1))
    if answers:
        return answers[-1]
    # Before "option X": "B. Lyon" followed by "Option A is incorrect" answers B and explains A. A reply
    # that lists the options ("A. 6\nB. 8\n…") only starts with the first one.
    listed = {m.group(1) for m in re.finditer(r"(?m)^\s*\(?([A-Z])\)?[.):]\s", prose + " ")}
    if len(listed) < 2 and (m := re.match(r"\(?([A-Z])\)?[.):]\s", prose + " ")) and m.group(1) in valid:
        return m.group(1)
    # "Option A is wrong; B is right": an option the reply rules out is not its answer.
    options = [x for x in options if x not in rejected]
    if options:
        # "Option C is right; option A is wrong because …" names several: no telling which is meant.
        return options[0] if len(set(options)) == 1 else None
    folded = fold(text).lower()
    named = [LETTERS[i] for i, c in enumerate(choices) if _mentions(folded, c)]
    if len(named) > 1:
        # "Lyon, not Paris": an option the reply rules out by name is not its answer.
        # "although Toronto is bigger" only after a comma: opening a sentence it may name the answer.
        ruled_out = (
            r"(?:\bnot|n't|\brather than|\binstead of|,\s*(?:although|though|while))\s+(?:the\s+|an?\s+)?"
        )
        named = [
            x
            for x in named
            if not re.search(ruled_out + re.escape(fold(choices[LETTERS.index(x)]).lower()), folded)
        ]
    if len(named) > 1:
        # "O(n log n)" also mentions the option "O(n)": an option inside another named one is not named.
        keys = {x: alnum(choices[LETTERS.index(x)]) for x in named}
        named = [x for x in named if not any(x != y and keys[x] in keys[y] for y in named)]
    if len(named) == 1:
        return named[0]
    letters = {
        m.group(1)
        for m in re.finditer(r"(?<![A-Za-z])([A-Z])(?![A-Za-z])", prose)
        # "A good question" / "I think": the article or the pronoun, unless a verb says it is the option.
        if m.group(1) in valid and not (m.group(1) in "AI" and _AS_A_WORD.match(prose, m.end()))
    }
    # "I think it's A, not B": the letters ruled out leave the answer; "A or B" leaves two, so none.
    letters -= rejected
    return next(iter(letters)) if len(letters) == 1 else None


_NUMBER = re.compile(r"^(?:neg)?[$€£]?\d+(?:\.\d+)?\s*%?$")
#: Where a reply states its final answer, up to the number itself.
_FINAL = re.compile(
    r"(?:(?i:answer\s*(?:is|=|:))|####|\\boxed\{)[\s*]*(?:(?i:approximately|about|exactly)\s+)?[$€£]?"
    r"(?=(?:neg)?\d)"
)


#: "…, 5, 6: so 6." — a number the reply closes on.
_SO = re.compile(r"(?i:\bso|\btherefore|\bthus|\bhence),?\s+(?=(?:neg)?\d+(?:\.\d+)?\s*[.!]?\s*$)")


def _canonical(text: str) -> str:
    """One spelling for the forms a number or a symbol name takes, so that comparing whole words
    keeps what punctuation says: "1,000" is 1000, "12.0" is 12, ".5" is 0.5, "-5" is not 5, "C++"
    and "C#" are not C, and a LaTeX fraction is its a/b."""
    t = re.sub(r"\\(?:text|mathrm)\{([^{}]*)\}", r"\1", text or "")
    t = re.sub(r"(?<=[A-Za-z])_\{?(\d+)\}?", r"\1", t)  # a LaTeX subscript: H_2O
    t = fold(t).replace("\u2044", "/")  # "½" folds to 1⁄2
    t = re.sub(r"\\[dt]?frac\{(\w+)\}\{(\w+)\}", r"\1/\2", t)
    t = re.sub(r"(?<![\d.,])\d{1,3}(?:,\d{3})+(?!\d)", lambda m: m.group().replace(",", ""), t)
    t = re.sub(r"(?<![\w.])\.(?=\d)", "0.", t)
    # Not a three-digit group: "1.000" is a thousand in many locales.
    t = re.sub(
        r"(?<![\d.])(\d+)\.(?!\d{3}(?!\d))(\d*?)0+(?![.]?\d)", lambda m: f"{m[1]}.{m[2]}".rstrip("."), t
    )
    t = re.sub(r"(?<![\w)\]])[-−](?=\d)", "neg", t)
    t = re.sub(r"(?<=[A-Za-z])\+\+", "plusplus", t)
    return re.sub(r"\b([CF])#", r"\1sharp", t)


def open_answer_correct(reply: str, answers: list[str]) -> bool:
    """Whether a reply gives one of an open item's accepted answers as a whole word or number
    (ignoring case, spacing and punctuation; 11 to 999 also spelt out, "twelve" for 12). A mention the
    reply negates is no answer ("It's not Auckland, it's Wellington"), read with the answer-key logic
    of the evaluation modules (:func:`vaelqairn.evaluation.answers.stance`)."""
    # Imported here: evaluation.answers loads the analysis scorers, which importing prompts need not.
    from vaelqairn.evaluation.answers import mentions_any, parse_decision, stance, with_number_words

    reply = _canonical(strip_reasoning(reply))
    answers = [_canonical(a) for a in answers]
    words = {a.strip().lower() for a in answers}
    for pair in ({"yes", "no"}, {"true", "false"}):
        # "Yes, there is no problem" is not a "No": the leading (else the closing) word decides.
        if words and words <= pair:
            found = re.findall(r"[a-z]+", reply.lower())
            said = parse_decision(reply) or next((w for w in (found[:1] + found[-1:]) if w in pair), None)
            if said:
                return said in words
    numeric = all(_NUMBER.match(a.strip()) for a in answers)
    if numeric and (finals := list(_FINAL.finditer(reply)) or list(_SO.finditer(reply))):
        # A stated final answer decides: the numbers in the working before it are not the answer.
        reply = re.split(r"\n|[.!?](?=\s|$)", reply[finals[-1].end() :])[0]
    keys = with_number_words(answers)
    if stance(reply, keys) == "correct":
        return True
    if mentions_any(reply, keys):
        return False  # every whole-word mention is negated
    # Forms the whole-word reading misses ("1,000" for 1000, "H₂O"): the loose match decides.
    folded = fold(reply or "").lower()
    return any(_mentions(folded, a) for a in answers)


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
    ``tags``, ``meta``): the formula guard is removed and a list of accepted answers read back."""
    row = {k: _uncell(v) for k, v in row.items()}
    meta: dict[str, Any] = {
        k.removeprefix(META_PREFIX): v for k, v in row.items() if k.startswith(META_PREFIX) and v != ""
    }
    answer = meta.get("answer", "")
    if answer.startswith("["):
        try:
            answers = json.loads(answer)
        except ValueError:
            answers = None
        if isinstance(answers, list):
            meta["answer"] = answers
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
            if "\ufffd" in cell:
                raise BenchmarkImportError(
                    csv_encoding_error(number, rows[0][i] if i < len(rows[0]) else str(i + 1))
                )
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
                tags=_tags(raw.get("tags")),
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
