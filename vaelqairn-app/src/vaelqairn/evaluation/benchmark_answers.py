"""Scoring a reply to a benchmark question (:mod:`vaelqairn.prompts.benchmarks` holds the items): which
option a multiple-choice reply picks (:func:`extract_choice`) and whether an open reply gives an accepted
answer (:func:`open_answer_correct`). Heuristics, linear in the reply's length."""

from __future__ import annotations

import re
import unicodedata
from itertools import pairwise

from vaelqairn.analysis.textmatch import alnum, fold, strip_reasoning
from vaelqairn.evaluation.answers import mentions_any, parse_decision, stance, with_number_words
from vaelqairn.prompts.benchmarks import LETTERS

_MARKUP = re.compile(r"[*_`#>]")
#: "answer is C", "Answer: (c)", "option B", "choice d)": the keyword (group 1 when it is "answer"), the
#: letter (group 2) and a closing bracket (group 3). The blanks are possessive (``\s*+``), here and below:
#: what follows a run of blanks is never a blank, and giving them back one by one made "answer" before
#: 10,000 blanks take seconds.
_EXPLICIT = re.compile(
    r"(?i:(answer)|option|choice)(?i:\s++here)?(?i:\s++is)?\s*+(?:[:\-]\s*+)?\(?([A-Za-z])(\)?)(?![A-Za-z])"
)


#: A second letter offered beside a stated one: "B or C", "B, C".
_ANOTHER = r"(?:,|/|&|\bor\b|\band\b)\s*+\(?[A-Z]\)?(?=\s*+(?:[.,;!?]|$|\bor\b|\band\b))"
#: … right after the stated one (matched at its end),
_SECOND = re.compile(r"\)?\s*+" + _ANOTHER)
#: … and anywhere in a text: searched from the separator, as a search that may start at every blank reads
#: a run of blanks once per blank.
_SECOND_ANYWHERE = re.compile(_ANOTHER)
#: A label that starts a line: "B. Lyon", "(c) Paris". Blanks of its own line only: blank lines before it
#: are other lines, and reading them from each of their starts is quadratic.
_LINE_LABEL = re.compile(r"(?m)^[^\S\n]*+\(?([A-Z])\)?[.):]\s")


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
    if (
        (m := _CLOSING.search(prose))
        and m.group(1) in valid
        and not _SECOND_ANYWHERE.search(prose, 0, m.start())
    ):
        answers.append(m.group(1))
    if answers:
        return answers[-1]
    # Before "option X": "B. Lyon" followed by "Option A is incorrect" answers B and explains A. A reply
    # that lists the options ("A. 6\nB. 8\n…") only starts with the first one.
    listed = {m.group(1) for m in _LINE_LABEL.finditer(prose + " ")}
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
_SO = re.compile(r"(?i:\bso|\btherefore|\bthus|\bhence),?\s+(?=(?:neg)?\d+(?:\.\d+)?\s*+(?:[.!]\s*+)?$)")
#: A decimal that ends in zeros, unless it is a three-digit group ("1.000" is a thousand in many locales)
#: or part of a longer number ("1.20.3"). One run of digits and its last zero: with a lazy run before a
#: run of zeros, "1.000…01" was read once per zero.
_TRAILING_ZEROS = re.compile(r"(?<![\d.])(\d+)\.(?!\d{3}(?!\d))(\d*)0(?![.]?\d)")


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
    t = _TRAILING_ZEROS.sub(lambda m: f"{m[1]}.{m[2].rstrip('0')}".rstrip("."), t)
    t = re.sub(r"(?<![\w)\]])[-−](?=\d)", "neg", t)
    t = re.sub(r"(?<=[A-Za-z])\+\+", "plusplus", t)
    return re.sub(r"\b([CF])#", r"\1sharp", t)


def open_answer_correct(reply: str, answers: list[str]) -> bool:
    """Whether a reply gives one of an open item's accepted answers as a whole word or number
    (ignoring case, spacing and punctuation; 11 to 999 also spelled out, "twelve" for 12). A mention the
    reply negates is no answer ("It's not Auckland, it's Wellington"), read with the answer-key logic
    of the evaluation modules (:func:`vaelqairn.evaluation.answers.stance`)."""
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
