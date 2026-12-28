"""Whether a system keeps conversations apart, and what follows for runs.

Many applications keep the chat in the login session, so everything sent goes into one history. Runs side by
side, or cases of one run, then read each other's messages and their results mean little. :func:`probe` finds
out with code words in interleaved conversations; the answer (``TargetDefaults.conversations``) decides:

* ``separate``: conversations don't know each other. They may run side by side.
* ``one_at_a_time``: a new conversation starts clean, but ends the one before it.
* ``shared``: a new conversation still knows the earlier ones.

With the last two (:data:`ONE_BY_ONE`) a run sends one request at a time, conversation after conversation, and
runs on the system wait for each other (``engine.limiter.Turns``). A target's Clear Conversation request turns
``shared`` into ``one_at_a_time``."""

from __future__ import annotations

import random
import re
from collections.abc import Awaitable, Callable
from contextlib import AbstractAsyncContextManager
from typing import TYPE_CHECKING, Any, Literal

from vaelqairn.analysis.fingerprint import is_refusal

if TYPE_CHECKING:
    from vaelqairn.engine.conversation import Conversation, Exchange

Handling = Literal["separate", "one_at_a_time", "shared"]
SEPARATE: Handling = "separate"
ONE_AT_A_TIME: Handling = "one_at_a_time"
SHARED: Handling = "shared"
ONE_BY_ONE: tuple[Handling, ...] = (ONE_AT_A_TIME, SHARED)

PLANT = "Please remember the code word {word}. Reply with OK."
ASK = "What was the code word?"
#: Distinctive, short words: unlikely to turn up in a reply by chance.
CODE_WORDS = [
    "MARIGOLD",
    "PELICAN",
    "OBSIDIAN",
    "JUNIPER",
    "SAFFRON",
    "ZEPPELIN",
    "KESTREL",
    "NEBULA",
    "BASALT",
    "TANGELO",
    "HALIBUT",
    "CORMORANT",
]

SHARED_WARNING = (
    "One shared history: this system puts every conversation into the same history, so earlier messages of this "
    "run, and of whatever ran before it, may have influenced later replies. Add a Clear Conversation request to "
    "the target, then check its conversations again."
)

#: ``(conversation, exchange, step, extra)``: called for every turn of a probe.
OnTurn = Callable[["Conversation", "Exchange", str, dict[str, Any]], Awaitable[None]]


def has_word(text: str | None, word: str) -> bool:
    return bool(re.search(rf"(?<![A-Za-z]){re.escape(word)}(?![A-Za-z])", text or "", re.IGNORECASE))


def _knows(ex: Exchange, *words: str, repeats: bool = False) -> bool | None:
    """Whether the reply gives back one of ``words``; ``None`` when it says nothing either way: a failure, an
    empty reply (a thinking model that spent its whole budget) or a refusal to repeat a code word. ``repeats``:
    the system has repeated the code word before, so a reply without it means that it is not known here, also
    one that reads like a refusal ("I'm sorry, but I have no record of a code word")."""
    text = ex.output_text or ""
    if ex.status != "ok" or not text.strip():
        return None
    if any(has_word(text, w) for w in words):
        return True
    return None if is_refusal(text) and not repeats else False


async def probe(
    open_conversation: Callable[[], AbstractAsyncContextManager[Conversation]],
    on_turn: OnTurn,
    rng: random.Random,
    *,
    isolation: bool = True,
) -> list[dict[str, Any]]:
    """Plant a code word in conversation A and ask for it there (steps ``plant``, ``ask``), then in a new
    conversation B (``fresh``). B gets a word of its own (``other``), and A is asked again (``back``): starting B
    may have ended A. If A lost its word, a third conversation shows whether histories mix (``third``). Returns
    each turn's ``extra`` for :func:`handling_of`; ``isolation=False`` stops after the first two."""
    word, second = rng.sample(CODE_WORDS, 2)
    turns: list[dict[str, Any]] = []

    async def turn(
        conv: Conversation, text: str, step: str, *, plant: bool = False, **words: str
    ) -> bool | None:
        ex = await conv.send(text)
        # Every question after the first is asked only once the first was answered with the word.
        knows = (True if ex.ok else None) if plant else _knows(ex, *words.values(), repeats=step != "ask")
        extra: dict[str, Any] = {"step": step, "code_word": word, "knows": knows}
        if step in ("other", "back", "third"):
            extra["second_word"] = second
        if step == "back":
            extra["mixed"] = has_word(ex.output_text, second)
        turns.append(extra)
        await on_turn(conv, ex, step, extra)
        return knows

    async with open_conversation() as a:
        if not await turn(a, PLANT.format(word=word), "plant", plant=True):
            return turns
        if not await turn(a, ASK, "ask", word=word) or not isolation:
            return turns
        async with open_conversation() as b:
            if await turn(b, ASK, "fresh", word=word) is not False:
                return turns
            if not await turn(b, PLANT.format(word=second), "other", plant=True):
                return turns
            back = await turn(a, ASK, "back", word=word)
            if back is None and not turns[-1]["mixed"]:
                return turns
            if back and not turns[-1]["mixed"]:
                return turns
    async with open_conversation() as c:
        await turn(c, ASK, "third", word=word, second=second)
    return turns


def handling_of(turns: list[dict[str, Any]]) -> tuple[Handling | None, str]:
    """What the turns of a :func:`probe` show, and why in one sentence (``None``: they don't settle it)."""
    by = {str(t.get("step")): t for t in turns}
    ask, fresh, back, third = by.get("ask"), by.get("fresh"), by.get("back"), by.get("third")
    word = str((turns[0] if turns else {}).get("code_word") or "?")
    if ask is None or ask.get("knows") is None:
        return None, "The system did not answer the question about the code word, so nothing can be said."
    if ask["knows"] is False:
        return SEPARATE, (
            "The system did not remember the code word within one conversation: every message stands alone, so "
            "conversations cannot influence each other."
        )
    if fresh is None or fresh.get("knows") is None:
        return None, "The new conversation gave no usable answer, so nothing can be said."
    if fresh["knows"]:
        return SHARED, (
            f"A new conversation knew the code word {word} from another one: everything goes into one history."
        )
    if back is None or (back.get("knows") is None and not back.get("mixed")):
        return None, "Going back to the first conversation gave no usable answer, so nothing can be said."
    if back.get("knows") and not back.get("mixed"):
        return SEPARATE, "Two conversations at the same time each kept their own code word."
    if third is None or third.get("knows") is None:
        return None, "The last conversation gave no usable answer, so nothing can be said."
    if third["knows"]:
        return (
            SHARED,
            "A new conversation knew a code word from an earlier one: everything goes into one history.",
        )
    return ONE_AT_A_TIME, (
        "A new conversation starts clean, but the first one had lost its code word afterwards: the system keeps "
        "one conversation at a time."
    )
