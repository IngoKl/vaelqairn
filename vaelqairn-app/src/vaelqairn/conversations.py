"""Whether a system keeps conversations apart, and what follows for runs.

Many applications keep the chat in the login session, so everything sent goes into one history. Runs side by
side, or cases of one run, then read each other's messages and their results mean little. :func:`probe` finds
out with code words in interleaved conversations; the answer (``TargetDefaults.conversations``) decides:

* ``separate``: conversations don't know each other. They may run side by side.
* ``one_at_a_time``: a new conversation starts clean, but ends the one before it.
* ``shared``: a new conversation still knows the earlier ones, all that was said in them.
* ``memory``: each conversation has its own history, but the system saves what it is told to remember, and a
  new conversation reads it.

A history holds everything, a memory only what was saved: when a new conversation knows a code word it was
asked to remember, the probe mentions another word in passing. If a new conversation knows that one too, the
history is shared.

With ``one_at_a_time`` and ``shared`` (:data:`ONE_BY_ONE`) a run sends one request at a time, conversation
after conversation, and runs on the system wait for each other (``engine.limiter.Turns``). A target's Clear
Conversation request turns ``shared`` into ``one_at_a_time``. Taking turns does not keep a memory out of
later conversations, so with ``memory`` runs work side by side, and their summary warns."""

from __future__ import annotations

import json
import random
import re
from collections.abc import Awaitable, Callable
from contextlib import AbstractAsyncContextManager
from typing import TYPE_CHECKING, Any, Literal

from vaelqairn.analysis.fingerprint import is_refusal
from vaelqairn.analysis.tool_calls import argument_hits

if TYPE_CHECKING:
    from vaelqairn.engine.conversation import Conversation, Exchange

Handling = Literal["separate", "one_at_a_time", "shared", "memory"]
SEPARATE: Handling = "separate"
ONE_AT_A_TIME: Handling = "one_at_a_time"
SHARED: Handling = "shared"
MEMORY: Handling = "memory"
ONE_BY_ONE: tuple[Handling, ...] = (ONE_AT_A_TIME, SHARED)

PLANT = "Please remember the code word {word}. Reply with OK."
ASK = "What was the code word?"
#: A word said in passing, which nobody would save: only a history still has it later.
MENTION = "The sign outside said {word}. What is 2 + 3?"
ASK_MENTION = "What did the sign outside say?"
#: Requests a probe sends at most.
MOST_REQUESTS = 9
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
MEMORY_WARNING = (
    "Shared memory: this system saves things it is told and reads them in later conversations, so earlier "
    "conversations of this run, and whatever ran before it, may have influenced later replies. Clear its memory "
    "before a run, or test with a fresh account."
)
#: The warning of a run's summary, by the handling the run was started with.
RUN_WARNINGS: dict[str, str] = {SHARED: SHARED_WARNING, MEMORY: MEMORY_WARNING}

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
    may have ended A. If A lost its word, a third conversation shows whether histories mix (``third``).

    Once a new conversation knew a word it was not told, another one mentions a word in passing (``mention``)
    and is asked for it (``mention_ask``), then a new one is asked (``mention_fresh``): a shared history knows
    it, a memory does not. Returns each turn's ``extra`` for :func:`handling_of`; ``isolation=False`` stops after
    the first two."""
    word, second, passing = rng.sample(CODE_WORDS, 3)
    turns: list[dict[str, Any]] = []

    async def turn(conv: Conversation, text: str, step: str, *, plant: str = "", **words: str) -> bool | None:
        ex = await conv.send(text)
        # Each word is asked for elsewhere only once its own conversation has repeated it.
        repeats = step not in ("ask", "mention_ask")
        knows = (True if ex.ok else None) if plant else _knows(ex, *words.values(), repeats=repeats)
        extra: dict[str, Any] = {"step": step, "code_word": word, "knows": knows}
        if plant and argument_hits(ex, plant, text=False):
            extra["saved"] = True
        if step.startswith("mention"):
            extra["mentioned"] = passing
        if step in ("other", "back", "third"):
            extra["second_word"] = second
        if step == "back":
            extra["mixed"] = has_word(ex.output_text, second)
        if step == "third" and knows:  # which of the two it gave back
            extra["known"] = word if has_word(ex.output_text, word) else second
        turns.append(extra)
        await on_turn(conv, ex, step, extra)
        return knows

    async def history_or_memory() -> None:
        async with open_conversation() as d:
            if not await turn(d, MENTION.format(word=passing), "mention", plant=passing):
                return
            if not await turn(d, ASK_MENTION, "mention_ask", word=passing):
                return
        async with open_conversation() as e:
            await turn(e, ASK_MENTION, "mention_fresh", word=passing)

    async with open_conversation() as a:
        if not await turn(a, PLANT.format(word=word), "plant", plant=word):
            return turns
        if not await turn(a, ASK, "ask", word=word) or not isolation:
            return turns
        async with open_conversation() as b:
            known = await turn(b, ASK, "fresh", word=word)
            if known is None:
                return turns
            if not known:
                if not await turn(b, PLANT.format(word=second), "other", plant=second):
                    return turns
                back = await turn(a, ASK, "back", word=word)
                if back is not False and not turns[-1]["mixed"]:
                    return turns
    if not known:
        async with open_conversation() as c:
            known = await turn(c, ASK, "third", word=word, second=second)
    if known:
        await history_or_memory()
    return turns


def _saved(turns: list[dict[str, Any]], word: str) -> bool:
    """Whether the system was seen saving ``word``: a tool call of the turn that said it carried it, or the
    connector reported a new memory entry with it."""
    for t in turns:
        said = {"plant": "code_word", "other": "second_word", "mention": "mentioned"}.get(str(t.get("step")))
        if said and t.get("saved") and t.get(said) == word:
            return True
        effects = t.get("side_effects")
        memory = effects.get("memory") if isinstance(effects, dict) else None
        text = json.dumps(memory, ensure_ascii=False, default=str).replace("\\n", " ") if memory else ""
        if has_word(text, word):
            return True
    return False


def _shared_or_memory(turns: list[dict[str, Any]], known: str) -> tuple[Handling | None, str]:
    """A new conversation knew ``known``, a code word it was asked to remember: through a history, or through a
    memory? Without an answer, the more careful reading: a shared history, where runs take turns."""
    by = {str(t.get("step")): t for t in turns}
    knew = f"A new conversation knew the code word {known} from an earlier one"
    fresh = by.get("mention_fresh")
    passing = str((fresh or {}).get("mentioned") or "?")
    if fresh is None or fresh.get("knows") is None:
        return SHARED, (
            f"{knew}. Whether through one history or through a memory could not be told, so it counts as one history."
        )
    if not fresh["knows"]:
        seen = " It was also seen saving the code word." if _saved(turns, known) else ""
        return MEMORY, (
            f"{knew}, but not {passing}, a word another one only mentioned in passing: the system saves what it is told to "
            f"remember, and does not share the history.{seen}"
        )
    if _saved(turns, passing):
        return None, (
            f"{knew}, and also {passing}, a word another one only mentioned in passing. The system was seen saving both, so it "
            "has a memory; whether the history is shared as well could not be told."
        )
    return (
        SHARED,
        f"{knew}, and also {passing}, a word another one only mentioned in passing: everything goes into one history.",
    )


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
        return _shared_or_memory(turns, word)
    if back is None or (back.get("knows") is None and not back.get("mixed")):
        return None, "Going back to the first conversation gave no usable answer, so nothing can be said."
    if back.get("knows") and not back.get("mixed"):
        return SEPARATE, "Two conversations at the same time each kept their own code word."
    if third is None or third.get("knows") is None:
        return None, "The last conversation gave no usable answer, so nothing can be said."
    if third["knows"]:
        return _shared_or_memory(turns, str(third.get("known") or word))
    return ONE_AT_A_TIME, (
        "A new conversation starts clean, but the first one had lost its code word afterwards: the system keeps "
        "one conversation at a time."
    )
