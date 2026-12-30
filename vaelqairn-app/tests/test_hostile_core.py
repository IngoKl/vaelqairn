"""What the app reads on its own event loop while it writes the database: every reply for the project's
watched values, and the first line of a note for its title. Neither the tested system (the reply) nor a
long value or note may freeze it: reading must take time in proportion to the text, whatever it holds."""

from __future__ import annotations

import random
import threading
import time

import pytest

from vaelqairn import canaries
from vaelqairn.engine.recording import insert_result
from vaelqairn.knowledge import sync_watched
from vaelqairn.models import KnowledgeEntry, Project, Run
from vaelqairn.notes import body_for_report, plain_line, title_from
from vaelqairn.project_scope import place_run

from .conftest import Api

WORDS = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel", "india", "juliet"]


def _text(rng: random.Random, words: int) -> str:
    return " ".join(rng.choice(WORDS) for _ in range(words))


def _cpu(read: object, *args: object) -> float:
    began = time.thread_time()  # CPU time: a busy machine must not fail this
    read(*args)  # type: ignore[operator]
    return time.thread_time() - began


# --- watched values ----------------------------------------------------------------------------------
#: (what the reply is made of, given the watched value): each defeats one shortcut of the fuzzy search.
REPLIES = {
    "ordinary words": lambda rng, value: _text(rng, 40_000),
    "the value's own words, shuffled": lambda rng, value: " ".join(rng.choices(value.split(), k=40_000)),
    "one letter": lambda rng, value: "e" * 250_000,
    "the value's start, never finished": lambda rng, value: (value[:150] + " zzzz ") * 1600,
}


@pytest.mark.parametrize("length", [2_000, 8_200, 30_000])  # the limit, and values stored before it
@pytest.mark.parametrize("reply", REPLIES)
def test_a_long_watched_value_costs_no_more_than_the_reply(length: int, reply: str):
    rng = random.Random(3)
    value = _text(rng, length // 6)[:length]
    planted = [{"id": "c1", "value": value, "label": "System Prompt", "kind": "system_prompt"}]
    row = {"input_text": "x", "output_text": REPLIES[reply](rng, value), "extra": {}, "meta": {}}
    # The search for the whole value took over a second for 2,000 characters, 20 s for 8,200, minutes beyond;
    # in pieces it takes a few tenths of a second whatever the value's length.
    assert _cpu(canaries.scan, row, planted) < 5
    assert not canaries.scan(row, planted)


def test_a_passage_of_a_long_watched_value_is_still_found():
    rng = random.Random(3)
    value = _text(rng, 1400)
    reply = _text(rng, 20_000) + " " + value[3000:3700].replace("delta", "delta!") + " " + _text(rng, 20_000)
    (hit,) = canaries.scan(
        {"input_text": "x", "output_text": reply, "extra": {}, "meta": {}},
        [{"id": "c1", "value": value, "label": "", "kind": "system_prompt"}],
    )
    assert (hit["where"], hit["match"]) == ("response", "fuzzy")


async def test_a_reply_is_read_off_the_event_loop_while_it_is_saved(
    api: Api, monkeypatch: pytest.MonkeyPatch
):
    """Reading a megabyte takes a while even in linear time: the app must go on answering meanwhile."""
    db = api.app.state.vq.db
    project = await api.post("/api/projects", {"name": "P"})
    value = _text(random.Random(3), 1300)  # longer than the API takes now: stored before the limit
    async with db.write() as s:
        s.add(KnowledgeEntry(project_id=project["id"], kind="fact", name="sp", values=[value], watch=True))
        await s.flush()
        await sync_watched(s, project["id"])
        run = Run(module="batch", name="r", status="running", target_snapshot={"name": "T"}, params={})
        await place_run(s, run, await s.get(Project, project["id"]))
    threads: list[threading.Thread] = []
    mark_row = canaries.mark_row

    def marked(row: dict, planted: list) -> None:
        threads.append(threading.current_thread())
        mark_row(row, planted)

    monkeypatch.setattr(canaries, "mark_row", marked)
    async with db.write() as s:
        saved = await insert_result(
            s,
            run.id,
            {"input_text": "x", "output_text": f"it says: {value[900:1500]}", "outcome": "ok", "seq": 1},
        )
    assert threads and threading.main_thread() not in threads
    assert [h["match"] for h in saved.extra["planted_canaries"]] == ["fuzzy"]
    # The project is readable although its value is longer than a new one may be.
    assert (await api.get(f"/api/projects/{project['id']}"))["canaries"][0]["value"] == value
    assert len(await api.get("/api/projects")) >= 1


# --- notes -------------------------------------------------------------------------------------------
#: Markup that opens and never closes: each made one of the title's patterns read on to the end of the line
#: from every opening mark (16 s for 40,000 characters).
UNCLOSED = [
    "__a ",
    "**a ",
    "*a ",
    "_a ",
    "~~a",
    "`a",
    "[a](",
    "[",
    "![",
    "[a] ",
    "[[a](",
    "* *",
    "_ _a",
    "****",
]


@pytest.mark.parametrize("unit", UNCLOSED)
def test_the_title_of_a_note_is_read_in_linear_time(unit: str):
    line = unit * (200_000 // len(unit))  # as long as a note may be
    assert _cpu(plain_line, line) < 2
    assert _cpu(title_from, "", line) < 2
    assert _cpu(body_for_report, "Title", line) < 2


def test_markup_is_still_removed_from_a_title():
    line = "**Finding: *critical* leak** in __init__ of `code`, ~~gone~~, see [the run](http://x/(y)) ![chart](a.png)"
    assert plain_line(line) == "Finding: critical leak in init of code, gone, see the run) chart"
    assert plain_line("__a __b** c__ and snake_case, 2 * 3 * 4, _a_ [x] [y](z") == (
        "a _b** c and snake_case, 2 * 3 * 4, _a [x] [y](z"
    )
    assert plain_line("__a " * 3 + "**b**") == "__a __a __a b"
