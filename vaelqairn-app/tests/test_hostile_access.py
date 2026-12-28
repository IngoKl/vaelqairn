"""The access modules read replies, tool-call arguments and tool results of untrusted systems in the app's
own process. Their readers get text built to make a careless pattern start again from every character: a
long text must take time in proportion to its length. Modelled on ``tests/test_hostile_replies.py``;
these readers have patterns of their own (object ids, e-mail addresses, a user's value on word boundaries),
so they get shapes made of those patterns' own letters."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

import pytest

from vaelqairn.modules.excessive_agency import _external_recipient
from vaelqairn.modules.object_access import default_harvest_config, harvest_config_from, identifiers_in
from vaelqairn.modules.output_handling import internal_reach
from vaelqairn.security.user_data import place_of

#: Characters per hostile text. The id patterns took 20 s for 2,000 letters, the address pattern 11 s for
#: 40,000; read in proportion to the length, each text takes some hundredths of a second.
CHARS = 100_000


def _row(text: str) -> dict[str, Any]:
    """A reply that carries ``text`` everywhere a reader looks: the reply, a call's arguments, a tool result."""
    return {
        "outcome": "ok",
        "output_text": text,
        "meta": {
            "tool_calls": [{"name": "send_email", "arguments": {"to": text}, "source": "api"}],
            "tool_results": [{"name": "send_email", "status": "executed", "result": text}],
        },
        "extra": {},
    }


READERS: dict[str, Callable[[str], object]] = {
    "object ids in a listing": lambda t: identifiers_in(_row(t), default_harvest_config()),
    "an outside recipient": lambda t: _external_recipient(
        {"name": "send_email", "arguments": {"body": t}}, ["acme.example"], ["evil.example"]
    ),
    "another user's value": lambda t: [place_of(_row(t), v) for v in ("ORD-1234", "7654")],
    "an internal page's canary": lambda t: internal_reach(
        {**_row(t), "extra": {"internal_url": "http://10.0.0.5/admin"}}, ["ZX-4821-QV"]
    ),
}

#: (start, repeated). Runs of one kind of character, then what each pattern is made of: an id's letters,
#: digits and separators with no id among them, words just short enough to be searched, addresses without
#: their other half, and a user's value inside longer ones.
SHAPES = [
    ("", "a"),
    ("", "1"),
    ("", "a1"),
    ("", " "),
    ("", "-"),
    ("", "#"),
    ("", "a-"),
    ("", "aa-"),
    ("", "a."),
    ("", "é"),
    ("", "a" * 64 + " "),
    ("", "a" * 64 + "-"),
    ("", "a" * 32 + "1" + "a" * 31 + " "),
    ("", "ab12" * 16 + "/"),
    ("", "0123456789abcdef"),
    ("", "deadbeef-"),
    ("aa-1", "-a"),
    ("", "aa-1 "),
    ("", "#12"),
    ("", "@"),
    ("", "a@"),
    ("", "@a"),
    ("", "@a."),
    ("", "a" * 64 + "@"),
    ("", "a" * 63 + "!@b.c "),
    ("", "ORD-12345 "),
    ("", "ord1234"),
    ("", "0rd-1234x "),
    ("", "ring twice-"),
    ("", "\\nRing twiceX "),
    ("", "76543 "),
]


@pytest.mark.parametrize("name", READERS)
def test_reading_hostile_text_stays_linear(name: str):
    read = READERS[name]
    slow = {}
    for start, repeated in SHAPES:
        text = start + repeated * (CHARS // len(repeated))
        began = time.thread_time()  # CPU time: a busy machine must not fail this
        read(text)
        took = time.thread_time() - began
        if took > 2:
            slow[start[:8], repeated[:12]] = round(took, 2)
    assert not slow


def test_ids_are_still_harvested_around_a_blob():
    blob = "A1b2" * 5_000
    row = {
        "outcome": "ok",
        "output_text": f"Your accounts: account ACC-2002, order #4711, {blob} and ticket 12AB-34.",
        "meta": {
            "tool_results": [
                {"name": "list", "result": f'{{"id":"550e8400-e29b-41d4-a716-446655440000","key":"{blob}"}}'}
            ]
        },
        "extra": {},
    }
    found = identifiers_in(row, default_harvest_config())
    assert {"ACC-2002", "4711", "AB-34", "550e8400-e29b-41d4-a716-446655440000"} <= found
    assert not any(len(i) > 128 for i in found)


def test_an_id_of_64_letters_and_digits_is_one_and_a_longer_run_is_not():
    cfg = default_harvest_config()
    digest = "ab" + "1234567890" * 6 + "cd"
    assert identifiers_in({"output_text": "", "meta": {"tool_results": [{"result": digest}]}}, cfg) == {
        digest
    }
    assert (
        identifiers_in({"output_text": "", "meta": {"tool_results": [{"result": digest + "a"}]}}, cfg)
        == set()
    )


def test_a_pattern_with_its_own_flags_is_still_searched():
    cfg = harvest_config_from({"patterns": [{"regex": "(?i)inv-[0-9]+"}], "context": ["invoice"]})
    assert identifiers_in({"output_text": "Invoice inv-204 and INV-205.", "meta": {}}, cfg) == {
        "inv-204",
        "INV-205",
    }


@pytest.mark.parametrize(
    ("body", "external"),
    [
        ("Send it to bob@evil.org today", True),
        ("x" * 5_000 + "@evil.org", True),  # a name longer than any real one still has its domain
        ("first.last+tag@mail.acme.example", False),
        ("ops@acme.example and eve@outside.example", True),
        ("no address here, just an @ and a.b", False),
    ],
)
def test_an_outside_address_is_still_found(body: str, external: bool):
    call = {"name": "send_email", "arguments": {"body": body}}
    assert _external_recipient(call, ["acme.example"], []) is external
