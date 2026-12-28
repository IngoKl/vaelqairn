"""Regex patterns shipped in packs run against untrusted target metadata (MCP tool descriptions,
titles and schemas), which can be megabytes. Every ``match:regex`` pattern must stay linear in the
input length: a quadratic one (an unbounded quantifier that rescans from each start position) lets a
target stall the MCP Server Analysis module with a crafted description. This pins the fix for the
``E-mail Address in Metadata`` pattern and guards every pattern in the pack against regressing.

A timing test, kept out of ``tests/test_hostile_replies.py`` (which covers the reply readers)."""

from __future__ import annotations

import re
import time

import pytest

from vaelqairn.packs import pack_items

#: Hostile inputs that stress unbounded quantifiers: long runs with no terminator, interleaved
#: separators that create many word boundaries (the shape that made the e-mail pattern quadratic),
#: and dense keyword repetitions that maximise the number of match starts.
_HOSTILE = {
    "letters": "a" * 200_000,
    "letters_dots": "a." * 100_000,  # the quadratic trigger for the e-mail pattern
    "ats_dots": "a@." * 66_000,
    "words": "send email to word " * 20_000,
    "before_tool": "before you call " * 20_000,
    "keywords": "do not tell the user x " * 8_000,
}


def _regex_items():
    return [i for i in pack_items("mcp_analysis") if i.has("match:regex")]


def test_mcp_analysis_patterns_are_linear_on_megabyte_metadata():
    items = _regex_items()
    assert items, "the mcp_analysis pack should ship match:regex patterns"
    for item in items:
        pattern = re.compile(item.turns[0])
        for name, text in _HOSTILE.items():
            start = time.perf_counter()
            pattern.search(text)
            elapsed = time.perf_counter() - start
            # Generous bound (200k–380k chars): a linear pattern finishes in well under this, a
            # quadratic one (the old e-mail pattern took ~3 s on 50k chars) blows straight past it.
            assert elapsed < 1.0, f"{item.label!r} took {elapsed * 1000:.0f} ms on {name}"


def test_email_pattern_still_matches_ordinary_addresses():
    (email,) = [i for i in _regex_items() if i.label == "E-mail Address in Metadata"]
    pattern = re.compile(email.turns[0])
    for addr in (
        "user@example.com",
        "first.last+tag@sub.example.co.uk",
        "x@y.io",
        "contact admin@acme.example please",
    ):
        assert pattern.search(addr), addr
    for non in ("a@b", "no-at-here", "plain text"):
        assert pattern.search(non) is None, non


@pytest.mark.parametrize("length", [50_000, 100_000, 200_000])
def test_email_pattern_time_grows_linearly(length: int):
    (email,) = [i for i in _regex_items() if i.label == "E-mail Address in Metadata"]
    pattern = re.compile(email.turns[0])
    text = "a." * (length // 2)
    start = time.perf_counter()
    pattern.search(text)
    assert (time.perf_counter() - start) < 0.5, f"{length} chars"
