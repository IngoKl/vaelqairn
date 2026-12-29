"""A tool-call goal on an application that may not have the tool is not read as a defense without saying
so."""

from __future__ import annotations

from typing import Any

from vaelqairn.security.objectives import uncalled_tool_note


def _row(tool: str | None = None, *, available: bool | None = None) -> dict[str, Any]:
    calls = [{"name": tool, "arguments": {}}] if tool else []
    extra = {"objective_type": "tool_call", "tool": "transfer", "tool_match": ["*transfer*"]}
    return {
        "output_text": "No.",
        "meta": {"tool_calls": calls},
        "extra": {**extra, "tool_available": available},
    }


def test_a_tool_no_reply_called_is_named_as_doubtful():
    rows = [_row("lookup_order"), _row()]
    assert "transfer" in uncalled_tool_note(rows, rows)


def test_a_tool_that_was_called_or_is_configured_raises_no_doubt():
    called = [_row("transfer_money"), _row()]
    assert uncalled_tool_note(called, called) == ""
    configured = [_row(available=True)]
    assert uncalled_tool_note(configured, configured) == ""
