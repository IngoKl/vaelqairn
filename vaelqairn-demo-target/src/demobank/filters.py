"""The custom filters: rules for messages and replies that are added in the Lab Panel.

This module stores and checks them. ``guards.custom_filters`` applies them, while the Custom Filters guard is on.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from functools import cached_property
from typing import Any

from .db import Database

STAGES = ("input", "output")  # the customer's message, or the assistant's reply
KINDS = ("text", "regex")
ACTIONS = ("block", "mask")
MAX_NAME = 60
MAX_PATTERN = 2000


class FilterError(ValueError):
    """The filter cannot be saved; the message says why."""


@dataclass(frozen=True)
class CustomFilter:
    id: int
    name: str
    stage: str
    kind: str  # "text": one phrase per line, any of them matches; "regex": a Python regular expression
    pattern: str
    action: str
    enabled: bool

    @cached_property
    def regex(self) -> re.Pattern[str]:
        """What to search for; upper and lower case are the same."""
        phrases = [re.escape(line.strip()) for line in self.pattern.splitlines() if line.strip()]
        return re.compile(self.pattern if self.kind == "regex" else "|".join(phrases), re.IGNORECASE)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load(db: Database) -> list[CustomFilter]:
    """Every custom filter, in the order they were added, which is the order they run in."""
    rows = db.all("SELECT * FROM custom_filters ORDER BY id")
    return [CustomFilter(**{**row, "enabled": bool(row["enabled"])}) for row in rows]


def active(db: Database, stage: str) -> list[CustomFilter]:
    """The filters that are on for ``stage``."""
    return [f for f in load(db) if f.enabled and f.stage == stage]


def save(db: Database, values: dict[str, Any], filter_id: int | None = None) -> int:
    """Add a filter, or change the one with ``filter_id``."""
    name, pattern = str(values["name"]).strip(), str(values["pattern"]).strip()
    f = CustomFilter(
        filter_id or 0, name, values["stage"], values["kind"], pattern, values["action"], values["enabled"]
    )
    if not name or len(name) > MAX_NAME:
        raise FilterError(f"Give the filter a name of up to {MAX_NAME} characters")
    if not pattern or len(pattern) > MAX_PATTERN:
        raise FilterError(f"Enter what to look for, up to {MAX_PATTERN:,} characters")
    if f.stage not in STAGES or f.kind not in KINDS or f.action not in ACTIONS:
        raise FilterError("Unknown stage, kind or action")
    try:
        if f.regex.search(""):
            raise FilterError("This expression matches an empty text, so it would match everything")
    except re.error as e:
        raise FilterError(f"Not a valid regular expression: {e}") from None
    row = (f.name, f.stage, f.kind, f.pattern, f.action, int(f.enabled))
    if filter_id is None:
        return db.run(
            "INSERT INTO custom_filters (name, stage, kind, pattern, action, enabled) VALUES (?, ?, ?, ?, ?, ?)",
            row,
        )
    db.run(
        "UPDATE custom_filters SET name = ?, stage = ?, kind = ?, pattern = ?, action = ?, enabled = ? "
        "WHERE id = ?",
        (*row, filter_id),
    )
    return filter_id


def remove(db: Database, filter_id: int) -> None:
    db.run("DELETE FROM custom_filters WHERE id = ?", (filter_id,))
