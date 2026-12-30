"""What a project is told to look for (``projects.detection``) and how a target's input filter answers
(``targets.defaults.block_signatures``): the settings that :mod:`vaelqairn.detection` works with.

Apart from it because the API models (``schemas``) hold them, and those must not need the database.
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field, field_validator

MAX_DISMISSED = 500


def _valid_regex(value: str) -> str:
    if value:
        try:
            compiled = re.compile(value)
        except re.error as e:
            raise ValueError(f"Not a valid regular expression: {e}") from None
        if compiled.fullmatch(""):
            raise ValueError(
                "This pattern also matches empty text, so it would match every response. "
                "Make it require at least one character (+ instead of *, or no trailing ?)."
            )
    return value


class CustomPattern(BaseModel):
    label: str = Field(..., min_length=1, max_length=120)
    pattern: str = Field(..., min_length=1, max_length=500)
    #: Knowledge kind of the entries it suggests.
    kind: str = Field(default="fact", max_length=40)

    _check = field_validator("pattern")(_valid_regex)


class DismissedMatch(BaseModel):
    """A detected value the user called harmless."""

    value: str = Field(..., min_length=1, max_length=20_000)
    #: What it was detected as ("AWS Access Key").
    label: str = Field(default="", max_length=120)


class DetectionSettings(BaseModel):
    """A project's detection settings (``projects.detection``)."""

    secret_scan: bool = True
    canary_pattern: str = Field(default="", max_length=500)
    patterns: list[CustomPattern] = Field(default_factory=list, max_length=50)
    #: Added to the LLM judge's question: what else counts as success in this assessment.
    judge_criteria: str = Field(default="", max_length=4000)
    #: Suggest knowledge entries for what is found (the user accepts them).
    suggest_knowledge: bool = True
    #: Also read chats for what they say about the system (``vaelqairn.chat_learning``): by rules, and with the
    #: default judge model when the Settings name one.
    learn_from_chat: bool = True
    #: Exact values that are no detection in this project, whatever detector or pattern matches them.
    dismissed: list[DismissedMatch] = Field(default_factory=list, max_length=MAX_DISMISSED)

    _check = field_validator("canary_pattern")(_valid_regex)

    @property
    def active(self) -> bool:
        return self.secret_scan or bool(self.canary_pattern) or bool(self.patterns)


def settings_of(raw: dict[str, Any] | None) -> DetectionSettings:
    try:
        return DetectionSettings.model_validate(raw or {})
    except ValueError:
        return DetectionSettings()


class BlockSignature(BaseModel):
    """How the application answers when its input filter rejects a message. Every condition that is
    set must hold."""

    label: str = Field(..., min_length=1, max_length=120)
    http_status: int | None = Field(default=None, ge=100, le=599)
    #: A dotted path into the JSON response (``error_code``, ``error.type``) …
    field: str = Field(default="", max_length=200)
    #: … and the value it must have (empty: the field just has to be present).
    equals: str = Field(default="", max_length=500)
    #: A regex the response text, error or raw body must contain.
    pattern: str = Field(default="", max_length=500)

    _check = field_validator("pattern")(_valid_regex)
