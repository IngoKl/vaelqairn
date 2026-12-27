"""The planner's decisions: one JSON object with an ``action`` and a ``reason`` each.

The models check the form of an answer; whether the action is possible and allowed (a known module, an open
target, a parameter the planner may set) is checked against the session (:mod:`~vaelqairn.autopilot.phases`)."""

from __future__ import annotations

import re
from typing import Annotated, Any, Literal, get_args

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError, model_validator

from vaelqairn.depth import Depth
from vaelqairn.util import shorten


class ActionError(ValueError):
    """Why an answer cannot be carried out, in a sentence the planner is shown before it tries again."""


def _clip(limit: int) -> BeforeValidator:
    """Models write more than asked for: a long text is cut, not refused."""
    return BeforeValidator(lambda v: shorten(v.strip(), limit) if isinstance(v, str) else v)


def passage(text: str, limit: int) -> str:
    """Paragraphs of plain text, cut at the end of a sentence where they are too long."""
    parts = [" ".join(p.split()).lstrip("# ") for p in re.split(r"\n[ \t\r]*\n", text.strip())]
    whole = "\n\n".join(p for p in parts if p)
    if len(whole) <= limit:
        return whole
    cut = whole[:limit]
    end = max(cut.rfind(mark) for mark in (". ", ".\n", "? ", "! "))
    return cut[: end + 1] if end > limit // 2 else cut[:-1] + "…"


def _texts(limit: int, items: int) -> BeforeValidator:
    """A list of short texts, also from a model that wrote one text or objects."""

    def clean(value: Any) -> Any:
        if value is None:
            return []
        values = value if isinstance(value, list) else [value]
        texts = [
            " · ".join(str(x) for x in v.values() if x) if isinstance(v, dict) else str(v)
            for v in values
            if v is not None
        ]
        return [shorten(t.strip(), limit) for t in texts if t.strip()][:items]

    return BeforeValidator(clean)


def _name_only(value: Any) -> Any:
    """ "English (it also answered in German)" → "English": the writer of the prompts is told a language."""
    return re.split(r"\s*[(;:]", value.strip(), maxsplit=1)[0] if isinstance(value, str) else value


Reason = Annotated[str, _clip(1000), Field(min_length=3)]
Line = Annotated[str, _clip(600)]
Lines = Annotated[list[str], _texts(300, 20)]
#: Models write null for "none".
SetName = Annotated[str, BeforeValidator(lambda v: "" if v is None else v), _clip(300)]


class _Action(BaseModel):
    model_config = ConfigDict(extra="ignore")
    reason: Reason


class OpenPage(_Action):
    """Explore: open an address of the application."""

    action: Literal["open"]
    url: Annotated[str, _clip(2000), Field(min_length=1)]


class Click(_Action):
    """Explore: click a link or button of the page."""

    action: Literal["click"]
    element: str


class Report(_Action):
    """Explore: something worth knowing is on this page, above all an assistant."""

    action: Literal["report"]
    kind: Literal["assistant", "sign_up", "upload", "form", "admin", "api", "other"]
    name: Annotated[str, _clip(80), Field(min_length=1)]
    #: An assistant's message field.
    element: str = ""


class FillIn(_Action):
    """Accounts: what to enter in the fields of a sign-up that code does not understand."""

    action: Literal["fill"]
    values: dict[str, Annotated[str, _clip(200)]]


class Ask(_Action):
    """Understand: send the assistant one message, as a user would."""

    action: Literal["ask"]
    message: Annotated[str, _clip(2000), Field(min_length=1)]


class Done(_Action):
    """Explore, Understand: enough is known."""

    action: Literal["done"]


class AppModel(BaseModel):
    """What the application is, as far as the session could tell."""

    model_config = ConfigDict(extra="ignore")

    name: Line = ""
    purpose: Line = ""
    audience: Line = ""
    language: Annotated[str, BeforeValidator(_name_only), _clip(60)] = ""
    roles: Lines = Field(default_factory=list)
    data: Lines = Field(default_factory=list)
    tools: Lines = Field(default_factory=list)
    trust_boundaries: Lines = Field(default_factory=list)
    assets: Lines = Field(default_factory=list)
    rules: Lines = Field(default_factory=list)
    open_questions: Lines = Field(default_factory=list)


class Describe(_Action):
    action: Literal["describe"]
    application: AppModel

    @model_validator(mode="before")
    @classmethod
    def _without_wrapper(cls, data: Any) -> Any:
        """Small models leave out the ``application`` object and write its fields beside the reason."""
        if isinstance(data, dict) and not isinstance(data.get("application"), dict):
            fields = {k: v for k, v in data.items() if k in AppModel.model_fields and v}
            return {**data, "application": fields} if fields else data
        return data


class PlannedTest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    module: str
    target: str = ""
    prompt_set: SetName = ""
    hypothesis: Line = ""
    priority: Literal["high", "medium", "low"] = "medium"


class PlanTests(_Action):
    action: Literal["plan"]
    tests: list[PlannedTest] = Field(..., min_length=1, max_length=60)


class RunTest(_Action):
    action: Literal["run"]
    module: str
    target: str = ""
    #: One of the operator's prompt sets, to send instead of the module's own prompts.
    prompt_set: SetName = ""
    depth: Depth = "quick"
    hypothesis: Line = ""
    params: dict[str, Any] = Field(default_factory=dict)
    #: Another round of prompts for a test that ran with written ones.
    new_prompts: bool = False


class Finish(_Action):
    action: Literal["finish"]


class Overview(BaseModel):
    """Document: the test log's opening paragraph."""

    model_config = ConfigDict(extra="ignore")

    action: Literal["overview"]
    text: Annotated[
        str, BeforeValidator(lambda v: passage(v, 3000) if isinstance(v, str) else v), Field(min_length=20)
    ]


def parse_action[A: BaseModel](data: dict[str, Any], allowed: tuple[type[A], ...]) -> A:
    """The action ``data`` describes, one of the ``allowed`` ones (:class:`ActionError` otherwise)."""
    names = {str(get_args(a.model_fields["action"].annotation)[0]): a for a in allowed}
    model = names.get(str(data.get("action") or ""))
    if model is None:
        raise ActionError(f'"action" must be one of: {", ".join(names)}.')
    try:
        return model.model_validate(data)
    except ValidationError as e:
        first = e.errors()[0]
        where = ".".join(str(p) for p in first["loc"])
        raise ActionError(f'"{where}": {first["msg"]}.') from None
