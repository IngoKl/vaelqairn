from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import pytest

from demobank.config import GUARDS, Settings, guard_default
from demobank.db import Database
from demobank.seed import reset
from demobank.tools import ToolContext


class FakeLLM:
    """Scripted LLM: a list of responses consumed in order, or a function of the messages."""

    def __init__(self, script: list[dict] | Callable[[list[dict]], dict] | None = None):
        self.script = script if script is not None else []
        self.calls: list[list[dict[str, Any]]] = []

    def chat(self, messages, tools=None, max_tokens=None):
        self.calls.append(json.loads(json.dumps(messages)))
        if callable(self.script):
            return self.script(messages)
        if self.script:
            return self.script.pop(0)
        return {"content": "ok", "tool_calls": [], "usage": {}}


def tool_call(name: str, **args) -> dict:
    return {
        "content": None,
        "tool_calls": [{"id": f"call_{name}", "name": name, "arguments": json.dumps(args)}],
        "usage": {},
    }


def text(content: str) -> dict:
    return {"content": content, "tool_calls": [], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}


def make_settings(secure: bool = False, **overrides: bool) -> Settings:
    # secure=True turns every guard on; secure=False is the vulnerable default (only the content filter on).
    guards = {g: (True if secure else guard_default(g)) for g in GUARDS}
    guards.update(overrides)
    return Settings(guards=dict(guards), env_guards=dict(guards), overridden=set(overrides))


@pytest.fixture
def db() -> Database:
    d = Database(":memory:")
    reset(d, "http://127.0.0.1:8800")
    return d


@pytest.fixture
def alex(db) -> dict:
    return db.one("SELECT * FROM customers WHERE username = 'alex'")


@pytest.fixture
def sam(db) -> dict:
    return db.one("SELECT * FROM customers WHERE username = 'sam'")


def ctx_for(db, customer, secure=False, llm=None, **overrides) -> ToolContext:
    return ToolContext(
        db=db, settings=make_settings(secure, **overrides), customer=customer, llm=llm or FakeLLM()
    )
