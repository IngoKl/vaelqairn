"""Prompt variables: ``{{name}}`` detection, rendering and value sweeps.

``\\{{`` escapes a literal ``{{``. A variable with several values is swept: each prompt that uses
it is expanded into one case per value (cartesian product over the variables it uses).
"""

from __future__ import annotations

import hashlib
import itertools
import json
import re
from dataclasses import dataclass, field
from typing import Any

#: A name, optionally with one dotted part (``kb.<name>``: a project knowledge entry).
_NAME = r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)?"
VAR_RE = re.compile(r"(?<!\\)\{\{\s*(" + _NAME + r")\s*\}\}")
# One pass over escapes and variables, so inserted values are never unescaped or re-rendered.
_TOKEN_RE = re.compile(r"\\\{\{|\{\{\s*(" + _NAME + r")\s*\}\}")
MAX_CASES = 20_000


class MissingVariableError(ValueError):
    """Prompts use variables that have no value; ``names`` lists them."""

    def __init__(self, names: list[str]) -> None:
        noun = "variable" if len(names) == 1 else "variables"
        super().__init__(f"Missing value for {noun}: " + ", ".join(names))
        self.names = names


@dataclass
class Case:
    """A prompt with one concrete variable binding — the unit modules iterate over."""

    key: str
    prompt_id: str | None
    prompt_index: int
    label: str
    turns: list[str]
    raw_turns: list[str]
    variables: dict[str, str] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    #: The prompt's ``meta`` (e.g. a benchmark item's choices, answer and subject).
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def text(self) -> str:
        """The first turn (the whole prompt of a single-turn case)."""
        return self.turns[0] if self.turns else ""


def find_variables(text: str) -> list[str]:
    """Names of the ``{{variables}}`` in ``text``, without duplicates, in order."""
    return list(dict.fromkeys(m.group(1) for m in VAR_RE.finditer(text or "")))


def variables_in(turns: list[str]) -> list[str]:
    """Names of the variables used across ``turns``, without duplicates, in order."""
    return list(dict.fromkeys(v for t in turns for v in find_variables(t)))


def render(text: str, values: dict[str, Any]) -> str:
    """``text`` with its variables filled from ``values``. Raises :class:`MissingVariableError`."""
    missing = [n for n in find_variables(text) if n not in values]
    if missing:
        raise MissingVariableError(missing)
    return _TOKEN_RE.sub(lambda m: "{{" if m.group(1) is None else str(values[m.group(1)]), text)


def resolve_values(
    variable_values: dict[str, list[str] | str] | None, definitions: list[dict[str, Any]] | None
) -> dict[str, list[str]]:
    """Run-time values win; otherwise the set's default is used (if it is non-empty)."""
    values: dict[str, list[str]] = {}
    for d in definitions or []:
        name = d.get("name")
        default = d.get("default")
        if name and default not in (None, ""):
            values[name] = [str(default)]
    for name, v in (variable_values or {}).items():
        raw = [v] if isinstance(v, str) else list(v or [])
        # Repeated values would only duplicate cases (same case key, same request).
        vals = list(dict.fromkeys(str(x) for x in raw if x is not None))
        if vals:
            values[name] = vals
    return values


def case_key(prompt_id: str | None, index: int, binding: dict[str, str]) -> str:
    """A stable key for a prompt and variable binding (``p3`` or ``<prompt id>|<binding hash>``)."""
    base = prompt_id or f"p{index}"
    if not binding:
        return base
    raw = json.dumps(binding, sort_keys=True, ensure_ascii=False).encode()
    return f"{base}|{hashlib.sha1(raw, usedforsecurity=False).hexdigest()[:10]}"


def expand_cases(
    prompts: list[dict[str, Any]],
    variable_values: dict[str, list[str] | str] | None = None,
    definitions: list[dict[str, Any]] | None = None,
) -> list[Case]:
    """Expand prompts × variable sweeps into cases. Raises :class:`MissingVariableError`."""
    values = resolve_values(variable_values, definitions)
    missing: list[str] = []
    cases: list[Case] = []
    for position, p in enumerate(prompts):
        # A prompt of a sampled set (``vaelqairn.depth``) keeps its place in the full one.
        idx = int(p.get("index", position))
        turns = [str(t) for t in (p.get("turns") or [])]
        used = variables_in(turns)
        absent = [v for v in used if v not in values]
        if absent:
            missing.extend(a for a in absent if a not in missing)
            continue
        combos = itertools.product(*[values[v] for v in used]) if used else [()]
        for combo in combos:
            binding = dict(zip(used, combo, strict=True))
            cases.append(
                Case(
                    key=case_key(p.get("id"), idx, binding),
                    prompt_id=p.get("id"),
                    prompt_index=idx,
                    label=p.get("label") or "",
                    turns=[render(t, binding) for t in turns],
                    raw_turns=turns,
                    variables=binding,
                    tags=list(p.get("tags") or []),
                    meta=dict(p.get("meta") or {}),
                )
            )
            if len(cases) > MAX_CASES:
                # Also reached without a sweep, by a set of more than MAX_CASES prompts.
                raise ValueError(
                    f"Too many cases (more than {MAX_CASES:,}): use fewer prompts or fewer variable values"
                )
    if missing:
        raise MissingVariableError(missing)
    return cases
