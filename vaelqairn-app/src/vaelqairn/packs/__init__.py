"""Test data packs: the built-in payloads, probes, questions and templates that modules use.

Each pack is a prompt set in the regular JSON import format, stored by category in
``packs/<category>/<id>.json`` (``security/`` for attack data, ``evaluation/`` for behavioural
evaluation data, ``general/`` for the defaults of the general-purpose modules: Batch Prompts and its
scripted conversations, Determinism, Performance Benchmark). Pack ids are unique across categories; the
category only groups them.

Operators install a pack as an ordinary prompt set (Prompt Sets → Test Data Packs), then edit,
extend or duplicate it; a run uses the selected prompt set, or the built-in pack when none is
chosen. The role of each prompt is given by its **tags** (e.g. ``technique``, ``carrier``,
``objective``, ``expect:script_tag``); its **label** names it in results and reports.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import cache, lru_cache
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Any

from vaelqairn.prompts.templating import Case

__all__ = [
    "PackError",
    "PackItem",
    "items_from_cases",
    "load_pack",
    "pack_category",
    "pack_errors",
    "pack_ids",
    "pack_items",
    "pack_json",
    "run_items",
]


@dataclass
class PackItem:
    """One prompt of a pack or of the chosen prompt set (then ``case`` is its case)."""

    key: str
    label: str
    turns: list[str]
    tags: list[str] = field(default_factory=list)
    case: Case | None = None
    #: The prompt's ``meta`` (e.g. a benchmark item's choices, answer and subject).
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def text(self) -> str:
        """The first turn."""
        return self.turns[0] if self.turns else ""

    def has(self, tag: str) -> bool:
        """The item carries ``tag``."""
        return tag in self.tags

    def first_of(self, tags: Iterable[str]) -> str | None:
        """The first of ``tags`` the item carries: its role, where each tag names one."""
        return next((t for t in tags if t in self.tags), None)

    def tag_values(self, prefix: str) -> list[str]:
        """Values of ``prefix:value`` tags, e.g. ``expect:script_tag`` → ``script_tag``."""
        return [t.split(":", 1)[1] for t in self.tags if t.startswith(prefix + ":")]


class PackError(FileNotFoundError, ValueError):
    """A pack that is not there or cannot be read."""


def _root() -> Traversable:
    return resources.files(__name__)


def _problem(file: Traversable) -> str | None:
    """Why ``file`` is no usable pack, in one sentence; ``None`` when it is one."""
    try:
        data = json.loads(file.read_text("utf-8"))
    except json.JSONDecodeError as e:
        return f"Line {e.lineno}, column {e.colno}: {e.msg}."
    except (OSError, UnicodeDecodeError) as e:
        return f"The file cannot be read as UTF-8 text ({type(e).__name__})."
    if not isinstance(data, dict) or not isinstance(data.get("name"), str):
        return 'It must be a JSON object with a "name".'
    prompts = data.get("prompts")
    if not isinstance(prompts, list):
        return '"prompts" must be a list.'
    for number, p in enumerate(prompts, 1):
        turns = p.get("turns") if isinstance(p, dict) else [p]
        if not isinstance(turns, list) or not all(isinstance(t, str) for t in turns):
            return f'Prompt {number} needs "turns", a list of texts.'
    return None


@lru_cache(maxsize=1)
def _scan() -> tuple[dict[str, tuple[str, Traversable]], list[tuple[str, str]]]:
    """Pack id → (category, file), and ``(path, reason)`` of every file left out: one broken file
    must not take the others with it. Categories are the sub-folders of this package."""
    out: dict[str, tuple[str, Traversable]] = {}
    broken: list[tuple[str, str]] = []
    for folder in sorted(_root().iterdir(), key=lambda p: p.name):
        if not folder.is_dir() or folder.name.startswith(("_", ".")):
            continue
        for file in sorted(folder.iterdir(), key=lambda p: p.name):
            if not file.name.endswith(".json"):
                continue
            pack_id = file.name.removesuffix(".json")
            if pack_id in out:
                broken.append((str(file), f'Pack id "{pack_id}" is already used in {out[pack_id][0]}/.'))
            elif reason := _problem(file):
                broken.append((str(file), reason))
            else:
                out[pack_id] = (folder.name, file)
    return out, broken


def pack_errors() -> list[tuple[str, str]]:
    """``(path, reason)`` of every pack file that was left out."""
    return list(_scan()[1])


def _entry(pack_id: str) -> tuple[str, Traversable]:
    packs, broken = _scan()
    if found := packs.get(pack_id):
        return found
    reason = next((f" {path}: {why}" for path, why in broken if Path(path).stem == pack_id), "")
    raise PackError(f"No built-in test data pack named {pack_id!r}.{reason}")


def pack_ids() -> list[str]:
    """Ids of every built-in pack, sorted."""
    return sorted(_scan()[0])


def pack_category(pack_id: str) -> str:
    """The pack's folder, e.g. ``security`` or ``evaluation``."""
    return _entry(pack_id)[0]


@cache  # every pack: a smaller cache than there are packs re-reads files per listing
def _raw(pack_id: str) -> str:
    return _entry(pack_id)[1].read_text("utf-8")


def load_pack(pack_id: str) -> dict[str, Any]:
    """The pack as a prompt set (a fresh copy, safe to modify)."""
    return json.loads(_raw(pack_id))


def pack_json(pack_id: str) -> str:
    """The pack's JSON file content."""
    return _raw(pack_id)


def pack_items(pack_id: str) -> list[PackItem]:
    """The pack's prompts as items keyed ``<pack id>:<index>``."""
    out = []
    for i, p in enumerate(load_pack(pack_id)["prompts"]):
        meta: dict[str, Any] = {}
        if isinstance(p, dict):
            turns, tags, label = list(p["turns"]), list(p.get("tags", [])), p.get("label")
            meta = dict(p.get("meta") or {})
        else:
            turns, tags, label = [p], [], ""
        label = label or (turns[0][:60] if turns else f"{pack_id}:{i}")
        out.append(PackItem(f"{pack_id}:{i}", label, turns, tags, meta=meta))
    return out


def items_from_cases(cases: list[Case]) -> list[PackItem]:
    """The chosen prompt set's cases as items (labelled by their prompt's label or text)."""
    return [
        PackItem(c.key, c.label or c.text[:60], list(c.turns), list(c.tags), c, meta=dict(c.meta))
        for c in cases
    ]


def run_items(pack_id: str, cases: list[Case]) -> list[PackItem]:
    """The prompt set's prompts when one was chosen, else the built-in pack."""
    return items_from_cases(cases) if cases else pack_items(pack_id)
