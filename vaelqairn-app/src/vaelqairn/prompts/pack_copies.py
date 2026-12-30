"""Installed copies of the built-in test data packs: what a fresh install contains, a fingerprint of a
copy's test data, and whether a copy is outdated or was edited since it was installed.

A copy records the fingerprint of the content it was installed with (``prompt_sets.pack_fingerprint``).
Comparing it with the copy's current content says whether the user edited the copy; comparing it with
the pack's current content says whether a newer pack is available. Copies installed before fingerprints
existed have none: they are compared with the pack directly, and an edit cannot be told apart from an
older pack, so they are never updated in place.

The fingerprint covers the test data only (prompts and variables): renaming a copy, retagging it or
choosing its eligible modules is not an edit that blocks an update, and an update keeps those.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from functools import cache
from typing import Any

from vaelqairn.models import Prompt, PromptSet
from vaelqairn.packs import pack_json
from vaelqairn.prompts.io import parse_prompt_set
from vaelqairn.prompts.sets import merge_variables
from vaelqairn.schemas import PromptIn, PromptSetIn


def pack_content(pack_id: str) -> PromptSetIn:
    """The prompt set a fresh install of the pack creates (before it is saved)."""
    data = parse_prompt_set("json", pack_json(pack_id), None)
    return PromptSetIn(
        name=data["name"],
        description=data["description"],
        tags=data["tags"],
        variables=data["variables"],
        prompts=[PromptIn(**p) for p in data["prompts"]],
    )


@cache
def _latest(pack_id: str, raw: str) -> str:  # noqa: ARG001  raw is the cache key: a changed file is read anew
    return content_fingerprint(pack_content(pack_id))


def latest_fingerprint(pack_id: str) -> str:
    """The fingerprint a fresh install of the pack would have. Kept per pack file content: working it out
    parses, validates and hashes the whole pack, and the pack list asks for every pack."""
    return _latest(pack_id, pack_json(pack_id))


def _prompt_dict(turns: Any, label: Any, tags: Any, meta: Any) -> dict[str, Any]:
    return {
        "turns": list(turns or []),
        "label": label or "",
        "tags": list(tags or []),
        "meta": dict(meta or {}),
    }


def fingerprint(variables: list[dict[str, Any]], prompts: list[dict[str, Any]]) -> str:
    """A stable hash of a set's test data: its variables and its prompts in order."""
    canon = {
        "variables": [
            {
                "name": v.get("name", ""),
                "default": v.get("default", ""),
                "description": v.get("description", ""),
            }
            for v in variables
        ],
        "prompts": [
            _prompt_dict(p.get("turns"), p.get("label"), p.get("tags"), p.get("meta")) for p in prompts
        ],
    }
    raw = json.dumps(canon, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


def content_fingerprint(body: PromptSetIn) -> str:
    """The fingerprint of a set as it would be saved: the stored variable list also gets every
    ``{{variable}}`` the prompts use (``merge_variables``), so it is applied here too."""
    prompts = body.prompts or []
    variables = merge_variables(
        [v.model_dump() for v in body.variables], [Prompt(turns=list(p.turns)) for p in prompts]
    )
    return fingerprint(variables, [_prompt_dict(p.turns, p.label, p.tags, p.meta) for p in prompts])


def set_fingerprint(ps: PromptSet) -> str:
    """The fingerprint of a stored set's current test data."""
    prompts = [_prompt_dict(p.turns, p.label, p.tags, p.meta) for p in ps.prompts]
    return fingerprint(list(ps.variables or []), prompts)


@dataclass(frozen=True)
class CopyState:
    #: The pack has content this copy doesn't (for a copy without a fingerprint: it differs from the pack).
    update_available: bool
    #: The copy's test data changed since it was installed; ``None``: unknown (installed before
    #: fingerprints were recorded, and it differs from the pack).
    edited: bool | None

    @property
    def updatable(self) -> bool:
        """Whether ``POST /packs/{id}/update`` may replace the copy's content: only an untouched copy."""
        return self.update_available and self.edited is False


def copy_state(recorded: str | None, current: str, latest: str) -> CopyState:
    """Where a copy stands, from the fingerprint it was installed with, its current one and the pack's."""
    if recorded is None:
        same = current == latest
        return CopyState(update_available=not same, edited=False if same else None)
    return CopyState(update_available=recorded != latest, edited=current != recorded)
