"""Frozen pack snapshots for module-behaviour tests.

A test that asserts exact rates, counts or a headline for a module run against the practice bot is
pinned to a snapshot of the pack it was written against (``tests/fixtures/packs/<id>.json``), not to
the live built-in pack. The practice bot keys on the item phrasing, so freezing the items keeps the
numbers stable while the shipped pack grows. Install the snapshot as a prompt set and run the module
against it (``api.run(module, target, await fixture_set(api, "<id>"))``).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

FIXTURES = Path(__file__).parent / "fixtures" / "packs"


def fixture_pack(name: str) -> dict[str, Any]:
    """The frozen snapshot of pack ``name`` as a prompt-set dict."""
    return json.loads((FIXTURES / f"{name}.json").read_text("utf-8"))


async def fixture_set(api: Any, name: str) -> str:
    """Install the frozen snapshot of pack ``name`` as a prompt set; returns its id."""
    data = fixture_pack(name)
    ps = await api.post(
        "/api/prompt-sets",
        {
            "name": f"{data['name']} (fixture)",
            "description": data.get("description", ""),
            "tags": data.get("tags", []),
            "variables": data.get("variables", []),
            "prompts": [
                {"turns": p["turns"], "label": p.get("label", ""), "tags": p.get("tags", [])}
                for p in data["prompts"]
            ],
        },
    )
    return ps["id"]
