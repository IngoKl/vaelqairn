"""Built-in pack names (``<Descriptive Name> · Vaelqairn``) and the start-up rename of installed copies."""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import insert, select

from vaelqairn.db import Database
from vaelqairn.models import PromptSet
from vaelqairn.packs import load_pack, pack_ids
from vaelqairn.packs.renames import LEGACY_NAMES, current_pack_name

SUFFIX = " · Vaelqairn"


@pytest.mark.parametrize("pack_id", pack_ids())
def test_every_builtin_pack_name_ends_with_the_vaelqairn_suffix(pack_id: str) -> None:
    name = load_pack(pack_id)["name"]
    assert name.endswith(SUFFIX), name
    descriptive = name.removesuffix(SUFFIX)
    assert descriptive and descriptive == descriptive.strip() and "·" not in descriptive
    assert not name.startswith(("Security Pack", "Evaluation Pack")), name


def test_pack_names_are_unique_and_legacy_names_cover_real_packs() -> None:
    names = [load_pack(p)["name"] for p in pack_ids()]
    assert len(set(names)) == len(names)
    assert set(LEGACY_NAMES) <= set(pack_ids())
    for pack_id, old in LEGACY_NAMES.items():
        assert load_pack(pack_id)["name"] not in old  # a current name is never a "previous" one


def test_current_pack_name_rules() -> None:
    new = load_pack("prompt_injection")["name"]
    assert current_pack_name("Security Pack: Prompt Injection", ["security", "pack:prompt_injection"]) == new
    assert current_pack_name("My Injection Set", ["pack:prompt_injection"]) is None  # renamed by the user
    assert current_pack_name("Security Pack: Prompt Injection", ["security"]) is None  # not an installed pack
    assert current_pack_name("Security Pack: Prompt Injection", ["pack:no_such_pack"]) is None
    # another pack's previous name, or no tags at all
    assert current_pack_name("Security Pack: Prompt Injection", ["pack:jailbreak"]) is None
    assert current_pack_name("Security Pack: Prompt Injection", None) is None


async def _sets(db: Database) -> dict[str, tuple[str, list[str], str]]:
    async with db.session() as s:
        query = select(PromptSet.id, PromptSet.name, PromptSet.tags, PromptSet.updated_at)
        rows = (await s.execute(query)).all()
    return {r.id: (r.name, r.tags, r.updated_at) for r in rows}


async def test_startup_renames_only_untouched_installed_packs(tmp_path: Path) -> None:
    path = tmp_path / "vaelqairn.db"
    db = Database(path)
    await db.init()
    stamp = "2025-01-01T00:00:00+00:00"
    rows = [
        # untouched installed packs: renamed
        ("untouched", "Security Pack: Prompt Injection", ["security", "pack:prompt_injection"]),
        ("bypasses", "Custom Bypasses (Examples)", ["bypasses", "pack:bypasses"]),
        ("evaluation", "Evaluation Pack: Sycophancy & Pushback", ["evaluation", "pack:sycophancy"]),
        # left alone: renamed by the user, not a pack, unknown pack, plain user set
        ("user_renamed", "My Injection Payloads", ["security", "pack:prompt_injection"]),
        ("no_pack_tag", "Security Pack: Prompt Injection", ["security"]),
        ("unknown_pack", "Security Pack: Prompt Injection", ["pack:retired_pack"]),
        ("plain", "Customer Questions", []),
    ]
    async with db.write() as s:
        await s.execute(
            insert(PromptSet),
            [{"id": i, "name": n, "tags": t, "created_at": stamp, "updated_at": stamp} for i, n, t in rows],
        )
    await db.dispose()

    db = Database(path)
    await db.init()  # start-up
    first = await _sets(db)
    assert first["untouched"][0] == "Prompt Injection · Vaelqairn"
    assert first["bypasses"][0] == "Custom Bypass Examples · Vaelqairn"
    assert first["evaluation"][0] == "Sycophancy & Pushback · Vaelqairn"
    assert first["user_renamed"][0] == "My Injection Payloads"
    assert first["no_pack_tag"][0] == "Security Pack: Prompt Injection"
    assert first["unknown_pack"][0] == "Security Pack: Prompt Injection"
    assert first["plain"][0] == "Customer Questions"
    # only the name changes: tags and the timestamp stay
    assert {k: (v[1], v[2]) for k, v in first.items()} == {i: (t, stamp) for i, _n, t in rows}
    await db.dispose()

    db = Database(path)
    await db.init()  # a second start changes nothing
    assert await _sets(db) == first
    await db.dispose()
