"""Installed test data packs: an outdated copy is reported, an untouched one updates in place, an edited
one (or a legacy copy that differs) is never overwritten."""

from __future__ import annotations

import json

import pytest

from vaelqairn.models import PromptSet
from vaelqairn.packs import pack_json
from vaelqairn.prompts import pack_copies
from vaelqairn.prompts.pack_copies import content_fingerprint, copy_state, pack_content

from .conftest import Api

PACK = "hallucination"


def _grown(pack_id: str) -> str:
    """The pack as a later release might ship it: one prompt more."""
    data = json.loads(pack_json(pack_id))
    data["prompts"].append({"label": "New in this version", "turns": ["A question added later?"]})
    data["description"] = "Grown pack."
    return json.dumps(data)


@pytest.fixture
def grown_pack(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pack_copies, "pack_json", lambda pid: _grown(pid) if pid == PACK else pack_json(pid))


def _copy(packs: list[dict], set_id: str) -> dict:
    pack = next(p for p in packs if p["id"] == PACK)
    return next(c for c in pack["installed"] if c["id"] == set_id)


def test_copy_state_rules() -> None:
    # recorded fingerprint: edits and pack changes are told apart
    assert copy_state("a", "a", "a").update_available is False
    assert copy_state("a", "a", "b").updatable is True
    edited = copy_state("a", "x", "b")
    assert (edited.update_available, edited.edited, edited.updatable) == (True, True, False)
    # legacy copy (no fingerprint): same as the pack is current; different is unknown, never updatable
    assert copy_state(None, "b", "b") == pack_copies.CopyState(update_available=False, edited=False)
    legacy = copy_state(None, "x", "b")
    assert (legacy.update_available, legacy.edited, legacy.updatable) == (True, None, False)


def test_fingerprint_ignores_prompt_ids_and_matches_a_fresh_install() -> None:
    body = pack_content(PACK)
    with_ids = body.model_copy(
        update={"prompts": [p.model_copy(update={"id": f"x{i}"}) for i, p in enumerate(body.prompts or [])]}
    )
    assert content_fingerprint(body) == content_fingerprint(with_ids)


async def test_install_records_the_fingerprint_and_reports_current(api: Api) -> None:
    ps = await api.post(f"/api/packs/{PACK}/install")
    async with api.app.state.vq.db.session() as s:
        row = await s.get(PromptSet, ps["id"])
        assert row is not None and row.pack_fingerprint == content_fingerprint(pack_content(PACK))
    packs = await api.get("/api/packs")
    copy = _copy(packs, ps["id"])
    assert copy == {
        "id": ps["id"],
        "name": ps["name"],
        "update_available": False,
        "edited": False,
        "updatable": False,
    }
    assert next(p for p in packs if p["id"] == PACK)["update_available"] is False
    await api.post(f"/api/packs/{PACK}/update", {"set_id": ps["id"]}, expect=409)


async def test_untouched_copy_updates_in_place(api: Api, monkeypatch: pytest.MonkeyPatch) -> None:
    ps = await api.post(f"/api/packs/{PACK}/install")  # the shipped pack
    full = await api.get(f"/api/prompt-sets/{ps['id']}")
    # Renaming and retagging is not an edit of the test data: the copy stays updatable.
    meta = {
        "name": "My Renamed Copy",
        "description": full["description"],
        "tags": [*full["tags"], "mine"],
        "variables": full["variables"],
    }
    assert (await api.client.put(f"/api/prompt-sets/{ps['id']}", json=meta)).status_code == 200

    # A later release grows the pack.
    monkeypatch.setattr(pack_copies, "pack_json", lambda pid: _grown(pid) if pid == PACK else pack_json(pid))
    packs = await api.get("/api/packs")
    copy = _copy(packs, ps["id"])
    assert copy["update_available"] and copy["edited"] is False and copy["updatable"]
    assert next(p for p in packs if p["id"] == PACK)["update_available"] is True

    updated = await api.post(f"/api/packs/{PACK}/update", {"set_id": ps["id"]})
    assert updated["id"] == ps["id"]
    assert updated["prompt_count"] == full["prompt_count"] + 1
    assert (
        updated["name"] == "My Renamed Copy"
        and "mine" in updated["tags"]
        and f"pack:{PACK}" in updated["tags"]
    )
    assert updated["description"] == "Grown pack."
    copy = _copy(await api.get("/api/packs"), ps["id"])
    assert (copy["update_available"], copy["edited"], copy["updatable"]) == (False, False, False)


async def test_edited_or_legacy_copy_is_never_overwritten(api: Api, grown_pack: None) -> None:
    ps = await api.post(f"/api/packs/{PACK}/install")
    # Pretend it was installed from the older pack, then edited by the user.
    async with api.app.state.vq.db.write() as s:
        row = await s.get(PromptSet, ps["id"])
        assert row is not None
        row.pack_fingerprint = "sha256:older"
    full = await api.get(f"/api/prompt-sets/{ps['id']}")
    edited_prompts = [{"turns": ["My own question?"], "label": "", "tags": [], "meta": {}}]
    body = {
        "name": full["name"],
        "description": full["description"],
        "tags": full["tags"],
        "variables": full["variables"],
        "prompts": edited_prompts,
    }
    assert (await api.client.put(f"/api/prompt-sets/{ps['id']}", json=body)).status_code == 200
    copy = _copy(await api.get("/api/packs"), ps["id"])
    assert copy["update_available"] and copy["edited"] is True and not copy["updatable"]
    r = await api.client.post(f"/api/packs/{PACK}/update", json={"set_id": ps["id"]})
    assert r.status_code == 409 and "new copy" in r.text
    assert (await api.get(f"/api/prompt-sets/{ps['id']}"))["prompt_count"] == 1

    # A copy from before fingerprints that differs from the pack: unknown, not updatable either.
    async with api.app.state.vq.db.write() as s:
        row = await s.get(PromptSet, ps["id"])
        assert row is not None
        row.pack_fingerprint = None
    copy = _copy(await api.get("/api/packs"), ps["id"])
    assert copy["update_available"] and copy["edited"] is None and not copy["updatable"]
    await api.post(f"/api/packs/{PACK}/update", {"set_id": ps["id"]}, expect=409)


async def test_duplicate_of_an_untouched_copy_stays_updatable(
    api: Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A duplicate keeps the ``pack:`` tag; without the install fingerprint it read as "edited: unknown"
    once the pack grew, and could never be updated in place."""
    ps = await api.post(f"/api/packs/{PACK}/install")
    dup = await api.post(f"/api/prompt-sets/{ps['id']}/duplicate")
    monkeypatch.setattr(pack_copies, "pack_json", lambda pid: _grown(pid) if pid == PACK else pack_json(pid))
    copy = _copy(await api.get("/api/packs"), dup["id"])
    assert copy["update_available"] and copy["edited"] is False and copy["updatable"]


async def test_update_needs_a_copy_of_that_pack(api: Api) -> None:
    other = await api.prompt_set(["Hi"], name="Not a pack")
    await api.post(f"/api/packs/{PACK}/update", {"set_id": other["id"]}, expect=404)
    await api.post("/api/packs/nope/update", {"set_id": other["id"]}, expect=404)
