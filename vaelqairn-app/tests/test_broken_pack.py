"""A pack file edited into something unreadable leaves the other packs usable and is reported."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vaelqairn import packs
from vaelqairn.plugins import load_plugins


@pytest.fixture
def folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    category = tmp_path / "general"
    category.mkdir()
    (category / "good.json").write_text(json.dumps({"name": "Good", "prompts": ["Say hello."]}), "utf-8")
    (category / "broken.json").write_text('{"name": "Broken",\n "prompts": [,]}', "utf-8")
    (category / "shapeless.json").write_text('{"name": "No prompts"}', "utf-8")
    monkeypatch.setattr(packs, "_root", lambda: tmp_path)
    packs._scan.cache_clear()
    packs._raw.cache_clear()
    yield category
    packs._scan.cache_clear()
    packs._raw.cache_clear()


def test_a_broken_pack_is_left_out_and_listed_with_the_plugin_errors(folder: Path):
    assert packs.pack_ids() == ["good"]
    assert packs.load_pack("good")["name"] == "Good"
    with pytest.raises(packs.PackError, match="Line 2"):
        packs.load_pack("broken")
    listed = {Path(s["path"]).name: s for s in load_plugins(None) if not s["ok"]}
    assert set(listed) == {"broken.json", "shapeless.json"}
    assert "Line 2" in str(listed["broken.json"]["error"])
