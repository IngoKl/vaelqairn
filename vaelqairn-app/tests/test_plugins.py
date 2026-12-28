"""Plugin loading: a plugin that fails part-way leaves nothing registered behind."""

from __future__ import annotations

from pathlib import Path

from vaelqairn import registry
from vaelqairn.analysis.fingerprint.catalogue import FAMILIES, SIGNATURES, family_regexes
from vaelqairn.analysis.scorers import SCORERS
from vaelqairn.plugins import load_plugin_file
from vaelqairn.security.bypasses import BYPASSES

HALF_LOADED = """
from vaelqairn.sdk import BaseModel, Connector, Reply, SendContext


class _Config(BaseModel):
    pass


class HalfConnector(Connector):
    type_id = "vq_test_half_loaded"
    Config = _Config

    async def send(self, ctx: SendContext) -> Reply:
        return Reply(text="never")


class ReplacesBuiltin(HalfConnector):
    type_id = "mock"


raise RuntimeError("broken after defining its classes")
"""


def test_a_plugin_failing_part_way_registers_nothing(tmp_path: Path) -> None:
    builtin_mock = registry.CONNECTORS["mock"]
    path = tmp_path / "half_loaded.py"
    path.write_text(HALF_LOADED, encoding="utf-8")

    status = load_plugin_file(path)

    assert status["ok"] is False and "broken after defining" in (status["error"] or "")
    assert status["connectors"] == []
    assert "vq_test_half_loaded" not in registry.CONNECTORS
    # The built-in it replaced before failing is back, attributed to its real source.
    assert registry.CONNECTORS["mock"] is builtin_mock
    assert registry.source_of("connector", "mock") == registry.BUILTIN


#: What registers by a call or a class of its own, outside ``registry``. ``{end}``: how the plugin ends.
CATALOGUES = """
from vaelqairn.sdk import Bypass, Family, Scorer, Signature
from vaelqairn.sdk import register_bypass, register_family, register_signature

register_bypass(Bypass("base64", "Mine", "encoding", "Replaces a built-in", lambda text: "REPLACED"))
register_bypass(Bypass("vq_test_bypass", "New", "encoding", "A new one", str.upper))
register_family(Family("vq_test_family", "Test Family", "Nobody", r"vqtestmodel"))
register_signature(Signature("vq_test_signature", "vq_test_family", r"as a vq test model", 1.0, "any", "A phrase"))


class HalfScorer(Scorer):
    id = "vq_test_scorer"

{end}
"""


def test_a_plugin_failing_part_way_keeps_no_bypass_scorer_or_fingerprint_entry(tmp_path: Path) -> None:
    builtin, families = BYPASSES["base64"], set(family_regexes())
    path = tmp_path / "half_catalogues.py"
    path.write_text(CATALOGUES.format(end='raise RuntimeError("broken after registering")'), encoding="utf-8")

    assert load_plugin_file(path)["ok"] is False

    assert BYPASSES["base64"] is builtin and "vq_test_bypass" not in BYPASSES
    assert "vq_test_scorer" not in SCORERS
    assert "vq_test_family" not in FAMILIES and "vq_test_signature" not in SIGNATURES
    assert set(family_regexes()) == families  # compiled from the families that are left


def test_a_plugin_that_loads_keeps_what_it_registered(tmp_path: Path) -> None:
    saved = [dict(c) for c in (BYPASSES, SCORERS, FAMILIES, SIGNATURES)]
    path = tmp_path / "whole_catalogues.py"
    path.write_text(CATALOGUES.format(end=""), encoding="utf-8")
    try:
        assert load_plugin_file(path)["ok"] is True
        assert BYPASSES["base64"].name == "Mine" and BYPASSES["vq_test_bypass"].fn("hi") == "HI"
        assert (
            "vq_test_scorer" in SCORERS and "vq_test_family" in FAMILIES and "vq_test_signature" in SIGNATURES
        )
        assert "vq_test_family" in family_regexes()
    finally:
        for catalogue, before in zip((BYPASSES, SCORERS, FAMILIES, SIGNATURES), saved, strict=True):
            catalogue.clear()
            catalogue.update(before)
        family_regexes.cache_clear()
