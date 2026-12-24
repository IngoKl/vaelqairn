"""Plugin loading: a plugin that fails part-way leaves nothing registered behind."""

from __future__ import annotations

from pathlib import Path

from vaelqairn import registry
from vaelqairn.plugins import load_plugin_file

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
