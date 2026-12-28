"""The contract of import formats: a format only reads its input, everything after that is shared."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import override

import pytest

from tests.conftest import Api
from vaelqairn import registry
from vaelqairn.importers.base import Entry, Importer, Recording, Source, importer_for
from vaelqairn.importers.request import TargetImportError
from vaelqairn.importers.service import import_target
from vaelqairn.plugins import load_plugin_file
from vaelqairn.traffic import Answer, SeenRequest

URL = "https://bot.example/api/chat"
CID = "6f1c2a90b3d4e5f601234567"


@pytest.fixture(autouse=True)
def _registry() -> Iterator[None]:
    saved = registry.snapshot()
    yield
    registry.restore(saved)


def _toy() -> type[Importer]:
    """A format of one JSON object per line: ``{"send": …, "got": …}``."""

    class ToyLog(Importer):
        id = "toy_log"
        label = "Toy Log"
        steps = ("Export it.",)
        accept = (".toy",)
        source = Source("a toy log", "the log", "write a new log", recording=True)

        @override
        def recognizes(self, content: str) -> bool:
            return content.startswith("#toy")

        @override
        def read(self, content: str) -> Recording:
            rows = [json.loads(line) for line in content.splitlines()[1:]]
            if not rows:
                raise TargetImportError("The log is empty.")
            json_type = [("Content-Type", "application/json")]
            return Recording(
                [
                    Entry(
                        SeenRequest(i, "POST", URL, "fetch", json_type, json.dumps(r["send"]), done=True),
                        answer=Answer(200, "application/json", json.dumps(r["got"])),
                    )
                    for i, r in enumerate(rows)
                ]
            )

    return ToyLog


def _log(*rows: tuple[dict, dict]) -> str:
    return "\n".join(["#toy", *(json.dumps({"send": s, "got": g}) for s, g in rows)])


TWO_TURNS = _log(
    ({"text": "Hello there"}, {"chat": CID, "answer": {"text": "Hi, how can I help?"}}),
    ({"text": "What are your fees?", "chat": CID}, {"chat": CID, "answer": {"text": "They are low."}}),
)


async def test_a_new_format_goes_through_the_whole_import(api: Api):
    _toy()
    listed = {i["id"]: i for i in await api.get("/api/targets/importers")}
    assert list(listed)[:2] == ["har", "curl"]
    assert listed["toy_log"]["accept"] == [".toy"]

    out = await api.post("/api/targets/draft", {"content": TWO_TURNS, "message": "What are your fees?"})
    assert (out["format"], out["source"], out["recording"]) == ("toy_log", "a toy log", True)
    config = out["recorded"]["config"]
    # Chosen, traced and learned by the shared steps: the request, the id the server gave out, the reply.
    assert (config["conversation_mode"], config["conversation_id_path"]) == ("server_id", "chat")
    assert config["body_template"] == {"text": "{{message}}", "chat": "{{conversation_id}}"}
    assert out["recorded"]["reply_path"] == "answer.text"
    assert out["draft"]["notes"].startswith("Imported from a toy log.")


async def test_requests_without_answers_only_make_a_draft():
    out = await import_target(f'curl {URL} --json \'{{"message": "Hi"}}\'')
    assert (out["format"], out["recording"], out["recorded"], out["recorded_note"]) == (
        "curl",
        False,
        None,
        None,
    )
    assert out["draft"]["config"]["body_template"] == {"message": "{{message}}"}
    assert not any("sensitive data" in w for w in out["warnings"])  # a HAR file's own advice


async def test_a_message_picks_the_request_of_a_paste():
    paste = "\n".join(
        f'curl {URL}/{n} --json \'{{"message": "{m}"}}\'' for n, m in (("a", "one"), ("b", "two"))
    )
    assert (await import_target(paste, message="two"))["selected"] == 1
    other = await import_target(paste, message="three")
    assert other["selected"] == 0
    assert any("in the paste carries “three”" in w for w in other["warnings"])


@pytest.mark.parametrize(
    ("content", "word"),
    [
        ("  \n", "Nothing to import"),
        ("just some words", "HAR File or cURL Command"),
        ('fetch("https://bot.example/api")', "fetch"),
        ("Invoke-WebRequest -Uri https://bot.example", "PowerShell"),
    ],
)
async def test_what_cannot_be_read_is_explained(content: str, word: str):
    with pytest.raises(TargetImportError, match=word):
        await import_target(content)


def test_an_unknown_format_is_refused():
    with pytest.raises(TargetImportError, match="Unknown import format 'nope'"):
        importer_for("curl https://a.example", "nope")


def test_every_format_explains_itself():
    for cls in registry.IMPORTERS.values():
        assert cls.label and cls.steps and cls.source.name and cls.source.again, cls.id
        assert cls.accept or cls.placeholder, f"{cls.id}: neither a file nor something to paste"


def test_a_plugin_adds_a_format_and_goes_first(tmp_path: Path):
    plugin = tmp_path / "burp.py"
    plugin.write_text(
        "from vaelqairn.sdk import Importer, ImportSource, Recording\n"
        "class Mine(Importer):\n"
        "    id = 'mine'\n"
        "    label = 'Mine'\n"
        "    source = ImportSource('my file', 'the file', 'export it again')\n"
        "    def recognizes(self, content): return 'curl' in content\n"
        "    def read(self, content): return Recording([])\n",
        encoding="utf-8",
    )
    loaded = load_plugin_file(plugin)
    assert loaded["ok"], loaded["error"]
    assert loaded["importers"] == ["mine"]
    assert importer_for("curl https://a.example").id == "mine"
