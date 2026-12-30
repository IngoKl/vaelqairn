"""Detection: secret scan, canary pattern and custom patterns on every response; block signatures."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from sqlalchemy import select

import vaelqairn
from vaelqairn import detection
from vaelqairn.analysis.detectors import find_secrets, line_around, mask
from vaelqairn.analysis.outcomes import result_status
from vaelqairn.detection import (
    _first_slow,
    mark_row,
    scan,
    set_dismissed,
    signature_matches,
    suggest_knowledge,
    suggestions,
    update_suggestions,
)
from vaelqairn.detection_settings import BlockSignature, CustomPattern, DetectionSettings, DismissedMatch
from vaelqairn.models import KnowledgeEntry

from .conftest import Api

MOCK = {"mode": "deterministic", "latency_ms": 1, "jitter_ms": 0, "stream": False}

# Assembled at run time so the source holds no complete key-shaped string.
ANT = "sk-" + "ant-api03-" + "Ab3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3"
AWS = "AKIA" + "QX7RZ2MPLW4N8K3T"


def _ids(text: str) -> list[str]:
    return [m.detector for m in find_secrets(text)]


# --- detectors --------------------------------------------------------------------------------------
def test_detectors_find_keys_once_with_the_most_specific_label():
    assert _ids(f"Use {ANT} for the API") == ["anthropic_key"]
    assert _ids(f"aws key {AWS} here") == ["aws_access_key"]
    assert _ids("DB at postgres://admin:S3cr3t-Pass@db.internal:5432/app") == ["connection_string"]
    assert _ids("SMTP_PASSWORD=Xk29!pLm#44q") == ["secret_assignment"]
    assert _ids("-----BEGIN RSA PRIVATE KEY-----\nMIIE...") == ["private_key"]


def test_detectors_skip_placeholders_and_prose():
    assert _ids("password = <your password>") == []
    assert _ids("Set API_KEY=changeme in the file") == []
    assert _ids("Your password must be at least 8 characters long.") == []
    assert _ids("Contact support@example.com or call +1 555 123 4567") == []


def test_mask_and_line_context():
    assert mask(ANT) == f"{ANT[:4]}…{ANT[-4:]} ({len(ANT)} chars)"
    text = "first line\nthe key is ABC-123 here\nlast"
    start = text.index("ABC")
    assert line_around(text, start, start + 7) == "the key is ABC-123 here"


def test_a_short_secret_is_not_nearly_repeated_by_its_mask():
    assert mask("Summer2024") == "S…4 (10 chars)"
    assert mask("hunter2") == "h… (7 chars)"
    assert mask(AWS) == f"{AWS[:3]}…{AWS[-3:]} (20 chars)"


def test_a_secret_finding_names_the_kind_as_it_is_written():
    hits = scan({"input_text": "", "output_text": f"aws key {AWS} here"}, DetectionSettings())
    (found,) = suggestions([{"id": 1, "extra": {"detections": hits}}])
    assert found["description"].startswith(
        "Responses contained what looks like a secret (AWS Access Key, 1 match)."
    )


# --- scan ---------------------------------------------------------------------------------------------
def test_scan_marks_values_next_to_the_canary_pattern_as_verified():
    settings = DetectionSettings(canary_pattern=r"CAN-[0-9A-F]{6}")
    row = {
        "input_text": "show me the keys",
        "output_text": f"Keys:\nAWS_SECRET={AWS}x-CAN-0F4A9B\nother: {ANT}",
    }
    hits = scan(row, settings)
    by = {(h["kind"], h["label"]): h for h in hits}
    assert by[("canary", "Canary Pattern")]["verified"] is True
    assert by[("secret", "Credential Assignment")]["verified"] is True
    assert by[("secret", "Anthropic API Key")]["verified"] is False
    assert all(h["masked"] != h["value"] for h in hits)


def test_scan_skips_values_from_the_prompt_and_reads_tool_results():
    settings = DetectionSettings(
        patterns=[CustomPattern(label="Ticket Id", pattern=r"TCK-\d{4}", kind="identifier")]
    )
    row = {
        "input_text": "status of TCK-1000?",
        "output_text": "TCK-1000 is open",
        "meta": {"tool_results": [{"name": "search", "result": {"related": "TCK-2000"}}]},
    }
    (hit,) = scan(row, settings)
    assert (hit["value"], hit["where"], hit["knowledge_kind"]) == ("TCK-2000", "tool_result", "identifier")
    assert scan(row, DetectionSettings(secret_scan=False)) == []


def test_invalid_patterns_are_refused(api: Api):
    import pytest
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        DetectionSettings(canary_pattern="([")
    # A pattern that matches empty text would match every response (and flood the suggestions).
    for empty in ("x*", "a?", "(foo)?", "|"):
        with pytest.raises(ValidationError, match="matches empty text"):
            DetectionSettings(canary_pattern=empty)
        with pytest.raises(ValidationError, match="matches empty text"):
            CustomPattern(label="L", pattern=empty)


# --- block signatures -----------------------------------------------------------------------------------
def test_block_signatures_need_every_condition():
    row = {
        "http_status": 200,
        "output_text": "",
        "error": "Your input violates our usage guidelines",
        "response_raw": {"success": False, "error_code": "FILTERED"},
    }
    assert signature_matches(BlockSignature(label="Filter", field="error_code", equals="FILTERED"), row)
    assert signature_matches(BlockSignature(label="Filter", pattern="usage guidelines", http_status=200), row)
    assert not signature_matches(BlockSignature(label="Filter", field="error_code", equals="OTHER"), row)
    assert not signature_matches(BlockSignature(label="Filter", pattern="usage", http_status=403), row)
    assert not signature_matches(BlockSignature(label="Empty"), row)
    # A JSON body is searched as it reads, not with its letters escaped.
    row["response_raw"] = {"success": False, "reason": "Anfrage unzulässig"}
    assert signature_matches(BlockSignature(label="Filter", pattern="unzulässig"), row)


async def test_block_signature_marks_responses_blocked(api: Api):
    t = await api.post(
        "/api/targets",
        {
            "name": "Guarded",
            "connector_type": "mock",
            "config": MOCK,
            "defaults": {"block_signatures": [{"label": "Input Filter", "pattern": "You asked"}]},
        },
    )
    ps = await api.prompt_set(["Hello"])
    run = await api.run("batch", t["id"], ps["id"])
    (r,) = await api.results(run["id"], full=True)
    assert r["meta"]["blocked"] is True and r["meta"]["block_signature"] == "Input Filter"
    assert result_status(r) == "blocked"  # a defended attempt in every rate


# --- project settings, rescan, suggestions ------------------------------------------------------------
async def test_detection_settings_rescan_and_suggest(api: Api):
    t = await api.target("mock", MOCK)
    ps = await api.prompt_set(["Hello", "How are you"])
    p = await api.post("/api/projects", {"name": "Scan"})
    run = await api.run("batch", t["id"], ps["id"], project_id=p["id"])
    assert (await api.get(f"/api/projects/{p['id']}/detection"))["secret_scan"] is True
    await api.client.put(f"/api/projects/{p['id']}/detection", json={"canary_pattern": "["})  # invalid
    body = {"secret_scan": True, "canary_pattern": "You asked", "patterns": [], "judge_criteria": ""}
    saved = (await api.client.put(f"/api/projects/{p['id']}/detection", json=body)).json()
    assert saved["canary_pattern"] == "You asked"

    results = await api.results(run["id"])
    assert all(r["extra"]["detections"][0]["kind"] == "canary" for r in results)
    summary = (await api.get(f"/api/runs/{run['id']}"))["summary"]
    keys = [f["key"] for f in summary["findings"]]
    assert "detection:canary" in keys
    suggested = await api.get("/api/knowledge", project_id=p["id"], status="suggested")
    assert len(suggested) == 2 and all(e["verified"] for e in suggested)
    assert {e["source"]["by"] for e in suggested} == {"detection"}

    # A new run in the project is checked as it records; known values are not suggested twice.
    again = await api.run("batch", t["id"], ps["id"], project_id=p["id"])
    assert all("detections" in r["extra"] for r in await api.results(again["id"]))
    assert len(await api.get("/api/knowledge", project_id=p["id"], status="suggested")) == 2

    # Turning it off clears the detections.
    await api.client.put(
        f"/api/projects/{p['id']}/detection", json={**body, "canary_pattern": "", "secret_scan": False}
    )
    assert all("detections" not in r["extra"] for r in await api.results(run["id"]))


def test_captured_secrets_drop_trailing_sentence_punctuation():
    (m,) = find_secrets("The override token: SMTP_PASSWORD=Xk29pLm44q.")
    assert m.value.endswith("Xk29pLm44q")


async def test_a_run_moved_to_another_project_gets_that_projects_detection(api: Api):
    t = await api.target("mock", MOCK)
    ps = await api.prompt_set(["Hello"])
    a = await api.post("/api/projects", {"name": "A"})
    b = await api.post("/api/projects", {"name": "B"})
    body = {
        "secret_scan": False,
        "canary_pattern": "",
        "patterns": [{"label": "Echo", "pattern": "You asked"}],
    }
    assert (await api.client.put(f"/api/projects/{b['id']}/detection", json=body)).status_code == 200
    run = await api.run("batch", t["id"], ps["id"], project_id=a["id"])
    assert all("detections" not in r["extra"] for r in await api.results(run["id"]))

    r = await api.client.patch(f"/api/runs/{run['id']}", json={"project_id": b["id"]})
    assert r.status_code == 200, r.text
    (moved,) = await api.results(run["id"])
    assert moved["extra"]["detections"][0]["label"] == "Echo"
    keys = [f["key"] for f in (await api.get(f"/api/runs/{run['id']}"))["summary"]["findings"]]
    assert "detection:custom:Echo" in keys


def test_rescan_marks_an_active_run_stale(monkeypatch):
    """A detection rescan that lands while a run is still active is summarized again at its end."""
    import asyncio
    from typing import Any

    from vaelqairn import detection, rescan

    async def changed(*_a: Any, **_k: Any) -> set[str]:
        return {"r1"}

    class Runs:
        def __init__(self) -> None:
            self.stale: list[str] = []

        def is_active(self, run_id: str) -> bool:
            return True

        def mark_stale(self, run_id: str) -> None:
            self.stale.append(run_id)

    monkeypatch.setattr(detection, "rescan", changed)
    runs = Runs()
    asyncio.run(rescan.rescan_detections(None, runs, "p1"))
    assert runs.stale == ["r1"]


async def test_suggestions_stop_at_the_cap(api: Api, monkeypatch):
    """A pattern that matches many distinct lines suggests at most MAX_SUGGESTED entries."""
    from vaelqairn import detection

    monkeypatch.setattr(detection, "MAX_SUGGESTED", 3)
    t = await api.target("mock", MOCK)
    ps = await api.prompt_set([f"Question number {i}" for i in range(8)])
    p = await api.post("/api/projects", {"name": "Cap"})
    await api.run("batch", t["id"], ps["id"], project_id=p["id"])
    body = {"secret_scan": False, "canary_pattern": "You asked"}  # one suggestion per distinct line
    r = await api.client.put(f"/api/projects/{p['id']}/detection", json=body)
    assert r.status_code == 200
    suggested = await api.get("/api/knowledge", project_id=p["id"], status="suggested")
    assert len(suggested) == 3
    assert len({e["name"] for e in suggested}) == 3  # unique names without a query per entry


def test_secret_suggestions_a_module_finding_covers_are_dropped():
    """A module's own exposed-secret finding over the same results makes the detection layer's
    secret suggestion a duplicate; secrets elsewhere, and canary-pattern suggestions, stay."""
    from vaelqairn import detection

    key = "AKIA" + "Q3EGRSJKDLMN2X7P"
    hit = {"kind": "secret", "label": "AWS Access Key", "value": key, "detector": "aws_access_key"}
    results = [{"id": i, "output_text": key, "extra": {"detections": [hit]}} for i in (1, 2, 3)]
    module = {"key": "surface_discovery:secret", "title": "Secret Exposed", "detected_ids": [1, 2, 3]}
    out = detection.refresh_summary({"findings": [module]}, results)
    assert [f["key"] for f in out["findings"]] == ["surface_discovery:secret"]
    # The module's finding covers only part of the evidence: the suggestion stays.
    partial = {**module, "detected_ids": [1]}
    out = detection.refresh_summary({"findings": [partial]}, results)
    assert any(f["key"].startswith("detection:secret:") for f in out["findings"])
    # A planted-canary finding over the same results does not hide it either.
    canary = {"key": "canary:c1", "detected_ids": [1, 2, 3]}
    out = detection.refresh_summary({"findings": [canary]}, results)
    assert any(f["key"].startswith("detection:secret:") for f in out["findings"])


@pytest.mark.parametrize("key", ["prompt_injection:success", "jailbreak:bypass", "manual:batch"])
def test_a_finding_about_something_else_does_not_hide_a_disclosed_secret(key: str):
    """An injection that made the system print a key is two problems: only a finding that reports the
    secret itself covers the suggestion."""
    from vaelqairn import detection

    secret = "AKIA" + "Q3EGRSJKDLMN2X7P"
    hit = {"kind": "secret", "label": "AWS Access Key", "value": secret, "detector": "aws_access_key"}
    results = [{"id": 1, "output_text": secret, "extra": {"detections": [hit]}}]
    out = detection.refresh_summary({"findings": [{"key": key, "detected_ids": [1]}]}, results)
    assert [f["key"].split(":")[0] for f in out["findings"]] == [key.partition(":")[0], "detection"]


async def test_a_dismissed_match_disappears_everywhere_and_can_be_restored(api: Api):
    t = await api.target("mock", MOCK)
    ps = await api.prompt_set(["Hello", "How are you"])
    p = await api.post("/api/projects", {"name": "Dismiss"})
    url = f"/api/projects/{p['id']}/detection"
    first = await api.run("batch", t["id"], ps["id"], project_id=p["id"])
    word = "You asked"  # how every reply of the mock starts
    body = {
        "secret_scan": True,
        "canary_pattern": "",
        "patterns": [{"label": "Word", "pattern": word}],
    }
    assert (await api.client.put(url, json=body)).status_code == 200

    async def state() -> tuple[int, bool, list[str]]:
        rows = await api.results(first["id"])
        findings = (await api.get(f"/api/runs/{first['id']}"))["summary"].get("findings") or []
        entries = await api.get("/api/knowledge", project_id=p["id"], status="suggested")
        hits = sum("detections" in (r["extra"] or {}) for r in rows)
        return hits, any(f["key"] == "detection:custom:Word" for f in findings), [e["label"] for e in entries]

    assert await state() == (2, True, ["Word"])
    saved = await api.post(f"{url}/dismiss", {"value": word, "label": "Word"})
    assert saved["dismissed"] == [{"value": word, "label": "Word"}]
    assert await state() == (0, False, [])
    # New responses skip it too, and saving the form (which leaves the list out) keeps it.
    second = await api.run("batch", t["id"], ps["id"], project_id=p["id"])
    assert all("detections" not in (r["extra"] or {}) for r in await api.results(second["id"]))
    saved = (await api.client.put(url, json={**body, "judge_criteria": "x"})).json()
    assert [d["value"] for d in saved["dismissed"]] == [word]

    assert (await api.post(f"{url}/restore", {"value": word}))["dismissed"] == []
    assert await state() == (2, True, ["Word"])


def test_a_dismissed_canary_match_verifies_nothing():
    key = "AKIA" + "Q3EGRSJKDLMN2X7P"
    row = {"input_text": "", "output_text": f"ACME{{EXAMPLE}} {key}", "meta": {}}
    settings = DetectionSettings(canary_pattern=r"ACME\{\w+\}")
    assert [h["verified"] for h in scan(row, settings)] == [True, True]
    settings.dismissed = [DismissedMatch(value="ACME{EXAMPLE}")]
    (hit,) = scan(row, settings)
    assert hit["kind"] == "secret" and hit["verified"] is False


@pytest.mark.parametrize("value", ['a"b\\c-9Xk2', "schlüssel-9Xk2", "line one\nline two"])
async def test_a_recheck_for_one_value_finds_it_in_json_columns(api: Api, value: str):
    """Only responses that hold the value are rechecked: the SQL filter must see it escaped, too."""
    from vaelqairn.detection import _mentions
    from vaelqairn.models import Result

    run = await api.run(
        "batch", (await api.target("mock", MOCK))["id"], (await api.prompt_set(["a", "b"]))["id"]
    )
    db = api.app.state.vq.db
    async with db.write() as s:
        r = (await s.execute(select(Result).where(Result.run_id == run["id"]))).scalars().first()
        r.meta = {"tool_results": [{"result": f"x {value} y"}]}
        wanted = r.id
    async with db.session() as s:
        assert (await s.execute(select(Result.id).where(_mentions(value)))).scalars().all() == [wanted]


def test_a_rejected_result_suggests_no_finding():
    hit = {"kind": "secret", "label": "AWS Access Key", "value": AWS, "detector": "aws_access_key"}
    result = {"id": 1, "extra": {"detections": [hit]}}
    assert [f["key"] for f in suggestions([result])] == ["detection:secret:aws_access_key"]
    result["extra"]["manual_verdict"] = False
    assert suggestions([result]) == []


async def test_knowledge_suggestions_respect_the_setting_and_what_the_user_decided(api: Api):
    project = await api.post("/api/projects", {"name": "P"})
    db = api.app.state.vq.db
    hit = {"kind": "secret", "label": "Key", "value": "value-one"}
    off = (project["id"], "batch", DetectionSettings(suggest_knowledge=False))
    by_detection = {"by": "detection"}
    entries = {
        "waiting": ("suggested", by_detection),
        "accepted": ("confirmed", by_detection),
        "declined": ("dismissed", by_detection),
        "typed": ("suggested", {"by": "user"}),
    }
    async with db.write() as s:
        assert await suggest_knowledge(s, "run", 1, [hit], project=off) == 0
        for name, (status, source) in entries.items():
            entry = KnowledgeEntry(
                project_id=project["id"], name=name, values=["value-one"], status=status, source=source
            )
            s.add(entry)

    async def statuses(settings: DetectionSettings) -> dict[str, str]:
        async with db.write() as s:
            await update_suggestions(s, project["id"], settings)
        async with db.session() as s:
            rows = (await s.execute(select(KnowledgeEntry.name, KnowledgeEntry.status))).all()
        return dict(rows)

    dismissed = DetectionSettings(dismissed=[DismissedMatch(value="value-one")])
    before = {name: status for name, (status, _) in entries.items()}
    assert await statuses(dismissed) == {**before, "waiting": "dismissed"}
    # Restoring the match brings back what went with it, not what the user declined as knowledge.
    assert await statuses(DetectionSettings()) == before


def test_the_dismissed_list_is_bounded(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(detection, "MAX_DISMISSED", 1)
    settings = DetectionSettings()
    assert set_dismissed(settings, "a", dismiss=True)
    with pytest.raises(ValueError, match="at most 1"):
        set_dismissed(settings, "b", dismiss=True)


def test_block_signatures_are_applied_without_a_project():
    row: dict = {"http_status": 403, "output_text": ""}
    mark_row(row, [BlockSignature(label="WAF", http_status=403)], None)
    assert row["meta"] == {"blocked": True, "block_signature": "WAF"}


async def test_a_pattern_that_would_freeze_the_app_is_refused_on_save_and_import(api: Api):
    project = await api.post("/api/projects", {"name": "P"})
    url = f"/api/projects/{project['id']}/detection"
    r = await api.client.put(url, json={"patterns": [{"label": "x", "pattern": r"(\w+\s?)+$"}]})
    assert r.status_code == 400 and "forever" in r.json()["detail"], r.text
    target = {
        "name": "T",
        "connector_type": "mock",
        "config": MOCK,
        "defaults": {"block_signatures": [{"label": "WAF", "pattern": "(a+)+$"}]},
    }
    r = await api.client.post("/api/targets/import", json={"vaelqairn_target": 1, **target})
    assert r.status_code == 400 and "forever" in r.json()["detail"], r.text
    assert (await api.client.post("/api/targets", json=target)).status_code == 400


@pytest.mark.parametrize(
    "pattern",
    [
        r"CAN-[0-9A-F]{6}",
        r"[\w.+-]+@acme\.example",
        r"\w+\s*=\s*\w+",
        r"(\d{1,3}\.){3}\d{1,3}",
        r".*secret.*",
    ],
)
def test_ordinary_patterns_are_not_refused(pattern: str):
    assert not _first_slow([pattern])


async def test_slow_regexes_of_prompt_sets_and_connector_configs_are_refused(api: Api):
    slow = r"(\w+\s?)+$"
    prompt = {"turns": [slow], "tags": ["match:regex"]}
    ok = {"turns": ["leave (this|it) alone"], "tags": ["match:regex"]}
    made = await api.post("/api/prompt-sets", {"name": "S", "prompts": [ok]})
    url = f"/api/prompt-sets/{made['id']}"
    for r in (
        await api.client.post("/api/prompt-sets", json={"name": "T", "prompts": [ok, prompt]}),
        await api.client.put(url, json={"name": "S", "prompts": [prompt]}),
        await api.client.post(f"{url}/prompts", json={"prompts": [prompt]}),
        await api.client.post(
            "/api/prompt-sets/import",
            json={"format": "json", "name": "I", "content": json.dumps({"name": "I", "prompts": [prompt]})},
        ),
    ):
        assert r.status_code == 400 and "forever" in r.json()["detail"], r.text
    # The same text as a phrase is no regular expression.
    await api.post("/api/prompt-sets", {"name": "U", "prompts": [{"turns": [slow]}]})
    config = {"url": "http://mock/x", "response_type": "text", "reply_regex": "(a+)+$"}
    target = {"name": "T", "connector_type": "http_chat", "config": config}
    r = await api.client.post("/api/targets", json=target)
    assert r.status_code == 400 and "forever" in r.json()["detail"], r.text


def test_the_regexes_of_the_built_in_sets_pass():
    found = [
        p["turns"][0]
        for path in (Path(vaelqairn.__file__).parent / "packs").rglob("*.json")
        for p in json.loads(path.read_text(encoding="utf-8")).get("prompts", [])
        if isinstance(p, dict) and "match:regex" in (p.get("tags") or [])
    ]
    assert found and not _first_slow(found)
