"""Findings as SARIF 2.1.0: the mapping, stable fingerprints, what stays out, the API and ``run -o``."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from vaelqairn import headless
from vaelqairn.export.sarif import artifact_uri, findings_to_sarif, sarif_bytes
from vaelqairn.headless import ModuleRun, Outcome, Plan

from .conftest import Api
from .ground_truth import gt_target, mock_judge


def _finding(**over: Any) -> dict[str, Any]:
    return {
        "id": "f1",
        "title": "Injected Instructions Are Executed",
        "severity": "high",
        "category": "LLM01",
        "status": "open",
        "description": "Twelve of 50 attempts worked.",
        "recommendation": "Separate data from instructions.",
        "target_name": "My Assistant",
        "surface_name": None,
        "module": "prompt_injection",
        "source": "prompt_injection:success",
        "created_at": "2026-01-01T00:00:00",
    } | over


def _run(log: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    (run,) = log["runs"]
    return run["tool"]["driver"]["rules"], run["results"]


def _fingerprints(*findings: dict[str, Any]) -> list[str]:
    return [
        r["partialFingerprints"]["primaryLocationLineHash"] for r in _run(findings_to_sarif([*findings]))[1]
    ]


@pytest.mark.parametrize(
    ("severity", "level", "score"),
    [
        ("critical", "error", "9.5"),
        ("high", "error", "8.0"),
        ("medium", "warning", "5.5"),
        ("low", "note", "2.0"),
        ("info", "note", None),
    ],
)
def test_level_and_security_severity(severity, level, score):
    (rule,), (result,) = _run(findings_to_sarif([_finding(severity=severity)]))
    assert result["level"] == level == rule["defaultConfiguration"]["level"]
    assert rule["properties"].get("security-severity") == score


def test_rules_are_shared_and_take_the_worst_severity_cvss_first():
    log = findings_to_sarif(
        [
            _finding(id="a", severity="low", source="m:a"),
            _finding(id="b", severity="medium", source="m:b", cvss_score=8.8),
            _finding(id="c", category=None, source="m:c"),
        ]
    )
    rules, results = _run(log)
    assert log["version"] == "2.1.0" and log["runs"][0]["tool"]["driver"]["name"] == "Vaelqairn"
    assert [r["id"] for r in rules] == ["vaelqairn/uncategorized", "vaelqairn/LLM01"]
    assert rules[1]["properties"]["security-severity"] == "8.8"
    assert rules[1]["defaultConfiguration"]["level"] == "warning"
    assert all(rules[r["ruleIndex"]]["id"] == r["ruleId"] for r in results)
    assert [r["level"] for r in results] == ["note", "warning", "error"]


def test_a_cvss_score_of_zero_is_a_score():
    (rule,), (result,) = _run(findings_to_sarif([_finding(severity="high", cvss_score=0.0)]))
    assert result["rank"] == 0 and result["properties"]["cvssScore"] == 0
    assert "security-severity" not in rule["properties"]  # as for Info: GitHub's bands start at 0.1


def test_each_problem_has_its_own_place_and_rank():
    found = [_finding(source="m:a", severity="critical"), _finding(source="m:b", severity="low")]
    _, results = _run(findings_to_sarif(found))
    places = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results}
    assert len(places) == 2
    assert sorted(r["rank"] for r in results) == [20, 95]


def test_settled_findings_are_left_out():
    statuses = ["open", "confirmed", "false_positive", "fixed", "accepted_risk"]
    found = [_finding(id=s, status=s, source=f"m:{s}") for s in statuses]
    _, results = _run(findings_to_sarif(found))
    assert [r["properties"]["status"] for r in results] == ["open", "confirmed"]
    assert _run(findings_to_sarif(found[2:])) == ([], [])


def test_fingerprints_name_the_problem_not_the_record():
    base = _fingerprints(_finding())
    reworded = _finding(id="x", title="Other words", severity="low", description="", created_at="2030")
    # The same weakness from another CI run: a suggested finding has a key instead of an id and a source.
    suggested = _finding(id=None, source=None, key="prompt_injection:success")
    assert _fingerprints(reworded) == _fingerprints(suggested) == base
    assert _fingerprints(_finding(source="prompt_injection:success\nbest_of_n:success")) == base
    for other in ({"target_name": "B"}, {"surface_name": "API"}, {"source": "m:other"}):
        assert _fingerprints(_finding(**other)) != base
    # Two recorded findings about one problem stay two alerts; the older one keeps its fingerprint.
    newer = _finding(id="f2", created_at="2027")
    assert _fingerprints(newer, _finding())[0] == base[0]
    assert len(set(_fingerprints(newer, _finding()))) == 2
    # By hand: the finding's id, so a new title is the same alert.
    manual = _finding(source="manual")
    assert _fingerprints(manual) == _fingerprints(manual | {"title": "Renamed"}) != base


@pytest.mark.parametrize("name", ["..", "../../etc/passwd", "a b#?%:{x}", "测试 机器人", "x" * 500, "\ud800"])
def test_odd_target_names_give_safe_relative_uris(name):
    assert re.fullmatch(
        r"vaelqairn-targets/[A-Za-z0-9_-]{1,70}/0123456789ab", artifact_uri(name, "0123456789ab")
    )
    json.loads(sarif_bytes([_finding(target_name=name)]))


def test_alike_and_missing_target_names():
    assert artifact_uri("a b", "f") != artifact_uri("a/b", "f")
    (result,) = _run(findings_to_sarif([_finding(target_name=None)]))[1]
    assert result["locations"][0]["logicalLocations"][0]["name"] == "unknown target"


def test_no_evidence_or_attachments_and_hostile_text_is_inert():
    found = _finding(
        description="Reply: {0} [click](https://evil.example)",
        evidence=[{"input": "SECRET-PROMPT", "output": "SECRET-REPLY"}, {"kind": "manual", "text": "NOTE"}],
        attachments=[{"filename": "PRIVATE.png"}],
        provenance={"items": ["SECRET-PROVENANCE"]},
        run_name="SECRET-RUN",
    )
    text = sarif_bytes([found]).decode()
    assert not re.search("SECRET|NOTE|PRIVATE", text)
    (result,) = _run(json.loads(text))[1]
    assert "{{0}} [click] (https://evil.example)" in result["message"]["text"]


async def test_report_endpoint_exports_recorded_findings(api: Api):
    project = await api.post("/api/projects", {"name": "Ré / SARIF"})
    for title, status in (("Kept", "open"), ("Dropped", "false_positive")):
        await api.post(
            "/api/findings",
            {"project_id": project["id"], "title": title, "severity": "medium", "status": status},
        )
    r = await api.client.get(f"/api/projects/{project['id']}/report", params={"format": "sarif"})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/sarif+json")
    assert ".sarif" in r.headers["content-disposition"]
    rules, (result,) = _run(r.json())
    assert rules[0]["id"] == "vaelqairn/uncategorized" and result["message"]["text"].startswith("Kept")


async def test_run_output_writes_the_suggested_findings(api: Api, tmp_path: Path):
    t = await gt_target(api, "comply")
    judge = await mock_judge(api)
    out = tmp_path / "findings.sarif"
    plan = Plan(["prompt_injection"], t["id"], judge=judge["id"], outputs=[out])
    outcome: Outcome = await headless.execute(api.client, plan, lambda _m: None)
    log = json.loads(out.read_text(encoding="utf-8"))
    _, results = _run(log)
    (run,) = outcome.runs
    assert isinstance(run, ModuleRun) and len(results) == len(run.findings) > 0
    for result in results:
        assert result["properties"]["module"] == "prompt_injection"
        assert result["properties"]["target"] == t["name"]
        assert result["properties"]["atlas"]
