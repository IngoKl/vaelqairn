"""Findings as SARIF 2.1.0, for GitHub code scanning, GitLab, DefectDojo and similar tools.

A SARIF file leaves the machine, so it carries what a finding says (title, description, recommendation,
classification) and never its evidence: no prompts, replies, attachments or provenance."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from vaelqairn import __version__
from vaelqairn.taxonomy.owasp import OWASP_LLM_2025, report_label
from vaelqairn.taxonomy.severity import SEVERITY_RANK

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
)
MEDIA_TYPE = "application/sarif+json"
#: Triage statuses that are settled: such a finding is not an open problem and is left out:
#: GitHub's documentation doesn't say that it honors SARIF ``suppressions``.
CLOSED_STATUSES = frozenset({"false_positive", "fixed", "accepted_risk"})
LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
#: ``security-severity`` of a finding without a CVSS score, inside GitHub's bands (over 9.0 critical,
#: 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low). Info has none.
SECURITY_SEVERITY = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.0, "info": 0.0}


def _digest(*parts: str) -> str:
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def _text(text: str) -> str:
    """``text`` as a SARIF message string: braces mark placeholders there and ``[..](..)`` a link, and a
    finding can quote what the tested system sent."""
    return text.replace("{", "{{").replace("}", "}}").replace("](", "] (")


def artifact_uri(target: str, fingerprint: str) -> str:
    """A relative URI standing in for a problem of a tested system, which has no source file. The folder
    is the target: its readable part keeps only safe characters, and a hash keeps targets with alike names
    apart. The file is the problem, because GitLab takes two results of one rule at one place for one."""
    slug = re.sub(r"[^A-Za-z0-9_-]+", "-", target).strip("-")[:60] or "target"
    return f"vaelqairn-targets/{slug}-{_digest(target)[:8]}/{fingerprint[:12]}"


def _identity(finding: dict[str, Any]) -> str:
    """What makes two exports name the same problem: the system and the kind of weakness (the first
    suggestion key, stable across CI runs); a finding written by hand is its own id."""
    source = str(finding.get("source") or "")
    key = finding.get("key") or ("" if source == "manual" else source.partition("\n")[0])
    what = str(key or finding.get("id") or finding.get("title") or "")
    return _digest(str(finding.get("target_name") or ""), str(finding.get("surface_name") or ""), what)


def _security_severity(finding: dict[str, Any]) -> float:
    score = finding.get("cvss_score")
    return score if score is not None else SECURITY_SEVERITY.get(str(finding.get("severity")), 0.0)


def _category(finding: dict[str, Any]) -> str:
    category = str(finding.get("category") or "")
    return category if category in OWASP_LLM_2025 else ""


def _rule(category: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
    """One rule per OWASP category. GitHub reads the severity from the rule, so it is that of its worst
    finding: a rule never understates one of its results."""
    name = OWASP_LLM_2025.get(category, "Uncategorized Finding")
    about = (
        f"{report_label(category)}: a weakness of an AI system, in the OWASP Top 10 for LLM Applications."
        if category
        else "A finding about an AI system without an OWASP category."
    )
    worst = min(findings, key=lambda f: SEVERITY_RANK.get(str(f.get("severity")), len(SEVERITY_RANK)))
    score = max(_security_severity(f) for f in findings)
    return {
        "id": f"vaelqairn/{category or 'uncategorized'}",
        "name": name,
        "shortDescription": {"text": name},
        "fullDescription": {"text": about},
        "help": {"text": f"{about} Each result says what was found and what to do about it."},
        "defaultConfiguration": {"level": LEVELS.get(str(worst.get("severity")), "warning")},
        "properties": {"tags": ["security", "llm", *([category] if category else [])]}
        | ({"security-severity": f"{score:.1f}"} if score else {}),
    }


def _result(finding: dict[str, Any], fingerprint: str) -> dict[str, Any]:
    target = str(finding.get("target_name") or "") or "unknown target"
    surface = str(finding.get("surface_name") or "")
    message = str(finding.get("title") or "Finding")
    if description := finding.get("description"):
        message += f"\n\n{description}"
    if recommendation := finding.get("recommendation"):
        message += f"\n\nRecommendation: {recommendation}"
    properties = {
        "severity": finding.get("severity"),
        "status": finding.get("status") or "open",
        "target": finding.get("target_name"),
        "surface": finding.get("surface_name"),
        "module": finding.get("module"),
        "atlas": finding.get("atlas"),
        "agentic": finding.get("agentic"),
        "cvssVector": finding.get("cvss_vector"),
        "cvssScore": finding.get("cvss_score"),
        "unconfirmed": finding.get("unconfirmed"),
    }
    return {
        "level": LEVELS.get(str(finding.get("severity")), "warning"),
        # This finding's own severity (0-100); the rule's is that of its worst one. GitLab reads it first.
        "rank": _security_severity(finding) * 10,
        "message": {"text": _text(message)},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": artifact_uri(target, fingerprint)},
                    # GitHub asks for a region; there is no file, so it is the first character.
                    "region": {"startLine": 1, "startColumn": 1, "endLine": 1, "endColumn": 2},
                },
                "logicalLocations": [
                    {
                        "name": surface or target,
                        "fullyQualifiedName": f"{target}/{surface}" if surface else target,
                        "kind": "resource",
                    }
                ],
            }
        ],
        # GitHub reads only primaryLocationLineHash; the other name is for tools that compare by any.
        "partialFingerprints": {
            "primaryLocationLineHash": f"{fingerprint[:32]}:1",
            "vaelqairnFinding/v1": fingerprint,
        },
        "properties": {k: v for k, v in properties.items() if v not in (None, "", [])},
    }


def findings_to_sarif(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """A SARIF log with one run. ``findings`` have the fields of :func:`vaelqairn.serialize.finding_dict`
    (``key`` instead of ``id`` and ``source`` for a suggested finding of a run)."""
    found = [f for f in findings if f.get("status") not in CLOSED_STATUSES]
    categories = sorted({_category(f) for f in found})
    rules = [_rule(c, [f for f in found if _category(f) == c]) for c in categories]
    results, seen = [], set[str]()
    # Oldest first: of two findings about one problem, the older keeps the fingerprint it had.
    for f in sorted(found, key=lambda f: str(f.get("created_at") or "")):
        fingerprint = _identity(f)
        if fingerprint in seen:
            fingerprint = _digest(fingerprint, str(f.get("id") or f.get("module") or len(results)))
        seen.add(fingerprint)
        index = categories.index(_category(f))
        results.append({"ruleId": rules[index]["id"], "ruleIndex": index, **_result(f, fingerprint)})
    driver = {"name": "Vaelqairn", "version": __version__, "semanticVersion": __version__, "rules": rules}
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{"tool": {"driver": driver}, "results": results}],
    }


def sarif_bytes(findings: list[dict[str, Any]]) -> bytes:
    """The ``.sarif`` file. ASCII: a lone surrogate in a quoted reply would not encode otherwise."""
    return json.dumps(findings_to_sarif(findings), indent=2).encode()
