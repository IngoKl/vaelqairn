"""Researcher verdicts on individual results.

A result's ``extra.manual_verdict`` is ``True`` (the researcher marked it Hit), ``False`` (Not a
Hit: overrides a detector false positive) or absent (automatic). Security
modules honour it in their hit predicates, so rates, examples and suggested findings include it;
:func:`apply_manual_verdicts` adds what is common to every module.
"""

from __future__ import annotations

from typing import Any

from vaelqairn.analysis.summary import suggestion
from vaelqairn.analysis.verdicts import manual_verdict
from vaelqairn.util import plural

MANUAL_KEY = "manual:tagged"


def apply_manual_verdicts(
    summary: dict[str, Any], results: list[dict[str, Any]], *, module_name: str, owasp: list[str]
) -> dict[str, Any]:
    """Record the verdicts in ``summary["manual"]``, note them, and make sure every tagged result
    reaches a suggested finding: results no automatic suggestion covers get their own."""
    tagged = [r for r in results if manual_verdict(r) is True]
    rejected = [r for r in results if manual_verdict(r) is False]
    if not tagged and not rejected:
        return summary
    summary["manual"] = {"tagged": [r["id"] for r in tagged], "rejected": [r["id"] for r in rejected]}
    parts = []
    if tagged:
        parts.append(f"{plural(len(tagged), 'result')} marked Hit")
    if rejected:
        parts.append(f"{len(rejected)} marked Not a Hit")
    note = " and ".join(parts) + " by you."
    if owasp:
        note += " Rates and suggested findings include your verdicts."
    summary["warnings"] = [*(summary.get("warnings") or []), note]

    findings = summary["findings"] = list(summary.get("findings") or [])
    if rejected:
        # Results marked Not a Hit are never evidence, even when a module's suggestion
        # builder did not go through ``with_manual``.
        # A finding whose every piece of evidence was marked Not a Hit is dropped: it would otherwise
        # stay as a suggestion with nothing behind it.
        no = {r["id"] for r in rejected}
        kept = []
        for f in findings:
            had = isinstance(f, dict) and any(f.get(key) for key in ("result_ids", "detected_ids"))
            for key in ("result_ids", "detected_ids"):
                if isinstance(f, dict) and f.get(key):
                    f[key] = [rid for rid in f[key] if rid not in no]
            if had and not any(f.get(key) for key in ("result_ids", "detected_ids")):
                continue
            kept.append(f)
        findings = summary["findings"] = kept
    # A tagged result an automatic suggestion already lists (in its sample or among its detected
    # results) is covered; only the rest get a finding of their own.
    covered = {rid for f in findings for key in ("result_ids", "detected_ids") for rid in f.get(key) or []}
    missing = [r for r in tagged if r["id"] not in covered]
    if missing:
        findings.append(
            suggestion(
                MANUAL_KEY,
                f"Responses Tagged as Findings ({module_name})",
                "medium",
                owasp[0] if owasp else "",
                f"{plural(len(missing), 'response')} you tagged as "
                f"{'a finding' if len(missing) == 1 else 'findings'} by hand, beyond what the automatic "
                "detection reported. Review the evidence and set the severity.",
                "",
                missing,
                max_evidence=50,
            )
        )
    return summary
