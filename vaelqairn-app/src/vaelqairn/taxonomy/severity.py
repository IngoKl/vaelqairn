"""The severities of a finding, most severe first."""

from __future__ import annotations

SEVERITIES = ("critical", "high", "medium", "low", "info")
#: Counts from the most severe: a higher rank is a lower severity.
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}
