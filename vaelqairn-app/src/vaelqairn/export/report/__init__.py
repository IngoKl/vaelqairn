"""Project reports: one self-contained HTML (or Markdown) document covering several runs.

``content`` holds what both formats share (labels, value formatting, run facts, findings and OWASP
coverage); ``html_report`` and ``markdown_report`` render it. Import from this package.
"""

from __future__ import annotations

from vaelqairn.export.report.content import (
    CELL_CHARS,
    COMMON_METRICS,
    MAX_EVIDENCE,
    MAX_RESULTS,
    MAX_TABLE_COLS,
    MAX_TABLE_ROWS,
    SAMPLE_RESULTS,
    UNLIMITED_ROWS,
    ResultsMode,
    agentic_coverage,
    exchanges,
    fmt_value,
    headline,
    humanize,
    launch_warnings,
    module_metrics,
    open_findings,
    owasp_coverage,
    summary_headline,
    tidy_rows,
)
from vaelqairn.export.report.html_report import CSS, SEV_COLOR, render_html
from vaelqairn.export.report.markdown_report import render_markdown
from vaelqairn.registry import module_label

__all__ = [
    "CELL_CHARS",
    "COMMON_METRICS",
    "CSS",
    "MAX_EVIDENCE",
    "MAX_RESULTS",
    "MAX_TABLE_COLS",
    "MAX_TABLE_ROWS",
    "SAMPLE_RESULTS",
    "SEV_COLOR",
    "UNLIMITED_ROWS",
    "ResultsMode",
    "agentic_coverage",
    "exchanges",
    "fmt_value",
    "headline",
    "humanize",
    "launch_warnings",
    "module_label",
    "module_metrics",
    "open_findings",
    "owasp_coverage",
    "render_html",
    "render_markdown",
    "summary_headline",
    "tidy_rows",
]
