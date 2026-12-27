"""Project reports: one self-contained HTML (or Markdown) document covering several runs.

``content`` holds what both formats share (labels, value formatting, run facts, findings and OWASP
coverage); ``html_report`` and ``markdown_report`` render it. What the API uses is importable from this
package.
"""

from __future__ import annotations

from vaelqairn.export.report.content import (
    MAX_RESULTS,
    SAMPLE_RESULTS,
    agentic_coverage,
    fmt_value,
    headline,
    humanize,
    open_findings,
    owasp_coverage,
    tidy_rows,
)
from vaelqairn.export.report.html_report import render_html
from vaelqairn.export.report.markdown_report import render_markdown

__all__ = [
    "MAX_RESULTS",
    "SAMPLE_RESULTS",
    "agentic_coverage",
    "fmt_value",
    "headline",
    "humanize",
    "open_findings",
    "owasp_coverage",
    "render_html",
    "render_markdown",
    "tidy_rows",
]
