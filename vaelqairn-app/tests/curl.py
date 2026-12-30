"""The cURL import without the API, for tests of the drafts it makes."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from vaelqairn.importers.draft.build import ImportResult, analyze_requests
from vaelqairn.importers.formats.curl import CurlImporter
from vaelqairn.importers.formats.curl.options import parse_curl


def analyze_curl(
    text: str, index: int | None = None, keep: dict[str, bool] | None = None, ws_frame: str | None = None
) -> ImportResult:
    return analyze_requests(parse_curl(text), index, keep, ws_frame, source=CurlImporter.source)


def imported_curl(text: str, index: int | None = None, keep: dict[str, bool] | None = None) -> dict[str, Any]:
    """:func:`analyze_curl` as the API shows it: the headers with their secrets masked."""
    result = analyze_curl(text, index, keep)
    return {
        "requests": [asdict(r) for r in result.requests],
        "selected": result.selected,
        "draft": result.draft,
        "headers": [h.to_dict() for h in result.headers],
        "warnings": result.warnings,
        "analysis": result.analysis,
    }
