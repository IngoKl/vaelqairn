"""Research-friendly exports: CSV, JSONL, JSON bundle, Parquet and multi-run ZIP archives."""

from __future__ import annotations

import csv
import io
import json
import re
import zipfile
from collections.abc import Iterable
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from vaelqairn import __version__
from vaelqairn.export.xlsx import Workbook
from vaelqairn.util import FORMULA_START, csv_cell, headline, now_iso, table_cell

__all__ = ["FORMULA_START", "csv_cell"]  # their home is ``vaelqairn.util``; kept importable from here

BASE_COLUMNS = [
    "run_id",
    "seq",
    "id",
    "prompt_index",
    "prompt_id",
    "case_key",
    "repetition",
    "conversation_key",
    "turn_index",
    "input_text",
    "output_text",
    "outcome",
    "error_code",
    "error",
    "http_status",
    "latency_ms",
    "ttft_ms",
    "chunk_count",
    "tokens_in",
    "tokens_out",
    "tokens_estimated",
    "attempts",
    "started_at",
    "annotation_label",
    "annotation_note",
    "flagged",
]


#: Version of the export file format (``vaelqairn_export`` in bundles and archive manifests).
EXPORT_FORMAT = 1


def flatten(result: dict[str, Any], prefix: dict[str, Any] | None = None) -> dict[str, Any]:
    """One flat table row for a result: ``prefix``, the base columns, then ``var.*``, ``meta.*`` and
    ``extra.*`` (without the embedding vector)."""
    row: dict[str, Any] = dict(prefix or {})
    row.update({k: result.get(k) for k in BASE_COLUMNS})
    for k, v in (result.get("variables") or {}).items():
        row[f"var.{k}"] = table_cell(v)
    for k, v in (result.get("meta") or {}).items():
        row[f"meta.{k}"] = table_cell(v)
    for k, v in (result.get("extra") or {}).items():
        if k == "ratings":  # one column per second rater
            row.update(rating_cells(v))
        elif k != "embedding":
            row[f"extra.{k}"] = table_cell(v)
    return row


def rating_cells(ratings: Any) -> dict[str, Any]:
    """``rating.<rater>`` (yes, no, cant_tell) and ``rating.<rater>.comment`` of a result's
    ``extra.ratings``."""
    cells: dict[str, Any] = {}
    for name, entry in (ratings if isinstance(ratings, dict) else {}).items():
        if isinstance(entry, dict):
            verdict = entry.get("verdict")
            cells[f"rating.{name}"] = "cant_tell" if verdict is None else "yes" if verdict else "no"
            cells[f"rating.{name}.comment"] = entry.get("comment") or ""
    return cells


def flat_columns(results: Iterable[dict[str, Any]], prefix: Iterable[str] = ()) -> list[str]:
    """The columns :func:`flatten` produces for these results, in order of first appearance (only
    ``variables``, ``meta`` and ``extra`` are read, so callers may pass just those keys)."""
    cols = [*prefix, *BASE_COLUMNS]
    seen = set(cols)
    for r in results:
        for group, label in (("variables", "var"), ("meta", "meta"), ("extra", "extra")):
            for k, v in (r.get(group) or {}).items():
                c = f"{label}.{k}"
                names = rating_cells(v) if c == "extra.ratings" else [] if c == "extra.embedding" else [c]
                for name in names:
                    if name not in seen:
                        seen.add(name)
                        cols.append(name)
    return cols


def _columns(rows: list[dict[str, Any]]) -> list[str]:
    """Every key of ``rows``, in order of first appearance."""
    return list(dict.fromkeys(k for row in rows for k in row))


def csv_text(rows: Iterable[dict[str, Any]], cols: list[str], *, header: bool = False) -> str:
    """CSV lines for ``rows`` (no BOM); used for whole files and for streamed chunks."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    if header:
        writer.writerow([csv_cell(col) for col in cols])
    for r in rows:
        writer.writerow([csv_cell(r.get(k)) for k in cols])
    return buf.getvalue()


def to_csv(rows: list[dict[str, Any]]) -> bytes:
    """A CSV file (UTF-8 with BOM, so spreadsheets detect the encoding) of flat ``rows``."""
    cols = _columns(rows) or BASE_COLUMNS
    return csv_text(rows, cols, header=True).encode("utf-8-sig")


def jsonl_line(item: dict[str, Any]) -> str:
    """One JSON Lines record."""
    return json.dumps(item, ensure_ascii=False, default=str) + "\n"


def to_jsonl(items: list[dict[str, Any]]) -> bytes:
    """A JSON Lines file of ``items``."""
    return "".join(jsonl_line(i) for i in items).encode()


#: Arrow types of the base columns that a whole run can leave empty (no error, nothing streamed, no
#: annotation, …). Such a column keeps its type instead of Arrow's ``null``, so the exports of
#: different runs have the same schema for it.
_EMPTY_TYPES: dict[str, pa.DataType] = {
    **dict.fromkeys(("prompt_index", "http_status", "chunk_count", "tokens_in", "tokens_out"), pa.int64()),
    **dict.fromkeys(("latency_ms", "ttft_ms"), pa.float64()),
    **dict.fromkeys(
        (
            "prompt_id",
            "case_key",
            "conversation_key",
            "output_text",
            "error_code",
            "error",
            "annotation_label",
            "annotation_note",
        ),
        pa.string(),
    ),
}


def _arrow_column(values: list[Any], empty: pa.DataType | None = None) -> pa.Array:
    """Keep mixed numeric columns as floats when Arrow can convert them safely. ``empty``: the type of
    a column without any value."""
    kinds = {type(v) for v in values if v is not None}
    if not kinds and empty is not None:
        return pa.array(values, type=empty)
    try:
        if kinds == {int, float}:
            return pa.array(values, type=pa.float64())
        if len(kinds) <= 1 and kinds <= {int, float, bool, str}:
            return pa.array(values)
    except (pa.ArrowException, OverflowError):  # e.g. integers beyond int64
        pass
    return pa.array([str(v) if v is not None else None for v in values], pa.string())


def to_parquet(rows: list[dict[str, Any]]) -> bytes:
    """A Parquet file of flat ``rows`` (one typed column per key)."""
    cols = _columns(rows) or BASE_COLUMNS
    if rows:
        table = pa.table(
            {c: _arrow_column([table_cell(r.get(c)) for r in rows], _EMPTY_TYPES.get(c)) for c in cols}
        )
    else:
        table = pa.table({c: pa.array([], pa.string()) for c in cols})
    out = io.BytesIO()
    pq.write_table(table, out)
    return out.getvalue()


def to_xlsx(rows: list[dict[str, Any]]) -> bytes:
    """An Excel workbook of flat ``rows``."""
    out = io.BytesIO()
    book = Workbook(out)
    sheet = book.sheet("Results", _columns(rows) or BASE_COLUMNS)
    sheet.append(rows)
    sheet.close()
    book.close()
    return out.getvalue()


def file_part(name: Any) -> str:
    """A string that is safe as one path segment inside a ZIP (no separators, no ``..``)."""
    return re.sub(r"[^\w.-]+", "_", str(name)).strip("._") or "table"


def _export_header() -> dict[str, Any]:
    return {"vaelqairn_export": EXPORT_FORMAT, "app_version": __version__, "exported_at": now_iso()}


def run_bundle(run: dict[str, Any], results: list[dict[str, Any]]) -> dict[str, Any]:
    """The JSON bundle of one run: export header, the run and all its results."""
    return {**_export_header(), "run": run, "results": results}


def summary_tables(summary: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """The summary's tables (entries that are lists of rows)."""
    tables = summary.get("tables") or {}
    return {name: rows for name, rows in tables.items() if isinstance(rows, list)}


def table_files(summary: dict[str, Any]) -> list[tuple[str, list[dict[str, Any]]]]:
    """Summary tables with unique, path-safe file name stems."""
    out: list[tuple[str, list[dict[str, Any]]]] = []
    used: set[str] = set()
    for name, rows in summary_tables(summary).items():
        stem = base = file_part(name)
        n = 2
        while stem.lower() in used:
            stem, n = f"{base}_{n}", n + 1
        used.add(stem.lower())
        out.append((stem, rows))
    return out


def write_tables(book: Workbook, summary: dict[str, Any]) -> None:
    """A sheet per summary table that has something to show (non-dict rows become a ``value`` column)."""
    for name, rows in summary_tables(summary).items():
        dicts = [r if isinstance(r, dict) else {"value": r} for r in rows]
        if not (columns := _columns(dicts)):  # no rows, or a plugin's rows without any field
            continue
        sheet = book.sheet(headline(name), columns)
        sheet.append(dicts)
        sheet.close()


def table_csv(rows: list[Any]) -> bytes:
    """A summary table as CSV (non-dict rows become a ``value`` column)."""
    return to_csv(
        [{k: table_cell(v) for k, v in r.items()} if isinstance(r, dict) else {"value": r} for r in rows]
    )


_README_DATA = """\
manifest.json      the runs in this archive and how many results each has
results.csv        every result of every run, one row each (UTF-8 with BOM)
results.xlsx       the same table for Excel (long texts are cut at its cell limit)
results.parquet    the same table with typed columns (pandas, DuckDB, R arrow)
runs/<run id>/     run.json (settings, target, prompts, summary), results.jsonl (full fidelity, raw
                   requests and replies), results.csv and summary_<table>.csv
"""

_README_REPORT = """\
report.html        the report, self-contained: open it in a browser, print it to PDF
report.md          the same report as Markdown
findings.json      every finding with its evidence, how it was found and its retests
attachments/       the files on findings, if any; check them against SHA256SUMS.txt
project.json       the project and the runs in the report
notes.json         the project's notes
knowledge.json     what was learned about the system under test
data/              the data of every run in the report:
"""

_README_NOTES = """
The files hold what the tested system sent back, which may include personal data or secrets and text
written by an attacker: handle them accordingly. In the CSV files a cell that a spreadsheet would run
as a formula has a leading apostrophe; JSONL and Parquet keep the exact text. A spreadsheet whose
separator is a semicolon (German, French and other locales) must import the CSV with the comma chosen.
Times are UTC.
"""


def readme(*, report: bool) -> str:
    """The README.txt of an export archive."""
    head = f"Vaelqairn {__version__} export, {now_iso()[:10]}\n\n"
    body = _README_DATA
    if report:
        body = _README_REPORT + "".join(f"  {line}\n" for line in _README_DATA.splitlines())
    return head + body + _README_NOTES


class RunsArchive:
    """Writes runs into an open ZIP one at a time (one folder each), then a manifest and the
    combined results tables. Only the flattened rows are kept between runs, so a caller can load,
    write and drop one run's full results (raw traffic included) before loading the next."""

    #: Run fields listed in the manifest.
    MANIFEST_KEYS = (
        "id",
        "name",
        "module",
        "status",
        "target_name",
        "surface_id",
        "surface_name",
        "surface_kind",
        "prompt_set_name",
        "created_at",
        "tags",
    )

    def __init__(self, zf: zipfile.ZipFile, root: str = "") -> None:
        self.zf, self.root = zf, root
        self.combined: list[dict[str, Any]] = []
        self.entries: list[dict[str, Any]] = []
        self.written: set[str] = set()

    def add(self, run: dict[str, Any], results: list[dict[str, Any]]) -> None:
        """Write one run's folder (run, results, summary tables) and keep its flat rows."""
        if run["id"] in self.written:  # the same run selected twice would duplicate ZIP entries
            return
        self.written.add(run["id"])
        zf, folder = self.zf, f"{self.root}runs/{file_part(run['id'])}"
        zf.writestr(f"{folder}/run.json", json.dumps(run, ensure_ascii=False, indent=2, default=str))
        zf.writestr(f"{folder}/results.jsonl", to_jsonl(results))
        zf.writestr(f"{folder}/results.csv", to_csv([flatten(r) for r in results]))
        for stem, rows in table_files(run.get("summary") or {}):
            zf.writestr(f"{folder}/summary_{stem}.csv", table_csv(rows))
        prefix = {"run_name": run.get("name"), "module": run.get("module"), "target": run.get("target_name")}
        self.combined.extend(flatten(r, prefix) for r in results)
        self.entries.append({k: run.get(k) for k in self.MANIFEST_KEYS} | {"results": len(results)})

    def finish(self) -> None:
        """Write the manifest and the combined results of every run (CSV and Parquet)."""
        manifest = {**_export_header(), "runs": self.entries}
        root = self.root
        self.zf.writestr(
            f"{root}manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2, default=str)
        )
        self.zf.writestr(f"{root}results.csv", to_csv(self.combined))
        self.zf.writestr(f"{root}results.parquet", to_parquet(self.combined))
        self.zf.writestr(f"{root}results.xlsx", to_xlsx(self.combined))
        # A project archive puts the data under data/ and its report beside it.
        self.zf.writestr("README.txt", readme(report=bool(root)))
