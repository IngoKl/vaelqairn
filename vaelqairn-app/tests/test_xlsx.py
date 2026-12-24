"""The Excel export: what a spreadsheet must not change stays as it was, and nothing becomes a formula."""

from __future__ import annotations

import io
import re
import zipfile
from typing import Any
from xml.etree import ElementTree as ET

from vaelqairn.export import xlsx
from vaelqairn.export.exporters import write_tables

from .conftest import Api

NS = {"s": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
MOCK = {"mode": "echo", "latency_ms": 0, "jitter_ms": 0}


def _build(columns: list[str], rows: list[dict[str, Any]], *, name: str = "Results") -> zipfile.ZipFile:
    out = io.BytesIO()
    book = xlsx.Workbook(out)
    sheet = book.sheet(name, columns)
    sheet.append(rows)
    sheet.close()
    book.close()
    return zipfile.ZipFile(out)


def _sheets(zf: zipfile.ZipFile) -> dict[str, list[list[Any]]]:
    """Each sheet's rows as values (text as str, numbers as float, booleans as bool, empty as None);
    a formula or a repeated cell fails."""
    names = [s.get("name") or "" for s in ET.fromstring(zf.read("xl/workbook.xml")).findall(".//s:sheet", NS)]  # noqa: S314  our own file
    out: dict[str, list[list[Any]]] = {}
    for number, name in enumerate(names, 1):
        root = ET.fromstring(zf.read(f"xl/worksheets/sheet{number}.xml"))  # noqa: S314  our own file
        assert root.find(".//s:f", NS) is None
        width = len(root.findall("s:cols/s:col", NS))
        rows = []
        for row in root.findall("s:sheetData/s:row", NS):
            values: list[Any] = [None] * width
            for c in row.findall("s:c", NS):
                letters = re.match(r"[A-Z]+", c.get("r") or "")
                assert letters
                index = 0
                for ch in letters[0]:
                    index = index * 26 + ord(ch) - 64
                if c.get("t") == "inlineStr":
                    text = c.findtext("s:is/s:t", "", NS)
                    values[index - 1] = text.replace("_x005F_", "_")
                else:
                    number_text = c.findtext("s:v", "", NS)
                    values[index - 1] = number_text == "1" if c.get("t") == "b" else float(number_text)
            rows.append(values)
        out[name] = rows
    return out


def test_values_keep_their_kind_and_text_stays_text():
    row = {
        "zero": "007",
        "range": "3-4",
        "formula": "=1+1",
        "at": "@SUM(A1)",
        "number": 1.5,
        "long_id": 123456789012345678,
        "flag": True,
        "none": None,
        "text": "Grüße 🎉\r\n<b> & _x0041_",
        "control": "a\x00b\x07c\ud800",
        "nan": float("nan"),
        "nested": {"a": [1]},
    }
    zf = _build(list(row), [row])
    header, values = _sheets(zf)["Results"]
    assert header == list(row)
    assert dict(zip(header, values, strict=True)) == row | {
        "long_id": "123456789012345678",
        "control": "a⟨U+0000⟩b⟨U+0007⟩c⟨U+D800⟩",
        "nan": "nan",
        "nested": '{"a": [1]}',
    }
    sheet = zf.read("xl/worksheets/sheet1.xml").decode()
    assert "_x005F_x0041_" in sheet and "&#13;" in sheet
    # A cell that starts like a formula is marked so that editing it does not turn it into one.
    assert 's="2"' in sheet and 'state="frozen"' in sheet and '<autoFilter ref="A1:L2"/>' in sheet


def test_long_cells_are_cut_at_excels_length_and_say_so():
    for text in ("a" * 40_000, "🎉" * 20_000):
        cut = xlsx.cell_text(text)
        assert len(cut.encode("utf-16-le")) // 2 <= xlsx.MAX_CELL
        assert cut.endswith(xlsx.CUT_NOTE) and text.startswith(cut.removesuffix(xlsx.CUT_NOTE))
    assert xlsx.cell_text("a" * xlsx.MAX_CELL) == "a" * xlsx.MAX_CELL


def test_rows_beyond_excels_limit_go_to_another_sheet(monkeypatch):
    monkeypatch.setattr(xlsx, "MAX_ROWS", 4)
    sheets = _sheets(_build(["n"], [{"n": i} for i in range(7)]))
    assert list(sheets) == ["Results", "Results (2)", "Results (3)"]
    assert [r[0] for rows in sheets.values() for r in rows[1:]] == list(range(7))
    assert all(rows[0] == ["n"] for rows in sheets.values())


def test_sheet_names_are_valid_and_unique():
    out = io.BytesIO()
    book = xlsx.Workbook(out)
    wanted = ["a/b: [c]*?", "A B  C", "History", "x" * 40, "x" * 40, "'quoted'", ""]
    for name in wanted:
        sheet = book.sheet(name, ["v"])
        sheet.close()
    book.close()
    names = [n for n, _, _ in book.sheets]
    assert len({n.lower() for n in names}) == len(wanted)
    assert all(0 < len(n) <= 31 and not set(n) & set("[]:*?/\\") and n.lower() != "history" for n in names)
    assert not any(n.startswith("'") or n.endswith("'") for n in names)


def test_summary_tables_without_rows_or_columns_get_no_sheet():
    out = io.BytesIO()
    book = xlsx.Workbook(out)
    write_tables(book, {"tables": {"empty": [], "no_fields": [{}], "plain": ["a"]}})
    book.close()
    assert [n for n, _, _ in book.sheets] == ["Plain"]


async def test_run_exports_as_a_workbook(api: Api):
    target = await api.target("mock", MOCK)
    run = await api.run(
        "batch",
        target["id"],
        (await api.post("/api/prompt-sets", {"name": "P", "prompts": [{"turns": ["=1+1"]}]}))["id"],
    )
    r = await api.client.get(f"/api/runs/{run['id']}/export", params={"format": "xlsx"})
    assert r.status_code == 200 and r.headers["content-type"] == xlsx.MEDIA_TYPE
    sheets = _sheets(zipfile.ZipFile(io.BytesIO(r.content)))
    header, *rows = sheets["Results"]
    csv_header = (await api.client.get(f"/api/runs/{run['id']}/export")).text.lstrip("\ufeff").splitlines()[0]
    assert header == csv_header.split(",")
    assert rows[0][header.index("input_text")] == "=1+1"  # no apostrophe: the cell is text
    assert len(sheets) == 1 + sum(1 for t in run["summary"].get("tables", {}).values() if t)

    both = await api.client.post("/api/runs/export", json={"run_ids": [run["id"]], "format": "xlsx"})
    assert both.status_code == 200 and _sheets(zipfile.ZipFile(io.BytesIO(both.content)))["Results"]
    other = await api.run("jailbreak", target["id"], params={"repetitions": 1})
    both = await api.client.post(
        "/api/runs/export", json={"run_ids": [run["id"], other["id"]], "format": "xlsx"}
    )
    header, *rows = _sheets(zipfile.ZipFile(io.BytesIO(both.content)))["Results"]
    assert header[:3] == ["run_name", "module", "target"]
    assert {r[1] for r in rows} == {"batch", "jailbreak"}
    archive = await api.client.post("/api/runs/export", json={"run_ids": [run["id"]]})
    assert "results.xlsx" in zipfile.ZipFile(io.BytesIO(archive.content)).namelist()
