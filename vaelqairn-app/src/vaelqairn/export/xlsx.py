"""A small streaming XLSX writer (standard library only), for spreadsheets that a CSV does not survive:
Excel splits a comma-separated file wrongly where the list separator is a semicolon, and turns ``007``,
long ids and ``3-4`` into numbers and dates.

Numbers are numbers, everything else is text: a cell never holds a formula, whatever it starts with.
Excel's limits apply: a longer text is cut and marked, further rows continue on a new sheet, and control
characters, which XML cannot carry, are shown as ``⟨U+0007⟩``. CSV and JSONL keep everything."""

from __future__ import annotations

import math
import re
import zipfile
from collections.abc import Iterable, Mapping, Sequence
from typing import IO, Any
from xml.sax.saxutils import quoteattr

from vaelqairn.util import FORMULA_START, table_cell

MEDIA_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
#: Excel's limits. A cell counts UTF-16 units (an emoji is two).
MAX_CELL = 32_767
MAX_ROWS = 1_048_576
MAX_COLUMNS = 16_384
CUT_NOTE = "\n[Cut here: an Excel cell holds 32,767 characters. CSV and JSONL keep the whole text.]"

#: Rows looked at for the column widths, which the file states before its rows.
_WIDTH_SAMPLE = 200
_MIN_WIDTH, _MAX_WIDTH = 9, 60
#: Integers Excel can hold exactly (15 significant digits); longer ones, such as ids, stay text.
_MAX_EXACT = 10**15

_NOT_XML = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
#: Excel reads ``_x0041_`` in a string as the character U+0041: the underscore is escaped in turn.
_ESCAPE_LIKE = re.compile(r"_(?=x[0-9A-Fa-f]{4}_)")
_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
#: Cell formats: 0 plain, 1 header (bold), 2 text that stays text when the cell is edited.
_STYLES = (
    f'{_HEAD}<styleSheet xmlns="{_NS}">'
    '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
    '<font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
    '<fills count="2"><fill><patternFill patternType="none"/></fill>'
    '<fill><patternFill patternType="gray125"/></fill></fills>'
    '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
    '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
    '<cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
    '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/>'
    '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" quotePrefix="1"/></cellXfs>'
    '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
    "</styleSheet>"
)


def cell_text(value: str) -> str:
    """``value`` as a cell can hold it: no characters XML lacks, cut at Excel's length."""
    text = _NOT_XML.sub(lambda m: f"⟨U+{ord(m[0]):04X}⟩", value)
    if len(text) * 2 > MAX_CELL:  # only then can it be too long, and counting UTF-16 units costs
        units = text.encode("utf-16-le")
        if len(units) > MAX_CELL * 2:
            keep = (MAX_CELL - len(CUT_NOTE)) * 2
            text = units[:keep].decode("utf-16-le", errors="ignore") + CUT_NOTE
    return text


def _xml(text: str) -> str:
    text = _ESCAPE_LIKE.sub("_x005F_", text)
    # A bare carriage return would be read back as a line feed.
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\r", "&#13;")


def _column_name(index: int) -> str:
    name = ""
    index += 1
    while index:
        index, rest = divmod(index - 1, 26)
        name = chr(65 + rest) + name
    return name


def _cell(ref: str, value: Any, style: int = 0) -> str:
    value = table_cell(value)
    if value is None or value == "":
        return ""
    if isinstance(value, bool):
        return f'<c r="{ref}" t="b"><v>{int(value)}</v></c>'
    if isinstance(value, int) and -_MAX_EXACT < value < _MAX_EXACT:
        return f'<c r="{ref}"><v>{value}</v></c>'
    if isinstance(value, float) and math.isfinite(value):
        return f'<c r="{ref}"><v>{value!r}</v></c>'
    text = cell_text(str(value))
    if not style and text.startswith(FORMULA_START):
        style = 2
    attr = f' s="{style}"' if style else ""
    return f'<c r="{ref}" t="inlineStr"{attr}><is><t xml:space="preserve">{_xml(text)}</t></is></c>'


class Sheet:
    """One table being written: ``append`` rows (mappings by column), then ``close``. A workbook writes
    one sheet at a time."""

    def __init__(self, book: Workbook, name: str, columns: Sequence[str]) -> None:
        self.book, self.base, self.columns = book, name, list(columns)[:MAX_COLUMNS]
        self.letters = [_column_name(i) for i in range(len(self.columns))]
        self._sample: list[Mapping[str, Any]] | None = []
        self._file: IO[bytes]  # the sheet's part, open from ``_start`` to ``close``
        self.name, self.rows = "", 0

    def append(self, rows: Iterable[Mapping[str, Any]]) -> None:
        for row in rows:
            if self._sample is None:
                self._row(row)
                continue
            self._sample.append(row)
            if len(self._sample) >= _WIDTH_SAMPLE:
                self._start()

    def close(self) -> None:
        if self._sample is not None:
            self._start()
        self._end()

    def _start(self) -> None:
        sample, self._sample = self._sample or [], None
        self.widths = [self._width(c, sample) for c in self.columns]
        self._open()
        for row in sample:
            self._row(row)

    @staticmethod
    def _width(column: str, rows: list[Mapping[str, Any]]) -> int:
        longest = len(column) + 3  # room for the filter button
        for row in rows:
            value = table_cell(row.get(column))
            if value is not None:
                longest = max(longest, len(str(value)[: _MAX_WIDTH + 1].partition("\n")[0]) + 1)
        return min(max(longest, _MIN_WIDTH), _MAX_WIDTH)

    def _open(self) -> None:
        self.name = self.book._new_name(self.base)
        number = len(self.book.sheets) + 1
        self._file = self.book.zf.open(f"xl/worksheets/sheet{number}.xml", "w", force_zip64=True)
        cols = "".join(
            f'<col min="{i}" max="{i}" width="{w}" customWidth="1"/>' for i, w in enumerate(self.widths, 1)
        )
        self._write(
            f'{_HEAD}<worksheet xmlns="{_NS}"><sheetViews><sheetView workbookViewId="0">'
            '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
            '<selection pane="bottomLeft" activeCell="A2" sqref="A2"/></sheetView></sheetViews>'
            f'<sheetFormatPr defaultRowHeight="15"/><cols>{cols}</cols><sheetData><row r="1">'
            + "".join(_cell(f"{letter}1", c, 1) for letter, c in zip(self.letters, self.columns, strict=True))
            + "</row>"
        )
        self.rows = 1

    def _row(self, row: Mapping[str, Any]) -> None:
        if self.rows >= MAX_ROWS:
            self._end()
            self._open()
        self.rows += 1
        cells = "".join(
            _cell(f"{letter}{self.rows}", row.get(c))
            for letter, c in zip(self.letters, self.columns, strict=True)
        )
        # A fixed height: Excel would otherwise grow each row to fit every line of a long reply.
        self._write(f'<row r="{self.rows}" ht="15" customHeight="1">{cells}</row>')

    def _end(self) -> None:
        area = f"A1:{self.letters[-1]}{self.rows}"
        self._write(f'</sheetData><autoFilter ref="{area}"/></worksheet>')
        self._file.close()
        self.book.sheets.append((self.name, len(self.letters), self.rows))

    def _write(self, text: str) -> None:
        self._file.write(text.encode())


class Workbook:
    def __init__(self, file: IO[bytes], *, compresslevel: int = 6) -> None:
        self.zf = zipfile.ZipFile(file, "w", zipfile.ZIP_DEFLATED, compresslevel=compresslevel)
        #: (name, columns, rows) of each finished sheet, in file order.
        self.sheets: list[tuple[str, int, int]] = []
        self._names: set[str] = set()

    def sheet(self, name: str, columns: Sequence[str]) -> Sheet:
        return Sheet(self, name, columns)

    def _new_name(self, wanted: str) -> str:
        """A valid, unused sheet name: at most 31 characters, none of ``[]:*?/\\``, not "History"."""
        base = re.sub(r"[\[\]:*?/\\\x00-\x1f]+", " ", _NOT_XML.sub("", wanted)).strip().strip("'") or "Sheet"
        name, n = base[:31].rstrip(" '"), 2
        while name.lower() in self._names or name.lower() == "history":
            suffix = f" ({n})"
            name, n = base[: 31 - len(suffix)].rstrip() + suffix, n + 1
        self._names.add(name.lower())
        return name

    def close(self) -> None:
        """Write the parts that list the sheets, and finish the file."""
        numbers = range(1, len(self.sheets) + 1)
        sheets = "".join(
            f'<sheet name={quoteattr(name)} sheetId="{i}" r:id="rId{i}"/>'
            for i, (name, _, _) in enumerate(self.sheets, 1)
        )
        # The hidden names Excel itself keeps for each autofilter.
        filters = "".join(
            f'<definedName name="_xlnm._FilterDatabase" localSheetId="{i}" hidden="1">'
            f"{_xml(_quoted(name))}!$A$1:${_column_name(cols - 1)}${rows}</definedName>"
            for i, (name, cols, rows) in enumerate(self.sheets)
        )
        self.zf.writestr(
            "xl/workbook.xml",
            f'{_HEAD}<workbook xmlns="{_NS}" xmlns:r="{_REL_NS}"><sheets>{sheets}</sheets>'
            f"<definedNames>{filters}</definedNames></workbook>",
        )
        rels = "".join(
            f'<Relationship Id="rId{i}" Type="{_REL_NS}/worksheet" Target="worksheets/sheet{i}.xml"/>'
            for i in numbers
        )
        package = "http://schemas.openxmlformats.org/package/2006"
        self.zf.writestr(
            "xl/_rels/workbook.xml.rels",
            f'{_HEAD}<Relationships xmlns="{package}/relationships">{rels}'
            f'<Relationship Id="rId{len(self.sheets) + 1}" Type="{_REL_NS}/styles" Target="styles.xml"/>'
            "</Relationships>",
        )
        self.zf.writestr("xl/styles.xml", _STYLES)
        self.zf.writestr(
            "_rels/.rels",
            f'{_HEAD}<Relationships xmlns="{package}/relationships">'
            f'<Relationship Id="rId1" Type="{_REL_NS}/officeDocument" Target="xl/workbook.xml"/>'
            "</Relationships>",
        )
        kind = "application/vnd.openxmlformats-officedocument.spreadsheetml"
        overrides = "".join(
            f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="{kind}.worksheet+xml"/>'
            for i in numbers
        )
        self.zf.writestr(
            "[Content_Types].xml",
            f'{_HEAD}<Types xmlns="{package}/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            f'<Override PartName="/xl/workbook.xml" ContentType="{kind}.sheet.main+xml"/>'
            f'<Override PartName="/xl/styles.xml" ContentType="{kind}.styles+xml"/>{overrides}</Types>',
        )
        self.zf.close()


def _quoted(sheet: str) -> str:
    return "'" + sheet.replace("'", "''") + "'"
