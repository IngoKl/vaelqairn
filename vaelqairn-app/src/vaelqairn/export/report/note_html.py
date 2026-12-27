"""A note's Markdown as HTML for the project report.

A small part of Markdown: headings, paragraphs, lists, tables, quotes, code, bold and italic. A note may quote what a
tested system wrote, so everything is escaped, and links, images and HTML stay the text they are: a report never
fetches or opens anything by itself. Every pattern reads a line once, as a note can be long."""

from __future__ import annotations

import html
import re
from collections.abc import Callable

_HEADING = re.compile(r"(#{1,6})[ \t]+(\S.*)")
_ITEM = re.compile(r"([ \t]*)(?:([*+-])|(\d{1,9})[.)])[ \t]+(\S.*)")
_TABLE_RULE = re.compile(r"\|(?:[ \t]*:?-+:?[ \t]*\|)+[ \t]*")
_CELL_END = re.compile(r"(?<!\\)\|")
#: On escaped text. No pattern crosses its own delimiter, so an unclosed one costs one look ahead.
_CODE = re.compile(r"`([^`\n]+)`")
_BOLD = re.compile(r"\*\*(?=[^\s*])([^*\n]+)(?<=\S)\*\*")
_ITALIC = re.compile(r"(?<![\w*])([*_])(?=[^\s*_])([^*_\n]+)(?<=\S)\1(?![\w*])")

Lines = list[str]


def _marked(text: str) -> str:
    return _ITALIC.sub(r"<em>\2</em>", _BOLD.sub(r"<strong>\1</strong>", text))


def _inline(text: str) -> str:
    """Escaped text with its code, bold and italic parts. Nothing inside code is marked."""
    parts = _CODE.split(html.escape(text))
    return "".join(f"<code>{p}</code>" if i % 2 else _marked(p) for i, p in enumerate(parts))


def _is_table(lines: Lines, i: int) -> bool:
    return lines[i].startswith("|") and i + 1 < len(lines) and bool(_TABLE_RULE.fullmatch(lines[i + 1]))


def _cells(line: str) -> list[str]:
    inner = line.strip().removeprefix("|")
    parts = _CELL_END.split(inner)
    if len(parts) > 1 and not parts[-1].strip():
        parts.pop()
    return [_inline(p.strip().replace("\\|", "|")) for p in parts]


def _table(lines: Lines, i: int) -> tuple[str, int]:
    head = _cells(lines[i])
    rows, i = [], i + 2
    while i < len(lines) and lines[i].startswith("|"):
        cells = _cells(lines[i])[: len(head)]
        rows.append([*cells, *[""] * (len(head) - len(cells))])
        i += 1
    top = "".join(f"<th>{c}</th>" for c in head)
    body = "".join(f"<tr>{''.join(f'<td>{c}</td>' for c in row)}</tr>" for row in rows)
    table = f"<table><thead><tr>{top}</tr></thead><tbody>{body}</tbody></table>"
    return f'<div class="table-wrap">{table}</div>', i


def _code(lines: Lines, i: int) -> tuple[str, int]:
    end = next((n for n in range(i + 1, len(lines)) if lines[n].strip() == "```"), len(lines))
    return f"<pre>{html.escape(chr(10).join(lines[i + 1 : end]))}</pre>", end + 1


def _items(lines: Lines, i: int) -> tuple[str, int]:
    """Items one below the other. A deeper one is indented instead of nested, and keeps its own number."""
    out = []
    while i < len(lines) and (m := _ITEM.fullmatch(lines[i])):
        text, i = [m[4]], i + 1
        while (
            i < len(lines) and lines[i][:2].isspace() and lines[i].strip() and not _ITEM.fullmatch(lines[i])
        ):
            text.append(lines[i].strip())
            i += 1
        depth = min(len(m[1].expandtabs(4)) // 2, 6)
        style = f' style="margin-left:{depth * 1.5:g}em"' if depth else ""
        mark = "•" if m[2] else f"{m[3]}."
        out.append(
            f'<div class="item"{style}><span>{mark}</span><span>{_inline(chr(10).join(text))}</span></div>'
        )
    return "".join(out), i


def _quote(lines: Lines, i: int) -> tuple[str, int]:
    text = []
    while i < len(lines) and lines[i].startswith(">"):
        text.append(lines[i][1:].removeprefix(" "))
        i += 1
    return f"<blockquote>{_inline(chr(10).join(text))}</blockquote>", i


def _heading(lines: Lines, i: int) -> tuple[str, int]:
    m = _HEADING.fullmatch(lines[i])
    level, text = (min(6, max(4, len(m[1]) + 2)), m[2]) if m else (4, lines[i])
    return f"<h{level}>{_inline(text)}</h{level}>", i + 1


def _reader(lines: Lines, i: int) -> Callable[[Lines, int], tuple[str, int]] | None:
    """What reads the block that starts here (``None``: a paragraph)."""
    line = lines[i]
    if line.startswith("```") and "`" not in line[3:]:
        return _code
    if _HEADING.fullmatch(line):
        return _heading
    if _is_table(lines, i):
        return _table
    if _ITEM.fullmatch(line):
        return _items
    return _quote if line.startswith(">") else None


def note_html(text: str) -> str:
    """``text`` as HTML. Line breaks inside a paragraph stay, so a note without any Markdown looks as written."""
    lines = text.splitlines()
    out, i = [], 0
    while i < len(lines):
        if not lines[i].strip():
            i += 1
        elif read := _reader(lines, i):
            block, i = read(lines, i)
            out.append(block)
        else:
            start, i = i, i + 1
            while i < len(lines) and lines[i].strip() and not _reader(lines, i):
                i += 1
            out.append(f"<p>{_inline(chr(10).join(lines[start:i]))}</p>")
    return "".join(out)
