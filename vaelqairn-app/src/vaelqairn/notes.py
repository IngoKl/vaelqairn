"""Project notebook storage and report formatting.

Notes retain links to deleted evidence. A result link uses both run and result IDs
because SQLite can reuse a deleted result's ID.
"""

from __future__ import annotations

import re
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.models import Finding, Note, Result, Run

UNTITLED = "Untitled Note"
TITLE_CHARS = 300
#: Characters of the first line a title taken from the text keeps.
DERIVED_TITLE_CHARS = 120

#: Leading block markers: headings, quotes and bullets (a bullet needs its space, so ``**bold**`` stays).
_BLOCK_MARKERS = re.compile(r"^(?:#{1,6}(?:\s+|$)|>\s*|[-*+]\s+)+")
#: Markdown a title taken from the text drops: list numbers and task boxes; images and links keep their
#: text; emphasis, strike and code lose their markers. ``_`` counts only at word edges, so ``snake_case`` stays as written.
_LIST_PREFIX = re.compile(r"^(\d+[.)]\s+|\[[ xX]\]\s+)")  # a numbered item, a task box
_STRIKE = re.compile(r"~~(.+?)~~")
_CODE = re.compile(r"`+([^`]*)`+")


type _Emphasis = tuple[re.Pattern[str], re.Pattern[str], dict[str, re.Pattern[str]]]


def _emphasis(*marks: str, before: str = "", after: str = "") -> _Emphasis:
    """Text between two equal marks, the first followed and the second preceded by something other than a
    blank: the pattern of an opening mark, the pattern of the whole (group 1 the mark, group 2 the text)
    and, per mark, the pattern that reads up to the last place where one closes."""
    opening = rf"{before}({'|'.join(map(re.escape, marks))})(?=\S)"
    return (
        re.compile(opening),
        re.compile(rf"{opening}(.+?)(?<=\S)\1{after}", re.DOTALL),
        {mark: re.compile(rf".*(?<=\S){re.escape(mark)}{after}", re.DOTALL) for mark in marks},
    )


#: Bold, then emphasis with ``*`` and with ``_``, in this order.
_EMPHASIS = (_emphasis("**", "__"), _emphasis("*"), _emphasis("_", before=r"(?<!\w)", after=r"(?!\w)"))


def _without_links(text: str) -> str:
    """``text`` with every ``[text](address)`` and ``![text](address)`` replaced by its text.

    What ``re.sub(r"!?\\[([^\\]]*)\\]\\([^)]*\\)", r"\\1", text)`` returns, in one pass: the pattern looks
    for the closing bracket again from every ``[`` before it, and for a ``)`` that is not there from
    every ``](``."""
    out: list[str] = []
    done = pos = 0
    while (start := text.find("[", pos)) >= 0 and (close := text.find("]", start)) >= 0:
        if not text.startswith("(", close + 1):
            pos = close + 1  # no ``[`` before this bracket starts a link either
            continue
        end = text.find(")", close + 2)
        if end < 0:
            break
        image = start > done and text[start - 1] == "!"
        out += [text[done : start - image], text[start + 1 : close]]
        done = pos = end + 1
    return "".join(out) + text[done:]


def _without_marks(text: str, emphasis: _Emphasis) -> str:
    """``text`` with the marks of one kind of :data:`_EMPHASIS` removed.

    What ``whole.sub(r"\\2", text)`` returns, in linear time: by itself the pattern reads on to the end of
    the line from every opening mark that is never closed. A mark can only be closed up to the last place
    where one of its kind closes, so nothing is tried (or read) past that."""
    opening, whole, closing = emphasis
    ends = {mark: last.end() if (last := pattern.match(text)) else 0 for mark, pattern in closing.items()}
    limit = max(ends.values())
    out: list[str] = []
    done = pos = 0
    while opened := opening.search(text, pos, limit):
        end = ends[opened.group(1)]
        found = whole.match(text, opened.start(), end) if opened.end() < end else None
        if found is None:
            pos = opened.start() + 1
            continue
        out += [text[done : found.start()], found.group(2)]
        done = pos = found.end()
    return "".join(out) + text[done:]


def plain_line(line: str) -> str:
    """One line of Markdown as plain text: leading block markers (headings, quotes, list bullets) and
    inline markup removed. Linear in the line's length: a note is as long as its author likes, and its
    first line is read while the database is being written."""
    text = _BLOCK_MARKERS.sub("", line.strip())
    text = _without_links(_LIST_PREFIX.sub("", text))
    for emphasis in _EMPHASIS:
        text = _without_marks(text, emphasis)
    text = _CODE.sub(r"\1", _STRIKE.sub(r"\1", text))
    return " ".join(text.split())


def title_from(title: str, body: str) -> str:
    """The note's title, else the first line of its text as plain text (:func:`plain_line`), else
    ``UNTITLED``."""
    title = " ".join(title.split())
    if title:
        return title[:TITLE_CHARS]
    for raw in body.splitlines():
        if line := plain_line(raw):
            return line[:DERIVED_TITLE_CHARS]
    return UNTITLED


def body_for_report(title: str, body: str) -> str:
    """The text without a first line that only repeats the title (a title taken from the text)."""
    lines = body.splitlines()
    first = next((i for i, line in enumerate(lines) if line.strip()), None)
    if first is not None and plain_line(lines[first]) == title.strip():
        lines = lines[first + 1 :]
    return "\n".join(lines).strip("\n")


def sort_key(n: dict[str, Any]) -> tuple[bool, str]:
    """Report and export order: pinned notes first, then the oldest first (a lab notebook)."""
    return (not n["pinned"], n["created_at"])


def note_dict(n: Note, links: dict[str, dict[Any, Any]] | None = None) -> dict[str, Any]:
    """The API shape. ``links`` (from :func:`link_labels`) names the run, result and finding."""
    links = links or {}
    run = links.get("runs", {}).get(n.run_id) if n.run_id else None
    result = links.get("results", {}).get((n.run_id, n.result_id))
    finding = links.get("findings", {}).get(n.finding_id) if n.finding_id else None
    return {
        "id": n.id,
        "project_id": n.project_id,
        "title": n.title or UNTITLED,
        "body": n.body or "",
        "pinned": bool(n.pinned),
        "in_report": bool(n.in_report),
        "run_id": n.run_id,
        "result_id": n.result_id,
        "finding_id": n.finding_id,
        # Names of the linked items; ``None`` when not linked or since deleted.
        "run_name": run,
        "target_name": (links.get("run_targets", {}).get(n.run_id) if n.run_id else None)
        or (links.get("finding_targets", {}).get(n.finding_id) if n.finding_id else None),
        "result_seq": result,
        "finding_title": finding,
        "created_at": n.created_at,
        "updated_at": n.updated_at,
    }


async def link_labels(s: AsyncSession, notes: list[Note]) -> dict[str, dict[Any, Any]]:
    """Run names, result sequence numbers, finding titles and the targets of both for the links of ``notes``
    (three queries)."""
    run_ids = {n.run_id for n in notes if n.run_id}
    result_ids = {n.result_id for n in notes if n.result_id is not None}
    finding_ids = {n.finding_id for n in notes if n.finding_id}
    out: dict[str, dict[Any, Any]] = {"runs": {}, "results": {}, "findings": {}}
    if run_ids:
        target = func.json_extract(Run.target_snapshot, "$.name")
        found = (await s.execute(select(Run.id, Run.name, target).where(Run.id.in_(run_ids)))).all()
        out["runs"] = {rid: name for rid, name, _ in found}
        out["run_targets"] = {rid: name for rid, _, name in found}
    if result_ids:
        rows = await s.execute(select(Result.run_id, Result.id, Result.seq).where(Result.id.in_(result_ids)))
        out["results"] = {(run_id, rid): seq for run_id, rid, seq in rows}
    if finding_ids:
        q = select(Finding.id, Finding.title, Finding.target_name).where(Finding.id.in_(finding_ids))
        named = (await s.execute(q)).all()
        out["findings"] = {fid: title for fid, title, _ in named}
        out["finding_targets"] = {fid: name for fid, _, name in named}
    return out


async def project_notes(
    s: AsyncSession, project_id: str, *, in_report: bool | None = None
) -> list[dict[str, Any]]:
    """The project's notes (optionally only those in the report), pinned first, then oldest first."""
    q = select(Note).where(Note.project_id == project_id)
    if in_report is not None:
        q = q.where(Note.in_report == in_report)
    notes = list((await s.execute(q)).scalars())
    labels = await link_labels(s, notes)
    return sorted((note_dict(n, labels) for n in notes), key=sort_key)


def about(note: dict[str, Any]) -> str | None:
    """Format the linked result or run and any linked finding on one report line."""
    labels = []
    if note.get("result_id") is not None:
        seq = note.get("result_seq")
        where = f" of {note['run_name']}" if note.get("run_name") else ""
        labels.append(f"Result #{seq}{where}" if seq is not None else f"Result {note['result_id']} (deleted)")
    elif note.get("run_id"):
        labels.append(f"Run: {note['run_name']}" if note.get("run_name") else "Run (deleted)")
    if note.get("finding_id"):
        labels.append(
            f"Finding: {note['finding_title']}" if note.get("finding_title") else "Finding (deleted)"
        )
    return " · ".join(labels) or None
