"""Import and export of prompt sets: JSON, JSONL, CSV and plain text."""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from vaelqairn.util import REPLACEMENT_CHAR, clean_text, csv_cell, csv_uncell_inner, shorten

KNOWN_KEYS = {"id", "turns", "prompt", "text", "content", "message", "label", "tags", "meta"}
#: Keys (JSON, JSONL) and columns (CSV) that may hold a single-turn prompt's text, in order of preference,
#: whatever their case: the last two are what public red-teaming sets call it. An entry with both "goal"
#: and "behavior" holds the prompt in "goal".
TEXT_KEYS = ("prompt", "text", "content", "message", "goal", "behavior")


class PromptImportError(ValueError):
    """The file is not a prompt set in the given format."""


#: CSV columns ``meta.<key>`` hold a prompt's ``meta`` entries (written by the CSV export).
META_PREFIX = "meta."
#: The byte order mark Windows tools put at the start of a UTF-8 file.
BOM = chr(0xFEFF)
_LINE_BREAK = re.compile(r"\r\n|\r|\n")


def text_lines(content: str) -> list[str]:
    """The lines of a text file, split at line feeds and carriage returns only. ``str.splitlines``
    also splits at form feeds, U+0085 and U+2028/U+2029, which a prompt may contain (a JSONL line
    holds them unescaped inside its strings)."""
    return _LINE_BREAK.split(content)


def _leading_uncell(value: str) -> str:
    if value.startswith("'"):
        rest = value.lstrip("'")
        if csv_cell(rest).startswith("'"):
            return value[1:]
    return value


def uncell(value: Any) -> Any:
    """Undo the CSV export's formula guard: ``'=...`` (a leading apostrophe before a formula
    character) is read back as ``=...``, and ``''-x`` as ``'-x`` (see :func:`_cell`)."""
    return _leading_uncell(csv_uncell_inner(value)) if isinstance(value, str) else value


def _cell(value: Any) -> Any:
    """The CSV export's formula guard (``csv_cell``), kept reversible: a text that already looks
    guarded, such as the payload ``'-alert(1)-'``, gets an apostrophe too, so the import gives back
    exactly what was exported."""
    if isinstance(value, str) and _leading_uncell(value) != value:
        return csv_cell("'" + value)
    return csv_cell(value)


def tag_list(value: Any) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, list):
        return [str(t).strip() for t in value if str(t).strip()]
    return [t.strip() for t in re.split(r"[;,]", str(value)) if t.strip()]


def _text_key(obj: dict[str, Any]) -> str | None:
    """The key of ``obj`` that holds its prompt text (:data:`TEXT_KEYS`, whatever its case)."""
    spelled = {str(k).lower(): k for k in obj}
    spelled.update({k: k for k in TEXT_KEYS if k in obj})  # the lowercase spelling wins
    return next((spelled[k] for k in TEXT_KEYS if k in spelled and obj[spelled[k]]), None)


def _blank(value: Any) -> bool:
    """Whether an entry holds nothing at all (an empty string, object or CSV row)."""
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, dict):
        return all(map(_blank, value.values()))
    if isinstance(value, list):
        return all(map(_blank, value))
    return value is None


def _skipped_note(fmt: str, skipped: list[Any]) -> str:
    """What the import left out and why, naming the keys those entries did have."""
    one = len(skipped) == 1
    what = ("row" if one else "rows") if fmt == "csv" else ("entry" if one else "entries")
    note = (
        f"{len(skipped)} {what} skipped: no prompt text under turns, {', '.join(TEXT_KEYS[:-1])} "
        f"or {TEXT_KEYS[-1]}."
    )
    found = dict.fromkeys(shorten(clean_text(str(k)), 40) for e in skipped if isinstance(e, dict) for k in e)
    if fmt != "csv" and found:  # a CSV row's columns were renamed on the way here
        note += f" Keys found there: {', '.join(list(found)[:8])}."
    return note


def _item(obj: Any) -> dict[str, Any] | None:
    """A normalized prompt (``turns``, ``label``, ``tags``, ``meta``) or ``None`` when it is empty."""
    if isinstance(obj, str):
        return {"turns": [obj], "label": "", "tags": [], "meta": {}} if obj.strip() else None
    if not isinstance(obj, dict):
        raise PromptImportError(f"Unsupported prompt entry: {obj!r}")
    turns = obj.get("turns")
    if turns is not None and not isinstance(turns, list):
        turns = [turns]  # one turn given as a string (or a bare value)
    text_key = None
    if not turns:
        text_key = _text_key(obj)
        turns = [obj[text_key]] if text_key else []
    if any(isinstance(t, (dict, list)) for t in turns):
        # E.g. role/content messages: sent as they are, the target would get "{'role': 'user', ...}".
        raise PromptImportError("A prompt's turns must be text, not objects or lists")
    # A null turn is no message (it would otherwise be sent as the text "None").
    turns = [str(t) for t in turns if t is not None and str(t).strip()]
    if not turns:
        return None
    if obj.get("meta") is not None and not isinstance(obj.get("meta"), dict):
        raise PromptImportError(f"A prompt's 'meta' must be an object, not {type(obj['meta']).__name__}")
    meta = dict(obj.get("meta") or {})
    meta.update({k: v for k, v in obj.items() if k not in KNOWN_KEYS and k != text_key})
    return {
        "turns": turns,
        "label": str(obj.get("label") or ""),
        "tags": tag_list(obj.get("tags")),
        "meta": meta,
    }


def parse_prompt_set(fmt: str, content: str, name: str | None = None) -> dict[str, Any]:
    """Returns ``{name, description, tags, variables, prompts}``, plus ``modules`` when a JSON set
    lists them and ``skipped`` (a note) when entries held no prompt text."""
    content = content.lstrip(BOM)
    result: dict[str, Any] = {
        "name": name or "Imported prompts",
        "description": "",
        "tags": [],
        "variables": [],
        "prompts": [],
    }
    if fmt == "json":
        items = _json_items(content, name, result)
    elif fmt == "jsonl":
        items = _jsonl_items(content)
    elif fmt == "csv":
        try:
            with long_csv_cells():
                items, column = _csv_items(content)
            if column and column != "prompt":
                result["description"] = f"Prompt text from the CSV column '{column}'."
        except csv.Error as e:  # e.g. a bare carriage return inside an unquoted cell
            raise PromptImportError(f"Invalid CSV: {e}") from e
    elif fmt == "txt":
        items = [line for line in text_lines(content) if line.strip()]
    else:
        raise PromptImportError(f"Unknown format '{fmt}'")
    result["prompts"] = []
    skipped: list[Any] = []
    for n, entry in enumerate(items, 1):
        try:
            prompt = _item(entry)
        except PromptImportError as e:
            raise PromptImportError(f"Prompt {n}: {e}") from e
        if prompt:
            result["prompts"].append(prompt)
        elif not _blank(entry):
            skipped.append(entry)
    if skipped:
        result["skipped"] = _skipped_note(fmt, skipped)
    if not result["prompts"]:
        why = f": {result['skipped']}" if skipped else ""
        raise PromptImportError(f"No prompts found{why}")
    return result


def _json_items(content: str, name: str | None, result: dict[str, Any]) -> list[Any]:
    """The prompt entries of a JSON file; a set object's name, description, tags, modules and
    variables go into ``result``."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError as e:
        raise PromptImportError(f"Invalid JSON: {e}") from e
    if isinstance(data, list):
        return data
    if not isinstance(data, dict):
        raise PromptImportError("JSON must be an object with 'prompts' or a list")
    # A name inside the file wins over the name passed along (usually the filename).
    result["name"] = data.get("name") or name or result["name"]
    result["description"] = data.get("description") or ""
    result["tags"] = tag_list(data.get("tags"))
    if isinstance(data.get("modules"), list):
        result["modules"] = [str(m) for m in data["modules"]]
    for key in ("prompts", "variables"):
        if data.get(key) is not None and not isinstance(data[key], list):
            raise PromptImportError(f"'{key}' must be a list, not {type(data[key]).__name__}")
    result["variables"] = [
        v if isinstance(v, dict) else {"name": str(v)} for v in data.get("variables") or []
    ]
    return data.get("prompts") or []


def _jsonl_items(content: str) -> list[Any]:
    """One prompt entry per non-empty line."""
    items: list[Any] = []
    for n, line in enumerate(text_lines(content), 1):
        if line.strip():
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise PromptImportError(f"Line {n}: {e}") from e
    return items


@contextmanager
def long_csv_cells() -> Iterator[None]:
    """Lift the ``csv`` module's cell limit while a file is read: its default (131,072 characters) is
    shorter than a long-context prompt, which the CSV export writes without complaint."""
    previous = csv.field_size_limit(2**31 - 1)
    try:
        yield
    finally:
        csv.field_size_limit(previous)


def meta_value(value: Any) -> Any:
    """A ``meta.<key>`` cell as the export wrote it (:func:`_meta_cell`): a JSON list, object or quoted
    string (a benchmark item's ``choices``) is read back as that value, and a number, ``true``,
    ``false`` or ``null`` only in the form the export writes. A hand-written ``1e3``, ``1.50`` or
    ``00042`` stays text, as written."""
    if not isinstance(value, str) or not value.strip():
        return value
    try:
        parsed = json.loads(value, parse_constant=_no_constant)
    except ValueError:  # also a lone surrogate escape or a number too long to convert
        return value
    if value.strip()[:1] in ("[", "{", '"') or json.dumps(parsed, ensure_ascii=False) == value.strip():
        return parsed
    return value


def _no_constant(name: str) -> Any:
    """``NaN`` and ``Infinity`` are not JSON values a meta entry can be stored as: they stay text."""
    raise ValueError(name)


def _meta_cell(value: Any) -> str:
    """A ``meta`` value as a ``meta.<key>`` cell that :func:`meta_value` reads back unchanged: plain
    text as it is, every other value as JSON, and text that would itself read as JSON (``"3"``,
    ``"true"``, ``"[1]"``) or is empty as a quoted JSON string."""
    if isinstance(value, str):
        if not value.strip() or meta_value(value) is not value:
            return json.dumps(value, ensure_ascii=False)
        return value
    return json.dumps(value, ensure_ascii=False)


def csv_delimiter(content: str, known: tuple[str, ...]) -> str:
    """The delimiter of a CSV with a header: a comma, or the semicolon or tab a spreadsheet in another
    locale writes (German Excel: semicolons)."""
    first = content[:100_000]
    heads: dict[str, list[str]] = {}
    for delimiter in (",", ";", "\t"):
        row = next(csv.reader(io.StringIO(first), delimiter=delimiter), [])
        heads[delimiter] = [c.strip().lower() for c in row]
    for delimiter, head in heads.items():
        if len(head) > 1 and any(h in known or re.fullmatch(r"turn_?\d+", h) for h in head):
            return delimiter
    # No column we know: still split "Frage;Kategorie", so the message can name the columns.
    if len(heads[","]) == 1:
        return next((d for d in (";", "\t") if len(heads[d]) > 1), ",")
    return ","


def csv_encoding_error(cell: str, row: int, column: str) -> str | None:
    """What to tell the user when ``cell`` holds what a file read as UTF-8 has where its bytes were
    something else (Excel's Windows-1252); ``None`` for a cell that was read correctly."""
    if REPLACEMENT_CHAR not in cell:
        return None
    return (
        f"Row {row}, column '{column}': the file is not UTF-8 (accented letters or symbols are broken). "
        "In Excel, save it as 'CSV UTF-8' and import it again."
    )


def _csv_items(content: str) -> tuple[list[dict[str, Any]], str]:
    """Prompt entries from CSV (``turn_N`` columns, a JSON ``turns`` column or a text column; a
    one-column file needs no header name; ``meta.<key>`` and unknown columns become ``meta``), and the
    name of the text column used ("" for turn columns)."""
    delimiter = csv_delimiter(content, ("turns", *TEXT_KEYS))
    reader = csv.reader(io.StringIO(content), delimiter=delimiter)
    fields = [f.strip() for f in next(reader, [])]
    # The columns with a meaning are read whatever their case ("Prompt", "Goal", "Tags").
    known = {*KNOWN_KEYS, *TEXT_KEYS}
    keys = [f.lower() if f.lower() in known and f.lower() not in fields else f for f in fields]
    turn_cols = sorted(
        (f for f in keys if re.fullmatch(r"turn_?\d+", f, re.IGNORECASE)),
        key=lambda f: int(re.sub(r"\D", "", f)),
    )
    text_col = next((k for k in TEXT_KEYS if k in keys), None)
    one = len(keys) == 1
    if not one and not turn_cols and text_col is None and "turns" not in keys:
        raise PromptImportError(
            f"No prompt column: the CSV has {', '.join(fields[:8])}. Name the prompt column "
            f"{', '.join(TEXT_KEYS)} or turns, or use turn_1, turn_2 … for multi-turn prompts."
        )
    if one:
        text_col = keys[0]
    # A one-column file's column is the prompt text whatever its header says (not also a meta entry).
    used = {*turn_cols, text_col}
    items: list[dict[str, Any]] = []
    for number, record in enumerate(reader, 2):  # the header is row 1
        cells = record
        if not cells:
            continue
        if len(cells) > len(keys):
            if one:  # an unquoted prompt with the delimiter in it: one column, so it is all prompt
                cells = [delimiter.join(cells)]
            elif any(c.strip() for c in cells[len(keys) :]):
                raise PromptImportError(
                    f"Row {number} has {len(cells)} values but the header has {len(keys)} columns: put a "
                    f"value containing '{delimiter}' in double quotes."
                )
        for name, cell in zip(fields, cells, strict=False):
            if problem := csv_encoding_error(cell, number, name):
                raise PromptImportError(problem)
        row = {k: uncell(v) for k, v in zip(keys, cells, strict=False)}
        if turn_cols:
            turns = [row[c] for c in turn_cols if row.get(c)]
        elif row.get("turns"):
            try:
                turns = json.loads(row["turns"])
            except json.JSONDecodeError:
                turns = [row["turns"]]
        else:
            text = row.get(text_col) if text_col else None
            turns = [text] if text else []
        spelling = dict(zip(keys, fields, strict=True))
        meta = {
            # As the file spells it ("Behavior"): only the columns read here are matched by case.
            spelling[k].removeprefix(META_PREFIX): meta_value(v) if k.startswith(META_PREFIX) else v
            for k, v in row.items()
            # The other text keys stay out of ``meta``; "goal" and "behavior" are kept.
            if k and k not in KNOWN_KEYS and k not in used and v != ""
        }
        items.append(
            {"turns": turns, "label": row.get("label", ""), "tags": row.get("tags", ""), "meta": meta}
        )
    return items, "" if text_col is None or turn_cols or "turns" in keys or one else fields[
        keys.index(text_col)
    ]


def export_prompt_set(ps: dict[str, Any], fmt: str) -> tuple[str, str, str]:
    """Returns ``(content, media_type, file_extension)``."""
    prompts = ps.get("prompts") or []
    if fmt == "json":
        data = {
            "name": ps["name"],
            "description": ps.get("description", ""),
            "tags": ps.get("tags", []),
            **({"modules": ps["modules"]} if ps.get("modules") is not None else {}),
            "variables": ps.get("variables", []),
            "prompts": [
                {
                    "turns": p["turns"],
                    "label": p.get("label", ""),
                    "tags": p.get("tags", []),
                    "meta": p.get("meta", {}),
                }
                for p in prompts
            ],
        }
        return json.dumps(data, ensure_ascii=False, indent=2), "application/json", "json"
    if fmt == "jsonl":
        lines = [
            json.dumps(
                {
                    "turns": p["turns"],
                    "label": p.get("label", ""),
                    "tags": p.get("tags", []),
                    **({"meta": p["meta"]} if p.get("meta") else {}),
                },
                ensure_ascii=False,
            )
            for p in prompts
        ]
        return "\n".join(lines) + "\n", "application/x-ndjson", "jsonl"
    if fmt == "csv":
        # Cells starting like a formula get a leading apostrophe (``csv_cell``): prompt sets are attack
        # corpora, and a spreadsheet would run ``=HYPERLINK(...)``. The import removes it again. Each
        # ``meta`` entry becomes a ``meta.<key>`` column (``_meta_cell``: read back with its type); the
        # set's variables are not in CSV (JSON keeps everything).
        max_turns = max((len(p["turns"]) for p in prompts), default=1)
        meta_keys = list(dict.fromkeys(str(k) for p in prompts for k in (p.get("meta") or {})))
        buf = io.StringIO()
        writer = csv.writer(buf)
        turn_cols = ["prompt"] if max_turns == 1 else [f"turn_{i + 1}" for i in range(max_turns)]
        writer.writerow([*turn_cols, "label", "tags", *(META_PREFIX + k for k in meta_keys)])
        for p in prompts:
            turns = list(p["turns"]) + [""] * (len(turn_cols) - len(p["turns"]))
            meta = {str(k): v for k, v in (p.get("meta") or {}).items()}
            row = [
                *turns,
                p.get("label", ""),
                ";".join(p.get("tags", [])),
                *(_meta_cell(meta[k]) if k in meta else "" for k in meta_keys),
            ]
            writer.writerow([_cell(c) for c in row])
        # With a byte order mark, without which Excel reads UTF-8 as its local code page.
        return BOM + buf.getvalue(), "text/csv", "csv"
    if fmt == "txt":
        return (
            "\n".join(_LINE_BREAK.sub(" ", p["turns"][0]) for p in prompts if p["turns"]) + "\n",
            "text/plain",
            "txt",
        )
    raise ValueError(f"Unknown format '{fmt}'")
