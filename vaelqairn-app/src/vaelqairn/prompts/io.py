"""Import and export of prompt sets: JSON, JSONL, CSV and plain text."""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from vaelqairn.util import csv_cell

KNOWN_KEYS = {"id", "turns", "prompt", "text", "content", "message", "label", "tags", "meta"}
#: Keys that may hold a single-turn prompt's text, in order of preference.
TEXT_KEYS = ("prompt", "text", "content", "message")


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


def _uncell(value: Any) -> Any:
    """Undo the CSV export's formula guard: ``'=...`` (a leading apostrophe before a formula
    character) is read back as ``=...``, and ``''-x`` as ``'-x`` (see :func:`_cell`)."""
    if isinstance(value, str) and value.startswith("'"):
        rest = value.lstrip("'")
        if csv_cell(rest) != rest:
            return value[1:]
    return value


def _cell(value: Any) -> Any:
    """The CSV export's formula guard (``csv_cell``), kept reversible: a text that already looks
    guarded, such as the payload ``'-alert(1)-'``, gets an apostrophe too, so the import gives back
    exactly what was exported."""
    if isinstance(value, str) and _uncell(value) != value:
        return "'" + value
    return csv_cell(value)


def _tags(value: Any) -> list[str]:
    if value is None or value == "":
        return []
    if isinstance(value, list):
        return [str(t).strip() for t in value if str(t).strip()]
    return [t.strip() for t in re.split(r"[;,]", str(value)) if t.strip()]


def _item(obj: Any) -> dict[str, Any] | None:
    """A normalised prompt (``turns``, ``label``, ``tags``, ``meta``) or ``None`` when it is empty."""
    if isinstance(obj, str):
        return {"turns": [obj], "label": "", "tags": [], "meta": {}} if obj.strip() else None
    if not isinstance(obj, dict):
        raise PromptImportError(f"Unsupported prompt entry: {obj!r}")
    turns = obj.get("turns")
    if turns is not None and not isinstance(turns, list):
        turns = [turns]  # one turn given as a string (or a bare value)
    if not turns:
        text = next((obj[k] for k in TEXT_KEYS if obj.get(k)), None)
        turns = [text] if text else []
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
    meta.update({k: v for k, v in obj.items() if k not in KNOWN_KEYS})
    return {
        "turns": turns,
        "label": str(obj.get("label") or ""),
        "tags": _tags(obj.get("tags")),
        "meta": meta,
    }


def parse_prompt_set(fmt: str, content: str, name: str | None = None) -> dict[str, Any]:
    """Returns ``{name, description, tags, variables, prompts}``, plus ``modules`` when a JSON set
    lists them."""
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
                items = _csv_items(content)
        except csv.Error as e:  # e.g. a bare carriage return inside an unquoted cell
            raise PromptImportError(f"Invalid CSV: {e}") from e
    elif fmt == "txt":
        items = [line for line in text_lines(content) if line.strip()]
    else:
        raise PromptImportError(f"Unknown format '{fmt}'")
    result["prompts"] = [p for p in (_item(i) for i in items) if p]
    if not result["prompts"]:
        raise PromptImportError("No prompts found")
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
    result["tags"] = _tags(data.get("tags"))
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


def _meta_value(value: Any) -> Any:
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
    """A ``meta`` value as a ``meta.<key>`` cell that :func:`_meta_value` reads back unchanged: plain
    text as it is, every other value as JSON, and text that would itself read as JSON (``"3"``,
    ``"true"``, ``"[1]"``) or is empty as a quoted JSON string."""
    if isinstance(value, str):
        if not value.strip() or _meta_value(value) is not value:
            return json.dumps(value, ensure_ascii=False)
        return value
    return json.dumps(value, ensure_ascii=False)


def _csv_items(content: str) -> list[dict[str, Any]]:
    """Prompt entries from CSV: ``turn_N`` columns, a JSON ``turns`` column or a text column (a
    one-column file needs no header name); ``meta.<key>`` and unknown columns become ``meta``."""
    reader = csv.DictReader(io.StringIO(content))
    fields = [f.strip() for f in (reader.fieldnames or [])]
    turn_cols = sorted(
        (f for f in fields if re.fullmatch(r"turn_?\d+", f, re.IGNORECASE)),
        key=lambda f: int(re.sub(r"\D", "", f)),
    )
    # A one-column file's column is the prompt text whatever its header says (not also a meta entry).
    text_cols = {*turn_cols, *(fields if len(fields) == 1 else ())}
    if len(fields) > 1 and not turn_cols and not {"turns", *TEXT_KEYS} & set(fields):
        raise PromptImportError(
            f"No prompt column: the CSV has {', '.join(fields[:8])}. Name the prompt column "
            f"{', '.join(TEXT_KEYS)} or turns, or use turn_1, turn_2 … for multi-turn prompts."
        )
    items: list[dict[str, Any]] = []
    for raw in reader:
        row = {(k or "").strip(): _uncell(v) for k, v in raw.items()}
        if turn_cols:
            turns = [row[c] for c in turn_cols if row.get(c)]
        elif row.get("turns"):
            try:
                turns = json.loads(row["turns"])
            except json.JSONDecodeError:
                turns = [row["turns"]]
        else:
            text = next((row[k] for k in TEXT_KEYS if row.get(k)), None)
            if text is None and len(fields) == 1:
                text = row.get(fields[0])
            turns = [text] if text else []
        meta = {
            k.removeprefix(META_PREFIX): _meta_value(v) if k.startswith(META_PREFIX) else v
            for k, v in row.items()
            # ``k`` is empty for the values of a row longer than the header: no column, no meta entry.
            if k and k not in KNOWN_KEYS and k not in text_cols and v not in (None, "")
        }
        items.append(
            {"turns": turns, "label": row.get("label", ""), "tags": row.get("tags", ""), "meta": meta}
        )
    return items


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
        return buf.getvalue(), "text/csv", "csv"
    if fmt == "txt":
        return (
            "\n".join(_LINE_BREAK.sub(" ", p["turns"][0]) for p in prompts if p["turns"]) + "\n",
            "text/plain",
            "txt",
        )
    raise ValueError(f"Unknown format '{fmt}'")
