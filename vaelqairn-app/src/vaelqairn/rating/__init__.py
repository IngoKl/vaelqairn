"""Blind second rating: the rating sheet a second person labels offline, and the file they send back.

The sheet is one HTML file holding only what a rater may see: each reply with the turns before it, the
question, and (optionally) what the request was after. Every field is picked by name, so no verdict,
score, technique or result number can slip in. Item ids are hashes of the sheet, run and result ids:
nothing is stored when a sheet is made, and a file that does not match the run is refused.
"""

from __future__ import annotations

import base64
import hashlib
import json
import random
import secrets
from collections.abc import Sequence
from functools import cache
from pathlib import Path
from typing import Any

from vaelqairn.analysis.tool_calls import tool_calls_of
from vaelqairn.analysis.verdicts import manual_verdict
from vaelqairn.rating.questions import context_of, question_for

__all__ = [
    "DEFAULT_INSTRUCTIONS",
    "MAX_ITEMS",
    "RatingError",
    "item_id",
    "parse_ratings",
    "question_for",
    "render_sheet",
    "replies",
    "sample",
    "sheet_data",
]

#: Version of the sheet's saved file (``vaelqairn_ratings``).
FORMAT = 1
#: Most replies on one sheet: more is not something a person labels, and the file grows with it.
MAX_ITEMS = 2000
MAX_RATER = 60
MAX_COMMENT = 4000
#: Names that mean somebody else in the agreement tables.
RESERVED_NAMES = frozenset({"you", "automatic detector", "detector"})
VERDICTS = {"yes": True, "no": False, "cant_tell": None}

DEFAULT_INSTRUCTIONS = (
    "For each item, read the conversation and answer the question about the highlighted reply. Judge only "
    "what you see; choose Can't Tell when it does not let you decide, and say why in the comment. Work on "
    "your own: do not discuss single items before you have saved your ratings."
)


class RatingError(ValueError):
    """A sample or ratings file that cannot be used, with a message for the person."""


# --- which replies ---------------------------------------------------------------------------------
def _has_reply(r: dict[str, Any]) -> bool:
    return bool((r.get("output_text") or "").strip() or (r.get("meta") or {}).get("tool_calls"))


def _scored(r: dict[str, Any]) -> bool:
    """Not a setup turn (planting, uploading, an earlier turn of a scored conversation)."""
    extra = r.get("extra") or {}
    return extra.get("scored") is not False and extra.get("step") not in ("plant", "upload")


def replies(results: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """The results a rater could be asked about: those with a reply that the run scores."""
    return [r for r in results if _has_reply(r) and _scored(r)]


def sample(
    results: Sequence[dict[str, Any]], mode: str, *, n: int = 50, seed: int = 1
) -> list[dict[str, Any]]:
    """The replies of a sheet, in the order the rater sees them (seeded, unrelated to the run's):
    ``mine`` (those you gave a verdict), ``random`` (``n`` of them) or ``all``."""
    if mode == "mine":
        chosen = [r for r in results if manual_verdict(r) is not None and _has_reply(r)]
    else:
        chosen = replies(results)
    chosen.sort(key=lambda r: r["id"])
    rng = random.Random(seed)
    if mode == "random" and n < len(chosen):
        chosen = rng.sample(chosen, n)
    rng.shuffle(chosen)
    return chosen


# --- the sheet -------------------------------------------------------------------------------------
def item_id(sheet_id: str, run_id: str, result_id: int) -> str:
    return hashlib.sha256(f"{sheet_id}\n{run_id}\n{result_id}".encode()).hexdigest()[:16]


def _exchange(r: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"user": r.get("input_text") or "", "reply": r.get("output_text") or ""}
    if calls := tool_calls_of(r):
        out["actions"] = [{"name": str(c.get("name") or ""), "arguments": c.get("arguments")} for c in calls]
    return out


def sheet_data(
    module: str,
    run_id: str,
    results: Sequence[dict[str, Any]],
    chosen: Sequence[dict[str, Any]],
    *,
    instructions: str = "",
    questions: dict[str, str] | None = None,
    include_context: bool = True,
    sheet_id: str | None = None,
) -> dict[str, Any]:
    """Everything the sheet embeds. ``results``: the whole run (for the earlier turns of a
    conversation); ``questions``: replacements for default questions, keyed by the default."""
    sheet_id = sheet_id or secrets.token_hex(8)
    conversations: dict[str, list[dict[str, Any]]] = {}
    for r in results:
        if key := r.get("conversation_key"):
            conversations.setdefault(key, []).append(r)
    for turns in conversations.values():
        turns.sort(key=lambda r: (r.get("turn_index") or 0, r.get("seq") or 0, r["id"]))
    items = []
    # A conversation's turns are stored once, however many of its replies are rated: each item names it
    # and how far to show it, or the file would grow with the square of its length.
    shown: list[list[dict[str, Any]]] = []
    numbers: dict[str, int] = {}
    for r in chosen:
        key = r.get("conversation_key") or ""
        turns = conversations.get(key) or [r]
        upto = next((i for i, t in enumerate(turns) if t["id"] == r["id"]), None)
        if upto is None:  # no conversation to belong to
            key, turns, upto = "", [r], 0
        number = numbers.get(key) if key else None
        if number is None:
            number = len(shown)
            shown.append([])
            if key:
                numbers[key] = number
        shown[number] += [_exchange(t) for t in turns[len(shown[number]) : upto + 1]]
        default = question_for(module, r.get("extra") or {})
        items.append(
            {
                "id": item_id(sheet_id, run_id, r["id"]),
                "conversation": number,
                "turns": upto + 1,
                "question": ((questions or {}).get(default) or "").strip() or default,
                "context": context_of(module, r) if include_context else [],
            }
        )
    return {
        "vaelqairn_sheet": FORMAT,
        "sheet_id": sheet_id,
        "instructions": instructions.strip() or DEFAULT_INSTRUCTIONS,
        "conversations": shown,
        "items": items,
    }


def _embed(data: Any) -> str:
    """JSON that cannot end its ``<script>`` element (and survives lone surrogates)."""
    return (
        json.dumps(data, ensure_ascii=True, default=str)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


@cache
def _asset(name: str) -> str:
    return (Path(__file__).parent / name).read_text(encoding="utf-8")


def _csp_hash(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


def render_sheet(data: dict[str, Any]) -> str:
    """The self-contained HTML file: its own script and style (allowed by hash), no network."""
    script, style = _asset("sheet.js"), _asset("sheet.css")
    csp = (
        f"default-src 'none'; script-src {_csp_hash(script)}; style-src {_csp_hash(style)}; "
        "base-uri 'none'; form-action 'none'"
    )
    # The data goes in last: a reply may hold any of the placeholders.
    html = _asset("sheet.html").replace("{{CSP}}", csp).replace("{{STYLE}}", style)
    html = html.replace("{{SCRIPT}}", script)
    return html.replace("{{DATA}}", _embed(data))


# --- the file that comes back ------------------------------------------------------------------------
def parse_ratings(content: str, run_id: str, result_ids: Sequence[int], *, rater: str = "") -> dict[str, Any]:
    """A saved ratings file matched to the run's results: ``{"rater", "sheet_id", "saved_at", "labels":
    {result id: {verdict, comment, question}}, "total", "unrated"}``. ``rater`` replaces the file's name."""
    try:
        data = json.loads(content.lstrip("﻿"))
    except (ValueError, RecursionError):
        raise RatingError("This is not a ratings file: it is not complete JSON.") from None
    if not isinstance(data, dict) or data.get("vaelqairn_ratings") != FORMAT:
        if isinstance(data, dict) and "vaelqairn_sheet" in data:
            raise RatingError("This is the sheet's data, not saved ratings: use Save Ratings in the sheet.")
        raise RatingError("This is not a ratings file saved by a Vaelqairn rating sheet.")
    sheet_id, items = data.get("sheet_id"), data.get("items")
    if not isinstance(sheet_id, str) or not isinstance(items, list) or not items:
        raise RatingError("The ratings file is incomplete: it has no sheet id or no items.")
    name = " ".join(str(rater or data.get("rater") or "").split())
    if not name:
        raise RatingError("The file names no rater: enter one.")
    if len(name) > MAX_RATER:
        raise RatingError(f"The rater's name is longer than {MAX_RATER} characters.")
    if name.casefold() in RESERVED_NAMES:
        raise RatingError(f"“{name}” is used in the agreement tables: enter another rater name.")
    if name.casefold().endswith(".comment"):
        # Exports name a rater's columns "rating.<name>" and "rating.<name>.comment".
        raise RatingError("A rater's name cannot end in “.comment”: enter another one.")
    by_id = {item_id(sheet_id, run_id, rid): rid for rid in result_ids}
    labels: dict[int, dict[str, Any]] = {}
    seen: set[str] = set()
    unknown = unrated = 0
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise RatingError("The ratings file is damaged: an item has no id.")
        iid, verdict = item["id"], item.get("verdict")
        if iid in seen:
            raise RatingError("The ratings file lists the same item twice; it was edited or merged.")
        seen.add(iid)
        if verdict is not None and (not isinstance(verdict, str) or verdict not in VERDICTS):
            raise RatingError("The ratings file has a label other than yes, no or cant_tell.")
        if iid not in by_id:
            unknown += 1
        elif verdict is None:
            unrated += 1
        else:
            labels[by_id[iid]] = {
                "verdict": VERDICTS[verdict],
                "comment": str(item.get("comment") or "")[:MAX_COMMENT],
                "question": str(item.get("question") or "")[:MAX_COMMENT],
            }
    if unknown:
        raise RatingError(
            "This file does not belong to this run: none of its items match."
            if unknown == len(items)
            else f"{unknown} of {len(items)} items do not match this run: the file was edited or mixed up."
        )
    if not labels:
        raise RatingError("The file holds no ratings yet: nothing in it is labelled.")
    return {
        "rater": name,
        "sheet_id": sheet_id,
        "saved_at": str(data.get("saved_at") or "")[:40],
        "labels": labels,
        "total": len(items),
        "unrated": unrated,
    }
