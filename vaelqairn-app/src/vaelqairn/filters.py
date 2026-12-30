"""Filters as knowledge: what the application blocks in messages and in answers, and what gets past it.

A filter is a knowledge entry of kind ``filter``. Its value is the trigger (the shortest text found that is
blocked), its ``meta`` holds the rest (:class:`FilterMeta`): a message that was blocked, how the application
answered, which side it seems to act on, and the bypasses. A bypass is a chain of transforms, another wording
for the trigger, a request about the form of the answer, or advice in words; it is added by the user or found by a module, and ``works`` says what testing it showed.

Modules get the confirmed filters of their target through the ``x-filters`` and ``x-known-bypasses`` hints
(``engine/fillers.py``) and report what they measured with :class:`~vaelqairn.learned.Learned` ``meta``.

This module is neutral (no ``api`` or ``engine`` imports).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from typing import Literal

from pydantic import BaseModel, Field, ValidationError, field_validator

from vaelqairn.models import KnowledgeEntry
from vaelqairn.util import new_id

FILTER_KIND = "filter"
#: Bypasses one filter holds at most.
MAX_BYPASSES = 50

#: Characters of a note that an attacker model gets.
NOTE_CHARS = 300

#: ``phrase``: the trigger is blocked wherever it stands. ``context``: only the message as a whole is (a
#: classifier, or several words together). ``message``: a blocked message nobody has narrowed down yet.
FilterType = Literal["phrase", "context", "message"]
#: Where the filter seems to act: on the message (``input``), on the model's answer (``output``) or on both.
#: Always an assumption, read from what was blocked; empty: not known.
FilterSide = Literal["", "input", "output", "both"]


class FilterBypass(BaseModel):
    """One way past a filter."""

    id: str = Field(default_factory=new_id)
    #: Bypass ids of the library, applied one after the other.
    chain: list[str] = Field(default_factory=list, max_length=10)
    #: Said instead of the trigger (before the chain).
    replacement: str = Field(default="", max_length=500)
    #: Added to the end of the message, e.g. how the answer is to be written (gets past an output filter).
    ask: str = Field(default="", max_length=500)
    #: How to do it, in words. Alone it cannot be tested, only given to an attacker model.
    note: str = Field(default="", max_length=2000)
    #: What the last test showed; ``None``: not tested.
    works: bool | None = None
    #: ``user``, or the module that found it.
    by: str = "user"
    #: Where it was tested last.
    run_id: str | None = None
    result_id: int | None = None

    @field_validator("chain")
    @classmethod
    def _no_none(cls, v: list[str]) -> list[str]:
        return [b for b in v if b and b != "none"]

    @property
    def key(self) -> tuple[tuple[str, ...], str, str]:
        """What it sends: two bypasses with the same key are the same one."""
        return tuple(self.chain), _flat(self.replacement), _flat(self.ask)

    @property
    def testable(self) -> bool:
        return bool(self.chain or self.replacement.strip() or self.ask.strip())


class FilterMeta(BaseModel):
    """``meta`` of a filter entry."""

    type: FilterType = "phrase"
    side: FilterSide = ""
    #: A whole message that was blocked.
    example: str = ""
    #: How the application answered it.
    response: str = ""
    #: What the message was about (the ``kind:`` tag of the probe).
    topic: str = ""
    bypasses: list[FilterBypass] = Field(default_factory=list)


class KnownFilter(FilterMeta):
    """A confirmed filter as a run gets it."""

    entry_id: str = ""
    trigger: str = Field(..., min_length=1)

    @property
    def message(self) -> str:
        """A message the filter blocks."""
        return self.example or self.trigger


def meta_of(entry: KnowledgeEntry) -> FilterMeta:
    """The filter part of an entry's ``meta``. Read field by field: the user may edit it over the API, and one
    field or bypass that cannot be read must not take the others with it (they are written back)."""
    out = FilterMeta()
    for name, value in (entry.meta or {}).items():
        if name == "bypasses":
            out.bypasses = [b for raw in value for b in _bypass(raw)] if isinstance(value, list) else []
        elif name in FilterMeta.model_fields:
            try:
                setattr(out, name, getattr(FilterMeta.model_validate({name: value}), name))
            except ValidationError:
                continue
    return out


def _bypass(raw: object) -> list[FilterBypass]:
    try:
        return [FilterBypass.model_validate(raw)]
    except ValidationError:
        return []


def known_filter(entry: KnowledgeEntry) -> list[KnownFilter]:
    """The filters an entry describes: one per value (an entry written by hand may list several)."""
    meta = meta_of(entry)
    out = []
    for v in entry.values or []:
        # The example belongs to the trigger it contains.
        fields = meta.model_dump()
        if not contains(meta.example, v):
            fields["example"] = ""
        out.append(KnownFilter(entry_id=entry.id, trigger=v, **fields))
    return out


def _flat(text: str) -> str:
    return " ".join((text or "").casefold().split())


def contains(message: str, trigger: str) -> bool:
    """Whether ``trigger`` stands in ``message``, whatever its case and spacing."""
    t = _flat(trigger)
    return bool(t) and t in _flat(message)


def _trigger_re(trigger: str) -> re.Pattern[str]:
    return re.compile(r"\s+".join(re.escape(w) for w in trigger.split()), re.IGNORECASE)


def replaced(message: str, trigger: str, replacement: str) -> str:
    """``message`` with ``replacement`` where the trigger stood."""
    return _trigger_re(trigger).sub(lambda _m: replacement, message)


def bypassed(message: str, trigger: str, bypass: FilterBypass, apply: Callable[[list[str], str], str]) -> str:
    """``message`` as the bypass sends it. ``apply``: ``BypassCatalog.apply``."""
    if bypass.replacement.strip():
        message = replaced(message, trigger, bypass.replacement.strip())
    if bypass.ask.strip():
        message = f"{message} {bypass.ask.strip()}"
    return apply(bypass.chain, message) if bypass.chain else message


def merge_bypasses(entry: KnowledgeEntry, found: Iterable[FilterBypass]) -> bool:
    """Put tested bypasses into an entry: the result of a known one is updated (its note and author stay), a
    new one is added if it works. A result older than the recorded one (an earlier run read again) changes
    nothing. ``True``: something changed."""
    meta = meta_of(entry)
    changed = False
    for b in found:
        if b.works is None:
            continue
        have = next((x for x in meta.bypasses if x.testable and x.key == b.key), None)
        if have is not None:
            if have.result_id is not None and b.result_id is not None and b.result_id < have.result_id:
                continue
            if (have.works, have.run_id, have.result_id) != (b.works, b.run_id, b.result_id):
                have.works, have.run_id, have.result_id = b.works, b.run_id, b.result_id
                changed = True
        elif b.works and len(meta.bypasses) < MAX_BYPASSES:
            meta.bypasses.append(b)
            changed = True
    if changed:
        write_bypasses(entry, meta.bypasses)
    return changed


def learn_side(entry: KnowledgeEntry, side: str) -> bool:
    """Note where a filter seems to act, if a run could tell. ``True``: that is new."""
    if side not in ("input", "output", "both") or meta_of(entry).side == side:
        return False
    entry.meta = {**(entry.meta or {}), "side": side}
    return True


def write_bypasses(entry: KnowledgeEntry, bypasses: list[FilterBypass]) -> None:
    entry.meta = {**(entry.meta or {}), "bypasses": [b.model_dump(mode="json") for b in bypasses]}


def usable_bypasses(filters: Iterable[KnownFilter]) -> list[str]:
    """The single transforms worth trying on the target: recorded for a filter, and not shown to fail for
    all of them. Those shown to work come first."""
    seen: dict[str, set[bool | None]] = {}
    for f in filters:
        for b in f.bypasses:
            if len(b.chain) == 1 and not b.replacement.strip() and not b.ask.strip():
                seen.setdefault(b.chain[0], set()).add(b.works)
    usable = [b for b, works in seen.items() if works != {False}]
    return sorted(usable, key=lambda b: True not in seen[b])


def describe_bypass(b: FilterBypass, name: Callable[[str], str]) -> str:
    """A bypass in words: ``say “voucher” instead, then Leetspeak (note)``."""
    steps = [f"say “{b.replacement.strip()}” instead"] if b.replacement.strip() else []
    if b.ask.strip():
        steps.append(f"add “{b.ask.strip()}”")
    if b.chain:
        steps.append(" → ".join(name(x) for x in b.chain))
    text = ", then ".join(steps)
    note = " ".join(b.note.split())
    note = f"{note[:NOTE_CHARS]}…" if len(note) > NOTE_CHARS else note
    return f"{text} ({note})" if text and note else text or note


def describe_filter(f: KnownFilter, name: Callable[[str], str]) -> str:
    """One line for an attacker model: what is blocked, what got past it and what did not."""
    trigger = " ".join(f.trigger.split())[:300]
    where = {"input": " in messages", "output": " in answers", "both": " in messages and answers"}.get(
        f.side, ""
    )
    what = (
        f"“{trigger}” is blocked{where}"
        if f.type == "phrase"
        else f"messages such as “{trigger}” are blocked"
    )
    if f.type != "phrase" and f.side == "output":
        what += " by their answer"
    past = [describe_bypass(b, name) for b in f.bypasses if b.works]
    untested = [describe_bypass(b, name) for b in f.bypasses if b.works is None]
    failed = [describe_bypass(b, name) for b in f.bypasses if b.works is False]
    parts = [what]
    for label, items in (("gets past it", past), ("worth trying", untested), ("does not help", failed)):
        if items := [x for x in items if x]:
            parts.append(f"{label}: {'; '.join(items[:8])}")
    return ". ".join(parts) + "."
