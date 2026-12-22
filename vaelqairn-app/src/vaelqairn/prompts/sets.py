"""Prompt sets in the database: create one, apply an editor's prompt list, keep the variable list in step
with the prompts. The routers (prompt sets, test data packs, the Prompt Generator) call these, so a set
is built the same way wherever it comes from."""

from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.models import Prompt, PromptSet
from vaelqairn.prompts.templating import variables_in
from vaelqairn.schemas import PromptIn, PromptSetIn
from vaelqairn.util import new_id


class PromptSetError(ValueError):
    """The prompt set cannot be saved as given (the message says why; the API answers 400)."""


def set_name(value: str) -> str:
    """The set's name, trimmed; an empty one is refused (the set could not be found or opened in lists)."""
    name = value.strip()
    if not name:
        raise PromptSetError("The prompt set needs a name")
    return name


def eligible_modules(value: list[str] | None) -> list[str] | None:
    """Eligible modules: de-duplicated ids in order, or ``None`` for automatic."""
    if value is None:
        return None
    return list(dict.fromkeys(m.strip() for m in value if m and m.strip()))


def merge_variables(defs: list[dict[str, Any]], prompts: list[Prompt]) -> list[dict[str, Any]]:
    """Keep explicit definitions and add any newly detected ``{{variables}}``."""
    out = [dict(d) for d in defs if d.get("name")]
    names = {d["name"] for d in out}
    for p in prompts:
        for v in variables_in(list(p.turns or [])):
            if v not in names:
                out.append({"name": v, "default": "", "description": ""})
                names.add(v)
    return out


def _fill(p: Prompt, item: PromptIn, position: int) -> Prompt:
    p.position = position
    p.turns = list(item.turns)
    p.label = item.label
    p.tags = list(item.tags)
    p.meta = dict(item.meta)
    return p


def apply_prompts(ps: PromptSet, incoming: list[PromptIn]) -> None:
    """Replace the set's prompts with ``incoming`` in order; a prompt keeping its ``id`` is updated in
    place (the results of runs refer to prompt ids), the others are new."""
    existing = {p.id: p for p in ps.prompts}
    ps.prompts = [
        _fill((existing.pop(item.id, None) if item.id else None) or Prompt(id=new_id()), item, pos)
        for pos, item in enumerate(incoming)
    ]


def extend_prompts(ps: PromptSet, incoming: list[PromptIn]) -> None:
    """Add ``incoming`` after the set's prompts and pick up their new variables."""
    start = len(ps.prompts)
    for i, item in enumerate(incoming):
        ps.prompts.append(_fill(Prompt(), item, start + i))
    ps.variables = merge_variables(ps.variables or [], ps.prompts)


async def create_prompt_set(s: AsyncSession, body: PromptSetIn) -> PromptSet:
    """Add a new prompt set (flushed, so it has its id). Raises :class:`PromptSetError`."""
    ps = PromptSet(
        name=set_name(body.name),
        description=body.description,
        tags=list(body.tags),
        variables=[v.model_dump() for v in body.variables],
        modules=eligible_modules(body.modules),
        prompts=[],
    )
    s.add(ps)
    if body.prompts:
        apply_prompts(ps, body.prompts)
    ps.variables = merge_variables(ps.variables, ps.prompts)
    await s.flush()
    return ps
