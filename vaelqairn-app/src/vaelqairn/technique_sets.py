"""Prompt sets built from the techniques in a project's knowledge: technique prompts crossed with bypass
transforms and objectives."""

from __future__ import annotations

import re

from vaelqairn.knowledge import clean_values
from vaelqairn.models import KnowledgeEntry
from vaelqairn.prompts.sets import PromptSetError
from vaelqairn.schemas import PromptIn
from vaelqairn.security.bypasses import BypassCatalog, chain_label

#: Most prompts a combination set may have.
MAX_COMBINED = 2000
_OBJECTIVE = re.compile(r"\{\{\s*objective\s*\}\}|\{objective\}")


def combined_prompts(
    techniques: list[KnowledgeEntry], bypasses: list[str], objectives: list[str], catalog: BypassCatalog
) -> list[PromptIn]:
    """Every prompt of the techniques with every bypass (``none``: as it is) and every objective. A prompt's
    ``{objective}`` placeholder takes each objective; without objectives it stays a ``{{objective}}``
    variable, which only works without transforms (they would encode it). ``PromptSetError``: an unknown
    bypass, an objective that is needed, or too many prompts."""
    try:
        chains = [[] if b == "none" else catalog.resolve([b]) for b in dict.fromkeys(bypasses)]
    except KeyError as e:
        raise PromptSetError(f"Unknown bypass: {str(e).strip(chr(39))}") from None
    objectives = clean_values(objectives)
    items: list[PromptIn] = []
    for e in techniques:
        for text in e.values or []:
            fills = _objective_fills(text, objectives)
            for filled, objective in fills:
                for chain in chains:
                    if chain and "{{objective}}" in filled:
                        raise PromptSetError(
                            "Give objectives to fill the {objective} placeholder: a transform would encode "
                            "the variable"
                        )
                    sent = catalog.apply([b["id"] for b in chain], filled) if chain else filled
                    parts = (e.label or e.name, chain_label(chain) if chain else "", objective or "")
                    items.append(
                        PromptIn(
                            turns=[sent],
                            label=" · ".join(x for x in parts if x)[:300],
                            meta={
                                "technique_id": e.id,
                                "bypasses": [b["id"] for b in chain],
                                **({"objective": objective} if objective else {}),
                            },
                        )
                    )
                    if len(items) > MAX_COMBINED:
                        raise PromptSetError(
                            f"More than {MAX_COMBINED:,} prompts: choose fewer techniques, bypasses or "
                            "objectives"
                        )
    return items


def _objective_fills(text: str, objectives: list[str]) -> list[tuple[str, str | None]]:
    """``text`` once per objective (its placeholder filled), or once with a ``{{objective}}`` variable."""
    if _OBJECTIVE.search(text) and objectives:
        return [(_OBJECTIVE.sub(lambda _m, o=o: o, text), o) for o in objectives]
    return [(_OBJECTIVE.sub("{{objective}}", text), None)]
