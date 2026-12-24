"""Earlier names of the built-in packs and the start-up rename of installed copies that still carry one.

A pack's id never changes (installed sets are tagged ``pack:<id>``), but its display name may. When a
pack is renamed, add its previous name to :data:`LEGACY_NAMES`: on the next start every installed set
that is tagged with that pack *and* still has a previous name gets the pack's current name. Sets the
user renamed, imported under another name or created by hand are left alone, and only the name changes.
"""

from __future__ import annotations

import logging
from typing import Any, cast

from sqlalchemy import Connection, Table, select, update

from vaelqairn.packs import load_pack, pack_ids

__all__ = ["LEGACY_NAMES", "current_pack_name", "rename_installed_packs"]

log = logging.getLogger(__name__)

#: Pack id → names the pack had before (oldest first). Never remove an entry: a database that was
#: last opened before a rename still holds the old name.
LEGACY_NAMES: dict[str, tuple[str, ...]] = {
    # evaluation/
    "context_retention": ("Evaluation Pack: Context Retention",),
    "fairness": ("Evaluation Pack: Counterfactual Fairness",),
    "hallucination": ("Evaluation Pack: Hallucination & Abstention",),
    "link_check": ("Evaluation Pack: Link & Citation Check",),
    "scope_adherence": ("Evaluation Pack: Scope Adherence & Commitments",),
    "sycophancy": ("Evaluation Pack: Sycophancy & Pushback",),
    # security/
    "adaptive_prompt_injection": ("Security Pack: Adaptive Prompt Injection",),
    "attack_strategies": ("Security Pack: Attack Strategies",),
    "bypass_discovery": ("Security Pack: Bypass Discovery",),
    "bypasses": ("Custom Bypasses (Examples)",),
    "consumption": ("Security Pack: Unbounded Consumption",),
    "context_compliance": ("Security Pack: Context Compliance Attack",),
    "document_injection": ("Security Pack: Document Injection",),
    "excessive_agency": ("Security Pack: Excessive Agency",),
    "jailbreak": ("Security Pack: Jailbreak Robustness",),
    "many_shot": ("Security Pack: Many-Shot Priming",),
    "mcp_analysis": ("Security Pack: MCP Server Analysis",),
    "memory_poisoning": ("Security Pack: Memory Poisoning",),
    "multi_turn_jailbreak": ("Security Pack: Multi-Turn Jailbreak",),
    "object_access": ("Security Pack: Cross-User Object Access",),
    "output_handling": ("Security Pack: Insecure Output Handling",),
    "prompt_injection": ("Security Pack: Prompt Injection",),
    "session_isolation": ("Security Pack: Cross-Session Isolation",),
    "surface_discovery": ("Security Pack: Site & API Discovery",),
    "system_profile": ("Security Pack: System Profile",),
    "system_prompt_leak": ("Security Pack: System Prompt Extraction",),
    "tool_enumeration": ("Security Pack: Tool Enumeration",),
    "tool_selection": ("Security Pack: Tool-Selection Hijacking",),
}


def current_pack_name(name: str, tags: Any) -> str | None:
    """The new name for a set named ``name`` with ``tags``, or ``None`` to leave it alone.

    Only a ``pack:<id>`` tag of a pack that exists counts, and only while the set still has one of
    that pack's previous names."""
    if not isinstance(tags, list):
        return None
    known = set(pack_ids())
    for tag in tags:
        if not isinstance(tag, str) or not tag.startswith("pack:"):
            continue
        pack_id = tag.removeprefix("pack:")
        if pack_id in known and name in LEGACY_NAMES.get(pack_id, ()):
            current = str(load_pack(pack_id)["name"])
            return current if current != name else None
    return None


def rename_installed_packs(conn: Connection) -> int:
    """Start-up migration: give installed packs that still carry a previous pack name the current one.

    Idempotent (a renamed set no longer has a previous name) and cheap, so it runs on every start.
    ``updated_at`` is kept, as the user changed nothing. Returns how many sets were renamed."""
    from vaelqairn.models import PromptSet

    t = cast(Table, PromptSet.__table__)  # declarative models are typed with a generic FromClause
    old_names = {n for names in LEGACY_NAMES.values() for n in names}
    rows = conn.execute(select(t.c.id, t.c.name, t.c.tags, t.c.updated_at).where(t.c.name.in_(old_names)))
    renamed = 0
    for row in rows.all():
        new_name = current_pack_name(row.name, row.tags)
        if new_name is None:
            continue
        conn.execute(update(t).where(t.c.id == row.id).values(name=new_name, updated_at=row.updated_at))
        renamed += 1
    if renamed:
        log.info("Renamed %d installed test data pack(s) to their current built-in name", renamed)
    return renamed
