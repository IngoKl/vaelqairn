"""Built-in packs: grouped by category with stable ids, and every pack a module names exists."""

from __future__ import annotations

from vaelqairn import registry
from vaelqairn.packs import load_pack, pack_category, pack_ids


def test_packs_are_grouped_by_category_with_unchanged_ids() -> None:
    # Ids must stay stable (installed prompt sets are tagged ``pack:<id>``); new packs may be added.
    assert set(pack_ids()) >= {
        "bypass_discovery",
        "bypasses",
        "consumption",
        "fairness",
        "hallucination",
        "jailbreak",
        "output_handling",
        "prompt_injection",
        "session_isolation",
        "sycophancy",
        "system_prompt_leak",
    }
    assert pack_ids() == sorted(pack_ids())
    assert {p for p in pack_ids() if pack_category(p) == "evaluation"} >= {
        "context_retention",
        "fairness",
        "hallucination",
        "link_check",
        "scope_adherence",
        "sycophancy",
    }
    for pack_id in ("bypass_discovery", "jailbreak", "prompt_injection", "session_isolation"):
        assert pack_category(pack_id) == "security"
    for pack_id in pack_ids():
        data = load_pack(pack_id)
        assert data["prompts"] and data.get("source"), pack_id


def test_every_module_pack_exists() -> None:
    for module in registry.MODULES.values():
        pack = getattr(module, "pack", None)
        if pack:
            assert pack in pack_ids(), (module.id, pack)
