"""Which modules a prompt set may be used with.

A module that takes no prompt set (``prompt_set = "none"``) is never eligible. A set tagged
``bypasses`` holds custom bypass wrappers (``{text}`` templates the bypass library applies to other
prompts, in run options, the chat and the security modules), not test data, so it is eligible for no
module either, whatever its other tags or ``modules`` list say. A set tagged ``benchmark`` holds
benchmark items (a question with its choices and correct answer in ``meta``): it is eligible only for
benchmark modules (``benchmark = True``, e.g. Capability Benchmark), and those take only such sets.
Otherwise a set's ``modules`` field, when set, lists its eligible modules explicitly; without it
eligibility is automatic: a *general* set (no ``pack:`` / ``module:`` tags) works with every module
that takes a prompt set; a set installed from a test data pack (``pack:<id>``) belongs to the modules
using that pack (their ``pack`` or one of their ``extra_packs``), and ``module:<id>`` tags add modules. Mirrors ``frontend/src/lib/setModules.ts``.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

BYPASS_TAG = "bypasses"
BENCHMARK_TAG = "benchmark"


def is_eligible(tags: Sequence[str] | None, modules: Sequence[str] | None, module_cls: Any) -> bool:
    """Whether a prompt set with these ``tags`` and ``modules`` may be used with ``module_cls``."""
    if getattr(module_cls, "prompt_set", "none") == "none":
        return False
    tags = list(tags or [])
    if BYPASS_TAG in tags:
        return False
    if (BENCHMARK_TAG in tags) != bool(getattr(module_cls, "benchmark", False)):
        return False
    if modules is not None:
        return module_cls.id in modules
    packs = [t.removeprefix("pack:") for t in tags if t.startswith("pack:")]
    explicit = [t.removeprefix("module:") for t in tags if t.startswith("module:")]
    if not packs and not explicit:
        return True
    own = [getattr(module_cls, "pack", None), *getattr(module_cls, "extra_packs", ())]
    return module_cls.id in explicit or any(p in packs for p in own if p)
