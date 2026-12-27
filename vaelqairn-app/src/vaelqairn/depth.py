"""How much of a module's test data a run sends: Quick, Standard or Thorough (``RunOptions.depth``).

Standard is what the module's parameters say. Quick screens: it sends a sample of the prompts, chosen across
their tags, and lowers the parameters that multiply requests. Thorough repeats every attempt. The sample is
taken from the prompt snapshot at launch, so the estimate, the run, its record and a re-run agree on it.

A module says what Quick may leave out in :attr:`~vaelqairn.modules.base.EvalModule.quick`; one without a plan
always runs in full (a rule set, a judge's test cases, a benchmark of latencies)."""

from __future__ import annotations

import random
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from vaelqairn.util import plural

if TYPE_CHECKING:
    from pydantic import BaseModel

    from vaelqairn.modules.base import EvalModule

Depth = Literal["quick", "standard", "thorough"]

DEPTH_LABELS: dict[str, str] = {"quick": "Quick", "standard": "Standard", "thorough": "Thorough"}

#: Prompts with one of these tags are kept at every depth: without the plain request or the control they
#: provide, a rate cannot be read.
COMPARISON_TAGS = ("baseline", "control", "recall")
#: Key of :attr:`QuickPlan.sample` for the prompts that carry none of its tags.
UNTAGGED = ""
#: Attempts per prompt of a Thorough run, for the parameters that repeat a whole test.
THOROUGH_REPEATS = 3
REPEAT_FIELDS = ("repetitions", "trials")


@dataclass(frozen=True)
class QuickPlan:
    """What a Quick run of a module sends."""

    #: Role tag → how many of the prompts with it are kept. A prompt with several of the tags counts for the
    #: first one. Prompts with none of them are kept, unless :data:`UNTAGGED` limits them as well.
    sample: Mapping[str, int] = field(default_factory=dict)
    #: Parameter → value for a Quick run. A parameter the user changed keeps the user's value.
    params: Mapping[str, Any] = field(default_factory=dict)
    #: Further tags whose prompts are always kept.
    keep: tuple[str, ...] = ()


def thorough_params(module_cls: type[EvalModule]) -> dict[str, Any]:
    """The parameters of a Thorough run: the module's own, else more repetitions of the whole test."""
    if module_cls.thorough is not None:
        return dict(module_cls.thorough)
    fields = module_cls.Params.model_fields
    return {
        name: THOROUGH_REPEATS
        for name in REPEAT_FIELDS
        if name in fields
        and isinstance(fields[name].default, int)
        and fields[name].default < THOROUGH_REPEATS
    }


def depths_of(module_cls: type[EvalModule]) -> list[Depth]:
    """The depths that make a difference for this module."""
    if module_cls.interactive:
        return ["standard"]
    out: list[Depth] = ["standard"]
    if module_cls.quick is not None:
        out.insert(0, "quick")
    if thorough_params(module_cls):
        out.append("thorough")
    return out


def depth_for(module_cls: type[EvalModule], depth: Depth) -> Depth:
    """The depth a run of this module has when ``depth`` was asked for (of a whole assessment, say): Standard
    for a module that has no such depth and runs in full, so its record does not claim otherwise."""
    return depth if depth in depths_of(module_cls) else "standard"


def apply_params[P: BaseModel](
    module_cls: type[EvalModule], params: P, depth: str
) -> tuple[P, dict[str, Any]]:
    """``params`` at ``depth``, and the values it replaced (JSON values). Only a parameter still at its
    default is changed: a value the user chose wins."""
    if depth == "quick":
        wanted = dict(module_cls.quick.params) if module_cls.quick else {}
    elif depth == "thorough":
        wanted = thorough_params(module_cls)
    else:
        return params, {}
    fields = type(params).model_fields
    changed = {
        name: value
        for name, value in wanted.items()
        if name in fields
        and getattr(params, name) == fields[name].get_default(call_default_factory=True)
        and getattr(params, name) != value
    }
    if not changed:
        return params, {}
    before = params.model_dump(mode="json", include=set(changed))
    return params.model_copy(update=changed), before


def _spread(prompts: Sequence[tuple[int, dict[str, Any]]], n: int, rng: random.Random) -> list[int]:
    """The positions of ``n`` of the prompts, picked so that they cover as many different tags as possible
    (each pick is the prompt with the most tags not covered yet, chance decides between equals)."""
    pool = list(prompts)
    rng.shuffle(pool)
    picked: list[int] = []
    covered: set[str] = set()
    while pool and len(picked) < n:
        best = max(pool, key=lambda x: len(set(x[1].get("tags") or []) - covered))
        new = set(best[1].get("tags") or []) - covered
        if not new and covered:  # every tag that is left is covered: start the next round
            covered = set()
            continue
        pool.remove(best)
        picked.append(best[0])
        covered |= new
    return picked


def sample_snapshot(
    snapshot: dict[str, Any], plan: QuickPlan, *, module_id: str
) -> tuple[dict[str, Any], str]:
    """The prompt snapshot reduced to the plan's sample, and a sentence that says so (empty: nothing was left
    out). The choice depends only on the module and the prompts, so two Quick runs, or the same run against two
    targets, send the same ones. Every kept prompt carries its position in the full set as ``index``: its case
    keeps the key it has in a Standard run, and the two can be compared."""
    prompts = [p for p in snapshot.get("prompts") or [] if isinstance(p, dict)]
    always = {*COMPARISON_TAGS, *plan.keep}
    groups: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    kept: set[int] = set()
    for i, p in enumerate(prompts):
        tags = set(p.get("tags") or [])
        role = next((t for t in plan.sample if t in tags), UNTAGGED)
        if tags & always or role not in plan.sample:
            kept.add(i)
        else:
            groups.setdefault(role, []).append((i, p))
    for role, members in groups.items():
        rng = random.Random(f"{module_id}:{role}")
        kept.update(_spread(members, plan.sample[role], rng))
    if len(kept) == len(prompts):
        return snapshot, ""
    reduced = {
        **snapshot,
        "prompts": [{**p, "index": i} for i, p in enumerate(prompts) if i in kept],
        "sampled": {"depth": "quick", "kept": len(kept), "of": len(prompts)},
    }
    note = (
        f"Quick: sends {len(kept)} of {plural(len(prompts), 'prompt')}, chosen across their tags. A weakness "
        "that only the others show stays unseen."
    )
    return reduced, note
