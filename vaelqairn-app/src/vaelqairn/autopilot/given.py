"""The prompt sets the user chose for a session: what each can test, and that none is forgotten.

The planner is told to prefer them and places each with a module. One it leaves out joins the plan anyway, with the
module it was made for, or as Batch Prompts, where every reply is still checked for planted values and secrets. A set
of the user's is always sent whole: a sample of prompts somebody chose by hand says little."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from vaelqairn import registry
from vaelqairn.autopilot.actions import ActionError
from vaelqairn.autopilot.catalog import candidates
from vaelqairn.models import PromptSet
from vaelqairn.prompts.eligibility import is_eligible
from vaelqairn.registry import module_label
from vaelqairn.util import name_list, plural, shorten

if TYPE_CHECKING:
    from vaelqairn.autopilot.flight import Flight

#: Sends any set, without a verdict of its own.
FALLBACK = "batch"
#: Marks a test that no planner chose: its set would have been left out.
SOURCE = "given"
DEPTH = "standard"
#: Of the requests that are left, for the tests with sets that no planner decided on.
MAX_SHARE = 0.5
SAMPLES = 3
SAMPLE_CHARS = 200


@dataclass(frozen=True)
class GivenSet:
    #: What the planner calls it (``S1``, ``S2`` …).
    alias: str
    id: str
    name: str
    description: str = ""
    prompts: int = 0
    samples: tuple[str, ...] = ()
    #: It names its modules, instead of being open to all.
    made_for: bool = False
    #: ``(module, target id)`` → the requests a run with it sends.
    fits: dict[tuple[str, str], int] = field(default_factory=dict)
    #: Why nothing can send it (empty: something can).
    why: str = ""

    @property
    def ref(self) -> dict[str, Any]:
        """As a test of the plan names its prompts."""
        return {"id": self.id, "name": self.name, "round": 0, "prompts": self.prompts, "given": True}


def set_id(test: dict[str, Any]) -> str:
    """The user's set a test of the plan sends (empty: the built-in or written prompts)."""
    chosen = test.get("prompt_set") or {}
    return str(chosen["id"]) if chosen.get("given") else ""


async def load(f: Flight) -> list[GivenSet]:
    """The session's sets with what can send them, tried out as New Run would."""
    out = []
    for i, id_ in enumerate(f.settings.prompt_set_ids, start=1):
        async with f.db.session() as s:
            stored = await s.get(PromptSet, id_)
        if stored is None:
            out.append(GivenSet(f"S{i}", id_, "A Deleted Prompt Set", why="It was deleted."))
            continue
        fits: dict[tuple[str, str], int] = {}
        reasons: list[str] = []
        for cls in (*candidates(), registry.get_module(FALLBACK)):
            if not is_eligible(stored.tags, stored.modules, cls):
                continue
            for target in f.reachable:
                requests, blocked = await f.estimate(cls.id, target.id, DEPTH, prompt_set_id=id_)
                if blocked:
                    reasons.append(blocked)
                else:
                    fits[cls.id, target.id] = requests
        texts = [str(t) for p in stored.prompts for t in (p.turns or [])[:1]]
        out.append(
            GivenSet(
                alias=f"S{i}",
                id=id_,
                name=stored.name,
                description=shorten(stored.description, 300),
                prompts=len(stored.prompts),
                samples=tuple(shorten(t, SAMPLE_CHARS) for t in texts[:SAMPLES]),
                made_for=stored.modules is not None
                or any(t.startswith(("pack:", "module:")) for t in stored.tags or []),
                fits=fits,
                why=""
                if fits or not f.reachable  # the session ended before there was anything to send it to
                else (reasons[0] if reasons else "No test that Autopilot runs takes it."),
            )
        )
    return out


def find(f: Flight, name: str) -> GivenSet | None:
    """The set a planner names by its alias, name or id; ``None`` for no name."""
    if not (name := name.strip()):
        return None
    for g in f.given:
        if name.casefold() in (g.alias.casefold(), g.name.casefold(), g.id):
            return g
    known = name_list([g.alias for g in f.given]) if f.given else "none"
    raise ActionError(f"There is no prompt set {shorten(name, 80)} here. The operator's sets: {known}.")


def check(g: GivenSet, module: str, target_id: str) -> int:
    """The requests a test with the set sends (:class:`ActionError` when it cannot)."""
    if (requests := g.fits.get((module, target_id))) is None:
        fitting = sorted({m for m, t in g.fits if t == target_id})
        raise ActionError(
            f"The prompt set {g.alias} cannot be sent with {module}. "
            + (f"It fits {name_list(fitting, 12)}." if fitting else f"Nothing can send it here: {g.why}")
        )
    return requests


def cost(f: Flight, test: dict[str, Any]) -> int | None:
    """The requests a test with one of the user's sets sends (``None``: it sends none of them)."""
    if not (chosen := set_id(test)):
        return None
    fits = next((g.fits for g in f.given if g.id == chosen), {})
    return fits.get((test["module"], test["target_id"]))


def first(f: Flight) -> list[dict[str, Any]]:
    """The open tests with the user's sets that run before all others. Together they leave half of the remaining
    requests: the planner decides about the rest."""
    left = f.requests_left * MAX_SHARE
    out = []
    for t in f.plan:
        needed = cost(f, t)
        if t["status"] == "planned" and needed is not None and needed <= left:
            left -= needed
            out.append(t)
    return out


def rows(f: Flight) -> list[dict[str, Any]]:
    """The sets in the planner's words."""
    out = []
    for g in f.given:
        if not g.fits:
            continue
        fits: dict[str, dict[str, str]] = {}
        for (module, target_id), requests in g.fits.items():
            alias = next((t.alias for t in f.targets if t.id == target_id), target_id)
            fits.setdefault(module, {})[alias] = f"{requests} requests"
        used = [t["module"] for t in f.plan if set_id(t) == g.id and t["status"] == "done"]
        out.append(
            {
                "prompt_set": g.alias,
                "name": g.name,
                "about": g.description,
                "prompts": g.prompts,
                "examples": list(g.samples),
                "fits": fits,
                "ran_with": sorted(set(used)),
            }
        )
    return out


def left_out(f: Flight, plan: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Tests for the sets that no test of the plan sends."""
    planned = {set_id(t) for t in plan}
    out = []
    for g in f.given:
        if g.id in planned or not g.fits:
            continue
        modules = list(dict.fromkeys(m for m, _ in g.fits))
        module = modules[0] if g.made_for or FALLBACK not in modules else FALLBACK
        out += [
            {
                "module": module,
                "target_id": target_id,
                "priority": "high",
                "reason": f"The assessor chose the prompt set “{g.name}” for this session.",
                "depth": DEPTH,
                "prompt_set": g.ref,
            }
            for m, target_id in g.fits
            if m == module
        ]
    return out


def outcomes(f: Flight, sets: list[GivenSet]) -> list[dict[str, str]]:
    """For the test log: what became of each set."""
    out = []
    for g in sets:
        tests = [t for t in f.plan if set_id(t) == g.id]
        ran = [t for t in tests if t["status"] == "done"]
        if ran:
            names = name_list(sorted({module_label(t["module"]) for t in ran}))
            result = f"{plural(len(ran), 'test')} with {names}"
            if cut := sum((t["digest"] or {}).get("state") == "incomplete" for t in ran):
                result += f"; {'it' if len(ran) == 1 else cut} ended early or got too few answers"
        elif g.fits and (needed := min(g.fits.values())) > f.requests_left:
            result = f"not used: it needs {plural(needed, 'request')}, and {f.requests_left} were left"
        else:
            skipped = next((t["reason"] for t in tests if t["status"] == "skipped"), "")
            result = f"not used: {g.why or skipped or 'the session ended before its test'}"
        out.append({"name": g.name, "result": result})
    return out
