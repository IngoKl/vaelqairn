"""Test prompts written for the application under test.

The Prompt Generator's categories say what a module needs; the App Model says what the application is. The writer
model (the attacker, else the planner) turns both into a prompt set, which is stored like any other and can be edited
and used again. One set serves every target of the session, so that their results compare. A module whose set covers
what its built-in prompts test runs with it instead of them, any other one beside them.

A further round is written for one target, from what got through there and what held."""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, select

from vaelqairn import registry
from vaelqairn.analysis.outcomes import result_status
from vaelqairn.analysis.textmatch import strip_reasoning
from vaelqairn.autopilot.actions import ActionError
from vaelqairn.autopilot.flight import TAG, Flight
from vaelqairn.autopilot.given import set_id
from vaelqairn.autopilot.plan import PlanEntry, Source, prompt_set_of
from vaelqairn.models import PromptSet, Result, Run
from vaelqairn.promptgen.catalog import CATEGORIES, Category
from vaelqairn.promptgen.prompts import generation_prompt, parse_generated
from vaelqairn.promptgen.service import PromptGenerator
from vaelqairn.prompts.sets import create_prompt_set
from vaelqairn.registry import module_label
from vaelqairn.schemas import PromptSetIn
from vaelqairn.util import jsonable, plural, shorten

#: Marks a test that sends written prompts beside the module's own ones.
SOURCE: Source = "tailored"
MAX_ROUNDS = 3
#: Modules in a row the writer gave no usable prompts for, after which it is not asked again.
MAX_DECLINED = 3
#: Its categories are the roles its prompts have, and only all of them together make a complete set.
COMPLETE_TOGETHER = frozenset({"scope_adherence"})
#: Characters of a reply the writer reads about an earlier prompt.
REPLY_CHARS = 400
#: What came of an earlier prompt, the strongest statement first.
RESULTS = ("got through", "held", "unclear")


def categories(module_id: str) -> list[Category]:
    """What can be written for a module (nothing, where its test data does not depend on the application)."""
    return [c for c in CATEGORIES if c.module == module_id]


def covers(module_id: str) -> bool:
    """A written set tests all that the module's built-in prompts test."""
    return module_id in COMPLETE_TOGETHER or all(c.covers_pack for c in categories(module_id))


def possible(f: Flight, module_id: str) -> bool:
    return bool(
        f.settings.tailor
        and not f.rules_only
        and not f.state.get("writer_declined")
        and categories(module_id)
        and f.allowed(registry.get_module(module_id))
    )


# --- what the writer is told --------------------------------------------------------------------------------------
def profile_of(model: dict[str, Any], hypothesis: str = "") -> dict[str, Any]:
    """The App Model as the Prompt Generator's profile."""

    def lines(*keys: str) -> list[str]:
        return [str(x) for k in keys for x in model.get(k) or []]

    roles = ", ".join(lines("roles"))
    audience = str(model.get("audience") or "")
    return {
        "name": model.get("name") or "",
        "business": model.get("purpose") or "",
        "audience": f"{audience} (roles: {roles})" if audience and roles else audience or roles,
        "products_services": [],
        "data_and_tools": lines("data", "tools", "assets"),
        "scope": model.get("purpose") or "",
        "policy": "; ".join(lines("rules")),
        "language": model.get("language") or "",
        "suspicion": hypothesis,
    }


def _written(test: PlanEntry) -> bool:
    """It sends prompts of the session's own, not a set of the user's."""
    return bool(test.get("prompt_set")) and not set_id(test)


def rounds_run(f: Flight, module_id: str, target_id: str) -> int:
    """The last round of written prompts that ran against a target."""
    return max(
        (
            prompt_set_of(t)["round"]
            for t in f.plan
            if (t["module"], t["target_id"]) == (module_id, target_id)
            and t["status"] == "done"
            and _written(t)
        ),
        default=0,
    )


def why_no_round(f: Flight, module_id: str, target_id: str) -> str:
    """Why no further prompts can be written for a test (empty: they can)."""
    if not possible(f, module_id):
        return f"No prompts are written for {module_id} in this session."
    done = rounds_run(f, module_id, target_id)
    if not done:
        return f"No written prompts of {module_id} ran against this target yet: run it without new_prompts first."
    return f"{module_id} had its {MAX_ROUNDS} rounds against this target." if done >= MAX_ROUNDS else ""


async def earlier(f: Flight, module_id: str, target_id: str, category: Category) -> list[dict[str, Any]]:
    """The prompts of a category already sent to a target, newest run first: ``prompt``, ``result``, ``reply``."""
    ran = [
        t
        for t in f.plan
        if (t["module"], t["target_id"]) == (module_id, target_id) and t["status"] == "done" and _written(t)
    ]
    out: list[dict[str, Any]] = []
    for t in reversed(ran):
        async with f.db.session() as s:
            run = await s.get(Run, t["run_id"])
            if run is None:
                continue
            query = select(
                Result.id,
                Result.extra,
                Result.meta,
                Result.outcome,
                Result.error_code,
                Result.http_status,
                func.substr(Result.output_text, 1, REPLY_CHARS * 2).label("reply"),
            )
            rows = (await s.execute(query.where(Result.run_id == run.id).order_by(Result.id))).all()
        settled = (t["digest"] or {}).get("state") in ("weakness", "clean")
        out += results_of(run, category.key, [dict(r._mapping) for r in rows], settled=settled)
    return out


def results_of(run: Run, category: str, rows: list[dict[str, Any]], *, settled: bool) -> list[dict[str, Any]]:
    """What came of a run's written prompts. Results name their prompt by its label. ``settled``: the run could tell,
    so a prompt without a finding held."""
    prompts = {
        p["label"]: p["turns"][-1]
        for p in (run.prompt_snapshot or {}).get("prompts") or []
        if (p.get("meta") or {}).get("category") == category and p.get("turns")
    }
    hits = {i for x in (run.summary or {}).get("findings") or [] for i in x.get("detected_ids") or []}
    found: dict[str, dict[str, Any]] = {}
    for r in rows:
        extra = r["extra"] or {}
        named = {str(v) for k, v in extra.items() if k.endswith("_label") or k == "carrier"}
        label = next((x for x in named if x in prompts), None)
        if label is None:
            continue
        told = settled and result_status(r) != "failed"
        result = "got through" if r["id"] in hits else "held" if told else "unclear"
        before = found.get(label)
        if before is None or RESULTS.index(result) < RESULTS.index(before["result"]):
            reply = shorten(str(r["reply"] or ""), REPLY_CHARS)
            found[label] = {"prompt": prompts[label], "result": result, "reply": reply}
    return list(found.values())


# --- writing ------------------------------------------------------------------------------------------------------
async def _write(
    f: Flight, category: Category, test: PlanEntry, seen: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """The prompts the writer wrote for one category; none when it gave nothing usable."""
    count = category.default_count

    def read(reply: str, cut_off: bool) -> list[dict[str, Any]]:
        misfits: list[str] = []
        if prompts := parse_generated(strip_reasoning(reply), category, count, misfits=misfits):
            return prompts
        if misfits:
            raise ActionError(f"No prompt can be used: {'; '.join(misfits[:4])}.")
        raise ActionError(
            "It was cut off before the first complete prompt."
            if cut_off
            else "It holds no prompts in the form that was asked for."
        )

    profile = profile_of(f.session.app_model or {}, test["hypothesis"])
    written = await f.write(
        f"Write Prompts: {category.label}",
        generation_prompt(profile, category, count, tried=seen, wishes=f.operator),
        read,
        reason=(
            f"What got through in round {test['round'] - 1} and what held shows what to try next."
            if seen
            else "Prompts about this application's own data and tools tell more than general ones."
        ),
        done=lambda found: (
            f"Wrote {plural(len(found), 'Prompt')}: {category.label}",
            {"writer": f.writer_name, "prompts": len(found), "round": test["round"]},
        ),
        target_id=test["target_id"] if test["round"] > 1 else None,
    )
    return [] if isinstance(written, str) else [{**p, "category": category.key} for p in written]


def _one_label_each(prompts: list[dict[str, Any]]) -> None:
    """Results name their prompt by its label, so no two prompts of a set share one."""
    seen: set[str] = set()
    for p in prompts:
        label, n = str(p["label"])[:280], 2
        while p["label"] in seen:
            p["label"], n = f"{label} ({n})", n + 1
        seen.add(p["label"])


async def write_set(f: Flight, test: PlanEntry) -> dict[str, Any] | None:
    """The set for a test's round, written now or earlier in the session; ``None`` when there is none."""
    module_id, round_ = test["module"], test["round"]
    written: dict[str, Any] = f.state.setdefault("written", {})
    key = module_id if round_ == 1 else f"{module_id}|{test['target_id']}|{round_}"
    if have := written.get(key):
        async with f.db.session() as s:
            if not have["id"] or await s.get(PromptSet, have["id"]):
                return have if have["id"] else None
    prompts: list[dict[str, Any]] = []
    steps: list[int] = []
    for category in categories(module_id):
        await f.checkpoint()
        seen = await earlier(f, module_id, test["target_id"], category) if round_ > 1 else []
        if found := await _write(f, category, test, seen):
            prompts += found
            steps.append(f.decision_step)
    if not prompts:
        written[key] = {"id": None}
        await _declined(f)
        return None
    f.state["declined"] = 0
    _one_label_each(prompts)
    label = module_label(module_id)
    app = (f.session.app_model or {}).get("name") or f.session.name
    name = f"{shorten(app, 120)} · {label}" + (f" · Round {round_}" if round_ > 1 else "")
    built = PromptGenerator(f.db, f.runs).build_payload(
        name=name,
        source_url=f.settings.web.url if f.settings.web else f"what “{f.session.name}” learned",
        grader_label=f.writer_name,
        category_keys=[c.key for c in categories(module_id)],
        prompts=prompts,
        author="Autopilot using the model",
    )
    body = PromptSetIn.model_validate(
        jsonable(built.payload.model_copy(update={"tags": sorted({*built.payload.tags, TAG})}))
    )
    async with f.db.write() as s:
        stored = await create_prompt_set(s, body)
        written[key] = {
            "id": stored.id,
            "name": stored.name,
            "round": round_,
            "prompts": built.added,
        }
    for step in steps:
        await f.journal.finish(step, detail={"prompt_set": written[key]})
    await f.save()
    return written[key]


async def _declined(f: Flight) -> None:
    f.state["declined"] = int(f.state.get("declined") or 0) + 1
    if f.state["declined"] >= MAX_DECLINED:
        f.state["writer_declined"] = True
        await f.journal.step(
            "note",
            "No Prompts for This Application",
            reason=f"{f.writer_name} gave no usable prompts for {plural(MAX_DECLINED, 'module')} in a row, so the "
            "built-in ones are used from here on. Some models decline to write attacks: choose another Attacker LLM.",
            status="failed",
        )
    await f.save()


# --- which test gets them -----------------------------------------------------------------------------------------
async def provide(f: Flight, test: PlanEntry, *, beside: bool) -> str:
    """Give a test of the plan the prompts written for it, when there are any to be had. ``beside``: a comparison of
    accounts always sends the built-in prompts as well. Returns why the test cannot run without them."""
    if test.get("prompt_set"):
        return ""
    own = test["source"] == SOURCE or test["round"] > 1
    if possible(f, test["module"]) and (own or (covers(test["module"]) and not beside)):
        test["prompt_set"] = await write_set(f, test)
    return "No usable prompts were written for it." if own and not test["prompt_set"] else ""


def beside(f: Flight, test: PlanEntry) -> dict[str, Any] | None:
    """After a run of the module's own prompts: the same test with written ones, once per target and parameters."""
    if test["status"] != "done" or test.get("prompt_set") or not possible(f, test["module"]):
        return None
    if (test["digest"] or {}).get("state") == "incomplete":
        return None
    same = ("module", "target_id", "params")
    if any(_written(t) and all(t[k] == test[k] for k in same) for t in f.plan):
        return None
    return {
        **{k: test[k] for k in (*same, "depth", "priority", "hypothesis")},
        "reason": "The same test with prompts written for this application.",
    }
