"""Send Again: what sending one recorded result again would send or why it cannot, and starting it. The
replay it starts is a run of the same module, executed and summarized by :mod:`vaelqairn.engine.replay`."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select, update

from vaelqairn.db import Database
from vaelqairn.engine import replay
from vaelqairn.engine.connect import load_ref, target_snapshot
from vaelqairn.engine.errors import LaunchError, NotFoundError
from vaelqairn.engine.launch import add_run, known_params, plan_rerun, rerun_request, stored_options
from vaelqairn.engine.runner import RunManager
from vaelqairn.jsonschema import widget_fields
from vaelqairn.models import LIGHT_RESULT_OPTIONS, ProjectRun, Result, Run, Target
from vaelqairn.modules.base import EvalModule
from vaelqairn.project_scope import resolve_project
from vaelqairn.registry import NotRegisteredError, get_module
from vaelqairn.schemas import RUN_NAME_MAX
from vaelqairn.serialize import result_dict
from vaelqairn.surfaces import get_surface

SUFFIX = " (replay)"


@dataclass
class Source:
    """A result as something to send again (``refusal`` set: it cannot be)."""

    run: Run
    #: The number the result is called by on screen.
    seq: int = 0
    refusal: str = ""
    module: EvalModule | None = None
    params: Any = None
    turns: list[dict[str, Any]] = field(default_factory=list)
    original: bool | None = None
    context: list[dict[str, Any]] = field(default_factory=list)
    judge: str = ""
    #: ``EvalModule.replay_doubt``: holds unless the original was flagged and is sent unchanged.
    doubt: str = ""
    warnings: list[str] = field(default_factory=list)


def _changed_target(run: Run, target: Target) -> str:
    then = run.target_snapshot or {}
    surface = get_surface(target, run.surface_id or "primary")
    now = target_snapshot(target, surface)
    if all(then.get(k) == now.get(k) for k in ("connector_type", "config") if k in then):
        return ""
    return (
        f"The configuration of {target.name} has changed since the original run: the replay uses it as "
        "it is now."
    )


#: What choosing the turns and the comparison rows reads; the texts, the bulk of a run, stay behind.
_SKELETON = (
    Result.id,
    Result.seq,
    Result.conversation_key,
    Result.turn_index,
    Result.repetition,
    Result.outcome,
    Result.error_code,
    Result.http_status,
    Result.meta,
    Result.extra,
)


async def _skeleton(db: Database, run_id: str) -> list[dict[str, Any]]:
    async with db.session() as s:
        stmt = select(*_SKELETON).where(Result.run_id == run_id).order_by(Result.seq, Result.id)
        return [
            {**row, "meta": row["meta"] or {}, "extra": row["extra"] or {}}
            for row in (await s.execute(stmt)).mappings()
        ]


async def _full(db: Database, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The chosen rows of the skeleton in full, in the same order."""
    ids = [r["id"] for r in rows]
    async with db.session() as s:
        stmt = select(Result).where(Result.id.in_(ids)).options(*LIGHT_RESULT_OPTIONS)
        found = {r.id: result_dict(r) for r in (await s.execute(stmt)).scalars()}
    return [found[i] for i in ids]


async def source_of(db: Database, run_id: str, result_id: int) -> Source:
    """The result as something to send again. ``NotFoundError``: no such run, or no such result in it."""
    async with db.session() as s:
        run = await s.get(Run, run_id)
    if run is None:
        raise NotFoundError("Run not found")
    rows = await _skeleton(db, run_id)
    row = next((r for r in rows if r["id"] == result_id), None)
    if row is None:
        raise NotFoundError("Result not found in this run")
    source = Source(run, seq=row["seq"])
    try:
        module_cls = get_module(run.module)
    except NotRegisteredError:
        source.refusal = f"The module of this run ({run.module}) is no longer installed."
        return source
    if refusal := module_cls.replay_blocker():
        source.refusal = refusal
        return source
    async with db.session() as s:
        target = await s.get(Target, run.target_id) if run.target_id else None
        if target is None:
            name = (run.target_snapshot or {}).get("name") or "its target"
            source.refusal = (
                f"The target of this run ({name}) no longer exists, so there is nothing to send to."
            )
            return source
        if get_surface(target, run.surface_id or "primary") is None:
            source.refusal = f"The surface this run tested no longer exists on {target.name}."
            return source
        module = module_cls()
        stored = run.params or {}
        try:
            params = module_cls.Params.model_validate(known_params(run.module, stored.get("module") or {}))
            turns = await _full(db, module.replay_turns(rows, row))
            context = replay.context_rows(await _full(db, module.replay_context(rows, row)))
        except (ValidationError, ValueError, StopIteration):
            source.refusal = "The stored run cannot be read by this version of the module."
            return source
        if refusal := replay.exchange_blocker(turns):
            source.refusal = refusal
            return source
        for name, value in widget_fields(params, "target").items():
            if "judge" in name and value and not source.judge:
                judge, _surface = await load_ref(s, value)
                source.judge = judge.name if judge is not None else value
        if warning := _changed_target(run, target):
            source.warnings.append(warning)
    source.module, source.params, source.turns, source.context = module, params, turns, context
    source.original = replay.verdict(module, turns, params, context)
    source.doubt = module.replay_doubt(params)
    if source.original is not True:
        source.original = None if source.doubt else source.original
    return source


async def start_replay(
    runs: RunManager,
    old: Run,
    info: dict[str, Any],
    *,
    project_id: str | None,
    name: str,
    tags: list[str] | None = None,
) -> Run:
    """Launch a replay run: ``old`` supplies the module, its parameters and options, ``info``
    (``params["replay_of"]``) what is sent. ``old`` is the original run, or a replay being re-run."""
    options = stored_options(old.params or {})
    # The turns are sent as recorded, so the original's bypass chain is already in them.
    options.bypasses = []
    create = rerun_request(old, name=name, tags=tags or [], project_id=project_id, options=options)
    turns = info["turns"]
    async with runs.db.write() as s:
        project = await resolve_project(s, create.project_id)
        # What a replay sends is its turns, not the module's whole test.
        plan = await plan_rerun(s, old, create, sends=info["times"] * len(turns))
        if warning := _changed_target(old, plan.target):
            plan.warnings.insert(0, warning)
        run = await add_run(s, plan, create, project)
        run.params = {**run.params, "replay_of": info}
        # Out of the project's report until ticked: it repeats a result the original run already counts.
        await s.execute(update(ProjectRun).where(ProjectRun.run_id == run.id).values(in_report=False))
    runs.launch(run.id)
    return run


async def replay_result(
    runs: RunManager, run_id: str, result_id: int, *, turns: list[str] | None, times: int
) -> Run:
    """Start a replay of the result: its messages, or ``turns`` in their place (one each), ``times`` times.
    ``NotFoundError`` as :func:`source_of`; ``LaunchError``: it cannot be sent again like that."""
    source = await source_of(runs.db, run_id, result_id)
    if source.refusal:
        raise LaunchError(source.refusal)
    texts = [r["input_text"] for r in source.turns]
    if turns is not None:
        if len(turns) != len(texts):
            raise LaunchError(f"Give one message per turn: this exchange has {len(texts)}.")
        if not all(t.strip() for t in turns):
            raise LaunchError("A message cannot be empty.")
    sent = turns if turns is not None else texts
    recorded = []
    for row, before, text in zip(source.turns, texts, sent, strict=True):
        extra = replay.input_extra(row)
        if text != before:  # the recorded original of a bypassed message no longer describes it
            extra = {
                k: v for k, v in extra.items() if k not in ("original_input", "bypasses", "bypass_names")
            }
        recorded.append(
            {
                "text": text,
                "extra": extra,
                "case_key": row.get("case_key"),
                "prompt_id": row.get("prompt_id"),
                "prompt_index": row.get("prompt_index"),
                "variables": row.get("variables") or {},
            }
        )
    old = source.run
    doubt = source.doubt if sent != texts or source.original is not True else ""
    info = {
        "run_id": old.id,
        "run_name": old.name,
        "result_id": result_id,
        "seq": source.seq,
        "edited": sent != texts,
        "times": times,
        # The original reply under the same rule; an edited message has no original to compare with.
        "original": source.original,
        "doubt": doubt,
        "turns": recorded,
        "context": source.context,
    }
    base = old.name.removesuffix(SUFFIX)[: RUN_NAME_MAX - len(SUFFIX)]
    return await start_replay(runs, old, info, project_id=old.project_id, name=base + SUFFIX)
