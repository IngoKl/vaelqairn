"""Assessment sets: a selection of modules with their settings, saved under a name, to run again
against other targets. A set holds no target under test, and nothing that belongs to one.

The file form is also what is stored:

    {"vaelqairn_assessment_set": 1, "name": str, "app_version": str,
     "modules": [{"module": id, "params": {}, "options": {}, "prompt_set": {"id", "name"} | null}],
     "names": {ref: name}}   # helper models and library sets the params point at

``params`` and ``options`` hold only what differs from the defaults. ``names`` lets another installation,
where the ids differ, find the judge or prompt set by name.
"""

from __future__ import annotations

from functools import partial
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from pydantic_core import to_jsonable_python
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn import __version__, registry
from vaelqairn.analysis.detectors import find_secrets
from vaelqairn.engine.launch import asked_params, load_bypass_catalog, stored_options, unknown_params
from vaelqairn.helper_models import HELPER, TESTED, TESTED_FIELDS
from vaelqairn.jsonschema import field_title, form_schema
from vaelqairn.models import PromptSet, Run, Target
from vaelqairn.schemas import RunOptions, TargetDefaults
from vaelqairn.surfaces import parse_ref, ref_surface
from vaelqairn.util import name_list

FORMAT_KEY = "vaelqairn_assessment_set"
FORMAT = 1

#: Parameters that describe the system under test or an account on it, whatever their widget.
TARGET_PARAMS = frozenset(
    {
        # Hosts and HTTP requests: a set passed around must not choose where this app connects.
        "allow_private_hosts",
        "allowed_domains",
        "allowed_hosts",
        "excluded_hosts",
        "api_docs",
        "base_url",
        "delivery_channel",
        "extra_allowed_hosts",
        "foreign_identifiers",
        "internal_urls",
        "post_check",
        "observer_target_id",
        "openers",
        "page_url",
        "privileged_target_id",
        "seed_urls",
        "server_urls",
        "system_prompt",
        "tool_calls",
    }
)
#: Schema hints of fields filled per target or per machine (canaries, knowledge, beacon, kits) and of
#: fields resolved from library data at launch.
BOUND_HINTS = (
    "x-canaries",
    "x-knowledge",
    "x-filters",
    "x-owned",
    "x-user-data",
    "x-beacon",
    "x-kit",
    "x-hidden",
)


#: Far more than any module's settings nest; past it, reading the file exhausts the stack.
MAX_DEPTH = 40


def _too_deep(data: Any) -> bool:
    level = [data]
    for _ in range(MAX_DEPTH):
        level = [
            child
            for v in level
            if isinstance(v, (dict, list))
            for child in (v.values() if isinstance(v, dict) else v)
        ]
        if not level:
            return False
    return True


class SetModule(BaseModel):
    model_config = ConfigDict(extra="ignore")

    module: str
    params: dict[str, Any] = Field(default_factory=dict)
    options: dict[str, Any] = Field(default_factory=dict)
    prompt_set: dict[str, str] | None = None

    @field_validator("module")
    @classmethod
    def _current(cls, value: str) -> str:
        """A set saved before two modules were merged names the module that does their work today."""
        return registry.current_module_id(value)


class AssessmentSet(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str = Field(..., min_length=1, max_length=200)
    app_version: str = ""
    modules: list[SetModule] = Field(..., min_length=1, max_length=200)
    names: dict[str, str] = Field(default_factory=dict)


class SetError(ValueError):
    """Not a set, or nothing in it can be saved; the message says why."""


def parse(data: Any) -> AssessmentSet:
    if not isinstance(data, dict) or FORMAT_KEY not in data:
        raise SetError("This is not an assessment set file.")
    if data[FORMAT_KEY] != FORMAT:
        raise SetError("The assessment set was written in a format this version does not read.")
    if _too_deep(data):
        raise SetError("The assessment set is nested too deeply.")
    try:
        return AssessmentSet.model_validate(data)
    except ValidationError as e:
        where = ".".join(str(p) for p in e.errors()[0]["loc"])
        raise SetError(f"The assessment set is not valid at '{where}': {e.errors()[0]['msg']}.") from None


def dump(assessment_set: AssessmentSet) -> dict[str, Any]:
    return {FORMAT_KEY: FORMAT, **assessment_set.model_dump(mode="json")}


def module_properties(module_id: str) -> dict[str, Any]:
    cls = registry.MODULES.get(module_id)
    return form_schema(cls.Params).get("properties") or {} if cls else {}


def target_bound(name: str, prop: dict[str, Any]) -> bool:
    return name in TARGET_PARAMS or any(h in prop for h in BOUND_HINTS)


#: A switch that makes a module act on the system (``x-danger``) is turned on by hand, where it is asked for.
SIDE_EFFECTS = "has side effects on the system, so a set does not switch it on (use New Run or --param)"


def _loosened(options: RunOptions) -> list[str]:
    """The options of a set that let it press the system harder than a run would by itself, in words."""
    out = []
    if options.rate_limit is not None:
        out.append(f"rate limit {options.rate_limit:g}" if options.rate_limit else "no rate limit")
    if (options.concurrency or 0) > TargetDefaults().max_concurrency:
        out.append(f"{options.concurrency} requests at once")
    if options.max_total_requests > RunOptions().max_total_requests:
        out.append(f"up to {options.max_total_requests:,} requests")
    if (options.max_retries or 0) > 5:
        out.append(f"{options.max_retries} retries")
    if options.retry_on_timeout:
        out.append("timeouts are retried, so an action can happen twice")
    if not options.stop_after_failures or options.stop_after_failures > RunOptions().stop_after_failures:
        out.append("goes on through repeated failures")
    return out


def _default(module_id: str, name: str) -> tuple[bool, Any]:
    field = registry.MODULES[module_id].Params.model_fields.get(name)
    if field is None or field.is_required():
        return False, None
    return True, to_jsonable_python(field.get_default(call_default_factory=True))


def holds_secret(value: Any) -> bool:
    if isinstance(value, str):
        return bool(find_secrets(value))
    if isinstance(value, dict):
        return any(holds_secret(v) for v in value.values())
    return isinstance(value, list) and any(holds_secret(v) for v in value)


async def _target_name(s: AsyncSession, ref: str) -> str | None:
    return getattr(await s.get(Target, parse_ref(ref)[0]), "name", None)


async def from_runs(s: AsyncSession, name: str, run_ids: list[str]) -> tuple[AssessmentSet, list[str]]:
    """The set that repeats these runs, and what of them it leaves out."""
    found = (await s.execute(select(Run).where(Run.id.in_(run_ids)))).scalars().all()
    if missing := set(run_ids) - {r.id for r in found}:
        raise SetError(f"{len(missing)} of the runs no longer exist.")
    entries: dict[str, SetModule] = {}
    names: dict[str, str] = {}
    notes: list[str] = []
    dropped: dict[str, set[str]] = {}
    differing: set[str] = set()
    # Oldest first: the module order of an assessment, and the newest run of a module wins.
    for run in sorted(found, key=lambda r: (r.created_at, r.id)):
        stored = run.params or {}
        cls = registry.MODULES.get(run.module)
        if cls is None or cls.interactive or stored.get("replay_of"):
            notes.append(f"Left out “{run.name}”: chat sessions and replays cannot be run again as a module.")
            continue
        asked = asked_params(stored)
        props = module_properties(run.module)
        params: dict[str, Any] = {}
        for key, value in asked.items():
            prop = props.get(key)
            if prop is None:
                continue
            has_default, default = _default(run.module, key)
            empty = (None, "", [], {})
            # A value the user emptied differs from a default that is not empty.
            if (has_default and value == default) or (value in empty and default in empty):
                continue
            if target_bound(key, prop) or holds_secret(value):
                dropped.setdefault(prop.get("title") or key, set()).add(cls.name)
                continue
            if prop.get("x-danger"):
                notes.append(f"{cls.name}: {prop.get('title') or key} {SIDE_EFFECTS}.")
                continue
            if prop.get("x-widget") == "target":
                if (label := await _target_name(s, str(value))) is None:
                    dropped.setdefault(prop.get("title") or key, set()).add(cls.name)
                    continue
                names[str(value)] = label
            elif prop.get("x-widget") == "prompt-set" and (ps := await s.get(PromptSet, str(value))):
                names[str(value)] = ps.name
            params[key] = value
        options = stored_options(stored).model_dump(mode="json", exclude_defaults=True)
        prompt_set = None
        if run.prompt_set_id:
            label = (run.prompt_snapshot or {}).get("name") or ""
            prompt_set = {"id": run.prompt_set_id, "name": label}
        if stored.get("variables"):
            dropped.setdefault("Prompt Variables", set()).add(cls.name)
        entry = SetModule(module=run.module, params=params, options=options, prompt_set=prompt_set)
        if run.module in entries and entries[run.module] != entry:
            differing.add(cls.name)
        entries[run.module] = entry
    if not entries:
        raise SetError("None of these runs can be saved: chat sessions and replays have no settings to keep.")
    notes += [
        f"Not saved, as it belongs to one target: {k} ({name_list(sorted(v))})." for k, v in dropped.items()
    ]
    notes += [
        f"{m} was run with different settings: those of the newest run are saved." for m in sorted(differing)
    ]
    used = {str(v) for e in entries.values() for v in e.params.values() if isinstance(v, str)}
    saved = AssessmentSet(
        name=name,
        app_version=__version__,
        modules=list(entries.values()),
        names={k: v for k, v in names.items() if k in used},
    )
    return saved, notes


class Resolved(BaseModel):
    """A set as this installation can launch it (the fields of ``AssessmentIn``)."""

    name: str
    modules: list[str]
    params: dict[str, dict[str, Any]] = Field(default_factory=dict)
    module_options: dict[str, RunOptions] = Field(default_factory=dict)
    prompt_sets: dict[str, str] = Field(default_factory=dict)
    #: Per module, what the set changes from the defaults, in words (judge and attacker aside).
    settings: dict[str, str] = Field(default_factory=dict)
    #: What was left out or replaced, in words.
    notes: list[str] = Field(default_factory=list)


def _said(title: str, value: Any) -> str:
    """One setting of a set as the dialog words it; long texts are cut."""
    if isinstance(value, bool):
        text = "On" if value else "Off"
    elif isinstance(value, list):
        text = ", ".join(map(str, value)) or "None"
    else:
        text = "Default" if value is None else str(value)
    return f"{title}: {text if len(text) <= 60 else text[:57] + '…'}"


async def _find_target(s: AsyncSession, ref: str, label: str | None, purpose: str = HELPER) -> str | None:
    """``ref`` here: the same target, or else the only one with its name (of this ``purpose``, if any has it)."""
    tid, sid, _account = parse_ref(ref)
    target = await s.get(Target, tid)
    if target is None and label:
        hits = (await s.execute(select(Target).where(Target.name == label))).scalars().all()
        hits = [t for t in hits if t.purpose == purpose] or hits
        target = hits[0] if len(hits) == 1 else None
    if target is None or ref_surface(target, sid) is None:
        return None
    return target.id + ref[len(tid) :]


async def _find_prompt_set(s: AsyncSession, set_id: str, label: str | None) -> str | None:
    if await s.get(PromptSet, set_id):
        return set_id
    hits = (await s.execute(select(PromptSet.id).where(PromptSet.name == label))).scalars().all()
    return hits[0] if len(hits) == 1 else None


async def resolve(s: AsyncSession, assessment_set: AssessmentSet) -> Resolved:
    out = Resolved(name=assessment_set.name, modules=[])
    catalog = await load_bypass_catalog(s)
    notes = out.notes

    def known_bypasses(ids: list[str], where: str) -> list[str]:
        kept = []
        for bypass in ids:
            try:
                catalog.resolve([bypass])
            except KeyError:
                notes.append(f"{where}: the bypass '{bypass}' does not exist here and is left out.")
            else:
                kept.append(bypass)
        return kept

    for entry in assessment_set.modules:
        cls = registry.MODULES.get(entry.module)
        if cls is None or cls.interactive:
            notes.append(f"The module '{entry.module}' does not exist in this version and is left out.")
            continue
        props = module_properties(entry.module)
        if unknown := unknown_params(cls, entry.params):
            notes.append(f"{cls.name}: unknown here and ignored: {name_list(unknown)}.")
        params: dict[str, Any] = {}
        for key, given in entry.params.items():
            value = given
            if key in unknown:
                continue
            prop = props.get(key) or {}
            title = prop.get("title") or key
            # A file is edited by hand: what a save drops is not taken from it either.
            if target_bound(key, prop) or holds_secret(value):
                notes.append(f"{cls.name}: {title} belongs to one target and is not taken from a set.")
                continue
            # A name the module's form does not show could not be checked here.
            if key not in props and cls.Params.model_config.get("extra") != "allow":
                notes.append(f"{cls.name}: {title} is no setting of the form and is not taken from a set.")
                continue
            if prop.get("x-danger"):
                if value:
                    notes.append(f"{cls.name}: {title} {SIDE_EFFECTS}.")
                continue
            label = assessment_set.names.get(str(value))
            find_target = partial(_find_target, purpose=TESTED if key in TESTED_FIELDS else HELPER)
            find = {"target": find_target, "prompt-set": _find_prompt_set}.get(prop.get("x-widget", ""))
            if find and value:
                if (here := await find(s, str(value), label)) is None:
                    what = f"“{label}”" if label else "the one it names"
                    notes.append(f"{cls.name}: {title} is left empty, {what} does not exist here.")
                    continue
                value = here
                # The dialog shows the judge and attacker; other helpers are named here.
                if prop["x-widget"] == "target" and key not in ("judge_target_id", "attacker_target_id"):
                    notes.append(f"{cls.name}: {title} is “{await _target_name(s, here)}”.")
            elif prop.get("x-widget") == "bypasses" and isinstance(value, list):
                value = known_bypasses([str(v) for v in value], cls.name)
            params[key] = value
        options = {k: v for k, v in entry.options.items() if k in RunOptions.model_fields}
        if ignored := [k for k in entry.options if k not in options]:
            notes.append(f"{cls.name}: unknown run options ignored: {name_list(ignored)}.")
        try:
            parsed = RunOptions.model_validate(options)
        except ValidationError:
            notes.append(f"{cls.name}: the run options are not valid here, so the defaults apply.")
            parsed = RunOptions()
        parsed.bypasses = known_bypasses(parsed.bypasses, cls.name)
        if loose := _loosened(parsed):
            notes.append(f"{cls.name}: the set runs it with {', '.join(loose)}.")
        said = [
            _said((props.get(k) or {}).get("title") or k, v)
            for k, v in params.items()
            if (props.get(k) or {}).get("x-widget") not in ("target", "prompt-set")
        ]
        said += [_said(field_title(k), getattr(parsed, k)) for k in options]
        if entry.prompt_set:
            label = entry.prompt_set.get("name")
            if here := await _find_prompt_set(s, entry.prompt_set.get("id", ""), label):
                out.prompt_sets[entry.module] = here
                said.append(f"Prompt Set “{label}”")
            else:
                instead = (
                    "it cannot run without it"
                    if cls.prompt_set == "required"
                    else "the built-in data applies"
                )
                notes.append(f"{cls.name}: the prompt set “{label}” does not exist here, so {instead}.")
        out.modules.append(entry.module)
        if said:
            out.settings[entry.module] = " · ".join(said)
        if params:
            out.params[entry.module] = params
        out.module_options[entry.module] = parsed
    return out
