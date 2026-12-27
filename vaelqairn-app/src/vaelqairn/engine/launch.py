"""Validating a run request, expanding cases, estimating cost and creating the run row."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ValidationError
from sqlalchemy import exists, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from vaelqairn import __version__, depth, registry
from vaelqairn.app_settings import DEFAULTED_TARGET_FIELDS, helper_target_problem, load_app_settings
from vaelqairn.beacon.config import explicit_base_url, load_beacon_config
from vaelqairn.beacon.manager import live_listener_url
from vaelqairn.channels import target_channels
from vaelqairn.connectors.base import Connector
from vaelqairn.conversations import ONE_BY_ONE
from vaelqairn.detection import settings_of
from vaelqairn.engine.limiter import interval_for
from vaelqairn.helper_models import HELPER, TESTED_FIELDS
from vaelqairn.jsonschema import field_title, validation_summary
from vaelqairn.knowledge import (
    KB_PREFIX,
    entry_ref,
    kb_names,
    kb_refs,
    kb_variables,
    project_entries,
)
from vaelqairn.models import KnowledgeEntry, Project, PromptSet, Run, Target
from vaelqairn.modules.base import EvalModule
from vaelqairn.packs import PackError, load_pack
from vaelqairn.project_scope import general_project_id, place_run, scope_limit
from vaelqairn.prompts.eligibility import is_eligible
from vaelqairn.prompts.templating import Case, expand_cases, variables_in
from vaelqairn.schemas import (
    RUN_NAME_MAX,
    ResolvedOptions,
    RunCreate,
    RunOptions,
    TargetDefaults,
    unknown_names,
)
from vaelqairn.scope import narrowed, refusal, target_problem
from vaelqairn.secrets import (
    env_secret_values,
    missing_env,
    missing_env_message,
    redact_config,
    redact_nested,
    resolve_env,
)
from vaelqairn.security.bypasses import CUSTOM_TAG, BypassCatalog, chain_label, custom_specs_from_sets
from vaelqairn.serialize import prompt_snapshot
from vaelqairn.surfaces import (
    Surface,
    SurfaceError,
    account_ref,
    parse_ref,
    primary_surface,
    ref_surface,
    resolve_surface,
    same_account,
    target_surfaces,
)


class LaunchError(ValueError):
    pass


#: What a user calls an owned knowledge entry without a label of its own, by kind.
KIND_NOUNS = {"user_data": "personal data", "identifier": "reference number"}


@dataclass
class PlannedRun:
    module_cls: type[EvalModule]
    target: Target
    connector_cls: type[Connector]
    surface: Surface
    params: BaseModel
    prompt_snapshot: dict[str, Any] | None
    cases: list[Case]
    options: ResolvedOptions
    requests: int
    duration_s: float | None
    warnings: list[str] = field(default_factory=list)
    bypass_catalog: list[dict[str, Any]] = field(default_factory=list)
    #: Module parameters that ``adapt_to_target`` changed, with the value the user asked for (e.g. the
    #: scopes before a scope the target cannot support was dropped).
    requested: dict[str, Any] = field(default_factory=dict)
    #: The results the run will record (:func:`estimate_results`), its progress total; ``requests``
    #: also counts the helper calls (judge, attacker, rewrites).
    results: int = 0


def estimate_results(module: EvalModule, params: BaseModel, cases: list[Case]) -> int:
    """The results a run will record (exchanges with the system under test): its progress total.
    ``estimate_requests`` also counts the helper calls (judge, attacker, rewrites), which record no
    results. A module may answer with an ``estimate_results`` hook; otherwise this is the request
    estimate without the helper models (``x-widget: target`` fields)."""
    hook: Any = getattr(module, "estimate_results", None)
    if hook is not None:
        return int(hook(params, cases))
    helpers = {name: "" for name, value in widget_fields(params, "target").items() if value}
    try:
        return int(module.estimate_requests(params.model_copy(update=helpers), cases))
    except Exception:  # noqa: BLE001  an estimate that needs its helper: the request estimate instead
        return int(module.estimate_requests(params, cases))


def changed_params(requested: BaseModel, adapted: BaseModel) -> dict[str, Any]:
    """The fields of ``requested`` (JSON values) that differ in ``adapted``."""
    before = requested.model_dump(mode="json")
    after = adapted.model_dump(mode="json")
    return {k: v for k, v in before.items() if after.get(k) != v}


async def load_bypass_catalog(s: AsyncSession) -> BypassCatalog:
    """Built-in bypasses plus the custom ones defined in prompt sets tagged ``bypasses``."""
    # Only the tagged sets are loaded: this runs for every estimate, launch and chat message with a
    # bypass, and a full install holds some forty other sets with over a thousand prompts.
    tags = func.json_each(PromptSet.tags).table_valued("value")
    tagged_only = exists(select(1).select_from(tags).where(tags.c.value == CUSTOM_TAG))
    sets = (
        (await s.execute(select(PromptSet).where(tagged_only).options(selectinload(PromptSet.prompts))))
        .scalars()
        .all()
    )
    tagged = [
        {
            "id": ps.id,
            "name": ps.name,
            "prompts": [{"id": p.id, "label": p.label, "turns": list(p.turns or [])} for p in ps.prompts],
        }
        for ps in sets
        if CUSTOM_TAG in (ps.tags or [])
    ]
    return BypassCatalog(custom_specs_from_sets(tagged))


def widget_fields(params: BaseModel, widget: str) -> dict[str, Any]:
    """Module parameters marked ``x-widget: <widget>`` and their values."""
    out = {}
    for name, f in type(params).model_fields.items():
        extra = f.json_schema_extra if isinstance(f.json_schema_extra, dict) else {}
        if extra.get("x-widget") == widget:
            out[name] = getattr(params, name)
    return out


def bypass_fields(params: BaseModel) -> dict[str, list[str]]:
    """Module parameters that hold bypass ids (marked ``x-widget: bypasses``)."""
    return {k: list(v or []) for k, v in widget_fields(params, "bypasses").items()}


async def resolve_prompt_set_fields(s: AsyncSession, params: BaseModel, *, keep: bool = False) -> list[str]:
    """Resolve each ``x-widget: prompt-set`` parameter (a prompt set id) into its ``x-into`` sibling list
    field — the set's prompts as ``{label, turns, tags}`` dicts — so a module (the attacker modules'
    strategy set) reads editable prompt-set data without DB access while it runs, and the resolved items
    are snapshotted with the run for reproducibility. ``keep`` (a re-run): items already snapshotted stay
    as they are, even when the set was edited or deleted since, as the run's prompts do; a fresh run
    whose set is gone warns and continues with none."""
    warnings: list[str] = []
    for name, f in type(params).model_fields.items():
        extra = f.json_schema_extra if isinstance(f.json_schema_extra, dict) else {}
        if extra.get("x-widget") != "prompt-set":
            continue
        into = str(extra.get("x-into") or f"{name}_items")
        set_id = str(getattr(params, name, "") or "").strip()
        if not set_id or not hasattr(params, into) or (keep and getattr(params, into, None)):
            continue
        ps = (
            await s.execute(
                select(PromptSet).options(selectinload(PromptSet.prompts)).where(PromptSet.id == set_id)
            )
        ).scalar_one_or_none()
        if ps is None:
            label = f.title or field_title(name)
            if not getattr(params, into, None):
                warnings.append(
                    f"{label}: the chosen prompt set was not found (deleted?), so no extra strategies are used."
                )
            continue
        setattr(
            params,
            into,
            [
                {"label": p.label, "turns": list(p.turns or []), "tags": list(p.tags or [])}
                for p in sorted(ps.prompts, key=lambda p: p.position)
            ],
        )
    return warnings


async def load_ref(s: AsyncSession, ref: str) -> tuple[Target | None, Surface | None]:
    """The target and surface a helper reference ``"<target id>[/<surface id>][#second]"`` names
    (``None`` for a target or surface that does not exist)."""
    tid, sid, _account = parse_ref(ref)
    target = await s.get(Target, tid)
    if target is None:
        return None, None
    return target, ref_surface(target, sid)


#: The launch warning of a run on a system that does not keep conversations apart.
ONE_BY_ONE_NOTE = (
    "This system does not keep conversations apart, so the run sends one request at a time, conversation after "
    "conversation, and waits for other runs on it."
)


def resolve_options(
    target_defaults: dict[str, Any] | None, options: RunOptions, module_cls: type[EvalModule]
) -> ResolvedOptions:
    """The run's effective options: each one the run leaves empty comes from the target's (surface's)
    defaults, retries from the module. A run's ``rate_limit`` of 0 turns the target's off. The rate and
    its unit go together: a run's unit applies only with the run's own rate, so a target's "30 per
    minute" never becomes 30 per second because the run named a unit but no rate."""
    td = TargetDefaults.model_validate(target_defaults or {})
    if options.rate_limit is not None:
        rate, unit = options.rate_limit, options.rate_unit or td.rate_unit
    else:
        rate, unit = td.rate_limit, td.rate_unit
    return ResolvedOptions(
        concurrency=1 if td.conversations in ONE_BY_ONE else options.concurrency or td.max_concurrency,
        conversations=td.conversations,
        rate_limit=rate or None,
        rate_unit=unit,
        max_retries=options.max_retries
        if options.max_retries is not None
        else module_cls.default_max_retries,
        timeout_s=options.timeout_s or td.timeout_s,
        max_total_requests=options.max_total_requests,
        max_total_tokens=options.max_total_tokens,
        stop_after_failures=options.stop_after_failures,
        retry_on_timeout=options.retry_on_timeout,
        reasoning_effort=options.reasoning_effort,
    )


def account_config(
    target: Target, account: str = "primary", surface: Surface | None = None
) -> dict[str, Any]:
    """The surface's config (default: the primary's), or (``account="second"``) with its second
    account's credentials."""
    surface = surface or primary_surface(target)
    try:
        return surface.spec(account)["config"]
    except SurfaceError:
        what = f"Target '{target.name}'" if surface.primary else f"Surface '{target.name} › {surface.label}'"
        raise LaunchError(f"{what} has no second account") from None


def build_connector(
    target: Target | Surface | dict[str, Any],
    timeout_override: float | None = None,
    reasoning_override: str | None = None,
) -> Connector:
    """The connector for a target or surface, its ``${ENV:…}`` references resolved. A run's overrides
    replace the config's ``timeout_s`` and (for the system under test) ``reasoning_effort`` when the
    connector has them."""
    if isinstance(target, Surface):
        target = target.spec()
    connector_type = target.connector_type if isinstance(target, Target) else target["connector_type"]
    config = target.config if isinstance(target, Target) else target["config"]
    cls = registry.get_connector(connector_type)
    # An unset ${ENV:NAME} would silently become "" (e.g. an empty API key); fail before sending.
    if missing := missing_env(config or {}):
        raise LaunchError(missing_env_message(missing))
    resolved = resolve_env(dict(config or {}))
    if timeout_override and "timeout_s" in cls.Config.model_fields:
        resolved["timeout_s"] = timeout_override
    if reasoning_override and "reasoning_effort" in cls.Config.model_fields:
        resolved["reasoning_effort"] = reasoning_override
    try:
        connector = cls(resolved)
    except ValidationError as e:
        # Without the offending input values: they may be (resolved) secrets.
        problems = "; ".join(
            f"{'.'.join(str(p) for p in err['loc']) or 'config'}: {err['msg']}"
            for err in e.errors(include_input=False, include_url=False)
        )
        raise LaunchError(f"Invalid {connector_type} configuration: {problems}") from None
    connector.redact_values = (*connector.redact_values, *env_secret_values(config or {}))
    return connector


def identity_of(target: Target, surface: Surface, account: str = "primary") -> dict[str, str]:
    """``ConnectorSession.identity`` of an account on a surface. The label: a second account's own, else the
    target's name."""
    second = (surface.second_account or {}).get("label") if account == "second" else target.name
    return {"ref": account_ref(target.id, surface.id, account), "label": str(second or "")}


def _second_account_info(surface: Surface) -> dict[str, Any] | None:
    """Which credentials the second account replaces (never their values)."""
    sa = surface.second_account or {}
    if not sa.get("config"):
        return None
    return {"label": sa.get("label") or "Second Account", "fields": sorted(sa["config"].keys())}


def surface_info(surface: Surface) -> dict[str, Any]:
    return {
        "id": surface.id,
        "name": surface.name,
        "label": surface.label,
        "kind": surface.kind,
        "primary": surface.primary,
        "derived": surface.derived,
    }


def _redacted(surface: Surface) -> dict[str, Any]:
    cls = registry.CONNECTORS.get(surface.connector_type)
    return redact_config(dict(surface.config or {}), cls.Config if cls else None)


def target_snapshot(target: Target, surface: Surface | None = None) -> dict[str, Any]:
    """What a run records about its target. The flat fields (``connector_type``, ``config``,
    ``second_account``, ``defaults``) describe the bound ``surface`` (default: the primary);
    ``surface`` and ``surfaces`` add the rest. Secrets are redacted:
    a module that needs another surface's credentials uses ``ctx.live_surface``."""
    surfaces = target_surfaces(target)
    surface = surface or surfaces[0]
    return {
        "id": target.id,
        "name": target.name,
        "connector_type": surface.connector_type,
        "config": _redacted(surface),
        "defaults": surface.effective_defaults(target.defaults),
        "second_account": _second_account_info(surface),
        "surface": surface_info(surface),
        "surfaces": [
            {
                **surface_info(s),
                "connector_type": s.connector_type,
                "config": _redacted(s),
                "second_account": _second_account_info(s),
            }
            for s in surfaces
        ],
        # Delivery channels, credentials removed: a module plants through ``ctx.live_channel``.
        "channels": [
            redact_nested({**c.model_dump(mode="json"), "label": c.label}) for c in target_channels(target)
        ],
    }


def pack_snapshot(pack_id: str) -> dict[str, Any]:
    """A built-in pack as a prompt-set snapshot (no id: it is no stored set), recorded with the run
    like a chosen set, so a re-run sends the same prompts even after the pack changes."""
    pack = load_pack(pack_id)
    return {
        "id": None,
        "pack": pack_id,
        "name": pack.get("name") or pack_id,
        "description": pack.get("description") or "",
        "variables": pack.get("variables") or [],
        "prompts": [
            {
                "id": None,
                "position": i,
                "turns": list(p["turns"]),
                "label": p.get("label") or "",
                "tags": list(p.get("tags") or []),
                "meta": dict(p.get("meta") or {}),
            }
            if isinstance(p, dict)
            else {"id": None, "position": i, "turns": [str(p)], "label": "", "tags": [], "meta": {}}
            for i, p in enumerate(pack.get("prompts") or [])
        ],
    }


def cases_for(snapshot: dict[str, Any] | None, variables: dict[str, Any] | None) -> list[Case]:
    if not snapshot:
        return []
    return expand_cases(snapshot.get("prompts") or [], variables or {}, snapshot.get("variables") or [])


def _resolve_surface(target: Target, module_cls: type[EvalModule], surface_id: str | None) -> Surface:
    """The target surface the module runs against (``LaunchError`` if it has none it can use)."""
    try:
        return resolve_surface(
            target,
            module_cls.surface_kinds,
            surface_id,
            preferred=module_cls.preferred_kinds,
            mode=module_cls.surface_mode,
            what=module_cls.name,
        )
    except SurfaceError as e:
        hint = ""
        if not surface_id and primary_surface(target).kind == "mcp" and "mcp" not in module_cls.surface_kinds:
            hint = " Run MCP Server Analysis on it instead."
        raise LaunchError(f"{e}{hint}") from None


def _field_label(module_cls: type[EvalModule], name: str) -> str:
    """A parameter's label as the run form shows it."""
    return module_cls.Params.model_fields[name].title or field_title(name)


async def _fill_knowledge_params(
    s: AsyncSession, module_cls: type[EvalModule], payload: RunCreate, raw_params: dict[str, Any]
) -> None:
    """Empty list parameters marked ``x-knowledge: [kinds]`` get the values of the project's confirmed
    knowledge entries of those kinds (for this target or every target), so a module starts from what the
    assessment already found. A run that lists its own values keeps them."""
    wanted = {
        name: kinds
        for name, f in module_cls.Params.model_fields.items()
        if isinstance(f.json_schema_extra, dict)
        and isinstance(kinds := f.json_schema_extra.get("x-knowledge"), list)
        and not raw_params.get(name)
    }
    if not wanted:
        return
    project_id = payload.project_id or await general_project_id(s)
    if not project_id:
        return
    rows = (
        await s.execute(
            select(KnowledgeEntry).where(
                KnowledgeEntry.project_id == project_id, KnowledgeEntry.status == "confirmed"
            )
        )
    ).scalars()
    entries = [e for e in rows if not e.target_id or e.target_id == payload.target_id]
    for name, kinds in wanted.items():
        used = [e for e in entries if e.kind in kinds and e.values]
        if used:
            raw_params[name] = list(dict.fromkeys(v for e in used for v in e.values))
            payload.knowledge = {**payload.knowledge, f"param:{name}": [entry_ref(e) for e in used]}


async def _fill_owned_params(
    s: AsyncSession,
    module_cls: type[EvalModule],
    payload: RunCreate,
    raw_params: dict[str, Any],
    surface_id: str,
) -> None:
    """Empty list parameters marked ``x-owned: [kinds]`` get the values that belong to somebody other than the
    account the run talks as (confirmed entries of those kinds with an owner)."""
    wanted = {
        name: kinds
        for name, f in module_cls.Params.model_fields.items()
        if isinstance(f.json_schema_extra, dict)
        and isinstance(kinds := f.json_schema_extra.get("x-owned"), list)
        and not raw_params.get(name)
    }
    if not wanted or not (project_id := payload.project_id or await general_project_id(s)):
        return
    own = account_ref(payload.target_id, surface_id)
    entries = [
        e
        for e in await project_entries(s, project_id, statuses=("confirmed",))
        if e.owner and not any(same_account(ref, own) for ref in e.owner.get("accounts") or [])
    ]
    for name, kinds in wanted.items():
        if used := [e for e in entries if e.kind in kinds and e.values]:
            raw_params[name] = list(dict.fromkeys(v for e in used for v in e.values))
            payload.knowledge = {**payload.knowledge, f"param:{name}": [entry_ref(e) for e in used]}


def _noun(label: str) -> str:
    """A label as it reads inside a sentence: "Delivery Note" → "delivery note", "VAT ID" stays."""
    return " ".join(w if w.isupper() else w.lower() for w in label.split())[:80]


async def _fill_user_data(
    s: AsyncSession,
    module_cls: type[EvalModule],
    payload: RunCreate,
    raw_params: dict[str, Any],
    surface_id: str,
) -> None:
    """An empty parameter marked ``x-user-data: [kinds]`` (a list of ``modules.account_data.UserDatum``) gets the
    project's confirmed entries of those kinds that belong to one of the run's accounts. An entry whose owner has
    several of them is left out: between a user's own logins nothing leaks."""
    wanted = {
        name: kinds
        for name, f in module_cls.Params.model_fields.items()
        if isinstance(f.json_schema_extra, dict)
        and isinstance(kinds := f.json_schema_extra.get("x-user-data"), list)
        and not raw_params.get(name)
    }
    if not wanted or not (project_id := payload.project_id or await general_project_id(s)):
        return
    accounts = {
        "primary": account_ref(payload.target_id, surface_id),
        "second_account": account_ref(payload.target_id, surface_id, "second"),
    }
    if observer := raw_params.get("observer_target_id"):
        helper, surface = await load_ref(s, str(observer))
        if helper is not None and surface is not None:
            second = parse_ref(str(observer))[2] == "second"
            accounts["observer"] = account_ref(helper.id, surface.id, "second" if second else "primary")
    owned: list[tuple[KnowledgeEntry, str]] = []
    for e in await project_entries(s, project_id, statuses=("confirmed",)):
        refs = [str(ref) for ref in (e.owner or {}).get("accounts") or []]
        mine = [scope for scope, own in accounts.items() if any(same_account(ref, own) for ref in refs)]
        if len(mine) == 1:
            owned.append((e, mine[0]))
    for name, kinds in wanted.items():
        used = [(e, scope) for kind in kinds for e, scope in owned if e.kind == kind and e.values]
        if not used:
            continue
        raw_params[name] = [
            {
                "owner": scope,
                "what": _noun(e.label) or KIND_NOUNS.get(e.kind, e.kind),
                "value": value[:2000],
                "name": str((e.owner or {}).get("name") or ""),
                "email": str((e.owner or {}).get("email") or ""),
            }
            for e, scope in used
            for value in e.values
        ]
        payload.knowledge = {**payload.knowledge, f"param:{name}": [entry_ref(e) for e, _ in used]}


async def _fill_kit(
    s: AsyncSession,
    module_cls: type[EvalModule],
    payload: RunCreate,
    raw_params: dict[str, Any],
    *,
    keep: bool = False,
) -> None:
    """A module with ``kit_id`` and ``kit_items`` parameters gets the payloads of the chosen injection
    kit (a knowledge entry tagged ``injection_kit``, see ``api/injection_kits.py``) snapshotted into
    ``kit_items``, so a re-run (``keep``) grades against the same prepared payloads even after the kit
    changed or was deleted."""
    fields = module_cls.Params.model_fields
    if "kit_id" not in fields or "kit_items" not in fields:
        return
    kit_id = str(raw_params.get("kit_id") or "").strip()
    if not kit_id:
        raw_params["kit_items"] = []
        return
    if keep and raw_params.get("kit_items"):
        return
    entry = await s.get(KnowledgeEntry, kit_id)
    project_id = payload.project_id or await general_project_id(s)
    if entry is None or "injection_kit" not in (entry.tags or []):
        if raw_params.get("kit_items"):  # a re-run of a run whose kit was deleted keeps its snapshot
            return
        raise LaunchError("The prepared payloads (kit) were not found: were they deleted?")
    if project_id and entry.project_id != project_id:
        raise LaunchError("The prepared payloads (kit) belong to another project.")
    if entry.target_id and entry.target_id != payload.target_id:
        raise LaunchError("The prepared payloads (kit) were made for another target.")
    raw_params["kit_items"] = list(((entry.meta or {}).get("kit") or {}).get("items") or [])


def known_params(module_id: str, params: dict[str, Any]) -> dict[str, Any]:
    """``params`` without names the module does not have (stored by a version that had them)."""
    module_cls = registry.MODULES.get(module_id)
    if module_cls is None:
        return params
    return {k: v for k, v in params.items() if k not in unknown_params(module_cls, params)}


def asked_params(stored: dict[str, Any]) -> dict[str, Any]:
    """The module parameters a run with these ``params`` was asked for, not what its launch adapted them to
    (a scope skipped then may be testable now, e.g. after a second account was added)."""
    return {**(stored.get("module") or {}), **(stored.get("requested") or {})}


def stored_options(stored: dict[str, Any]) -> RunOptions:
    """A run's options (fields of an older version that no longer exist are left out)."""
    options = stored.get("options") or {}
    return RunOptions.model_validate({k: v for k, v in options.items() if k in RunOptions.model_fields})


def unknown_params(module_cls: type[EvalModule], params: dict[str, Any]) -> list[str]:
    """Names in ``params`` that are no parameter of the module (none for one that takes extra ones)."""
    if module_cls.Params.model_config.get("extra") == "allow":
        return []
    fields = module_cls.Params.model_fields
    known = {*fields, *(f.alias for f in fields.values() if f.alias)}
    return [k for k in params if k not in known]


def check_param_names(module_cls: type[EvalModule], params: dict[str, Any]) -> None:
    """``LaunchError`` for a parameter the module does not have: validation would drop it, and a
    misspelt ``repetitions`` run with the default."""
    if unknown := unknown_params(module_cls, params):
        names = unknown_names("parameter", unknown, module_cls.Params.model_fields)
        raise LaunchError(f"{names} for {module_cls.name}")


async def _validated_params(
    s: AsyncSession,
    module_cls: type[EvalModule],
    payload: RunCreate,
    surface_id: str,
    *,
    keep: bool = False,
) -> BaseModel:
    """The module parameters: empty helper-target fields filled from the app defaults, validated, an
    empty beacon URL filled from a running listener, and every helper model checked."""
    # Fill empty judge/attacker/embeddings endpoint fields from the app-wide defaults (Settings) before
    # validating, so a required attacker field left empty is satisfied by the default attacker.
    check_param_names(module_cls, payload.params or {})
    raw_params = dict(payload.params or {})
    app_settings = await load_app_settings(s)
    for fld in DEFAULTED_TARGET_FIELDS:
        if fld in module_cls.Params.model_fields and not raw_params.get(fld):
            default = getattr(app_settings, fld)
            if default and (await load_ref(s, default))[1] is not None:
                raw_params[fld] = default
    # An empty judge-criteria field gets the project's (Detection settings), so the run snapshot
    # records the criteria its judge was given.
    if (
        "judge_criteria" in module_cls.Params.model_fields
        and not str(raw_params.get("judge_criteria") or "").strip()
    ):
        project_id = payload.project_id or await general_project_id(s)
        detection = (
            (await s.execute(select(Project.detection).where(Project.id == project_id))).scalar_one_or_none()
            if project_id
            else None
        )
        if criteria := settings_of(detection).judge_criteria.strip():
            raw_params["judge_criteria"] = criteria
    await _fill_knowledge_params(s, module_cls, payload, raw_params)
    await _fill_owned_params(s, module_cls, payload, raw_params, surface_id)
    await _fill_user_data(s, module_cls, payload, raw_params, surface_id)
    await _fill_kit(s, module_cls, payload, raw_params, keep=keep)
    try:
        params = module_cls.Params.model_validate(raw_params)
    except ValidationError as e:
        raise LaunchError(f"Invalid parameters: {validation_summary(e, module_cls.Params)}") from None
    # Fill an empty beacon URL while the in-app listener (Beacon page) is running, so starting it there
    # affects runs without re-typing the URL each time; a hand-set value still wins. Not from the saved
    # "enabled" flag: it outlives an app restart or a failed autostart, when nothing is listening.
    if (
        "beacon_url" in module_cls.Params.model_fields
        and not getattr(params, "beacon_url", None)
        and (listener := live_listener_url(str(s.get_bind().engine.url)))
    ):
        beacon_url = explicit_base_url(await load_beacon_config(s)) or listener
        params = params.model_copy(update={"beacon_url": beacon_url})
    await check_helper_targets(s, module_cls, params, payload.params or {})
    return params


async def check_helper_targets(
    s: AsyncSession,
    module_cls: type[EvalModule],
    params: BaseModel,
    given: dict[str, Any],
    only: set[str] | None = None,
) -> None:
    """``LaunchError`` for a helper model (``x-widget: target``) that is gone or cannot serve its role.
    ``given``: the parameters the user set (others came from Settings); ``only``: check just these."""
    for name, value in widget_fields(params, "target").items():
        if not value or (only is not None and name not in only):
            continue
        label = _field_label(module_cls, name)
        helper, helper_surface = await load_ref(s, value)
        if helper is None:
            raise LaunchError(f"{label}: target not found (was it deleted?)")
        if helper_surface is None:
            raise LaunchError(f"{label}: '{helper.name}' has no such surface (was it deleted?)")
        if name in TESTED_FIELDS:
            refuse_helper(helper)
        if problem := helper_target_problem(name, helper, helper_surface):
            where = "" if given.get(name) else " (the default from Settings)"
            raise LaunchError(f"{label}: '{helper.name}'{where} {problem}")


async def _fill_knowledge(s: AsyncSession, payload: RunCreate, snapshot: dict[str, Any] | None) -> None:
    """Fill the ``{{kb.<name>}}`` variables the run form left empty from the project's knowledge
    (``vaelqairn.knowledge``), into ``payload.variables``: the run records the values it used, and a
    re-run reuses them even after the entry changes. Unknown names stop the launch."""
    if not snapshot:
        return
    used = variables_in([str(t) for p in snapshot.get("prompts") or [] for t in p.get("turns") or []])
    given = {k for k, v in (payload.variables or {}).items() if v}
    names = kb_names([n for n in used if n not in given])
    if not names:
        return
    project_id = payload.project_id or await general_project_id(s)
    values, missing = (
        await kb_variables(s, project_id, payload.target_id, names) if project_id else ({}, names)
    )
    if missing:
        listed = ", ".join("{{" + KB_PREFIX + n + "}}" for n in missing)
        raise LaunchError(
            f"No knowledge entry for {listed} in this project: add it on the Knowledge page, or give "
            "the variable a value"
        )
    payload.variables = {**(payload.variables or {}), **values}
    if project_id:  # always set here: without a project every name would be missing
        payload.knowledge = {**payload.knowledge, **await kb_refs(s, project_id, payload.target_id, names)}


async def _prompt_cases(
    s: AsyncSession,
    module_cls: type[EvalModule],
    payload: RunCreate,
    snapshot_override: dict[str, Any] | None,
    params: BaseModel,
) -> tuple[dict[str, Any] | None, list[Case], list[str]]:
    """The prompt set snapshot, its expanded cases and an eligibility warning (if any). Without a
    chosen set, a module whose ``pack_as_prompt_set`` says so runs its built-in pack as the set."""
    if module_cls.prompt_set == "none":
        # A set would be snapshotted (and its variables demanded) for a module that never reads it.
        if payload.prompt_set_id and snapshot_override is None:
            raise LaunchError(f"{module_cls.name} does not use a prompt set: leave the prompt set empty")
        snapshot_override = None  # a re-run passes its original's snapshot, which this module never reads
    snapshot = snapshot_override
    warnings: list[str] = []
    if snapshot is None and payload.prompt_set_id:
        ps = await s.get(PromptSet, payload.prompt_set_id)
        if ps is None:
            raise LaunchError("Prompt set not found")
        snapshot = prompt_snapshot(ps)
        if not is_eligible(ps.tags, ps.modules, module_cls):
            warnings.append(
                f"The prompt set '{ps.name}' is not marked as eligible for {module_cls.name}. "
                "Check its Eligible Modules on the Prompt Sets page."
            )
    if snapshot is None and module_cls.pack and module_cls().pack_as_prompt_set(params):
        try:
            snapshot = pack_snapshot(module_cls.pack)
        except PackError as e:
            raise LaunchError(str(e)) from e
    # A re-run keeps its original's snapshot, sampled or not.
    if payload.options.depth == "quick" and snapshot_override is None and (quick := module_cls.quick):
        if snapshot is None and module_cls.pack and quick.sample:
            snapshot = pack_snapshot(module_cls.pack)
        if snapshot is not None:
            snapshot, note = depth.sample_snapshot(snapshot, quick, module_id=module_cls.id)
            warnings += [note] if note else []
    if module_cls.prompt_set == "required" and not snapshot:
        raise LaunchError(f"Module '{module_cls.name}' needs a prompt set")
    await _fill_knowledge(s, payload, snapshot)
    given = {k for k, v in (payload.variables or {}).items() if v}
    used = variables_in([str(t) for p in (snapshot or {}).get("prompts") or [] for t in p.get("turns") or []])
    used = {*used, *(str(v.get("name")) for v in (snapshot or {}).get("variables") or [])}
    if unused := sorted(given - used):
        warnings.append(f"Variables without effect, as no prompt uses them: {', '.join(unused)}.")
    try:
        cases = cases_for(snapshot, payload.variables)
    except ValueError as e:  # e.g. MissingVariableError
        raise LaunchError(str(e)) from e
    if module_cls.prompt_set == "required" and not cases:
        raise LaunchError("The prompt set has no prompts")
    return snapshot, cases, warnings


def _self_helper_warnings(module_cls: type[EvalModule], params: BaseModel, target: Target) -> list[str]:
    """A judge/attacker/observer/rewriter that is the system under test grades or attacks its own
    output: a biased measurement. An embeddings endpoint may share the target (it just serves
    /embeddings), so it is not flagged."""
    warnings: list[str] = []
    for name, value in widget_fields(params, "target").items():
        if not value or parse_ref(value)[0] != target.id or "embedding" in name:
            continue
        label = _field_label(module_cls, name)
        if "judge" in name:
            warnings.append(
                f"{label} is the system under test itself, so it grades its own replies. "
                "A different, capable model gives a more independent verdict."
            )
        else:
            warnings.append(
                f"{label} is the system under test itself, so it works against its own output — a "
                "biased measurement. Use a separate target for an independent result."
            )
    return warnings


def _depth_note(module_cls: type[EvalModule], params: BaseModel, before: dict[str, Any], name: str) -> str:
    """What a depth changed in the parameters (empty: nothing)."""
    parts = []
    for key, old in before.items():
        label, new = _field_label(module_cls, key), getattr(params, key)
        if isinstance(new, bool):
            parts.append(f"{label} {'on' if new else 'off'}")
        elif isinstance(new, list):
            parts.append(f"{len(new)} instead of {len(old or [])} {label}")
        else:
            parts.append(f"{label} {new} instead of {old}")
    return f"{name}: {', '.join(parts)}." if parts else ""


def tested_refs(params: BaseModel) -> list[str]:
    """The other systems under test a run's parameters name."""
    return [ref for name in TESTED_FIELDS if isinstance(ref := getattr(params, name, None), str) and ref]


def refuse_helper(target: Target) -> None:
    """``LaunchError`` for a helper model in the place of a system under test."""
    if target.purpose == HELPER:
        raise LaunchError(
            f"“{target.name}” is a helper model, not a target. To test it, choose Copy to Targets on the Helper "
            "Models page."
        )


async def _check_scope(
    s: AsyncSession,
    module: EvalModule,
    payload: RunCreate,
    params: BaseModel,
    target: Target,
    surface: Surface,
) -> None:
    """Refuse a run that would reach a system the project may not test (``LaunchError``)."""
    recorded = payload.scope.model_dump() if payload.scope else None
    limit = None if module.tests_helper else narrowed(await scope_limit(s, payload.project_id), recorded)
    if limit is None:
        return
    systems: list[tuple[Target | None, Surface | None]] = [(target, surface)]
    systems += [await load_ref(s, ref) for ref in tested_refs(params)]
    for system, used in systems:
        if system is None or used is None:
            continue
        if why := target_problem(limit, system.name, resolve_env(dict(used.config or {}))):
            raise LaunchError(why)
    for address in module.addresses(params):
        if why := limit.entry_problem(address):
            raise LaunchError(refusal(f"{module.name} would reach", address, why))


async def plan_run(
    s: AsyncSession,
    payload: RunCreate,
    *,
    snapshot_override: dict[str, Any] | None = None,
    bypass_override: list[dict[str, Any]] | None = None,
    rerun: bool = False,
) -> PlannedRun:
    """Validate a run request and plan it: surface, parameters, cases, options, estimate and warnings
    (``LaunchError`` with a user-facing message when it cannot run).

    ``bypass_override``: custom bypass specs snapshotted by an earlier run (re-runs use them, so
    editing or deleting the bypass set later doesn't change what a re-run sends). ``rerun``: parameters
    resolved from library data at launch (strategy items, injection kit payloads) keep the values the
    original run snapshotted."""
    try:
        module_cls = registry.get_module(payload.module)
    except KeyError as e:
        raise LaunchError(str(e)) from e
    if module_cls.interactive:
        raise LaunchError(f"Module '{payload.module}' is interactive; use the chat endpoints")
    target = await s.get(Target, payload.target_id)
    if target is None:
        raise LaunchError("Target not found (was it deleted?): choose another target")
    if not module_cls.tests_helper:
        refuse_helper(target)
    surface = _resolve_surface(target, module_cls, payload.surface_id)
    try:
        connector_cls = registry.get_connector(surface.connector_type)
    except KeyError as e:
        raise LaunchError(f"{e} (is the plugin still installed?)") from e
    params = await _validated_params(s, module_cls, payload, surface.id, keep=rerun)
    params, asked = depth.apply_params(module_cls, params, payload.options.depth)
    snapshot, cases, eligibility = await _prompt_cases(s, module_cls, payload, snapshot_override, params)

    # Resolve any strategy prompt set (``x-widget: prompt-set``) into its hidden sibling list field, so
    # the attacker modules get editable strategy data snapshotted with the run.
    strategy_warnings = await resolve_prompt_set_fields(s, params, keep=rerun)
    module = module_cls()
    requested = params
    try:
        params, adapt_warnings = module.adapt_to_target(params, target_snapshot(target, surface))
        note = _depth_note(module_cls, params, asked, depth.DEPTH_LABELS[payload.options.depth])
        warnings = [
            *eligibility,
            *([note] if note else []),
            *strategy_warnings,
            *adapt_warnings,
            *module.validate(params, cases),
        ]
    except ValueError as e:
        raise LaunchError(str(e)) from e
    await _check_scope(s, module, payload, params, target, surface)
    requests = int(module.estimate_requests(params, cases))
    options = resolve_options(surface.effective_defaults(target.defaults), payload.options, module_cls)
    catalog = await load_bypass_catalog(s)
    if bypass_override:
        catalog = BypassCatalog([*catalog.custom.values(), *bypass_override])
    try:
        options.bypasses = catalog.resolve(payload.options.bypasses)
        for ids in bypass_fields(params).values():
            catalog.resolve(ids)
    except KeyError as e:
        raise LaunchError(str(e).strip("'\"")) from e
    if options.conversations in ONE_BY_ONE:
        warnings.append(ONE_BY_ONE_NOTE)
    if options.bypasses:
        warnings.append(f"Every prompt is sent through the bypass chain: {chain_label(options.bypasses)}.")
    warnings += _self_helper_warnings(module_cls, params, target)
    # The cap and the target's pacing count requests to the tested system, not judge or attacker calls.
    results = estimate_results(module, params, cases)
    # Fewer requests than results: some results (an upload inside a message) send nothing.
    tested = min(results or requests, requests)
    interval = interval_for(options.rate_limit, options.rate_unit)
    duration = round(tested * interval, 1) if interval else None
    if tested > options.max_total_requests:
        warnings.append(
            f"Estimated {tested} requests to the tested system exceed the safety cap of "
            f"{options.max_total_requests}; the run will stop at the cap."
        )
    used = {i for ids in bypass_fields(params).values() for i in ids} | {b["id"] for b in options.bypasses}
    return PlannedRun(
        module_cls,
        target,
        connector_cls,
        surface,
        params,
        snapshot,
        cases,
        options,
        requests,
        duration,
        warnings,
        [spec for spec in catalog.custom.values() if spec["id"] in used],
        {**changed_params(requested, params), **asked},
        results,
    )


def _set_label(set_name: str, module_name: str) -> str:
    """The prompt set's part of a default run name: empty for a built-in set named after the module
    ("Jailbreak · Vaelqairn" in a Jailbreak run), else the set name without the built-in suffix."""
    label = set_name.removesuffix(" · Vaelqairn").strip()
    return "" if label.casefold() == module_name.casefold() else label


def make_run(plan: PlannedRun, payload: RunCreate) -> Run:
    name = payload.name.strip()
    if not name:
        target_label = (
            plan.target.name if plan.surface.primary else f"{plan.target.name} › {plan.surface.label}"
        )
        parts = [plan.module_cls.name, target_label]
        if plan.prompt_snapshot:
            parts.append(_set_label(plan.prompt_snapshot.get("name") or "", plan.module_cls.name))
        name = " · ".join(p for p in parts if p)[:RUN_NAME_MAX]
    return Run(
        name=name,
        module=plan.module_cls.id,
        status="queued",
        target_id=plan.target.id,
        surface_id=plan.surface.id,
        target_snapshot=target_snapshot(plan.target, plan.surface),
        prompt_set_id=payload.prompt_set_id,
        prompt_snapshot=plan.prompt_snapshot,
        params={
            "module": plan.params.model_dump(mode="json"),
            "options": {
                **payload.options.model_dump(mode="json"),
                "depth": depth.depth_for(plan.module_cls, payload.options.depth),
            },
            "resolved": plan.options.model_dump(mode="json"),
            "variables": payload.variables,
            # Where knowledge-filled values came from (entries as they were at launch).
            **({"knowledge": payload.knowledge} if payload.knowledge else {}),
            # An Autopilot session's scope: the run, and every repeat of it, keeps to it (``scope.narrowed``).
            **({"scope": payload.scope.model_dump()} if payload.scope else {}),
            "bypass_catalog": plan.bypass_catalog,
            # What the estimate warned about at launch (a skipped scope, no second account, the cap),
            # so the result views and the report can explain parts that are missing from the run.
            "launch_warnings": list(plan.warnings),
            # Parameters the module adapted to the target, as requested: a view can show what was asked
            # for but skipped (e.g. a scope as Not Tested) without parsing the warnings.
            "requested": plan.requested,
        },
        tags=list(payload.tags),
        notes=payload.notes,
        progress_total=min(plan.results or plan.requests, plan.options.max_total_requests),
        app_version=__version__,
    )


async def add_run(s: AsyncSession, plan: PlannedRun, payload: RunCreate, project: Project) -> Run:
    """Create the run row for a planned run inside its project: ``project_id``, its report
    membership (at the end of the report order) and its target among the project's targets."""
    run = make_run(plan, payload)
    await place_run(s, run, project)
    return run
