"""Validating a run request, expanding cases, estimating cost and creating the run row."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, ValidationError
from sqlalchemy import exists, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from vaelqairn import __version__, depth, registry
from vaelqairn.app_settings import DEFAULTED_TARGET_FIELDS, helper_target_problem, load_app_settings
from vaelqairn.beacon import manager as beacon_manager
from vaelqairn.beacon.config import explicit_base_url, load_beacon_config
from vaelqairn.channels import target_channels
from vaelqairn.connectors.base import Connector
from vaelqairn.conversations import ONE_BY_ONE
from vaelqairn.detection import settings_of
from vaelqairn.engine.limiter import interval_for
from vaelqairn.helper_models import HELPER
from vaelqairn.injection_kits import is_kit, kit_items
from vaelqairn.jsonschema import hinted, param_title, validation_summary
from vaelqairn.knowledge import (
    KB_PREFIX,
    entry_ref,
    kb_names,
    kb_refs,
    kb_variables,
    project_entries,
)
from vaelqairn.models import KnowledgeEntry, Project, PromptSet, Run, Target
from vaelqairn.modules.base import EvalModule, LaunchFacts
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
    system_label,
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
    #: The results the run will record (``EvalModule.estimate_results``), its progress total; ``requests``
    #: also counts the helper calls (judge, attacker, rewrites).
    results: int = 0
    #: The knowledge entries that filled ``{{kb.*}}`` variables (``"kb.<name>"``) and ``x-knowledge``,
    #: ``x-owned`` and ``x-user-data`` parameters (``"param:<name>"``), as they were at launch: recorded
    #: with the run (``params.knowledge``). Only the server writes it.
    knowledge: dict[str, Any] = field(default_factory=dict)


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


def _marked(params_cls: type[BaseModel], hint: str, value: Any) -> list[str]:
    """The names of the parameters whose schema hint ``hint`` is ``value``."""
    return [name for name, found in hinted(params_cls, hint).items() if found == value]


def widget_fields(params: BaseModel, widget: str) -> dict[str, Any]:
    """Module parameters marked ``x-widget: <widget>`` and their values."""
    return {name: getattr(params, name) for name in _marked(type(params), "x-widget", widget)}


def run_refs(module_id: str, module_params: dict[str, Any] | None, *, tested: bool = False) -> list[str]:
    """The references ``<target id>[/<surface id>][#second]`` a run's stored module parameters name beside
    its own target: every target picker's (``x-widget: target``: judge, attacker, embeddings, observer, …),
    or with ``tested`` only those of other systems under test (``x-tested``). The one answer to "which other
    systems does this run talk to" (taking turns, pacing, what blocks deleting a target). None for a module
    that is not installed (and for a chat, which has no parameters)."""
    cls = registry.MODULES.get(module_id)
    if cls is None:
        return []
    names = _marked(cls.Params, "x-widget", "target")
    if tested:
        names = [n for n in names if n in _marked(cls.Params, "x-tested", True)]
    return [ref for n in names if isinstance(ref := (module_params or {}).get(n), str) and ref]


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
            label = param_title(type(params), name)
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
        label = system_label(target.name, surface.label, surface.primary)
        what = f"{'Target' if surface.primary else 'Surface'} '{label}'"
        raise LaunchError(f"{what} has no second account") from None


def connector_class(connector_type: str) -> type[Connector]:
    """The installed connector of that type (``LaunchError`` when its plugin is missing)."""
    try:
        return registry.get_connector(connector_type)
    except KeyError:
        raise LaunchError(registry.not_installed(connector_type)) from None


def build_connector(
    target: Target | Surface | dict[str, Any],
    timeout_override: float | None = None,
    reasoning_override: str | None = None,
) -> Connector:
    """The connector for a target or surface, its ``${ENV:…}`` references resolved. A run's overrides
    replace the config's ``timeout_s`` and (for the system under test) ``reasoning_effort`` when the
    connector has them. ``LaunchError`` says what to fix: a connector that is not installed, an unset
    environment variable, an invalid configuration."""
    if isinstance(target, Surface):
        target = target.spec()
    connector_type = target.connector_type if isinstance(target, Target) else target["connector_type"]
    config = target.config if isinstance(target, Target) else target["config"]
    cls = connector_class(connector_type)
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


@dataclass
class _Filling:
    """One launch's module parameters while the server fills what the run left to it (:data:`FILLERS`)."""

    s: AsyncSession
    module_cls: type[EvalModule]
    payload: RunCreate
    #: The parameters as the run gave them; the fillers write into it.
    raw: dict[str, Any]
    #: The surface the run is bound to.
    surface_id: str
    #: The run's record of the knowledge entries that filled something (:attr:`PlannedRun.knowledge`).
    knowledge: dict[str, Any]
    #: A re-run: what its original resolved from library data at launch stays as it was snapshotted.
    keep: bool = False
    _confirmed: list[KnowledgeEntry] | None = None

    async def project_id(self) -> str | None:
        return self.payload.project_id or await general_project_id(self.s)

    async def confirmed(self) -> list[KnowledgeEntry]:
        """The confirmed knowledge entries of the run's project (none without a project)."""
        if self._confirmed is None:
            project_id = await self.project_id()
            self._confirmed = (
                await project_entries(self.s, project_id, statuses=("confirmed",)) if project_id else []
            )
        return self._confirmed

    def take(self, name: str, used: list[KnowledgeEntry]) -> None:
        """Record the entries that filled the parameter ``name``."""
        self.knowledge[f"param:{name}"] = [entry_ref(e) for e in used]


async def _fill_knowledge_param(f: _Filling, name: str, kinds: Any) -> None:
    """``x-knowledge: [kinds]``: an empty list parameter gets the values of the project's confirmed
    knowledge entries of those kinds (for this target or every target), so a module starts from what the
    assessment already found. A run that lists its own values keeps them."""
    if f.raw.get(name) or not isinstance(kinds, list):
        return
    target_id = f.payload.target_id
    used = [
        e
        for e in await f.confirmed()
        if (not e.target_id or e.target_id == target_id) and e.kind in kinds and e.values
    ]
    if used:
        f.raw[name] = list(dict.fromkeys(v for e in used for v in e.values))
        f.take(name, used)


async def _fill_owned(f: _Filling, name: str, kinds: Any) -> None:
    """``x-owned: [kinds]``: an empty list parameter gets the values that belong to somebody other than
    the account the run talks as (confirmed entries of those kinds with an owner)."""
    if f.raw.get(name) or not isinstance(kinds, list):
        return
    own = account_ref(f.payload.target_id, f.surface_id)
    used = [
        e
        for e in await f.confirmed()
        if e.owner
        and not any(same_account(ref, own) for ref in e.owner.get("accounts") or [])
        and e.kind in kinds
        and e.values
    ]
    if used:
        f.raw[name] = list(dict.fromkeys(v for e in used for v in e.values))
        f.take(name, used)


def _noun(label: str) -> str:
    """A label as it reads inside a sentence: "Delivery Note" → "delivery note", "VAT ID" stays."""
    return " ".join(w if w.isupper() else w.lower() for w in label.split())[:80]


async def _fill_user_data(f: _Filling, name: str, kinds: Any) -> None:
    """``x-user-data: [kinds]``: an empty parameter (a list of ``security.user_data.UserDatum``) gets
    the project's confirmed entries of those kinds that belong to one of the run's accounts: its own,
    its second account and the observer (the target picker marked ``x-observer``). An entry whose owner
    has several of them is left out: between a user's own logins nothing leaks."""
    if f.raw.get(name) or not isinstance(kinds, list):
        return
    accounts = {
        "primary": account_ref(f.payload.target_id, f.surface_id),
        "second_account": account_ref(f.payload.target_id, f.surface_id, "second"),
    }
    for picker in _marked(f.module_cls.Params, "x-observer", True):
        if observer := f.raw.get(picker):
            helper, surface = await load_ref(f.s, str(observer))
            if helper is not None and surface is not None:
                second = parse_ref(str(observer))[2] == "second"
                accounts["observer"] = account_ref(helper.id, surface.id, "second" if second else "primary")
    owned: list[tuple[KnowledgeEntry, str]] = []
    for e in await f.confirmed():
        refs = [str(ref) for ref in (e.owner or {}).get("accounts") or []]
        mine = [scope for scope, own in accounts.items() if any(same_account(ref, own) for ref in refs)]
        if len(mine) == 1:
            owned.append((e, mine[0]))
    used = [(e, scope) for kind in kinds for e, scope in owned if e.kind == kind and e.values]
    if not used:
        return
    f.raw[name] = [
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
    f.take(name, [e for e, _ in used])


async def _fill_detection(f: _Filling, name: str, setting: Any) -> None:
    """``x-detection: "<setting>"``: an empty text parameter gets that setting of the project's detection
    (``judge_criteria``: the extra conditions its judges are given), so the run snapshot records what
    its judge was told."""
    if str(f.raw.get(name) or "").strip():
        return
    project_id = await f.project_id()
    detection = (
        (await f.s.execute(select(Project.detection).where(Project.id == project_id))).scalar_one_or_none()
        if project_id
        else None
    )
    if text := str(getattr(settings_of(detection), str(setting), "") or "").strip():
        f.raw[name] = text


async def _fill_beacon(f: _Filling, name: str, what: Any) -> None:
    """``x-beacon: "url"``: an empty parameter gets the callback base URL while the in-app listener
    (Beacon page) is running, so starting it there affects runs without re-typing the URL each time; a
    hand-set value still wins. Not from the saved "enabled" flag: it outlives an app restart or a failed
    autostart, when nothing is listening. (``"domain"`` only tells the form what an empty field means.)"""
    if what == "url" and not str(f.raw.get(name) or "").strip() and (base := await live_beacon_base(f.s)):
        f.raw[name] = base


async def _fill_kit(f: _Filling, name: str, _on: Any) -> None:
    """``x-kit``: the payloads of the chosen injection kit (``vaelqairn.injection_kits``) are snapshotted
    into the hidden list the field's ``x-into`` names, so a re-run (``keep``) grades against the same
    prepared payloads even after the kit changed or was deleted."""
    into = str(hinted(f.module_cls.Params, "x-into").get(name) or f"{name}_items")
    if into not in f.module_cls.Params.model_fields:
        return
    kit_id = str(f.raw.get(name) or "").strip()
    if not kit_id:
        f.raw[into] = []
        return
    if f.keep and f.raw.get(into):
        return
    entry = await f.s.get(KnowledgeEntry, kit_id)
    project_id = await f.project_id()
    if entry is None or not is_kit(entry):
        if f.raw.get(into):  # a re-run of a run whose kit was deleted keeps its snapshot
            return
        raise LaunchError("The prepared payloads (kit) were not found: were they deleted?")
    if project_id and entry.project_id != project_id:
        raise LaunchError("The prepared payloads (kit) belong to another project.")
    if entry.target_id and entry.target_id != f.payload.target_id:
        raise LaunchError("The prepared payloads (kit) were made for another target.")
    f.raw[into] = kit_items(entry)


#: What the server fills into a module parameter before validating it, by the schema hint
#: (``json_schema_extra``) that marks the field. A filler gets the field's name and the hint's value. A
#: new kind of server-filled parameter is a new hint here, never a parameter name the launch looks for.
FILLERS: dict[str, Callable[[_Filling, str, Any], Awaitable[None]]] = {
    "x-knowledge": _fill_knowledge_param,
    "x-owned": _fill_owned,
    "x-user-data": _fill_user_data,
    "x-detection": _fill_detection,
    "x-beacon": _fill_beacon,
    "x-kit": _fill_kit,
}


async def _fill_params(f: _Filling) -> None:
    """Run every filler whose hint a field of the module's ``Params`` carries."""
    for name, field_info in f.module_cls.Params.model_fields.items():
        hints = field_info.json_schema_extra if isinstance(field_info.json_schema_extra, dict) else {}
        for hint, fill in FILLERS.items():
            if hint in hints:
                await fill(f, name, hints[hint])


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


def rerun_request(
    old: Run,
    *,
    name: str,
    tags: list[str],
    project_id: str | None,
    options: RunOptions | None = None,
    notes: str = "",
) -> RunCreate:
    """The request that runs ``old`` again as it was asked for: the same module, surface, variables,
    scope and parameters. Plan it with :func:`plan_rerun`. ``options``: instead of the run's."""
    stored = old.params or {}
    return RunCreate(
        module=old.module,
        target_id=old.target_id or "",
        # The same surface (runs from before surfaces: the surface with the id "primary").
        surface_id=old.surface_id or "primary",
        prompt_set_id=old.prompt_set_id,
        variables=stored.get("variables") or {},
        scope=stored.get("scope"),
        params=known_params(old.module, asked_params(stored)),
        options=options or stored_options(stored),
        name=name[:RUN_NAME_MAX],
        tags=tags,
        notes=notes,
        project_id=project_id,
    )


async def plan_rerun(s: AsyncSession, old: Run, create: RunCreate, *, sends: int | None = None) -> PlannedRun:
    """Plan a :func:`rerun_request` with what ``old`` snapshotted: its prompts, its custom bypasses, the
    knowledge entries its values came from and the parameters resolved from library data at its launch. ``sends``: as for :func:`plan_run`."""
    return await plan_run(
        s,
        create,
        snapshot_override=old.prompt_snapshot,
        bypass_override=(old.params or {}).get("bypass_catalog") or None,
        knowledge=(old.params or {}).get("knowledge") or None,
        rerun=True,
        sends=sends,
    )


def unknown_params(module_cls: type[EvalModule], params: dict[str, Any]) -> list[str]:
    """Names in ``params`` that are no parameter of the module (none for one that takes extra ones)."""
    if module_cls.Params.model_config.get("extra") == "allow":
        return []
    fields = module_cls.Params.model_fields
    known = {*fields, *(f.alias for f in fields.values() if f.alias), *module_cls.legacy_params}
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
    knowledge: dict[str, Any],
    *,
    keep: bool = False,
) -> BaseModel:
    """The module parameters: empty helper-target fields filled from the app defaults, the fields the
    server fills (:data:`FILLERS`) filled, validated, and every helper model checked."""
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
    await _fill_params(_Filling(s, module_cls, payload, raw_params, surface_id, knowledge, keep))
    try:
        params = module_cls.Params.model_validate(raw_params)
    except ValidationError as e:
        raise LaunchError(f"Invalid parameters: {validation_summary(e, module_cls.Params)}") from None
    await check_helper_targets(s, module_cls, params, payload.params or {})
    return params


async def live_beacon_base(s: AsyncSession) -> str:
    """The base URL of callback addresses while the in-app Beacon listener runs (its public base URL
    when one is set), else empty."""
    listener = beacon_manager.live_listener_url(str(s.get_bind().engine.url))
    if not listener:
        return ""
    return explicit_base_url(await load_beacon_config(s)) or listener


async def check_helper_targets(
    s: AsyncSession,
    module_cls: type[EvalModule],
    params: BaseModel,
    given: dict[str, Any],
    only: set[str] | None = None,
) -> None:
    """``LaunchError`` for a helper model (``x-widget: target``) that is gone or cannot serve its role.
    ``given``: the parameters the user set (others came from Settings); ``only``: check just these."""
    tested = _marked(type(params), "x-tested", True)
    for name, value in widget_fields(params, "target").items():
        if not value or (only is not None and name not in only):
            continue
        label = param_title(module_cls.Params, name)
        helper, helper_surface = await load_ref(s, value)
        if helper is None:
            raise LaunchError(f"{label}: target not found (was it deleted?)")
        if helper_surface is None:
            raise LaunchError(f"{label}: '{helper.name}' has no such surface (was it deleted?)")
        if name in tested:
            refuse_helper(helper)
        if problem := helper_target_problem(name, helper, helper_surface):
            where = "" if given.get(name) else " (the default from Settings)"
            raise LaunchError(f"{label}: '{helper.name}'{where} {problem}")


async def _fill_knowledge(
    s: AsyncSession, payload: RunCreate, snapshot: dict[str, Any] | None, knowledge: dict[str, Any]
) -> None:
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
        knowledge.update(await kb_refs(s, project_id, payload.target_id, names))


async def _prompt_cases(
    s: AsyncSession,
    module_cls: type[EvalModule],
    payload: RunCreate,
    snapshot_override: dict[str, Any] | None,
    params: BaseModel,
    knowledge: dict[str, Any],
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
    await _fill_knowledge(s, payload, snapshot, knowledge)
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
        label = param_title(module_cls.Params, name)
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
        label, new = param_title(module_cls.Params, key), getattr(params, key)
        if isinstance(new, bool):
            parts.append(f"{label} {'on' if new else 'off'}")
        elif isinstance(new, list):
            parts.append(f"{len(new)} instead of {len(old or [])} {label}")
        else:
            parts.append(f"{label} {new} instead of {old}")
    return f"{name}: {', '.join(parts)}." if parts else ""


def tested_refs(params: BaseModel) -> list[str]:
    """The other systems under test a run's parameters name (target pickers marked ``x-tested``)."""
    tested = _marked(type(params), "x-tested", True)
    return [ref for name, ref in widget_fields(params, "target").items() if name in tested and ref]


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
    knowledge: dict[str, Any] | None = None,
    rerun: bool = False,
    sends: int | None = None,
) -> PlannedRun:
    """Validate a run request and plan it: surface, parameters, cases, options, estimate and warnings
    (``LaunchError`` with a user-facing message when it cannot run).

    ``sends``: the run does not run the module's test but sends exactly this many recorded requests
    (Send Again): the estimate is that number, and the warnings about the module's test do not apply.

    ``bypass_override``: custom bypass specs snapshotted by an earlier run (re-runs use them, so
    editing or deleting the bypass set later doesn't change what a re-run sends). ``knowledge``: the
    knowledge entries an earlier run recorded as the source of its values (a re-run sends those values
    again, so it keeps the record; a request cannot set it). ``rerun``: parameters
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
    connector_class(surface.connector_type)  # refused here, not when the run starts
    knowledge = dict(knowledge or {})
    params = await _validated_params(s, module_cls, payload, surface.id, knowledge, keep=rerun)
    params, asked = depth.apply_params(module_cls, params, payload.options.depth)
    snapshot, cases, eligibility = await _prompt_cases(
        s, module_cls, payload, snapshot_override, params, knowledge
    )

    # Resolve any strategy prompt set (``x-widget: prompt-set``) into its hidden sibling list field, so
    # the attacker modules get editable strategy data snapshotted with the run.
    strategy_warnings = await resolve_prompt_set_fields(s, params, keep=rerun)
    module = module_cls()
    requested = params
    # What the run's ``ctx.beacon.available()`` will answer, as far as that is known now.
    launch = LaunchFacts(target_snapshot(target, surface), beacon=beacon_manager.live_beacon_db() is not None)
    try:
        params, adapt_warnings = module.adapt_to_target(params, launch.target)
        note = _depth_note(module_cls, params, asked, depth.DEPTH_LABELS[payload.options.depth])
        warnings = [
            *eligibility,
            *([note] if note else []),
            *strategy_warnings,
            *adapt_warnings,
            *module.validate(params, cases, launch),
        ]
    except ValueError as e:
        raise LaunchError(str(e)) from e
    await _check_scope(s, module, payload, params, target, surface)
    requests = int(module.estimate_requests(params, cases, launch))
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
    results = int(module.estimate_results(params, cases, launch))
    sent = int(module.estimate_sent(params, cases, launch))
    if sends is not None:
        requests, results, sent, warnings = sends, sends, sends, []
    # Fewer requests than results: some results (an upload inside a message) send nothing.
    tested = min(sent or requests, requests)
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
        knowledge,
    )


def _set_label(set_name: str, module_name: str) -> str:
    """The prompt set's part of a default run name: empty for a built-in set named after the module
    ("Jailbreak · Vaelqairn" in a Jailbreak run), else the set name without the built-in suffix."""
    label = set_name.removesuffix(" · Vaelqairn").strip()
    return "" if label.casefold() == module_name.casefold() else label


def make_run(plan: PlannedRun, payload: RunCreate) -> Run:
    name = payload.name.strip()
    if not name:
        system = system_label(plan.target.name, plan.surface.label, plan.surface.primary)
        parts = [plan.module_cls.name, system]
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
            **({"knowledge": plan.knowledge} if plan.knowledge else {}),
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
