"""Targets: AI systems and the surfaces (interfaces) they are reached through."""

from __future__ import annotations

import asyncio
import copy
import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ValidationError
from sqlalchemy import func, select

from vaelqairn import registry
from vaelqairn.api.deps import (
    AppState,
    attachment,
    bad_request,
    not_found,
    safe_filename,
    state,
)
from vaelqairn.app_settings import clear_target_defaults
from vaelqairn.channels import (
    ChannelError,
    DeliveryChannel,
    stored_channels,
    target_channels,
    validated,
    write_channels,
)
from vaelqairn.detection import slow_pattern_problem
from vaelqairn.engine.connection_test import run_connection_test
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.engine.conversation_check import check_conversations
from vaelqairn.engine.launch import LaunchError, account_config, build_connector
from vaelqairn.engine.runner import ACTIVE_STATUSES
from vaelqairn.helper_benchmark import shown
from vaelqairn.helper_models import HELPER, TESTED, Purpose
from vaelqairn.models import Project, Run, Target
from vaelqairn.project_scope import forget_target
from vaelqairn.registry import not_installed
from vaelqairn.schemas import (
    ConversationCheckOut,
    ModelList,
    SecondAccount,
    Strict,
    SurfaceDefaults,
    SurfaceIn,
    SurfaceOut,
    TargetDefaults,
    TargetExport,
    TargetIn,
    TargetOut,
    TargetTestIn,
    TargetTestOut,
    unknown_names,
)
from vaelqairn.secrets import (
    MASK,
    blank_nested,
    blank_nested_credentials,
    credential_fields,
    hide_unknown_secrets,
    mask_config,
    mask_nested,
    merge_secrets,
    restore_masked,
    strip_secrets,
)
from vaelqairn.surfaces import (
    CONVERSATIONAL,
    PRIMARY,
    Surface,
    SurfaceError,
    get_surface,
    make_primary,
    set_conversations,
    stored_surfaces,
    target_surfaces,
    valid_kind,
    write_surfaces,
)
from vaelqairn.util import new_id, with_closest

router = APIRouter(prefix="/targets", tags=["targets"])


class TargetUsage(BaseModel):
    """What uses a target (shown before deleting it)."""

    runs: int = 0
    chats: int = 0
    projects: int = 0
    #: Queued or running runs on the target (as target or helper): they block the delete.
    active_runs: int = 0


def _config_model(connector_type: str) -> type[BaseModel] | None:
    """The config model of an installed connector (``None``: its plugin is gone)."""
    cls = registry.CONNECTORS.get(connector_type)
    return cls.Config if cls else None


def _hide_secrets(config: dict[str, Any], model: Any, transform: Any, replacement: str) -> dict[str, Any]:
    """``transform`` (mask or strip) for a known connector; for a connector that isn't installed (its
    plugin was removed or failed to load), every credential-looking value is replaced, since its
    secret fields can't be looked up."""
    if model is not None:
        return transform(config, model)
    return hide_unknown_secrets(config, replacement)


# --- output ------------------------------------------------------------------------------------
def _second_out(
    connector_type: str, second: dict[str, Any] | None, transform: Any = mask_config
) -> SecondAccount | None:
    sa = second or {}
    if not sa.get("config"):
        return None
    replacement = MASK if transform is mask_config else ""
    return SecondAccount(
        label=sa.get("label") or "Second Account",
        config=_hide_secrets(dict(sa["config"]), _config_model(connector_type), transform, replacement),
    )


def _surface_out(s: Surface, transform: Any = mask_config) -> SurfaceOut:
    """A surface for the API (secrets masked) or, with ``strip_secrets``, for an export file (secrets,
    credential headers and credential-looking body keys blanked)."""
    replacement = MASK if transform is mask_config else ""
    config = _hide_secrets(dict(s.config or {}), _config_model(s.connector_type), transform, replacement)
    if transform is strip_secrets:
        config = blank_nested_credentials(config)
    return SurfaceOut(
        id=s.id,
        name=s.name,
        label=s.label,
        kind=s.kind,
        connector_type=s.connector_type,
        config=config,
        second_account=_second_out(s.connector_type, s.second_account, transform),
        defaults=SurfaceDefaults.model_validate(s.defaults) if s.defaults else None,
        primary=s.primary,
        derived=s.derived,
    )


def _channel_out(c: DeliveryChannel, transform: Any = mask_nested) -> dict[str, Any]:
    """A delivery channel for the API (credential-looking headers and body keys masked) or, with
    ``blank_nested``, for an export file (blanked)."""
    data = c.model_dump(mode="json") if transform is mask_nested else c.stored()
    out = transform(data)
    if transform is mask_nested:
        out["label"] = c.label
    return out


def target_out(t: Target) -> TargetOut:
    surfaces = [_surface_out(s) for s in target_surfaces(t)]
    primary = surfaces[0]
    return TargetOut(
        id=t.id,
        name=t.name,
        connector_type=primary.connector_type,
        config=primary.config,
        defaults=TargetDefaults.model_validate(t.defaults or {}),
        notes=t.notes or "",
        second_account=primary.second_account,
        surfaces=surfaces,
        channels=[_channel_out(c) for c in target_channels(t)],
        application=t.application or "",
        purpose=HELPER if t.purpose == HELPER else TESTED,
        benchmark=shown(t),
        created_at=t.created_at,
        updated_at=t.updated_at,
    )


# --- input -------------------------------------------------------------------------------------
def _second_overrides(
    connector_type: str, second: SecondAccount | None, old: dict[str, Any] | None
) -> dict[str, Any]:
    """The credential overrides of a (possibly masked) second account; other fields are dropped."""
    if second is None:
        return {}
    cls = registry.get_connector(connector_type)
    allowed = set(credential_fields(cls))
    overrides = {k: v for k, v in second.config.items() if k in allowed}
    # Without a stored account a masked value has nothing to restore: it becomes empty (and is dropped).
    overrides = merge_secrets(overrides, dict((old or {}).get("config") or {}), cls.Config)
    return {k: v for k, v in overrides.items() if v not in (None, "")}


def _validated_second(
    connector_type: str,
    config: dict[str, Any],
    second: SecondAccount | None,
    old: dict[str, Any] | None = None,
    where: ErrorLocation | None = None,
) -> dict[str, Any] | None:
    try:
        overrides = _second_overrides(connector_type, second, old)
    except KeyError as e:
        raise bad_request(str(e)) from e
    where = where.at("second_account") if where else None
    if second:
        stored = dict((old or {}).get("config") or {})
        _refuse_unread(connector_type, {**config, **second.config}, second.config, stored, where)
    if not overrides:
        return None
    _validated_config(connector_type, {**config, **overrides}, where)
    label = (second.label if second else "").strip() or "Second Account"
    return {"label": label, "config": overrides}


@dataclass(frozen=True)
class ErrorLocation:
    """Where a validated config sits in the request (``loc``, e.g. ``("surfaces", 1)``) and which
    surface that is (``label``, e.g. "Surface 2 (Docs MCP)"), so a validation error names it."""

    loc: tuple[str | int, ...]
    label: str

    def at(self, *keys: str) -> ErrorLocation:
        return ErrorLocation((*self.loc, *keys), self.label)


def _config_error(
    problems: Iterable[tuple[Iterable[str | int], str]], where: ErrorLocation | None
) -> HTTPException:
    """A 422 whose items name the field (``loc``) and, given ``where``, the surface (``loc`` prefixed
    with ``surfaces, <index>, config`` and a ``surface`` label)."""
    prefix = [*where.loc, "config"] if where else []
    extra = {"surface": where.label} if where else {}
    detail = [{"loc": [*prefix, *loc], "msg": msg, **extra} for loc, msg in problems]
    return HTTPException(status_code=422, detail=detail)


def _validated_config(
    connector_type: str, config: dict[str, Any], where: ErrorLocation | None = None
) -> dict[str, Any]:
    """The validated config as JSON (refused: :func:`_config_error`)."""
    try:
        cls = registry.get_connector(connector_type)
    except KeyError as e:
        raise bad_request(not_installed(connector_type)) from e
    try:
        return cls.Config.model_validate(config).model_dump(mode="json")
    except ValidationError as e:
        raise _config_error(((err["loc"], err["msg"]) for err in e.errors()), where) from e


#: Where a setting sits in a config, e.g. ``("setup_requests", 0, "url")``.
SettingPath = tuple[str | int, ...]


def _lacking(given: Any, kept: Any, path: SettingPath = ()) -> Iterator[tuple[SettingPath, Iterable[str]]]:
    """The names in ``given`` that ``kept``, its validated form, lacks, each with the names known there."""
    if isinstance(given, dict) and isinstance(kept, dict):
        for name, value in given.items():
            if name in kept:
                yield from _lacking(value, kept[name], (*path, name))
            else:
                yield (*path, name), kept.keys()
    elif isinstance(given, list) and isinstance(kept, list) and len(given) == len(kept):
        for i, (value, there) in enumerate(zip(given, kept, strict=True)):
            yield from _lacking(value, there, (*path, i))


def _without(config: dict[str, Any], paths: Iterable[SettingPath]) -> dict[str, Any]:
    config = copy.deepcopy(config)
    for *above, name in paths:
        place: Any = config
        for step in above:
            place = place[step]
        del place[name]
    return config


def unread_settings(connector_type: str, config: dict[str, Any]) -> list[tuple[SettingPath, Iterable[str]]]:
    """The settings in ``config`` its connector does not know, at any depth, each with the names known
    there: validation drops them without a word. Empty for a config that is invalid anyway, and for a
    connector that still converts the names (dropping them would change the config)."""
    if (model := _config_model(connector_type)) is None:
        return []
    try:
        kept = model.model_validate(config).model_dump(mode="json")
        unread = list(_lacking(config, kept))
        rest = _without(config, (path for path, _ in unread))
        same = not unread or model.model_validate(rest).model_dump(mode="json") == kept
    except ValidationError:
        return []
    return unread if same else []


def _refuse_unread(
    connector_type: str,
    config: dict[str, Any],
    sent: dict[str, Any],
    stored: dict[str, Any],
    where: ErrorLocation | None,
) -> None:
    """Refuse a misspelt setting among those ``sent``. One that is ``stored`` as well comes from another
    version of the connector: such a target can still be edited."""
    unread = [
        (path[:-1], unknown_names("setting", [str(path[-1])], known))
        for path, known in unread_settings(connector_type, config)
        if path[0] in sent and path[0] not in stored
    ]
    if unread:
        raise _config_error(unread, where)


def _check_endpoint(what: str, connector_type: str, config: dict[str, Any]) -> None:
    """An MCP server or website surface needs an http(s) URL (refused here rather than failing later)."""
    key = {"mcp_server": "url", "website": "base_url"}.get(connector_type)
    if key is None:
        return
    url = str(config.get(key) or "").strip()
    if not url:
        raise bad_request(f"{what}: enter its URL (or remove it)")
    if not url.lower().startswith(("http://", "https://")) and not url.startswith("${ENV:"):
        raise bad_request(f"{what}: the URL must start with http:// or https:// ({url})")


def _surface_in(
    body: SurfaceIn, old: Surface | None, sid: str, what: str, index: int | None = None
) -> Surface:
    """A validated surface; masked secrets keep the stored values of ``old`` (same connector only) and
    are emptied when there is nothing stored for them (a new surface, another connector): the mask is
    never saved as the secret. ``index`` is its place in the request's ``surfaces`` list: validation
    errors then name it."""
    ct = body.connector_type
    model = _config_model(ct)
    same = old is not None and old.connector_type == ct
    stored_config = dict(old.config or {}) if same and old else {}
    merged = merge_secrets(body.config, stored_config, model) if model else body.config
    where = ErrorLocation(("surfaces", index), what) if index is not None else None
    second = _validated_second(
        ct, merged, body.second_account, old.second_account if same and old else None, where
    )
    config = _validated_config(ct, merged, where)
    _refuse_unread(ct, merged, merged, stored_config, where)
    if not body.primary:  # a primary MCP server or website target may be saved before its URL is known
        _check_endpoint(what, ct, config)
    try:
        kind = valid_kind(ct, body.kind)
    except SurfaceError as e:
        raise bad_request(f"{what}: {e}") from e
    defaults = body.defaults.model_dump(exclude_none=True) if body.defaults else {}
    return Surface(
        id=sid,
        name=body.name.strip(),
        kind=kind,
        connector_type=ct,
        config=config,
        second_account=second,
        defaults=defaults or None,
        primary=body.primary,
    )


def _surfaces_in(bodies: list[SurfaceIn], stored: list[Surface]) -> list[Surface]:
    """The full surface list from the editor: matched to the stored surfaces by id (for their secrets);
    a surface with no id (or a derived one being copied) is new. Exactly one must be primary."""
    if sum(1 for b in bodies if b.primary) != 1:
        raise bad_request("Mark exactly one surface as the primary")
    by_id = {s.id: s for s in stored}
    out: list[Surface] = []
    used: set[str] = set()
    for i, b in enumerate(bodies, start=1):
        sid = (b.id or "").strip()
        if not sid or sid.startswith("derived-") or sid in used:
            sid = PRIMARY if b.primary and PRIMARY not in by_id and PRIMARY not in used else new_id()
        used.add(sid)
        what = f"Surface {i}" + (f" ({b.name})" if b.name else "")
        out.append(_surface_in(b, by_id.get(sid), sid, what, index=i - 1))
    urls = [(s.kind, str(s.config.get("url") or "")) for s in out if s.connector_type == "mcp_server"]
    for kind_url in urls:
        if urls.count(kind_url) > 1:
            raise bad_request(f"MCP server {kind_url[1]} is listed twice")
    return out


def _channels_in(t: Target, items: list[dict[str, Any]]) -> list[DeliveryChannel]:
    """The channel list from the editor or an import file, validated against the target's (already
    stored) surfaces. Masked credentials keep the stored values of the channel with the same id; derived
    channels are dropped (the connector contributes them again), unless edited into a stored copy."""
    old = {c.id: c.stored() for c in stored_channels(t)}
    merged = [
        restore_masked(dict(item), old.get(str(item.get("id") or "")))
        for item in items
        if isinstance(item, dict) and not item.get("derived")
    ]
    surfaces = stored_surfaces(t)
    ids = {s.id for s in target_surfaces(t)} | {PRIMARY}
    second_on = {s.id for s in surfaces if s.second_account}
    if surfaces[0].second_account:
        second_on |= {"", PRIMARY}
    try:
        return validated(merged, surface_ids=ids, second_on=second_on)
    except ChannelError as e:
        raise bad_request(str(e)) from e


def _apply(t: Target, body: TargetIn, *, creating: bool) -> None:
    """Store ``body`` on ``t``: the full surface list when ``body.surfaces`` is given, else the primary
    from ``connector_type``, ``config`` and ``second_account`` (the other surfaces stay); then the
    delivery channels and the application when they are given."""
    _apply_surfaces(t, body, creating=creating)
    if body.channels is not None:
        write_channels(t, _channels_in(t, body.channels))
    if body.application is not None:
        t.application = " ".join(body.application.split())
    if body.purpose is not None:
        t.purpose = body.purpose


def _apply_surfaces(t: Target, body: TargetIn, *, creating: bool) -> None:
    stored = [] if creating else stored_surfaces(t)
    try:
        if body.surfaces is not None:
            write_surfaces(t, _surfaces_in(body.surfaces, stored))
            return
        old_primary = stored[0] if stored else None
        same = old_primary is not None and old_primary.connector_type == body.connector_type
        primary = _surface_in(
            SurfaceIn(
                name=old_primary.name if old_primary else "",
                kind=old_primary.kind if same and old_primary else "",
                connector_type=body.connector_type,
                config=body.config,
                second_account=body.second_account,
                primary=True,
            ),
            old_primary,
            old_primary.id if old_primary else PRIMARY,
            "Primary surface",
        )
        if old_primary is not None and old_primary.defaults:
            primary = replace(primary, defaults=old_primary.defaults)
        write_surfaces(t, [primary, *stored[1:]])
    except SurfaceError as e:
        raise bad_request(str(e)) from e


# --- CRUD --------------------------------------------------------------------------------------
def _name(body: TargetIn) -> str:
    """The target's name, trimmed; a blank name would leave the target unrecognisable in every list."""
    if not (name := body.name.strip()):
        raise bad_request("The target name cannot be empty")
    return name


def _config_regexes(value: Any, key: str = "") -> Iterator[str]:
    """The regular expressions in a connector config: the reply and error patterns and ``regex:``
    extracts, however deeply they sit."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _config_regexes(v, str(k))
    elif isinstance(value, list):
        for v in value:
            yield from _config_regexes(v)
    elif isinstance(value, str):
        if key in ("reply_regex", "error_regex"):
            yield value
        elif value.startswith("regex:"):
            yield value.removeprefix("regex:")


async def _check_signatures(body: TargetIn) -> None:
    """Refuse patterns that would freeze the app (also from an imported file)."""
    patterns = [s.pattern for s in body.defaults.block_signatures]
    if problem := await slow_pattern_problem([*patterns, *_config_regexes(body.model_dump())]):
        raise bad_request(problem)


@router.get("", response_model=list[TargetOut])
async def list_targets(st: AppState = Depends(state)) -> list[TargetOut]:
    async with st.db.session() as s:
        rows = (await s.execute(select(Target).order_by(Target.name))).scalars().all()
    return [target_out(t) for t in rows]


@router.post("", response_model=TargetOut)
async def create_target(body: TargetIn, st: AppState = Depends(state)) -> TargetOut:
    await _check_signatures(body)
    t = Target(name=_name(body), defaults=body.defaults.model_dump(), notes=body.notes)
    _apply(t, body, creating=True)
    async with st.db.write() as s:
        s.add(t)
    return target_out(t)


@router.get("/{target_id}", response_model=TargetOut)
async def get_target(target_id: str, st: AppState = Depends(state)) -> TargetOut:
    async with st.db.session() as s:
        t = await s.get(Target, target_id)
    if t is None:
        raise not_found("Target not found")
    return target_out(t)


@router.put("/{target_id}", response_model=TargetOut)
async def update_target(target_id: str, body: TargetIn, st: AppState = Depends(state)) -> TargetOut:
    await _check_signatures(body)
    async with st.db.write() as s:
        t = await s.get(Target, target_id)
        if t is None:
            raise not_found("Target not found")
        if body.expected_updated_at and body.expected_updated_at != t.updated_at:
            raise HTTPException(
                409,
                "This target was changed elsewhere (another tab?) after you opened it. Reload it, then "
                "make your changes again.",
            )
        _apply(t, body, creating=False)
        t.name = _name(body)
        t.defaults = body.defaults.model_dump()
        t.notes = body.notes
    return target_out(t)


@router.post("/{target_id}/surfaces/{surface_id}/primary", response_model=TargetOut)
async def make_surface_primary(target_id: str, surface_id: str, st: AppState = Depends(state)) -> TargetOut:
    """Make another surface the primary (the default for modules and chat). Surface ids stay with their
    surfaces, so earlier runs keep pointing at the interface they tested."""
    async with st.db.write() as s:
        t = await s.get(Target, target_id)
        if t is None:
            raise not_found("Target not found")
        try:
            make_primary(t, surface_id)
        except SurfaceError as e:
            raise bad_request(str(e)) from e
    return target_out(t)


async def _active_runs_using(s: Any, target_id: str) -> list[Run]:
    """Queued or running runs that talk to the target: as their target, or as a judge, embedding,
    observer or other helper model named in their parameters (ids are unique hex, so a substring
    test of the stored parameters is exact enough)."""
    rows = (await s.execute(select(Run).where(Run.status.in_(ACTIVE_STATUSES)))).scalars().all()
    return [
        r for r in rows if r.target_id == target_id or target_id in json.dumps(r.params or {}, default=str)
    ]


@router.get("/{target_id}/usage", response_model=TargetUsage)
async def target_usage(target_id: str, st: AppState = Depends(state)) -> TargetUsage:
    """What deleting the target affects: its runs and chats, the projects that list it, and runs that
    are still active on it (which block the delete)."""
    async with st.db.session() as s:
        if await s.get(Target, target_id) is None:
            raise not_found("Target not found")
        counts = dict(
            (
                await s.execute(
                    select(Run.module == "chat", func.count())
                    .where(Run.target_id == target_id)
                    .group_by(Run.module == "chat")
                )
            ).all()
        )
        projects = sum(
            1 for p in (await s.execute(select(Project))).scalars() if target_id in (p.target_ids or [])
        )
        active = len(await _active_runs_using(s, target_id))
    return TargetUsage(
        runs=int(counts.get(False, 0)), chats=int(counts.get(True, 0)), projects=projects, active_runs=active
    )


@router.delete("/{target_id}")
async def delete_target(target_id: str, st: AppState = Depends(state)) -> dict[str, bool]:
    async with st.db.write() as s:
        t = await s.get(Target, target_id)
        if t is None:
            raise not_found("Target not found")
        if active := await _active_runs_using(s, target_id):
            # The run would fail part-way (e.g. its judge or second-account session can't be opened).
            names = ", ".join(f'"{r.name}"' for r in active[:3]) + (" …" if len(active) > 3 else "")
            raise HTTPException(
                409,
                f"{len(active)} run{'s' if len(active) != 1 else ''} still using this target "
                f"({names}). Wait for {'them' if len(active) != 1 else 'it'} to finish or cancel "
                f"{'them' if len(active) != 1 else 'it'}, then delete the target.",
            )
        await s.delete(t)
        # A default judge, attacker or embeddings endpoint that no longer exists would block saving Settings.
        await clear_target_defaults(s, target_id)
        await forget_target(s, target_id)
    return {"ok": True}


@router.post("/{target_id}/duplicate", response_model=TargetOut)
async def duplicate_target(
    target_id: str, purpose: Purpose | None = None, st: AppState = Depends(state)
) -> TargetOut:
    """A copy in the same list, or with another ``purpose`` in the other one, where it keeps its name."""
    async with st.db.write() as s:
        t = await s.get(Target, target_id)
        if t is None:
            raise not_found("Target not found")
        crossed = purpose is not None and purpose != t.purpose
        copy_ = Target(
            name=t.name if crossed else f"{t.name} (copy)",
            purpose=purpose or t.purpose,
            connector_type=t.connector_type,
            config=dict(t.config or {}),
            defaults=dict(t.defaults or {}),
            notes=t.notes,
            second_account=copy.deepcopy(t.second_account) if t.second_account else None,
            surfaces=copy.deepcopy(t.surfaces) if t.surfaces is not None else None,
            channels=copy.deepcopy(t.channels) if t.channels is not None else None,
            application=t.application or "",
        )
        s.add(copy_)
    return target_out(copy_)


class MoveIn(BaseModel):
    purpose: Purpose


@router.post("/{target_id}/move", response_model=TargetOut)
async def move_target(target_id: str, body: MoveIn, st: AppState = Depends(state)) -> TargetOut:
    """Between the targets and the helper models. Its runs stay; a helper model leaves the projects that listed
    it, and a target is no default judge, attacker, planner or embeddings model any more."""
    async with st.db.write() as s:
        t = await s.get(Target, target_id)
        if t is None:
            raise not_found("Target not found")
        if t.purpose != body.purpose:
            t.purpose = body.purpose
            if body.purpose == HELPER:
                await forget_target(s, target_id)
            else:
                await clear_target_defaults(s, target_id)
    return target_out(t)


# --- connection tests --------------------------------------------------------------------------
def _is_url_key(key: str) -> bool:
    return key in ("url", "urls") or key.endswith("_url")


def _origin_key(value: str) -> str | None:
    """``scheme://host:port`` of an absolute URL (``${ENV:NAME}`` references: the reference itself)."""
    v = value.strip()
    if v.startswith("${ENV:"):
        return v.split("}", 1)[0] + "}"
    try:
        parts = urlsplit(v)
        port = parts.port
    except ValueError:
        return v.lower() or None
    if not parts.scheme or not parts.netloc:
        return None  # relative to the base URL
    port = port or {"http": 80, "https": 443, "ws": 80, "wss": 443}.get(parts.scheme.lower())
    return f"{parts.scheme.lower()}://{(parts.hostname or '').lower()}:{port}"


def endpoint_origins(value: Any, key: str = "") -> set[str]:
    """The origins of every URL-valued field of a config, at any depth (base URL, setup and upload
    request URLs, MCP server URLs)."""
    out: set[str] = set()
    if isinstance(value, dict):
        for k, v in value.items():
            out |= endpoint_origins(v, str(k))
    elif isinstance(value, list):
        for v in value:
            out |= endpoint_origins(v, key)
    elif isinstance(value, str) and _is_url_key(key) and (origin := _origin_key(value)):
        out.add(origin)
    return out


def _has_mask(value: Any) -> bool:
    if isinstance(value, dict):
        return any(_has_mask(v) for v in value.values())
    if isinstance(value, list):
        return any(_has_mask(v) for v in value)
    return isinstance(value, str) and MASK in value  # a URL carries it inside the string


async def _unsaved_config(st: AppState, body: TargetTestIn) -> dict[str, Any]:
    """The editor's (unsaved) config, with masked secrets filled in from the stored surface. Only
    while every URL still points at an origin the stored surface uses: stored secrets are never sent
    to an address the saved target does not already send them to."""
    if not body.connector_type:
        raise bad_request("Choose a connector type first")
    config = dict(body.config or {})
    model = _config_model(body.connector_type)
    stored: Surface | None = None
    if body.target_id and model:
        async with st.db.session() as s:
            t = await s.get(Target, body.target_id)
        stored = get_surface(t, body.surface_id) if t is not None else None
        if stored is not None and stored.connector_type == body.connector_type:
            masked = _has_mask(config) or (
                body.account == "second"
                and body.second_account is not None
                and _has_mask(body.second_account.config)
            )
            if masked and not endpoint_origins(config) <= endpoint_origins(dict(stored.config or {})):
                raise bad_request(
                    "The address differs from the saved one, so the stored secrets are not sent to it. "
                    "Re-enter the masked secrets (API key, password, tokens) to test the new address."
                )
            config = merge_secrets(config, dict(stored.config or {}), model)
        else:
            stored = None
    if body.account == "second":
        try:
            overrides = _second_overrides(
                body.connector_type, body.second_account, stored.second_account if stored else None
            )
        except KeyError as e:
            raise bad_request(str(e)) from e
        if not overrides:
            raise bad_request("Fill in the second account's credentials first")
        config = {**config, **overrides}
    return config


@router.post("/test", response_model=TargetTestOut)
async def test_config(body: TargetTestIn, st: AppState = Depends(state)) -> TargetTestOut:
    config = await _unsaved_config(st, body)
    return await run_connection_test(st.runs.transport, body.connector_type or "", config, body.message)


class SurfaceRefIn(Strict):
    #: Empty: the primary.
    surface_id: str | None = None


@router.post("/check-conversations", response_model=ConversationCheckOut)
async def check_unsaved_conversations(
    body: TargetTestIn, st: AppState = Depends(state)
) -> ConversationCheckOut:
    """Whether the system keeps conversations apart, with the editor's (unsaved) config."""
    config = await _unsaved_config(st, body)
    return await check_conversations(st.runs.transport, body.connector_type or "", config)


@router.post("/{target_id}/check-conversations", response_model=ConversationCheckOut)
async def check_saved_conversations(
    target_id: str, body: SurfaceRefIn, st: AppState = Depends(state)
) -> ConversationCheckOut:
    """The same for a saved target's surface; the answer is stored in its defaults."""
    async with st.db.session() as s:
        t = await s.get(Target, target_id)
    if t is None:
        raise not_found("Target not found")
    if (surface := get_surface(t, body.surface_id)) is None:
        raise not_found("Surface not found")
    if surface.kind not in CONVERSATIONAL:
        raise bad_request("Only a surface that chats has conversations")
    pacing = st.runs.pacing_for(t, surface)
    if pacing and (holder := st.runs.turns.holder(pacing[1])):
        raise HTTPException(409, f"“{holder}” is using this system: check it when the run has finished.")
    defaults = TargetDefaults.model_validate(surface.effective_defaults(t.defaults))
    async with st.runs.turns.take([pacing[1]] if pacing else [], "Check Conversations"):
        found = await check_conversations(
            st.runs.transport,
            surface.connector_type,
            account_config(t, "primary", surface),
            rate=defaults.rate_limit,
            rate_unit=defaults.rate_unit,
            pacing=pacing,
            timeout_s=defaults.timeout_s,
        )
    if found.handling and not surface.derived:
        async with st.db.write() as s:
            if (t := await s.get(Target, target_id)) is not None:
                set_conversations(t, surface.id, found.handling)
    return found


@router.post("/models", response_model=ModelList)
async def list_models(body: TargetTestIn, st: AppState = Depends(state)) -> ModelList:
    """Ask the system which models it offers. ``models`` is null when it cannot tell us."""
    config = await _unsaved_config(st, body)
    try:
        connector = build_connector({"connector_type": body.connector_type, "config": config})
    except LaunchError as e:
        return ModelList(models=None, error=str(e))
    except KeyError:
        return ModelList(models=None, error=not_installed(body.connector_type or ""))
    session = ConnectorSession(connector, transport=st.runs.transport)
    try:
        async with asyncio.timeout(min(20.0, connector.timeout_s)):
            await session.ensure_setup()
            models = await connector.list_models(session.hook_ctx())
        return ModelList(models=models)
    except TimeoutError:
        return ModelList(models=None, error="Model listing timed out")
    except Exception as e:  # noqa: BLE001  shown next to the model field instead of a 500
        return ModelList(models=None, error=session.scrub(f"{type(e).__name__}: {e}"))
    finally:
        await session.aclose()


@router.post("/{target_id}/test", response_model=TargetTestOut)
async def test_target(target_id: str, body: TargetTestIn, st: AppState = Depends(state)) -> TargetTestOut:
    async with st.db.session() as s:
        t = await s.get(Target, target_id)
    if t is None:
        raise not_found("Target not found")
    surface = get_surface(t, body.surface_id)
    if surface is None:
        raise not_found("Surface not found")
    try:
        config = account_config(t, body.account, surface)
    except LaunchError as e:
        raise bad_request(str(e)) from e
    # The pacing timeout (target and surface defaults), as runs apply it.
    timeout = surface.effective_defaults(t.defaults).get("timeout_s")
    return await run_connection_test(
        st.runs.transport,
        surface.connector_type,
        config,
        body.message,
        surface.kind,
        float(timeout) if timeout else None,
    )


# --- export / import ---------------------------------------------------------------------------
@router.get("/{target_id}/export", response_model=TargetExport)
async def export_target(target_id: str, st: AppState = Depends(state)) -> JSONResponse:
    async with st.db.session() as s:
        t = await s.get(Target, target_id)
    if t is None:
        raise not_found("Target not found")
    # Export files get shared: secret fields, credential headers and credential-looking keys of request
    # bodies (e.g. a login setup request's password) are blanked; env references stay, and so do
    # placeholders outside the secret fields.
    surfaces = [_surface_out(s, strip_secrets) for s in stored_surfaces(t)]
    primary = surfaces[0]
    data = TargetExport(
        name=t.name,
        connector_type=primary.connector_type,
        config=primary.config,
        defaults=TargetDefaults.model_validate(t.defaults or {}),
        notes=t.notes or "",
        second_account=primary.second_account,
        surfaces=[SurfaceIn.model_validate(s.model_dump(exclude={"label", "derived"})) for s in surfaces],
        channels=[_channel_out(c, blank_nested) for c in stored_channels(t)] or None,
        application=t.application or "",
        purpose=HELPER if t.purpose == HELPER else TESTED,
    )
    filename = f"{safe_filename(t.name, 'target')}.target.json"
    return JSONResponse(data.model_dump(mode="json"), headers=attachment(filename))


def _drop_unread(body: TargetExport) -> list[str]:
    """Take the settings this version's connectors do not know out of a target file, and name them."""
    parts = [(s, f"surfaces.{i}.") for i, s in enumerate(body.surfaces)] if body.surfaces else [(body, "")]
    names: list[str] = []

    def rest(connector_type: str, config: dict[str, Any], own: dict[str, Any], where: str) -> dict[str, Any]:
        unread = [(p, known) for p, known in unread_settings(connector_type, config) if p[0] in own]
        for path, known in unread:
            names.append(with_closest(str(path[-1]), known, ".".join(map(str, [where, *path[:-1], ""]))))
        return _without(own, (path for path, _ in unread))

    for part, where in parts:
        part.config = rest(part.connector_type, part.config, part.config, f"{where}config")
        if second := part.second_account:
            both = {**part.config, **second.config}
            second.config = rest(part.connector_type, both, second.config, f"{where}second_account.config")
    return names


@router.post("/import", response_model=TargetOut)
async def import_target(body: TargetExport, st: AppState = Depends(state)) -> TargetOut:
    """A file with ``surfaces`` imports them all; one without imports its primary only."""
    unread = _drop_unread(body)
    data: dict[str, Any] = {
        "name": body.name,
        "connector_type": body.connector_type,
        "config": body.config,
        "defaults": body.defaults,
        "notes": body.notes,
        "second_account": body.second_account,
    }
    if body.surfaces:
        data["surfaces"] = body.surfaces
    if body.channels:
        data["channels"] = body.channels
    if body.application:
        data["application"] = body.application
    if body.purpose:
        data["purpose"] = body.purpose
    created = await create_target(TargetIn(**data), st)
    return created.model_copy(update={"import_warnings": body.import_warnings(unread)})
