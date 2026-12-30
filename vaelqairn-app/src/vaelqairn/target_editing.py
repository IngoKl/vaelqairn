"""Editing targets: what the API shows of a stored target (secrets masked, or blanked for an export file)
and how an editor's or an import file's values become stored surfaces, second accounts and delivery
channels (masked secrets restored, configs validated, misspelled settings refused).

Refusals are :class:`TargetError` (the API's 400) and :class:`ConfigError` (its 422, with the field each
problem is about); ``api/targets.py`` holds the endpoints."""

from __future__ import annotations

import copy
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn import registry
from vaelqairn.channels import (
    ChannelError,
    DeliveryChannel,
    stored_channels,
    target_channels,
    validated,
    write_channels,
)
from vaelqairn.connectors.base import Connector
from vaelqairn.detection import slow_pattern_problem
from vaelqairn.helper_benchmark import shown
from vaelqairn.helper_models import HELPER, TESTED, Purpose
from vaelqairn.models import Target
from vaelqairn.registry import not_installed
from vaelqairn.schemas import (
    SecondAccount,
    SurfaceDefaults,
    SurfaceIn,
    SurfaceOut,
    TargetDefaults,
    TargetExport,
    TargetIn,
    TargetOut,
    TargetTestIn,
    unknown_names,
)
from vaelqairn.secrets import (
    MASK,
    MaskedSecretError,
    blank_nested,
    credential_fields,
    has_mask,
    hide_unknown_secrets,
    mask_config,
    mask_nested,
    merge_secrets,
    restore_masked,
    strip_secrets,
)
from vaelqairn.surfaces import (
    PRIMARY,
    Surface,
    SurfaceError,
    get_surface,
    settle_conversations,
    stored_surfaces,
    target_surfaces,
    valid_kind,
    write_surfaces,
)
from vaelqairn.util import new_id, with_closest


class TargetError(ValueError):
    """Values a target cannot be saved, tested or imported with; the message says what to change."""


class ConfigError(TargetError):
    """A connector config that does not validate. ``detail``: one ``{loc, msg[, surface]}`` per problem, as
    the editor marks its fields."""

    def __init__(self, detail: list[dict[str, Any]]) -> None:
        super().__init__("; ".join(str(d["msg"]) for d in detail))
        self.detail = detail


def _config_model(connector_type: str) -> type[BaseModel] | None:
    """The config model of an installed connector (``None``: its plugin is gone)."""
    cls = registry.CONNECTORS.get(connector_type)
    return cls.Config if cls else None


def _connector(connector_type: str) -> type[Connector]:
    """The installed connector (:class:`TargetError` when its plugin is gone)."""
    try:
        return registry.get_connector(connector_type)
    except KeyError:
        raise TargetError(not_installed(connector_type)) from None


def hide_secrets(config: dict[str, Any], model: Any, transform: Any, replacement: str) -> dict[str, Any]:
    """``transform`` (mask or strip) for a known connector; for a connector that isn't installed (its
    plugin was removed or failed to load), every credential-looking value is replaced, since its
    secret fields can't be looked up."""
    if model is not None:
        return transform(config, model)
    return hide_unknown_secrets(config, replacement)


# --- output ------------------------------------------------------------------------------------
def _hidden(connector_type: str, stored: dict[str, Any] | None, transform: Any) -> dict[str, Any]:
    """A stored config as :func:`_surface_out` gives it out."""
    replacement = MASK if transform is mask_config else ""
    config = hide_secrets(dict(stored or {}), _config_model(connector_type), transform, replacement)
    return blank_nested(config) if transform is strip_secrets else config


def _second_out(
    connector_type: str, second: dict[str, Any] | None, transform: Any = mask_config
) -> SecondAccount | None:
    sa = second or {}
    if not sa.get("config"):
        return None
    config = _hidden(connector_type, sa["config"], transform)
    return SecondAccount(label=sa.get("label") or "Second Account", config=config)


def _surface_out(s: Surface, transform: Any = mask_config) -> SurfaceOut:
    """A surface for the API (secrets masked) or, with ``strip_secrets``, for an export file (secrets,
    credential headers and credential-looking body keys blanked)."""
    return SurfaceOut(
        id=s.id,
        name=s.name,
        label=s.label,
        kind=s.kind,
        connector_type=s.connector_type,
        config=_hidden(s.connector_type, s.config, transform),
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
def second_overrides(
    connector_type: str, second: SecondAccount | None, old: dict[str, Any] | None
) -> dict[str, Any]:
    """The credential overrides of a (possibly masked) second account; other fields are dropped."""
    if second is None:
        return {}
    cls = _connector(connector_type)
    allowed = set(credential_fields(cls))
    overrides = {k: v for k, v in second.config.items() if k in allowed}
    # Without a stored account a masked value has nothing to restore: it becomes empty (and is dropped).
    try:
        overrides = merge_secrets(overrides, dict((old or {}).get("config") or {}), cls.Config)
    except MaskedSecretError as e:
        raise TargetError(f"Second account: {e}") from e
    return {k: v for k, v in overrides.items() if v not in (None, "")}


def _validated_second(
    connector_type: str,
    config: dict[str, Any],
    second: SecondAccount | None,
    old: dict[str, Any] | None = None,
    where: ErrorLocation | None = None,
) -> dict[str, Any] | None:
    overrides = second_overrides(connector_type, second, old)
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
) -> ConfigError:
    """The refusal whose items name the field (``loc``) and, given ``where``, the surface (``loc`` prefixed
    with ``surfaces, <index>, config`` and a ``surface`` label)."""
    prefix = [*where.loc, "config"] if where else []
    extra = {"surface": where.label} if where else {}
    detail = [{"loc": [*prefix, *loc], "msg": msg, **extra} for loc, msg in problems]
    return ConfigError(detail)


def _validated_config(
    connector_type: str, config: dict[str, Any], where: ErrorLocation | None = None
) -> dict[str, Any]:
    """The validated config as JSON (refused: :func:`_config_error`)."""
    cls = _connector(connector_type)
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
    """Refuse a misspelled setting among those ``sent``. One that is ``stored`` as well comes from another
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
        raise TargetError(f"{what}: enter its URL (or remove it)")
    if not url.lower().startswith(("http://", "https://")) and not url.startswith("${ENV:"):
        raise TargetError(f"{what}: the URL must start with http:// or https:// ({url})")


def _surface_in(
    body: SurfaceIn, old: Surface | None, sid: str, what: str, index: int | None = None
) -> Surface:
    """A validated surface; masked secrets keep the stored values of ``old`` (same connector only) and
    are emptied when there is nothing stored for them (a new surface, another connector): the mask is
    never saved as the secret. One in an entry of a stored list (a setup request, a frame) that cannot be
    told to belong to a stored entry is refused instead. ``index`` is its place in the request's
    ``surfaces`` list: validation errors then name it."""
    ct = body.connector_type
    model = _config_model(ct)
    same = old is not None and old.connector_type == ct
    stored_config = dict(old.config or {}) if same and old else {}
    where = ErrorLocation(("surfaces", index), what) if index is not None else None
    try:
        merged = merge_secrets(body.config, stored_config, model) if model else body.config
    except MaskedSecretError as e:
        raise _config_error([(e.path, e.reason)], where) from e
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
        raise TargetError(f"{what}: {e}") from e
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
        raise TargetError("Mark exactly one surface as the primary")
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
            raise TargetError(f"MCP server {kind_url[1]} is listed twice")
    return out


def _channels_in(t: Target, items: list[dict[str, Any]]) -> list[DeliveryChannel]:
    """The channel list from the editor or an import file, validated against the target's (already
    stored) surfaces. Masked credentials keep the stored values of the channel with the same id; derived
    channels are dropped (the connector contributes them again), unless edited into a stored copy."""
    old = {c.id: c.stored() for c in stored_channels(t)}
    try:
        merged = [
            restore_masked(dict(item), old.get(str(item.get("id") or "")))
            for item in items
            if isinstance(item, dict) and not item.get("derived")
        ]
    except MaskedSecretError as e:
        raise TargetError(f"Delivery channel: {e}") from e
    surfaces = stored_surfaces(t)
    ids = {s.id for s in target_surfaces(t)} | {PRIMARY}
    second_on = {s.id for s in surfaces if s.second_account}
    if surfaces[0].second_account:
        second_on |= {"", PRIMARY}
    try:
        return validated(merged, surface_ids=ids, second_on=second_on)
    except ChannelError as e:
        raise TargetError(str(e)) from e


def apply(t: Target, body: TargetIn, *, creating: bool) -> None:
    """Store ``body`` on ``t``: the full surface list when ``body.surfaces`` is given, else the primary
    from ``connector_type``, ``config`` and ``second_account`` (the other surfaces stay); then the
    delivery channels and the application when they are given. The pacing defaults are stored with the
    surfaces: how conversations are kept moves with its surface when another one becomes the primary
    (``surfaces.settle_conversations``)."""
    _apply_surfaces(t, body, creating=creating)
    if body.channels is not None:
        write_channels(t, _channels_in(t, body.channels))
    if body.application is not None:
        t.application = " ".join(body.application.split())
    if body.purpose is not None:
        t.purpose = body.purpose


def _apply_surfaces(t: Target, body: TargetIn, *, creating: bool) -> None:
    stored = [] if creating else stored_surfaces(t)
    defaults = body.defaults.model_dump()
    try:
        if body.surfaces is not None:
            surfaces, t.defaults = settle_conversations(
                _surfaces_in(body.surfaces, stored), defaults, stored[0].id if stored else None
            )
            write_surfaces(t, surfaces)
            return
        t.defaults = defaults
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
        raise TargetError(str(e)) from e


# --- checks before saving ----------------------------------------------------------------------
def target_name(body: TargetIn) -> str:
    """The target's name, trimmed; a blank name would leave the target unrecognizable in every list."""
    if not (name := body.name.strip()):
        raise TargetError("The target name cannot be empty")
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


async def check_signatures(body: TargetIn) -> None:
    """Refuse patterns that would freeze the app (also from an imported file)."""
    patterns = [s.pattern for s in body.defaults.block_signatures]
    if problem := await slow_pattern_problem([*patterns, *_config_regexes(body.model_dump())]):
        raise TargetError(problem)


# --- unsaved values (connection tests) ---------------------------------------------------------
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


async def unsaved_config(s: AsyncSession, body: TargetTestIn) -> dict[str, Any]:
    """The editor's (unsaved) config, with masked secrets filled in from the stored surface. Only
    while every URL still points at an origin the stored surface uses: stored secrets are never sent
    to an address the saved target does not already send them to."""
    if not body.connector_type:
        raise TargetError("Choose a connector type first")
    config = dict(body.config or {})
    model = _config_model(body.connector_type)
    stored: Surface | None = None
    if body.target_id and model:
        t = await s.get(Target, body.target_id)
        stored = get_surface(t, body.surface_id) if t is not None else None
        if stored is not None and stored.connector_type == body.connector_type:
            masked = has_mask(config) or (
                body.account == "second"
                and body.second_account is not None
                and has_mask(body.second_account.config)
            )
            if masked and not endpoint_origins(config) <= endpoint_origins(dict(stored.config or {})):
                raise TargetError(
                    "The address differs from the saved one, so the stored secrets are not sent to it. "
                    "Re-enter the masked secrets (API key, password, tokens) to test the new address."
                )
            try:
                config = merge_secrets(config, dict(stored.config or {}), model)
            except MaskedSecretError as e:
                raise TargetError(str(e)) from e
        else:
            stored = None
    if body.account == "second":
        overrides = second_overrides(
            body.connector_type, body.second_account, stored.second_account if stored else None
        )
        if not overrides:
            raise TargetError("Fill in the second account's credentials first")
        config = {**config, **overrides}
    return config


def drop_unread(body: TargetExport) -> list[str]:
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


# --- files and copies --------------------------------------------------------------------------
def exported(t: Target) -> TargetExport:
    """The target as a file. Export files get shared: secret fields, credential headers and
    credential-looking keys of request bodies (e.g. a login setup request's password) are blanked; env
    references stay, and so do placeholders outside the secret fields."""
    surfaces = [_surface_out(s, strip_secrets) for s in stored_surfaces(t)]
    primary = surfaces[0]
    return TargetExport(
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


def imported(body: TargetExport) -> tuple[TargetIn, list[str]]:
    """A target file as the values to create a target with (a file with ``surfaces`` imports them all; one
    without imports its primary only), and the settings in it that this version's connectors do not know
    (taken out of ``body``)."""
    unread = drop_unread(body)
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
    return TargetIn(**data), unread


def duplicate(t: Target, purpose: Purpose | None = None) -> Target:
    """A copy in the same list, or with another ``purpose`` in the other one, where it keeps its name."""
    crossed = purpose is not None and purpose != t.purpose
    return Target(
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
