"""The systems a run, a chat or a check talks to: finding them by their references, building their
connectors and what is recorded about them. Needs no run, so whatever only sends something to a target can
use it."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn import registry
from vaelqairn.channels import target_channels
from vaelqairn.connectors.base import Connector
from vaelqairn.engine.errors import LaunchError
from vaelqairn.jsonschema import marked, widget_fields
from vaelqairn.models import Target
from vaelqairn.secrets import (
    env_secret_values,
    missing_env,
    missing_env_message,
    redact_config,
    redact_nested,
    resolve_env,
)
from vaelqairn.surfaces import (
    Surface,
    SurfaceError,
    account_ref,
    parse_ref,
    primary_surface,
    ref_surface,
    system_label,
    target_surfaces,
)


def run_refs(module_id: str, module_params: dict[str, Any] | None, *, tested: bool = False) -> list[str]:
    """The references ``<target id>[/<surface id>][#second]`` a run's stored module parameters name beside
    its own target: every target picker's (``x-widget: target``: judge, attacker, embeddings, observer, …),
    or with ``tested`` only those of other systems under test (``x-tested``). The one answer to "which other
    systems does this run talk to" (taking turns, pacing, what blocks deleting a target). None for a module
    that is not installed (and for a chat, which has no parameters)."""
    cls = registry.MODULES.get(module_id)
    if cls is None:
        return []
    names = marked(cls.Params, "x-widget", "target")
    if tested:
        names = [n for n in names if n in marked(cls.Params, "x-tested", True)]
    return [ref for n in names if isinstance(ref := (module_params or {}).get(n), str) and ref]


async def load_ref(s: AsyncSession, ref: str) -> tuple[Target | None, Surface | None]:
    """The target and surface a helper reference ``"<target id>[/<surface id>][#second]"`` names
    (``None`` for a target or surface that does not exist)."""
    tid, sid, _account = parse_ref(ref)
    target = await s.get(Target, tid)
    if target is None:
        return None, None
    return target, ref_surface(target, sid)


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


def tested_refs(params: BaseModel) -> list[str]:
    """The other systems under test a run's parameters name (target pickers marked ``x-tested``)."""
    tested = marked(type(params), "x-tested", True)
    return [ref for name, ref in widget_fields(params, "target").items() if name in tested and ref]
