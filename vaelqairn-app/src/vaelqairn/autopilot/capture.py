"""The same assistant as several accounts: what of a target's config belongs to an account.

Comparing the requests of several accounts (:mod:`vaelqairn.importers.captured` turned them into configs) shows which
headers and cookies are theirs. No I/O."""

from __future__ import annotations

import copy
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

#: What says how an account is recognized, besides the connector's credential fields.
AUTH_KEYS = frozenset({"auth_type", "auth_header_name"})
#: Properties of the browser, not of the application or an account.
_BROWSER_KEYS = frozenset({"user_agent", "browser_user_agent"})


def align(takes: Sequence[dict[str, Any]]) -> None:
    """Make the headers that tell accounts apart credentials, in the configs of the same assistant as different
    accounts. A header whose value differs, or that only some of them send, is one, whatever its name. The first
    becomes the auth header when there is none yet, so that the requests before a conversation carry it, too."""
    named = [c["headers"] for c in takes if isinstance(c.get("headers"), dict)]
    if len(named) < 2 or len(named) != len(takes):
        return
    names = {n for h in named for n in h}
    apart = {
        n
        for n in names
        if len({h.get(n) for h in named}) > 1 and not any("{{" in h.get(n, "") for h in named)
    }
    free = all(c.get("auth_type", "none") == "none" for c in takes)
    main = min(apart, default="") if free else ""
    for config in takes:
        moved = {n: config["headers"][n] for n in sorted(apart) if n in config["headers"]}
        if not moved:
            continue
        config["headers"] = {k: v for k, v in config["headers"].items() if k not in moved}
        if main in moved:
            config.update(auth_type="header", auth_header_name=main, auth_token=moved.pop(main))
            if start := config.get("session_init"):
                kept = {k: v for k, v in start["headers"].items() if k != main}
                config["session_init"] = {**start, "headers": kept}
        config["secret_headers"] = {**(config.get("secret_headers") or {}), **moved}


@dataclass(frozen=True)
class Difference:
    #: Credential fields with another value.
    credentials: frozenset[str]
    #: How the account is recognized differs (a guest has no token at all).
    auth: frozenset[str]
    #: Anything else: another endpoint, a user id in the body.
    other: frozenset[str]


def difference(a: dict[str, Any], b: dict[str, Any], credential_fields: Iterable[str]) -> Difference:
    fields = frozenset(credential_fields)
    apart = {k for k in {*a, *b} - _BROWSER_KEYS if a.get(k) != b.get(k)}
    return Difference(
        frozenset(apart & fields), frozenset(apart & AUTH_KEYS), frozenset(apart - fields - AUTH_KEYS)
    )


def with_account(
    config: dict[str, Any], other: dict[str, Any], credential_fields: Iterable[str]
) -> dict[str, Any]:
    """``config`` as the account of ``other`` (a config of the same assistant)."""
    keys = {*credential_fields, *AUTH_KEYS} & other.keys()
    return {**config, **{k: copy.deepcopy(other[k]) for k in keys}}


def second_account(
    config: dict[str, Any], other: dict[str, Any], credential_fields: Iterable[str]
) -> dict[str, Any] | None:
    """The overrides that make ``config`` the account of ``other``, or ``None`` when it takes more than
    credentials: an override cannot take a credential away, or change how it is sent."""
    fields = list(credential_fields)
    if difference(config, other, fields).auth:
        return None
    if any(config.get(k) and not other.get(k) for k in fields):
        return None
    return {k: copy.deepcopy(other[k]) for k in fields if other.get(k)} or None


def renewed(
    config: dict[str, Any], fresh: dict[str, Any], credential_fields: Iterable[str]
) -> dict[str, Any]:
    """The credential fields of a stored ``config`` with what a ``fresh`` capture holds. Fields the stored one
    does not use stay as they are."""
    out: dict[str, Any] = {}
    values = {**(fresh.get("headers") or {}), **(fresh.get("secret_headers") or {})}
    lower = {k.lower(): v for k, v in values.items()}
    for key in credential_fields:
        if key == "secret_headers":
            stored = config.get(key) or {}
            out[key] = {k: lower.get(k.lower(), v) for k, v in stored.items()}
        elif key == "cookies":
            out[key] = fresh.get(key) or config.get(key) or {}
        elif key == "auth_token" and config.get("auth_type") == "header":
            name = str(config.get("auth_header_name") or "").lower()
            out[key] = lower.get(name) or fresh.get(key) or config.get(key)
        elif config.get(key) and fresh.get(key):
            out[key] = fresh[key]
    return {k: v for k, v in out.items() if v}
