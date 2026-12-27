"""Which hosts a project may test, and an Autopilot session may reach.

A project's :class:`ScopeSettings` name the hosts that are in scope, and those that never are. They hold in three
places: a run or chat on a target elsewhere does not start (:func:`target_problem`), the connectors' HTTP clients
refuse every request that leaves the scope, a redirect included (``connectors.http.HttpFactory``), and a session's
browser stays inside (:mod:`vaelqairn.browser.scope`)."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, override
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator

DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}

OUT_OF_SCOPE = "The host is not in scope."
EXCLUDED = "The host is excluded from the scope."
OWN_ADDRESS = "This is Vaelqairn itself."

_NAME = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)(\.(?!-)[a-z0-9_-]{1,63}(?<!-))*\.?$")
_EXAMPLE = "Write app.example.com, *.example.com or localhost:3000."


class ScopeError(ValueError):
    """A scope entry that cannot be used; the message is for the user."""


def _host(name: str) -> str:
    """A host name as it is compared: lower case, and an international one in the ASCII form it is sent in."""
    name = name.lower().strip("[]").rstrip(".")
    if name.isascii():
        return name
    try:
        return httpx.URL(f"http://{name}").raw_host.decode("ascii")
    except httpx.InvalidURL:
        return name


@dataclass(frozen=True)
class HostRule:
    """Hosts by name: ``app.example.com`` (ports 80 and 443), ``localhost:3000``, or ``*.example.com`` for every
    subdomain, though not ``example.com`` itself."""

    host: str
    port: int | None = None
    subdomains: bool = False

    def names(self, host: str) -> bool:
        return host.endswith(f".{self.host}") if self.subdomains else host == self.host

    def allows(self, host: str, port: int) -> bool:
        return self.names(host) and (port == self.port if self.port is not None else port in (80, 443))

    def excludes(self, host: str, port: int) -> bool:
        """As an exclusion, a rule without a port means every port."""
        return self.names(host) and self.port in (None, port)

    def shuts_out(self, other: HostRule) -> bool:
        """As an exclusion: whether nothing of what ``other`` allows is left."""
        if self.port not in (None, other.port):
            return False
        return self.names(other.host) if not other.subdomains else self._over(other)

    def _over(self, other: HostRule) -> bool:
        """Whether this wildcard takes in every subdomain the other one does."""
        return self.subdomains and (self.host == other.host or self.names(other.host))

    def covers(self, other: HostRule) -> bool:
        """Whether everything ``other`` allows is allowed by this rule as well."""
        if other.port != self.port and not (self.port is None and other.port in (80, 443)):
            return False
        return self._over(other) if other.subdomains else self.names(other.host)

    @override
    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{'*.' if self.subdomains else ''}{host}{f':{self.port}' if self.port is not None else ''}"


def parse_rule(entry: str) -> HostRule:
    """A rule from what a user types: a host, ``host:port``, ``*.domain`` or a whole URL."""
    text = entry.strip().lower()
    if "://" in text:
        text = scope_entry(text)
    subdomains = text.startswith("*.")
    try:
        parts = urlsplit(f"//{text.removeprefix('*.')}")
        host, port = _host(parts.hostname or ""), parts.port
    except ValueError:
        raise ScopeError(f"“{entry.strip()}” is not a host. {_EXAMPLE}") from None
    if parts.path or not (":" in host or _NAME.match(host)):
        raise ScopeError(f"“{entry.strip()}” is not a host. {_EXAMPLE}")
    if subdomains and "." not in host:
        raise ScopeError(f"“{entry.strip()}” would allow far too much. Name the domain, like *.example.com.")
    return HostRule(host, port, subdomains)


def host_port(url: str) -> tuple[str, int] | None:
    """The host and port a URL leads to; ``None`` for one that leads nowhere."""
    try:
        parts = urlsplit(url)
        port = parts.port or DEFAULT_PORTS.get(parts.scheme)
    except ValueError:
        return None
    return (_host(parts.hostname), port) if parts.hostname and port else None


def scope_entry(url: str) -> str:
    """The scope a start URL implies: its host, with the port when it is not a standard one."""
    found = host_port(url)
    if found is None or urlsplit(url).scheme not in ("http", "https"):
        raise ScopeError(f"“{url.strip()}” is not a web address. Write https://app.example.com.")
    return _named(*found)


def _named(host: str, port: int) -> str:
    return str(HostRule(host, None if port in (80, 443) else port))


def is_loopback(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def is_private(host: str) -> bool:
    """A name or address of this machine or a private network (as far as it can be told without resolving it)."""
    if is_loopback(host):
        return True
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        return "." not in host


def _rules(entries: Iterable[str]) -> tuple[HostRule, ...]:
    return tuple(dict.fromkeys(parse_rule(e) for e in entries if e.strip()))


def tidy(entries: Iterable[str]) -> list[str]:
    """Scope entries as they are stored: each once, URLs reduced to their host (:class:`ScopeError`)."""
    return [str(r) for r in _rules(entries)]


class Scope:
    """The hosts that may be reached: those of ``entries`` (``None``: every host), without those of ``excluded``,
    and only what ``within`` (the project's scope, for a session of it) allows as well. ``own_port``: the port of
    this Vaelqairn app, which no entry allows on this machine."""

    def __init__(
        self,
        entries: Iterable[str] | None,
        own_port: int | None = None,
        *,
        excluded: Iterable[str] = (),
        within: Scope | None = None,
    ) -> None:
        self.rules = None if entries is None else _rules(entries)
        self.excluded = _rules(excluded)
        self.own_port, self.within = own_port, within

    @override
    def __str__(self) -> str:
        allowed = "every host" if self.rules is None else ", ".join(str(r) for r in self.rules)
        allowed += f", except {', '.join(str(r) for r in self.excluded)}" if self.excluded else ""
        return allowed + (f" (within {self.within})" if self.within else "")

    def problem(self, host: str, port: int) -> str:
        """Why this address is refused; empty: it is in scope."""
        host = _host(host)
        if port == self.own_port and is_loopback(host):
            return OWN_ADDRESS
        if any(r.excludes(host, port) for r in self.excluded):
            return EXCLUDED
        if self.rules is not None and not any(r.allows(host, port) for r in self.rules):
            return OUT_OF_SCOPE
        return self.within.problem(host, port) if self.within else ""

    def allows(self, url: str) -> bool:
        found = host_port(url)
        return found is not None and not self.problem(*found)

    def entry_problem(self, entry: str) -> str:
        """Why a host, wildcard or URL is not wholly in scope; empty: it is (:class:`ScopeError`: it is none)."""
        if "://" in entry:
            found = host_port(entry)
            return self.problem(*found) if found else OUT_OF_SCOPE
        rule = parse_rule(entry)
        if any(x.shuts_out(rule) for x in self.excluded):
            return EXCLUDED
        if self.rules is not None and not any(r.covers(rule) for r in self.rules):
            return OUT_OF_SCOPE
        return self.within.entry_problem(entry) if self.within else ""


class ScopeSettings(BaseModel):
    """What a project may test. Without hosts, everything that is not excluded is in scope."""

    model_config = ConfigDict(extra="forbid")

    hosts: list[str] = Field(default_factory=list, max_length=200)
    #: Hosts that are out of scope although an entry of ``hosts`` covers them.
    excluded: list[str] = Field(default_factory=list, max_length=200)

    @field_validator("hosts", "excluded")
    @classmethod
    def _tidy(cls, v: list[str]) -> list[str]:
        return tidy(v)

    def limit(self) -> Scope | None:
        """The scope to keep to; ``None``: the project sets none."""
        if not self.hosts and not self.excluded:
            return None
        return Scope(self.hosts or None, excluded=self.excluded)


def scope_of(stored: Mapping[str, Any] | None) -> ScopeSettings:
    """A project's scope from its column."""
    return ScopeSettings.model_validate(dict(stored or {}))


class SessionScope(ScopeSettings):
    """The scope of an Autopilot session on a web application, recorded with its runs and chats (no secrets)."""

    hosts: list[str] = Field(default_factory=list, max_length=1000)
    excluded: list[str] = Field(default_factory=list, max_length=1000)


def narrowed(limit: Scope | None, session: Mapping[str, Any] | None) -> Scope | None:
    """What is in the project's scope ``limit`` and, for a run or chat of a session, in the session's recorded one
    as well. A recorded scope can only narrow."""
    own = SessionScope.model_validate(dict(session or {}))
    if not own.hosts and not own.excluded:
        return limit
    return Scope(own.hosts or None, excluded=own.excluded, within=limit)


# --- targets ------------------------------------------------------------------------------------------------
_ADDRESS_KEYS = frozenset({"url", "urls", "endpoint", "api_base"})
#: Parts of a request that may quote an address without sending anything there.
_CONTENT_KEYS = frozenset({"body", "headers", "secret_headers", "query", "cookies", "variables"})


def addresses_of(config: Any, key: str = "") -> list[str]:
    """The absolute addresses a connector configuration sends to, at any depth: its base address, and those of its
    setup and upload requests. A proxy only passes requests on, and an address whose host comes from a variable is
    known only when it is used."""
    out: list[str] = []
    if isinstance(config, Mapping):
        for k, v in config.items():
            if k not in _CONTENT_KEYS and k != "proxy_url":
                out += addresses_of(v, str(k))
    elif isinstance(config, (list, tuple)):
        for v in config:
            out += addresses_of(v, key)
    elif isinstance(config, str) and (key in _ADDRESS_KEYS or key.endswith("_url")):
        found = host_port(config.strip())
        if found and "{" not in found[0]:
            out.append(config.strip())
    return list(dict.fromkeys(out))


def refusal(what: str, address: str, why: str) -> str:
    """Why something does not start, for the user."""
    found = host_port(address)
    host = _named(*found) if found else address
    state = "excluded from" if why == EXCLUDED else "not in"
    return (
        f"{what} {host}, which is {state} the scope of this project. Change the scope on the project's "
        "Overview page, or work in another project."
    )


def target_problem(limit: Scope | None, name: str, config: Mapping[str, Any]) -> str:
    """Why a target may not be tested in a project; empty: it may. ``config``: with ``${ENV:NAME}`` resolved."""
    if limit is None:
        return ""
    for address in addresses_of(config):
        if (found := host_port(address)) and (why := limit.problem(*found)):
            return refusal(f"“{name}” sends to", address, why)
    return ""
