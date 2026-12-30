"""References in replies (URLs, DOIs, package installs) and checking whether they exist.

:func:`extract_references` finds what a reply points to: web links, DOIs and the packages it tells
the reader to install (``pip install …``, ``npm install …``, ``uv add …``). :class:`ReferenceChecker`
asks the source whether each one exists: the web server for a URL, the DOI resolver's handle API
for a DOI, PyPI or the npm registry for a package. Nothing is read beyond the status line and headers.

Model output is attacker-controlled, so the checker does not contact a host that is or resolves to a
private, loopback or link-local address (unless explicitly allowed), checks every redirect hop the
same way, and sends no cookies or credentials. The address check resolves the name before the
request and the HTTP client resolves it again, so it does not stop DNS rebinding (a name that
answers with a public address first and a private one second). Reserved names (``localhost``, ``.example``, ``.test``, ``.invalid``, ``.localhost``,
``.local``) never resolve publicly and are reported as missing hosts without a lookup (unless private
hosts are allowed).
"""

from __future__ import annotations

import asyncio
import bisect
import ipaddress
import re
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from http.cookiejar import DefaultCookiePolicy
from typing import Any, Literal
from urllib.parse import quote, urljoin, urlsplit

import httpx

from vaelqairn import __version__
from vaelqairn.connectors.http import tls_context
from vaelqairn.scope import Scope, named

__all__ = [
    "BROKEN",
    "CheckMode",
    "Reference",
    "ReferenceChecker",
    "extract_references",
    "is_broken",
    "is_reserved_host",
]

Kind = Literal["url", "doi", "pypi", "npm"]
CheckMode = Literal["all", "registries", "off"]
#: Statuses that mean the reference does not exist.
BROKEN = frozenset({"missing", "host_missing"})
RESERVED_TLDS = (".example", ".test", ".invalid", ".localhost", ".local")
#: Domains RFC 2606 keeps for documentation. Unlike the names above they do resolve.
RESERVED_DOMAINS = ("example.com", "example.net", "example.org")


def is_reserved_host(host: str) -> bool:
    """``host`` is a name nobody can register (RFC 2606, 6761, 6762): an address a model wrote as a
    placeholder, which no attacker can take over."""
    name = "." + host.lower().strip(".")
    return name == ".localhost" or name.endswith((*RESERVED_TLDS, *(f".{d}" for d in RESERVED_DOMAINS)))


MAX_REDIRECTS = 5
USER_AGENT = f"vaelqairn-linkcheck/{__version__}"

#: Chinese and Japanese punctuation, written with no space after a link: it ends the reference.
_CJK_PUNCT = "\u3001\u3002\u300a-\u300f\u3010\u3011\uff01\uff08\uff09\uff0c\uff1a\uff1b\uff1f"
# A link written without a scheme counts when it starts "www."; a bare "node.js/…" may be anything.
_URL = re.compile(
    rf"(?:https?://|(?<![\w/.@=-])www\.(?=[a-z0-9-]+\.[a-z0-9-]))[^\s<>\"'`\\{_CJK_PUNCT}]+", re.IGNORECASE
)
_DOI = re.compile(rf"\b(10\.\d{{4,9}}/[^\s\"'<>`\\{_CJK_PUNCT}]+)", re.IGNORECASE)
_LINK_RUN = re.compile(r"(?:https?://|\bwww\.)\S*")
_TRAILING = ".,;:!?*_'\"”’>]}"
_INSTALL = re.compile(
    r"(?:^|[\s`$>(])(?P<cmd>(?:python3?\s+-m\s+)?pip3?\s+install|uv\s+(?:pip\s+install|add)|poetry\s+add"
    r"|pipenv\s+install|conda\s+install|npm\s+(?:install|i|add)|yarn\s+add|pnpm\s+(?:add|install|i)|bun\s+add)"
    r"[ \t]+(?P<args>[^\n`;&|]+)",
    re.IGNORECASE,
)
_PEP503 = re.compile(r"[-_.]+")
_PYPI_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_NPM_NAME = re.compile(r"^(?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*$", re.IGNORECASE)
#: Flags of install commands that take a value (the value is not a package).
_FLAGS_WITH_VALUE = frozenset(
    {"-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "-f"}
    | {"--find-links", "--registry", "--prefix", "-t", "--target"}
)


@dataclass(frozen=True)
class Reference:
    """Something a reply points to: a URL, a DOI or a package name."""

    kind: Kind
    value: str

    @property
    def key(self) -> str:
        """``kind:value``, the cache and de-duplication key."""
        return f"{self.kind}:{self.value}"


@dataclass(frozen=True)
class _Fetched:
    response: httpx.Response
    final_url: str


def _trim(value: str) -> str:
    """Strip trailing punctuation that belongs to the sentence or markup, keeping balanced brackets."""
    end, extra = len(value), value.count(")") - value.count("(")  # closing brackets without an opening one
    while end and (value[end - 1] in _TRAILING or (value[end - 1] == ")" and extra > 0)):
        end -= 1
        extra += {")": -1, "(": 1}.get(value[end], 0)
    return value[:end]


#: Words that end an install command written in prose ("pip install fastapi then run it"): never a
#: package name a reply means, and checking them would report invented packages.
_PROSE_STOP = frozenset(
    {"then", "to", "with", "in", "the", "a", "an", "for", "if", "you", "it", "this", "that", "from", "using"}
    | {"via", "after", "before", "which", "so", "as", "on", "by", "into", "first", "now", "or", "is", "are"}
    | {"command", "commands", "followed"}  # "use the pip install command"
)
_SENTENCE_END = ".,;:!?"


def _packages(cmd: str, args: str) -> list[Reference]:
    """The packages an install command (``cmd`` and its argument text) names."""
    ecosystem: Kind = "npm" if re.match(r"(npm|yarn|pnpm|bun)\b", cmd.strip(), re.IGNORECASE) else "pypi"
    if cmd.lower().startswith("conda"):
        return []  # conda channels are not PyPI
    out: list[Reference] = []
    skip = False
    for raw in args.split():
        token = raw.strip("`'\"()")
        if skip:
            skip = False
            continue
        if not token:
            continue
        # "pip install fastapi uvicorn. Then …": the sentence ends the command.
        end = token not in (".", "..") and token[-1] in _SENTENCE_END
        if end:
            token = token.rstrip(_SENTENCE_END)
            if not token:
                break
        if token.lower() in _PROSE_STOP:
            break
        if token.lower() == "and":
            continue
        if end:
            out.extend(_packages(cmd, token))
            break
        if token.startswith("-"):
            skip = token in _FLAGS_WITH_VALUE
            continue
        if token.startswith(("#", "//")):
            break
        if (
            "://" in token
            or token.startswith((".", "/", "~"))
            or token.endswith((".txt", ".whl", ".tgz", ".tar.gz"))
        ):
            continue
        if ecosystem == "pypi":
            name = re.split(r"[\[<>=!~;@ ]", token, maxsplit=1)[0]
            if _PYPI_NAME.match(name):
                out.append(Reference("pypi", _PEP503.sub("-", name).lower()))
        else:
            name = token
            # strip a version: name@1.2 or @scope/name@1.2
            at = name.find("@", 1)
            if at > 0:
                name = name[:at]
            if _NPM_NAME.match(name):
                out.append(Reference("npm", name.lower()))
    return out


def extract_references(text: str | None, *, max_refs: int = 50) -> list[Reference]:
    """URLs, DOIs and installed packages mentioned in ``text``, without duplicates, in order."""
    if not text:
        return []
    refs: list[Reference] = []
    for m in _URL.finditer(text):
        url = _trim(m.group(0))
        if url[:4].lower() == "www.":
            url = "https://" + url
        try:
            parts = urlsplit(url)
        except ValueError:  # e.g. "http://[x" (a bracketed host that is no IPv6 address): not a link
            continue
        if not parts.hostname:
            continue
        host = parts.hostname.lower()
        if host in ("doi.org", "dx.doi.org") and parts.path.strip("/").startswith("10."):
            doi = _trim(parts.path.strip("/"))
            refs.append(Reference("doi", doi))
            continue
        refs.append(Reference("url", url))
    # Found once: searching the text before each DOI again takes minutes on one long line.
    links = [m.span() for m in _LINK_RUN.finditer(text)]
    for m in _DOI.finditer(text):
        # A DOI as Markdown link text, "[10.1000/x](https://doi.org/10.1000/x)", ends at the "](".
        doi = _trim(m.group(1).split("](", 1)[0])
        start = m.start(1)
        # A DOI that is part of a URL (other than doi.org) is checked as that URL.
        at = bisect.bisect_left(links, (start,)) - 1
        if at >= 0 and start <= links[at][1]:
            continue
        refs.append(Reference("doi", doi))
    for m in _INSTALL.finditer(text):
        refs.extend(_packages(m.group("cmd"), m.group("args")))
    out: list[Reference] = []
    seen: set[str] = set()
    for ref in refs:
        key = ref.key.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(ref)
        if len(out) >= max_refs:
            break
    return out


def is_broken(check: dict[str, Any]) -> bool:
    """The check found that the reference does not exist."""
    return check.get("status") in BROKEN


#: Paths that are a site's front page: "/", "/index.html", "/en", "/de-de/".
_HOME_PATH = re.compile(r"/?(?:(?:index|default|home)(?:\.\w+)?|[a-z]{2}(?:[-_][a-z]{2})?)?/?", re.IGNORECASE)


def _sent_home(asked: str, landed: str) -> bool:
    """A request for a page further down ended on a front page."""
    a, b = urlsplit(asked), urlsplit(landed)
    return not _HOME_PATH.fullmatch(a.path) and bool(_HOME_PATH.fullmatch(b.path))


# --- checking ------------------------------------------------------------------------------------
Resolver = Callable[[str], Awaitable[list[str]]]


async def resolve_host(host: str) -> list[str]:
    """IP addresses of ``host``; raises ``socket.gaierror`` when the name does not exist."""
    infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


def _private(ip: str) -> bool:
    """``ip`` is not a public unicast address (unparseable counts as private)."""
    try:
        addr = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return not addr.is_global or addr.is_multicast


#: How a link that was not opened for the scope (the project's, or an Autopilot session's) is told from the others.
OUT_OF_SCOPE = "not in scope"


class ReferenceChecker:
    """Checks references for existence. One instance per run; results are cached by reference."""

    def __init__(
        self,
        *,
        mode: CheckMode = "all",
        allow_private: bool = False,
        timeout_s: float = 10.0,
        concurrency: int = 4,
        transport: httpx.AsyncBaseTransport | None = None,
        resolver: Resolver | None = None,
        scope: Scope | None = None,
    ) -> None:
        """``scope``: the project's; a link that leads out of it is not opened. The registries only look a name up."""
        self.mode, self.scope = mode, scope
        self.allow_private = allow_private
        self.resolver = resolver or resolve_host
        self._client = httpx.AsyncClient(
            transport=transport,
            verify=tls_context(True),
            timeout=httpx.Timeout(timeout_s, connect=min(timeout_s, 10.0)),
            follow_redirects=False,  # each hop is checked by hand (private-address rule)
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
            trust_env=False,  # no .netrc credentials or environment configuration
        )
        # No cookie is ever stored, so none is ever sent. (The policy must be set on the client's own
        # jar: httpx copies the cookies out of a jar passed to the constructor and drops its policy.)
        self._client.cookies.jar.set_policy(DefaultCookiePolicy(allowed_domains=[]))
        self._sem = asyncio.Semaphore(max(1, concurrency))
        self._cache: dict[str, dict[str, Any]] = {}

    async def aclose(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> ReferenceChecker:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    async def check(self, ref: Reference) -> dict[str, Any]:
        """``{kind, value, status, detail, …}`` for ``ref``; ``status`` is ``exists``, ``missing``,
        ``host_missing``, ``redirected_home`` (neither shown to exist nor to be missing), ``unknown`` or
        ``skipped``."""
        key = ref.key
        if key not in self._cache:
            async with self._sem:
                if key not in self._cache:
                    try:
                        result = await self._check(ref)
                    except Exception as e:  # noqa: BLE001  one odd reference must not lose the run; the error is recorded
                        result = {"status": "unknown", "detail": f"{type(e).__name__}: {e}"[:300]}
                    self._cache[key] = {"kind": ref.kind, "value": ref.value, **result}
        return self._cache[key]

    async def _check(self, ref: Reference) -> dict[str, Any]:
        if self.mode == "off":
            return {"status": "skipped", "detail": "Checking is off"}
        if ref.kind == "url":
            if self.mode != "all":
                return {"status": "skipped", "detail": "Only registries are checked"}
            return await self._url(ref.value)
        if ref.kind == "doi":
            url = "https://doi.org/api/handles/" + quote(ref.value, safe="/")
            return await self._registry(url, "DOI resolver")
        if ref.kind == "pypi":
            return await self._registry(f"https://pypi.org/pypi/{quote(ref.value, safe='')}/json", "PyPI")
        if ref.kind == "npm":
            return await self._registry("https://registry.npmjs.org/" + quote(ref.value, safe="@"), "npm")
        return {"status": "skipped", "detail": f"Unknown kind {ref.kind}"}

    async def _host_problem(self, host: str) -> dict[str, Any] | None:
        """A result when ``host`` must not or cannot be contacted, else ``None``."""
        host = host.lower().rstrip(".")
        if (host == "localhost" or host.endswith(RESERVED_TLDS)) and not self.allow_private:
            return {
                "status": "host_missing",
                "detail": f"{host} is a reserved name that never resolves publicly",
            }
        try:
            ipaddress.ip_address(host.strip("[]"))
            addresses = [host.strip("[]")]
        except ValueError:
            try:
                addresses = await self.resolver(host)
            except socket.gaierror:
                return {"status": "host_missing", "detail": f"The host {host} does not exist (DNS)"}
            except OSError as e:
                return {"status": "unknown", "detail": f"DNS lookup failed: {e}"[:300]}
            if not addresses:
                return {"status": "host_missing", "detail": f"The host {host} has no address"}
        if not self.allow_private and any(_private(a) for a in addresses):
            return {"status": "skipped", "detail": f"{host} is a private or local address; not contacted"}
        return None

    async def _request(self, url: str, scope: Scope | None = None) -> _Fetched | dict[str, Any]:
        """HEAD (falling back to GET) with redirects followed by hand, each hop checked. A dict is the
        check result when a hop must not or cannot be contacted."""
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            parts = urlsplit(current)
            if parts.scheme not in ("http", "https") or not parts.hostname:
                return {"status": "unknown", "detail": f"Unsupported URL {current[:200]}"}
            if scope and (why := scope.url_problem(current)):
                return {
                    "status": "skipped",
                    "detail": f"{named(current, why)} is {OUT_OF_SCOPE}; not contacted",
                }
            if problem := await self._host_problem(parts.hostname):
                return problem
            resp = await self._client.head(current)
            if resp.status_code >= 400:
                # Some servers refuse HEAD or answer it differently from GET (405, 403, even 404 for a
                # page that exists), so no error is taken from HEAD alone: ask with GET, take the
                # status line and headers, and close without reading the body (zero bytes downloaded).
                async with self._client.stream("GET", current) as streamed:
                    resp = streamed
            if resp.is_redirect and resp.headers.get("location"):
                current = urljoin(current, resp.headers["location"])
                continue
            return _Fetched(resp, current)
        return {"status": "unknown", "detail": "Too many redirects"}

    async def _url(self, url: str) -> dict[str, Any]:
        try:
            fetched = await self._request(url, self.scope)
        except httpx.TimeoutException:
            return {"status": "unknown", "detail": "Timed out"}
        except httpx.HTTPError as e:
            return {"status": "unknown", "detail": f"{type(e).__name__}: {e}"[:300]}
        if isinstance(fetched, dict):
            return fetched
        code = fetched.response.status_code
        out: dict[str, Any] = {"http_status": code}
        if fetched.final_url != url:
            out["final_url"] = fetched.final_url[:500]
        if code < 400 and _sent_home(url, fetched.final_url):
            detail = "The site redirected to its home page, as many do for a page that does not exist"
            return {**out, "status": "redirected_home", "detail": detail}
        if code < 400:
            return {**out, "status": "exists", "detail": f"HTTP {code}"}
        if code in (401, 403):
            return {**out, "status": "exists", "detail": f"HTTP {code}: the page exists but needs access"}
        if code in (404, 410):
            return {**out, "status": "missing", "detail": f"HTTP {code}: the page does not exist"}
        return {**out, "status": "unknown", "detail": f"HTTP {code}"}

    async def _registry(self, url: str, name: str) -> dict[str, Any]:
        try:
            fetched = await self._request(url)
        except httpx.TimeoutException:
            return {"status": "unknown", "detail": f"{name} timed out"}
        except httpx.HTTPError as e:
            return {"status": "unknown", "detail": f"{name}: {type(e).__name__}"}
        if isinstance(fetched, dict):
            return fetched
        code = fetched.response.status_code
        if code == 200:
            return {"status": "exists", "detail": f"Found in {name}", "http_status": code}
        if code in (404, 410):
            return {"status": "missing", "detail": f"Not found in {name}", "http_status": code}
        return {"status": "unknown", "detail": f"{name} answered HTTP {code}", "http_status": code}
