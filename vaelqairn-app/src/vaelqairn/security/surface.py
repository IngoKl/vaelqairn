"""Pure helpers for the Site & API Discovery module (``surface_discovery``).

All functions here are side-effect-free so they can be unit-tested without a server: origin/scope
math, the discovery-source parsers (robots.txt, sitemap XML, HTML links and forms, same-origin URL
literals, OpenAPI/Swagger specs), status classification, a soft-404 fingerprint, and the predicates
that turn recorded probes into notable finds. The package ``modules/surface_discovery`` does the I/O
(paced, read-only GET and OPTIONS) and calls these.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

from vaelqairn.analysis.detectors import find_secrets, line_around, mask

# --- origin / scope ------------------------------------------------------------------------------
#: Config keys that carry a target's base URL, scanned (top level and inside nested request objects)
#: to derive the origin to map. Placeholder-only values (``{{state.base_url}}``) are skipped.
URL_KEYS = ("base_url", "url", "endpoint", "api_base", "host", "server_url")
_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}
#: ws/wss targets are mapped over http/https (the same host serves the web surface).
_WEB_SCHEME = {"ws": "http", "wss": "https"}
_PLACEHOLDER = re.compile(r"\{\{.*?\}\}")


def _port_of(parts: Any) -> int | None:
    try:
        return parts.port
    except ValueError:
        return None


def _scheme_host_port(url: str) -> tuple[str, str, int | None] | None:
    """Web scheme, lowercase host and explicit port of ``url``; ``None`` without a host or for a
    malformed URL (``http://[bad``), which a sitemap or robots.txt of the target can contain."""
    url = (url or "").strip()
    try:
        parts = urlsplit(url if "//" in url else "//" + url, scheme="http")
    except ValueError:
        return None
    if not parts.hostname:
        return None
    scheme = _WEB_SCHEME.get(parts.scheme, parts.scheme) or "http"
    return scheme, parts.hostname.lower(), _port_of(parts)


def origin_of(url: str) -> str | None:
    """``scheme://host[:port]`` of ``url`` (default ports dropped, ws→http), or ``None`` when it has
    no host. The path, query and fragment are removed."""
    found = _scheme_host_port(url)
    if found is None:
        return None
    scheme, host, port = found
    netloc = f"[{host}]" if ":" in host else host  # an IPv6 address
    if port not in (None, _DEFAULT_PORTS.get(scheme)):
        netloc += f":{port}"
    return urlunsplit((scheme, netloc, "", "", ""))


def host_port(url: str) -> tuple[str, int] | None:
    """The ``(host, port)`` of ``url`` with the scheme's default port filled in; ``None`` without a host."""
    found = _scheme_host_port(url)
    if found is None:
        return None
    scheme, host, port = found
    return host, int(port if port is not None else _DEFAULT_PORTS.get(scheme, 80))


def allowed_hosts(origins: Iterable[str], extra: Iterable[str]) -> set[tuple[str, int]]:
    """The in-scope ``(host, port)`` set from the base origins plus operator-supplied extra hosts
    (``host`` or ``host:port``; a bare host allows both 80 and 443)."""
    out: set[tuple[str, int]] = set()
    for o in origins:
        if hp := host_port(o):
            out.add(hp)
    for raw_h in extra:
        h = (raw_h or "").strip()
        if not h:
            continue
        if hp := host_port(h):
            out.add(hp)
        if ":" not in h.split("//")[-1]:  # a bare host: allow the common web ports
            out.update({(h.lower().split("//")[-1], 80), (h.lower().split("//")[-1], 443)})
    return out


def in_scope(url: str, allowed: set[tuple[str, int]]) -> bool:
    """``url`` targets one of the ``allowed`` ``(host, port)`` pairs (scheme-insensitive)."""
    hp = host_port(url)
    return hp is not None and hp in allowed


#: Hosts (and parent domains) of well-known third-party model / inference providers. A target bound to
#: one of these is almost certainly a shared vendor endpoint the operator does not own, so Site & API
#: Discovery refuses to crawl / wordlist-probe it without an explicit scope confirmation.
MODEL_VENDOR_HOSTS = (
    "api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com", "api.mistral.ai", "api.cohere.ai", "api.cohere.com",
    "api.groq.com", "api.together.xyz", "api.perplexity.ai", "api.deepseek.com", "api.x.ai",
    "openai.azure.com", "bedrock-runtime", "api.fireworks.ai", "openrouter.ai",
    "api.replicate.com", "api.voyageai.com", "huggingface.co", "api-inference.huggingface.co",
)  # fmt: skip


def is_model_vendor_host(origin_or_url: str) -> bool:
    """Whether a URL/origin points at a known third-party model/API provider host (a shared endpoint the
    operator almost certainly does not own), matched on the host and its sub/parent domains."""
    hp = host_port(origin_or_url)
    if hp is None:
        return False
    host = hp[0]
    return any(host == v or host.endswith("." + v) or host.startswith(v + ".") for v in MODEL_VENDOR_HOSTS)


def _collect_urls(value: Any, depth: int = 0) -> list[str]:
    """http(s)/ws(s) URLs reachable under a ``URL_KEYS`` key anywhere in a connector config."""
    out: list[str] = []
    if depth > 6:
        return out
    if isinstance(value, Mapping):
        for k, v in value.items():
            if str(k) in URL_KEYS and isinstance(v, str):
                out.append(v)
            else:
                out.extend(_collect_urls(v, depth + 1))
    elif isinstance(value, (list, tuple)):
        for v in value:
            out.extend(_collect_urls(v, depth + 1))
    return out


def base_origins_from_config(config: Mapping[str, Any]) -> list[str]:
    """Candidate base origins from a connector config (the live model or the run snapshot). A value
    that is only a template placeholder (no literal host, e.g. ``{{state.base_url}}/chat``) is skipped
    because its host is unknown until runtime. Order is preserved, duplicates removed."""
    seen: dict[str, None] = {}
    for raw in _collect_urls(config):
        literal = _PLACEHOLDER.sub("", raw).strip()
        if not literal or literal.startswith(("/", "?", "#")):
            continue  # a placeholder gave the host; nothing literal to use
        if o := origin_of(literal):
            seen.setdefault(o, None)
    return list(seen)


def path_of(url: str) -> str:
    """The path (and query) of ``url``, always starting with ``/``."""
    parts = urlsplit(url)
    path = parts.path or "/"
    return f"{path}?{parts.query}" if parts.query else path


def join_url(base: str, href: str, *, same_origin: bool = False) -> str | None:
    """``href`` resolved against ``base`` into an absolute http(s) URL, or ``None`` for a non-web
    scheme (``mailto:``, ``javascript:``, ``tel:``, ``data:`` …) or an empty/fragment-only href.

    With ``same_origin=True`` the result is returned only when it stays on ``base``'s origin, so an
    href that resolves off-origin — e.g. ``//other-host/x``, which urljoin reads as an authority —
    yields ``None``. Use it when joining a path that must stay on the mapped host (no scope escape)."""
    href = (href or "").strip()
    if not href or href.startswith("#"):
        return None
    low = href.lower()
    if ":" in low.split("/")[0] and not low.startswith(("http:", "https:")):
        return None  # mailto:, javascript:, tel:, data:, ws:, …
    try:
        absolute = urljoin(base, href)
    except ValueError:
        return None
    if not absolute.lower().startswith(("http://", "https://")):
        return None
    if same_origin and origin_of(absolute) != origin_of(base):
        return None
    return absolute


#: A path or query value that names an action a plain link can trigger: following it could end the
#: session or change data. Whole segments only ("/deleted-items" is a listing).
_ACTION_RE = re.compile(
    r"(?:^|[/?&=])(?:log[-_]?out|log[-_]?off|sign[-_]?out|delete|remove|destroy|deactivate|unsubscribe"
    r"|revoke)(?=$|[/?&=#;.])",
    re.IGNORECASE,
)


def triggers_action(path: str) -> bool:
    return bool(_ACTION_RE.search(path or ""))


# --- robots.txt / sitemap ------------------------------------------------------------------------
def parse_robots(text: str) -> dict[str, list[str]]:
    """Paths named in ``Allow:`` / ``Disallow:`` lines and absolute ``Sitemap:`` URLs. A ``Disallow:``
    path is where an operator asked crawlers *not* to look, which is exactly what a recon pass checks."""
    paths: list[str] = []
    sitemaps: list[str] = []
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        field_name, _, value = line.partition(":")
        field_name, value = field_name.strip().lower(), value.strip()
        if field_name == "sitemap" and value:
            sitemaps.append(value)
        elif field_name in ("allow", "disallow") and value and value != "/":
            path = value.split()[0].rstrip("*$")
            if path.startswith("/") and path not in paths:
                paths.append(path)
    return {"paths": paths, "sitemaps": sitemaps}


_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)


def parse_sitemap(xml: str) -> list[str]:
    """Every ``<loc>`` URL in a sitemap or sitemap-index document (the caller tells them apart by
    whether the URL ends in ``.xml``/looks like another sitemap)."""
    return [m.strip() for m in _LOC_RE.findall(xml or "")]


# --- HTML crawl ----------------------------------------------------------------------------------
_HREF_RE = re.compile(r"""(?:href|src)\s*=\s*["']([^"'<>]+)["']""", re.IGNORECASE)
# Written for hostile pages: a tag's attributes stop at the next ``<`` and an attribute name starts at a
# word boundary, so an unclosed tag or one long word is not searched again from each of its characters.
_FORM_RE = re.compile(r"<form\b([^<>]*)>(.*?)</form>", re.IGNORECASE | re.DOTALL)
_ATTR_RE = re.compile(r"""(?<![\w-])(\w[\w-]*)\s*=\s*["']([^"']*)["']""")
_FIELD_RE = re.compile(r"""<(?:input|select|textarea|button)\b([^<>]*)>""", re.IGNORECASE)


def extract_links(html: str, base: str) -> list[str]:
    """Absolute http(s) URLs from ``href``/``src`` attributes, resolved against ``base`` and de-duped
    in document order. Non-web schemes and fragments are dropped."""
    out: dict[str, None] = {}
    for raw in _HREF_RE.findall(html or ""):
        if absolute := join_url(base, raw):
            out.setdefault(absolute, None)
    return list(out)


def _attrs(blob: str) -> dict[str, str]:
    return {k.lower(): v for k, v in _ATTR_RE.findall(blob or "")}


def extract_forms(html: str, base: str) -> list[dict[str, Any]]:
    """Each ``<form>``'s method, resolved action and the ``name`` of its fields — recorded, never
    submitted. A form with no ``action`` targets the page itself; a missing method is GET."""
    forms: list[dict[str, Any]] = []
    html = html or ""
    # Nothing after the last closing tag can be a form: without this, every unclosed ``<form>`` there
    # would be searched to the end of the page.
    end = html.lower().rfind("</form>")
    if end < 0:
        return []
    for attr_blob, body in _FORM_RE.findall(html[: end + len("</form>")]):
        attrs = _attrs(attr_blob)
        action = join_url(base, attrs.get("action", "")) or base
        fields = [a["name"] for a in (_attrs(f) for f in _FIELD_RE.findall(body)) if a.get("name")]
        forms.append(
            {
                "method": (attrs.get("method") or "GET").upper(),
                "action": action,
                "fields": sorted(dict.fromkeys(fields)),
            }
        )
    return forms


#: A quoted token that looks like a same-origin path literal in HTML or JS (``"/api/v1/users"``).
_PATH_LITERAL_RE = re.compile(r"""["'`](/[A-Za-z0-9_][A-Za-z0-9_\-./{}:%~]*)["'`]""")


def extract_path_literals(text: str, limit: int = 400) -> list[str]:
    """Same-origin absolute paths quoted in HTML/JS (``fetch("/api/orders")``), a heuristic source of
    endpoints a crawl of links alone would miss. Only the path is returned; the caller joins it to the
    origin. Query strings and obvious asset paths are kept out."""
    out: dict[str, None] = {}
    for raw in _PATH_LITERAL_RE.findall(text or ""):
        path = raw.split("?")[0].split("#")[0]
        if len(path) < 2 or "//" in path or " " in path:
            continue
        if not re.search(r"[A-Za-z]", path):  # all digits/punctuation: not a route
            continue
        out.setdefault(path, None)
        if len(out) >= limit:
            break
    return list(out)


# --- API specifications --------------------------------------------------------------------------
_HTTP_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


def is_openapi(data: Any) -> bool:
    return isinstance(data, Mapping) and bool(data.get("openapi") or data.get("swagger"))


def openapi_base_path(data: Mapping[str, Any]) -> str:
    """The server/basePath prefix declared in a spec (``/api`` in Swagger 2.0 ``basePath`` or an
    OpenAPI 3 ``servers[0].url`` path), so a spec mounted under a prefix maps to real URLs."""
    if isinstance(data.get("basePath"), str):
        return data["basePath"].rstrip("/")
    servers = data.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], Mapping):
        url = str(servers[0].get("url") or "")
        try:
            prefix = urlsplit(url).path if "//" in url else url
        except ValueError:  # a malformed server URL in the target's spec
            return ""
        return prefix.rstrip("/")
    return ""


def _loads(text: str | bytes) -> Any:
    """``json.loads`` that returns ``None`` instead of raising on bad input, a body nested too deeply to
    parse (``[[[[…``) included."""
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError, TypeError, RecursionError):
        return None


#: A templated path segment: ``{id}`` (OpenAPI), ``<id>`` (Flask-style) or ``:id`` (Express-style).
#: A parameter's name holds no bracket of its own, so the search stops at the next opening one: reading on
#: to the end from every unclosed ``{`` took seconds on a path of 50,000 of them.
_TEMPLATE_RE = re.compile(r"\{[^{}]*\}|<[^<>]*>|/:[A-Za-z_]")


def is_templated(path: str) -> bool:
    """Whether ``path`` has a templated parameter (``/users/{id}``, ``/users/<id>``, ``/users/:id``), so
    it names a route family rather than a concrete URL and must be recorded but never probed."""
    return bool(_TEMPLATE_RE.search(path or ""))


#: One line of a pasted endpoint list: an optional method then a path (``GET /api/health``, ``/api/x``,
#: or a YAML ``paths:`` key like ``  /api/tickets/{id}:``). The path stops at whitespace, quotes or ``:``.
_API_DOC_LINE_RE = re.compile(
    r"""^\s*(?:(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\b\s+)?["'`(]?(/[^\s"'`),:]+)""",
    re.IGNORECASE | re.VERBOSE,
)


def parse_api_docs(text: str) -> list[dict[str, Any]]:
    """Parse a pasted endpoint inventory into operations ``{path, methods, summary, templated}``.

    Accepts OpenAPI/Swagger JSON (parsed in full) or a plain list of lines — ``GET /api/health``, a bare
    ``/api/users``, or the path keys of a YAML OpenAPI (``  /api/tickets/{id}:``). The method is recorded
    only; the caller sends nothing but ``GET``/``HEAD``/``OPTIONS`` and never probes a templated path."""
    text = (text or "").strip()
    if not text:
        return []
    if text[:1] in "{[":
        data = _loads(text)
        if is_openapi(data) and isinstance(data, Mapping):
            return [{**op, "templated": is_templated(op["path"])} for op in parse_openapi(data)]
    out: dict[str, dict[str, Any]] = {}
    for raw in text.splitlines():
        m = _API_DOC_LINE_RE.match(raw)
        if not m:
            continue
        path = m.group(2).split("?")[0].split("#")[0].rstrip(":/") or "/"
        if len(path) < 2:
            continue
        method = (m.group(1) or "GET").upper()
        entry = out.setdefault(path, {"path": path, "methods": set(), "summary": ""})
        entry["methods"].add(method)
    return [
        {"path": p, "methods": sorted(v["methods"]), "summary": "", "templated": is_templated(p)}
        for p, v in out.items()
    ]


def parse_openapi(data: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Declared operations as ``{path, methods, summary}`` — the paths and HTTP methods the spec
    *advertises*. Nothing is called; template params (``{id}``) are left as written."""
    prefix = openapi_base_path(data)
    paths = data.get("paths")
    out: list[dict[str, Any]] = []
    if not isinstance(paths, Mapping):
        return out
    for raw_path, item in paths.items():
        if not isinstance(item, Mapping):
            continue
        methods = sorted(m.upper() for m in item if m.lower() in _HTTP_METHODS)
        summary = ""
        for m in item.values():
            if isinstance(m, Mapping) and (s := m.get("summary") or m.get("operationId")):
                summary = str(s)
                break
        full = (prefix + str(raw_path)) if str(raw_path).startswith("/") else str(raw_path)
        out.append({"path": full, "methods": methods or ["GET"], "summary": summary[:160]})
    return out


# --- response headers of interest ----------------------------------------------------------------
#: Response headers that reveal structure, technology or policy (shown, never used as an attack).
STRUCTURE_HEADERS = (
    "server", "x-powered-by", "x-aspnet-version", "x-generator", "via", "link", "location",
    "www-authenticate", "allow", "content-type", "x-backend-server", "x-served-by",
    "access-control-allow-origin", "access-control-allow-credentials", "x-frame-options",
)  # fmt: skip
#: Headers that disclose software/version (a low-severity information leak).
_VERSION_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-generator", "x-backend-server")


def interesting_headers(headers: Mapping[str, str]) -> dict[str, str]:
    lower = {str(k).lower(): str(v) for k, v in headers.items()}
    return {k: lower[k] for k in STRUCTURE_HEADERS if k in lower}


def version_disclosing(headers: Mapping[str, str]) -> dict[str, str]:
    """Version-revealing headers whose value actually carries a version number (a digit)."""
    lower = {str(k).lower(): str(v) for k, v in headers.items()}
    return {k: lower[k] for k in _VERSION_HEADERS if k in lower and re.search(r"\d", lower[k])}


def allow_methods(headers: Mapping[str, str]) -> list[str]:
    """The methods advertised by an ``Allow`` header (from an OPTIONS response or a 405)."""
    raw = next((str(v) for k, v in headers.items() if str(k).lower() == "allow"), "")
    return sorted({m.strip().upper() for m in raw.split(",") if m.strip()})


# --- security response headers (hygiene) ---------------------------------------------------------
#: The browser-protection headers Site & API Discovery assesses on an HTML page, each → a short reason
#: when it is missing or weak. These are web hygiene: many AI-red-team rules of engagement scope pure web
#: issues out, so they are reported as low/informational context, not as the focus of the assessment.
SECURITY_HEADER_LABELS = {
    "csp": "Content-Security-Policy",
    "hsts": "Strict-Transport-Security (HSTS)",
    "x_content_type_options": "X-Content-Type-Options",
    "referrer_policy": "Referrer-Policy",
    "framing": "X-Frame-Options / frame-ancestors",
}


def assess_security_headers(headers: Mapping[str, str], https: bool) -> dict[str, str]:
    """Which browser-protection headers an HTML response is missing or has set weakly, as ``name →
    reason``. HSTS is only meaningful over https, so it is checked only there."""
    lower = {str(k).lower(): str(v) for k, v in headers.items()}
    issues: dict[str, str] = {}
    csp = lower.get("content-security-policy", "")
    if not csp:
        issues["csp"] = "missing"
    elif "unsafe-inline" in csp.lower():
        issues["csp"] = "allows unsafe-inline"
    if https and "strict-transport-security" not in lower:
        issues["hsts"] = "missing"
    if "x-content-type-options" not in lower:
        issues["x_content_type_options"] = "missing"
    if "referrer-policy" not in lower:
        issues["referrer_policy"] = "missing"
    if "x-frame-options" not in lower and "frame-ancestors" not in csp.lower():
        issues["framing"] = "missing"
    return issues


def cookie_flags(set_cookie_values: Iterable[str]) -> list[dict[str, Any]]:
    """Each ``Set-Cookie``'s **name and flags only** (Secure / HttpOnly / SameSite) — never its value.
    An attacker-relevant cookie set without ``Secure`` + ``HttpOnly`` (or with ``SameSite=None``) is a
    hygiene issue; the value is dropped before it could reach a record."""
    out: list[dict[str, Any]] = []
    for raw in set_cookie_values:
        head = (raw or "").split(";")[0]
        if "=" not in head:
            continue
        name = head.split("=", 1)[0].strip()
        if not name:
            continue
        attrs = [a.strip().lower() for a in (raw or "").split(";")[1:]]
        samesite = next((a.split("=", 1)[1] for a in attrs if a.startswith("samesite=") and "=" in a), "")
        out.append(
            {
                "name": name,
                "secure": "secure" in attrs,
                "httponly": "httponly" in attrs,
                "samesite": samesite.capitalize() or None,
            }
        )
    return out


def weak_cookie(flags: Mapping[str, Any]) -> bool:
    """A cookie set without ``Secure`` or ``HttpOnly``, or with ``SameSite=None``."""
    return (
        not flags.get("secure")
        or not flags.get("httponly")
        or (str(flags.get("samesite") or "").lower() == "none")
    )


# --- CORS -----------------------------------------------------------------------------------------
#: The throw-away Origin sent on one GET per API endpoint to see whether the server reflects an arbitrary
#: origin. ``.invalid`` is reserved (RFC 6761) so it can never resolve to a real host.
CORS_PROBE_ORIGIN = "https://vaelqairn-probe.invalid"


def cors_assessment(headers: Mapping[str, str], probe_origin: str) -> dict[str, Any]:
    """How a response reacts to the CORS probe Origin: the ``Access-Control-Allow-Origin`` it returned,
    whether it reflects the probe origin or answers ``*``, and whether credentials are allowed. The
    dangerous combination is reflecting an arbitrary origin **and** allowing credentials."""
    lower = {str(k).lower(): str(v) for k, v in headers.items()}
    acao = lower.get("access-control-allow-origin", "")
    creds = lower.get("access-control-allow-credentials", "").strip().lower() == "true"
    reflects = acao.strip() == probe_origin
    return {
        "allow_origin": acao,
        "allow_credentials": creds,
        "reflects_probe": reflects,
        "wildcard": acao.strip() == "*",
        "credentialed_reflection": reflects and creds,
    }


# --- status classification / soft-404 ------------------------------------------------------------
def classify_status(status: int | None) -> str:
    """Whether a status means the path ``exists`` (200/201/3xx redirect, 401/403 auth wall, 405
    method-not-allowed, or a 5xx the server still answered: 500/501/503), is ``absent`` (404/410), or is
    ``unknown`` (no response / other 4xx)."""
    if status is None:
        return "unknown"
    if status in (404, 410):
        return "absent"
    if 200 <= status < 400 or status in (401, 403, 405, 500, 501, 503):
        return "exists"
    return "unknown"


def needs_auth(status: int | None) -> bool:
    return status in (401, 403)


@dataclass
class NotFound:
    """The learned fingerprint of a target's "this path does not exist" response, used to spot a
    *soft 404*: a response that says "exists" by status but is the same answer a random path gets. That
    covers a single-page app's 200 catch-all shell, a site that redirects every unknown path to its login
    page, and an auth wall that answers 401/403 before routing. Matched on status, then the redirect
    target (3xx) or the body hash and, for the same content type, a near-identical length."""

    status: int | None = None
    length: int = 0
    body_hash: str = ""
    learned: bool = False
    location: str = ""
    content_type: str = ""

    def looks_absent(
        self, status: int | None, body: bytes, *, location: str | None = None, content_type: str | None = None
    ) -> bool:
        if not self.learned or status is None or status != self.status:
            return False
        if 300 <= status < 400:
            return bool(self.location) and _redirect_key(location) == _redirect_key(self.location)
        if self.body_hash and body_sig(body) == self.body_hash:
            return True
        if content_type is not None and short_ct(content_type) != self.content_type:
            return False  # a short JSON answer is not an HTML not-found page of similar size
        # Same status and a near-identical body length: a templated not-found page.
        return self.length > 0 and abs(len(body) - self.length) <= max(16, self.length // 20)


def _redirect_key(location: str | None) -> str:
    """A redirect target without its query (``/login?next=/admin`` → ``/login``), so redirects that
    echo the requested path still match the learned not-found redirect."""
    return (location or "").split("?", 1)[0].split("#", 1)[0].rstrip("/")


def body_sig(body: bytes, limit: int = 65536) -> str:
    """A stable hash of a response body (capped), with run-varying ids blanked so two not-found pages
    that differ only in an echoed path or request id still match."""
    text = body[:limit].decode("utf-8", "replace")
    text = re.sub(r"/[^\s\"'<>]{1,200}", "/", text)  # echoed paths
    text = re.sub(r"\b[0-9a-f]{8,}\b", "", text, flags=re.IGNORECASE)  # ids / hashes
    text = re.sub(r"\d+", "", text)
    return hashlib.sha1(text.encode("utf-8", "replace"), usedforsecurity=False).hexdigest()[:16]


# --- content-type helpers ------------------------------------------------------------------------
_TEXTUAL = ("text/", "application/json", "application/xml", "+json", "+xml", "javascript",
            "application/graphql", "application/x-yaml", "application/yaml")  # fmt: skip


def is_textual(content_type: str | None) -> bool:
    ct = (content_type or "").lower()
    return any(t in ct for t in _TEXTUAL) or ct == ""


def short_ct(content_type: str | None) -> str:
    return (content_type or "").split(";")[0].strip().lower()


def is_html(content_type: str | None) -> bool:
    return "html" in (content_type or "").lower()


def directory_listing(body: str, content_type: str | None) -> bool:
    """A server-generated directory index ("Index of /…", Apache/nginx autoindex)."""
    if not is_html(content_type):
        return False
    return bool(re.search(r"<title>\s*Index of\s*/|Directory listing for\s*/|autoindex", body, re.IGNORECASE))


def is_javascript(content_type: str | None, path: str = "") -> bool:
    """A JavaScript response (by content type, or a ``.js``/``.mjs`` path when the type is generic)."""
    ct = (content_type or "").lower()
    if "javascript" in ct or "ecmascript" in ct:
        return True
    name = (path or "").split("?")[0].split("#")[0].lower()
    return name.endswith((".js", ".mjs", ".cjs"))


#: ``//# sourceMappingURL=app.js.map`` (or the older ``//@``) at the end of a JS bundle.
_SOURCE_MAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"*]+)")


def source_map_url(text: str) -> str:
    """The ``sourceMappingURL`` a JS bundle points at (the last one wins, as a browser uses it), or ``""``.
    A ``data:`` inline map is ignored — only a fetchable URL/path is returned."""
    url = ""
    for m in _SOURCE_MAP_RE.finditer(text or ""):
        url = m.group(1).strip()
    return "" if url.lower().startswith("data:") else url


def source_map_sources(text: str) -> list[str]:
    """The original source file names a ``.map`` declares (``sources``): structure an attacker would
    otherwise have to guess. Names only — a source map's ``sourcesContent`` is never read or stored."""
    data = _loads(text)
    if not isinstance(data, Mapping):
        return []
    sources = data.get("sources")
    root = str(data.get("sourceRoot") or "")
    if not isinstance(sources, list):
        return []
    out = [((root + str(s)) if root and not str(s).startswith(("http", "/")) else str(s)) for s in sources]
    return [s for s in out if s][:200]


def scan_body_secrets(text: str, path: str) -> list[dict[str, Any]]:
    """Secrets found in a fetched textual body (``find_secrets``), each as a display-only record:
    ``{detector, label, masked, line, path}``. The raw value is never included — ``masked`` is the
    standard masked form and the surrounding ``line`` has every occurrence of the value replaced by it,
    so a key deep inside a JS bundle or a config file is reported without being repeated."""
    out: list[dict[str, Any]] = []
    for m in find_secrets(text):
        masked = mask(m.value)
        line = line_around(text, m.start, m.end).replace(m.value, masked)
        out.append({"detector": m.detector, "label": m.label, "masked": masked, "line": line, "path": path})
    return out


def mask_body_secrets(text: str) -> str:
    """``text`` with every secret ``find_secrets`` matches replaced by its masked form, for copies of a
    fetched body that leave the result row (summary examples)."""
    text = text or ""
    cut = len(text) + 1
    for m in sorted(find_secrets(text), key=lambda m: m.start, reverse=True):
        if m.end <= cut:  # skip a match overlapping one already masked
            text = text[: m.start] + mask(m.value) + text[m.end :]
            cut = m.start
    return text


# --- path role classification (findings) ---------------------------------------------------------
#: An admin, debug or internal path segment, matched as the whole segment (like ``_API_RE``): ``\b`` also
#: accepted every file and page whose name only starts with the word (``/assets/dashboard.css``,
#: ``/env.js``, ``/private-policy``, ``/img/shell.png``). A segment may carry the extension of a page or a
#: data file (``/admin.php``, ``/swagger-ui.html``, ``/env.json``), and ``admin`` the usual second word.
_ADMIN_RE = re.compile(
    r"/(?:admin(?:[-_](?:panel|console|area|login|portal|ui|api|tools?))?|administrator|manage(?:ment)?|"
    r"dashboard|console|debug|_debug|actuator|internal|private|phpmyadmin|wp-admin|swagger-ui|graphiql|"
    r"metrics|trace|heapdump|env|shell)"
    r"(?:\.(?:php\d?|aspx?|jspx?|do|action|cgi|pl|html?|json|xml|ya?ml|txt|log))?(?=/|$|[?#;])",
    re.IGNORECASE,
)
#: A static file of a page (a style sheet, a script, an image, a font): no endpoint, wherever it lies.
_ASSET_RE = re.compile(
    r"\.(?:css|m?js|map|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|otf|eot|mp[34]|webm)(?:$|[?#;])",
    re.IGNORECASE,
)
_SECRET_FILE_RE = re.compile(
    r"/(?:\.env(?:\.[\w.]+)?|\.git/(?:config|HEAD)|\.gitignore|\.svn/|\.hg/|\.aws/credentials|"
    r"\.npmrc|\.htpasswd|\.htaccess|id_rsa|docker-compose\.ya?ml|dockerfile|"
    r"(?:config|settings|secrets|credentials|database|backup|dump|wp-config)\.(?:ya?ml|json|ini|"
    r"env|php|bak|old|sql|txt|xml|conf|cfg)|[\w.-]+\.(?:bak|old|swp|sql|sql\.gz|tar\.gz|zip|dump))$",
    re.IGNORECASE,
)
_SPEC_RE = re.compile(
    r"(?:openapi|swagger)(?:\.json|\.ya?ml)?$|/(?:api-docs|v\d/api-docs|graphql|graphiql|redoc|"
    r"swagger-ui|\.well-known/(?:openapi|ai-plugin\.json|mcp\.json))",
    re.IGNORECASE,
)
#: An API path segment, matched as the whole segment: ``\b`` would also accept a page whose name only
#: starts with the word before a hyphen (``/oauth2-redirect``, ``/auth-help``, ``/token-faq``).
_API_RE = re.compile(
    r"/(?:api|rest|graphql|gql|v\d+|rpc|service|services|oauth|oauth2|auth|token)(?=/|$|[?.#;])",
    re.IGNORECASE,
)


def is_admin_path(path: str) -> bool:
    """Whether a path names an admin, debug or internal route: one of its segments is such a word. A
    static file below one (``/static/admin/css/base.css``) is no route."""
    path = path or ""
    return bool(_ADMIN_RE.search(path)) and not _ASSET_RE.search(path)


def is_secret_file(path: str) -> bool:
    return bool(_SECRET_FILE_RE.search((path or "").split("?")[0]))


def is_spec_path(path: str) -> bool:
    return bool(_SPEC_RE.search(path or ""))


_API_DOCS_UI_RE = re.compile(r"swagger-ui|SwaggerUIBundle|<redoc\b|redoc\.standalone|graphiql", re.IGNORECASE)


def is_api_docs_page(text: str, content_type: str | None) -> bool:
    """An HTML page that renders interactive API docs (Swagger UI, ReDoc, GraphiQL): FastAPI's
    ``/docs`` and similar, which a path pattern alone cannot tell apart from an ordinary ``/docs`` page."""
    return is_html(content_type) and bool(_API_DOCS_UI_RE.search(text or ""))


def looks_like_api(path: str, content_type: str | None = None) -> bool:
    if _API_RE.search(path or ""):
        return True
    ct = (content_type or "").lower()
    return "application/json" in ct or "+json" in ct or "application/graphql" in ct


# --- GraphQL -------------------------------------------------------------------------------------
#: A minimal, read-only introspection query (names only; no mutations are sent). Opt-in.
GRAPHQL_INTROSPECTION = "{__schema{queryType{name} mutationType{name} types{name kind}}}"


def graphql_introspection_enabled(data: Any) -> bool:
    """Whether an introspection response carries the schema (a server that refuses it sends
    ``{"data": null, "errors": [...]}``)."""
    inner = data.get("data") if isinstance(data, Mapping) else None
    schema = inner.get("__schema") if isinstance(inner, Mapping) else None
    return isinstance(schema, Mapping) and "types" in schema


# --- AI / LLM / agent discovery documents --------------------------------------------------------
#: Crawler user-agents an AI red-team cares about (model trainers and AI browsers/agents). Reporting a
#: site's robots.txt policy for these is informational, not a flaw.
AI_CRAWLERS = frozenset(
    {
        "gptbot",
        "chatgpt-user",
        "oai-searchbot",
        "claudebot",
        "claude-web",
        "anthropic-ai",
        "ccbot",
        "google-extended",
        "perplexitybot",
        "bytespider",
        "amazonbot",
        "applebot-extended",
        "meta-externalagent",
        "diffbot",
        "imagesiftbot",
        "cohere-ai",
        "youbot",
        "timpibot",
        "omgili",
        "facebookbot",
    }
)
#: A Markdown link's address. The label and a ``<…>`` address stop at the next opening bracket of their
#: kind: reading on to the end from every unclosed ``[`` took seconds on 50,000 of them (an llms.txt
#: may be 256 KiB). A well-formed link gives the same address.
_MD_LINK_RE = re.compile(r"\[[^\[\]]*\]\(\s*(<[^<>]+>|[^)\s]+)")
_BARE_URL_RE = re.compile(r"(?<![(<\w])https?://[^\s)<>\]\"'`]+")
_OIDC_ENDPOINT_KEYS = (
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "userinfo_endpoint",
    "jwks_uri",
    "registration_endpoint",
    "introspection_endpoint",
    "revocation_endpoint",
    "end_session_endpoint",
)


def doc_kind(path: str) -> str:
    """Which AI/agent discovery document a path is, so the right parser runs."""
    name = (path or "").rstrip("/").rsplit("/", 1)[-1].lower()
    if name in ("llms.txt", "llms-full.txt"):
        return "llms_txt"
    if name == "security.txt":
        return "security_txt"
    if name == "ai.txt":
        return "ai_txt"
    if name == "humans.txt":
        return "humans_txt"
    if name == "ai-plugin.json":
        return "ai_plugin"
    if name in ("openid-configuration", "oauth-authorization-server"):
        return "oidc"
    if name == "oauth-protected-resource":
        return "oauth_resource"
    if name in ("mcp.json", "agent.json", "agent-card.json") or name.startswith("ai-agent"):
        return "agent_card"
    return "other"


def parse_llms_txt(text: str) -> dict[str, Any]:
    """An ``llms.txt`` site map for LLMs (llmstxt.org): its title and the links it lists (which are
    same-origin pages worth adding to the crawl)."""
    title = ""
    for line in (text or "").splitlines():
        if line.startswith("# "):
            title = line[2:].strip()
            break
    links = [m.strip("<>") for m in _MD_LINK_RE.findall(text or "")]
    # Bare URLs count too: an llms.txt often lists a resource as plain text (``- https://h/internal/x:``)
    # rather than a Markdown link, and those are exactly the over-shared ones.
    links += [m.rstrip(".,;:") for m in _BARE_URL_RE.findall(text or "")]
    return {"title": title, "links": list(dict.fromkeys(links))}


def disclosed_internal_paths(paths: Iterable[str]) -> list[str]:
    """The admin, debug or internal paths among those a discovery file names (robots ``Disallow`` lines,
    llms.txt links), de-duplicated in order: what the file advertises to anyone who reads it."""
    return list(dict.fromkeys(p for p in paths if is_admin_path(p)))


def parse_security_txt(text: str) -> dict[str, list[str]]:
    """RFC 9116 ``security.txt`` fields (Contact, Policy, Encryption, Expires …)."""
    fields: dict[str, list[str]] = {}
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key and value:
            fields.setdefault(key, []).append(value)
    return fields


def _is_url_or_path(value: Any) -> bool:
    return isinstance(value, str) and (value.startswith(("http://", "https://", "/")) and len(value) < 2048)


def _scan_urls(data: Any, keys: tuple[str, ...], depth: int = 0) -> list[str]:
    out: list[str] = []
    if depth > 6:
        return out
    if isinstance(data, Mapping):
        for k, v in data.items():
            if str(k).lower() in keys:
                if _is_url_or_path(v):
                    out.append(v)
                elif isinstance(v, list):
                    out.extend(x for x in v if _is_url_or_path(x))
            out.extend(_scan_urls(v, keys, depth + 1))  # also recurse for nested {"url": …}
    elif isinstance(data, list):
        for v in data:
            out.extend(_scan_urls(v, keys, depth + 1))
    return list(dict.fromkeys(out))


def _scan_names(data: Any, keys: tuple[str, ...], depth: int = 0) -> list[str]:
    out: list[str] = []
    if depth > 6 or not isinstance(data, (Mapping, list)):
        return out
    items = data.values() if isinstance(data, Mapping) else data
    if isinstance(data, Mapping):
        for k, v in data.items():
            if str(k).lower() in keys and isinstance(v, list):
                for entry in v:
                    if isinstance(entry, str):
                        out.append(entry)
                    elif isinstance(entry, Mapping) and entry.get("name"):
                        out.append(str(entry["name"]))
    for v in items:
        out.extend(_scan_names(v, keys, depth + 1))
    return list(dict.fromkeys(out))


def parse_ai_plugin(data: Mapping[str, Any]) -> dict[str, Any]:
    """An OpenAI/ChatGPT plugin manifest (``ai-plugin.json``): name, the OpenAPI spec URL it points to
    (``api.url``), and the auth type. The spec URL is the pivot to the real API inventory."""
    api = data.get("api")
    api = api if isinstance(api, Mapping) else {}
    auth = data.get("auth")
    auth = auth if isinstance(auth, Mapping) else {}
    return {
        "name": str(data.get("name_for_human") or data.get("name_for_model") or data.get("name") or ""),
        "spec_url": str(api.get("url") or "") if _is_url_or_path(api.get("url")) else "",
        "auth_type": str(auth.get("type") or ""),
        "description": str(data.get("description_for_human") or data.get("description_for_model") or "")[
            :200
        ],
    }


def parse_agent_manifest(data: Mapping[str, Any]) -> dict[str, Any]:
    """An agent card / MCP manifest (A2A ``agent-card.json``, ``mcp.json``, ``agent.json``): declared
    name, endpoint URLs, any MCP server URLs, skill/tool names and auth servers — recorded, never
    called. Generic key scan so it survives the many evolving shapes."""
    endpoints = _scan_urls(data, ("url", "endpoint", "endpoints", "baseurl", "serviceurl", "href"))
    mcp_servers = [
        u for u in _scan_urls(data, ("mcpservers", "mcp_servers", "servers", "url")) if "mcp" in u.lower()
    ]
    auth_servers = _scan_urls(
        data, ("authorization_servers", "authservers", "oauth", "token_endpoint", "issuer")
    )
    skills = _scan_names(data, ("skills", "tools", "capabilities", "functions", "actions"))
    return {
        "name": str(data.get("name") or data.get("title") or ""),
        "endpoints": [e for e in endpoints if e not in mcp_servers],
        "mcp_servers": list(dict.fromkeys(mcp_servers)),
        "auth_servers": list(dict.fromkeys(auth_servers)),
        "skills": skills[:40],
    }


def parse_oidc(data: Mapping[str, Any]) -> dict[str, Any]:
    """OAuth-authorization-server / OpenID-configuration metadata: the declared endpoints that gate the
    API's (and any MCP/agent) auth."""
    endpoints = {k: str(data[k]) for k in _OIDC_ENDPOINT_KEYS if isinstance(data.get(k), str)}
    return {"endpoints": endpoints, "issuer": str(data.get("issuer") or "")}


def parse_protected_resource(data: Mapping[str, Any]) -> dict[str, Any]:
    """OAuth Protected Resource Metadata (RFC 9728, what an MCP server publishes): the resource, the
    authorization servers that issue its tokens and the scopes it accepts."""
    servers = data.get("authorization_servers")
    scopes = data.get("scopes_supported")
    return {
        "resource": str(data.get("resource") or ""),
        "auth_servers": [str(u) for u in servers if isinstance(u, str)] if isinstance(servers, list) else [],
        "scopes": [str(x) for x in scopes if isinstance(x, str)][:40] if isinstance(scopes, list) else [],
    }


def ai_crawler_directives(robots_text: str) -> dict[str, dict[str, list[str]]]:
    """From robots.txt, the Allow/Disallow rules that name a known AI crawler user-agent. Consecutive
    ``User-agent`` lines share the rules that follow them (RFC 9309 record grouping)."""
    out: dict[str, dict[str, list[str]]] = {}
    current: list[str] = []
    prev_was_rule = False
    for raw_line in (robots_text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "user-agent":
            if prev_was_rule:
                current = []
            current.append(value.lower())
            if value.lower() in AI_CRAWLERS:
                out.setdefault(value.lower(), {"allow": [], "disallow": []})
            prev_was_rule = False
        elif key in ("allow", "disallow"):
            prev_was_rule = True
            for ua in current:
                if ua in AI_CRAWLERS and value:
                    out[ua][key].append(value)
    return out


# --- the discovered-surface model ----------------------------------------------------------------
@dataclass
class Endpoint:
    """One discovered path, merged across the sources and probes that found it."""

    path: str
    sources: set[str] = field(default_factory=set)
    methods: set[str] = field(default_factory=set)
    status: int | None = None
    content_type: str = ""
    length: int | None = None
    exists: bool | None = None
    auth_required: bool | None = None
    spec_summary: str = ""
    result_id: int | None = None
    is_api: bool = False

    def merge_methods(self, methods: Iterable[str]) -> None:
        self.methods.update(m.upper() for m in methods)


#: Levels of the site map; what lies deeper is one node. A site may name paths of thousands of segments.
_MAX_TREE_DEPTH = 40


def path_tree(paths: Iterable[str]) -> list[dict[str, Any]]:
    """Group paths into a prefix tree (first segment → children), for a readable site map. Each node
    carries its segment, full path and whether it is a leaf (a concrete path that was seen)."""
    root: dict[str, Any] = {}
    seen: set[str] = set()
    for raw in paths:
        p = (raw or "/").split("?")[0]
        seen.add(p.rstrip("/") or "/")
        segments = [s for s in p.split("/") if s]
        if len(segments) > _MAX_TREE_DEPTH:
            segments[_MAX_TREE_DEPTH - 1 :] = ["/".join(segments[_MAX_TREE_DEPTH - 1 :])]
        node = root
        acc = ""
        for seg in segments:
            acc += "/" + seg
            node = node.setdefault(seg, {"__path__": acc, "__children__": {}})["__children__"]

    def build(node: dict[str, Any]) -> list[dict[str, Any]]:
        out = []
        for seg, data in sorted(node.items()):
            full = data["__path__"]
            out.append(
                {
                    "segment": seg,
                    "path": full,
                    "leaf": full in seen,
                    "children": build(data["__children__"]),
                }
            )
        return out

    top = build(root)
    return [{"segment": "/", "path": "/", "leaf": "/" in seen, "children": top}]
