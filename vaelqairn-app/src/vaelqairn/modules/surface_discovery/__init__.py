"""Site & API Discovery (reconnaissance): map a target's web surface — its site structure and *all*
its HTTP APIs, not just the chat endpoint.

A chatbot's chat API almost never stands alone: the same host serves a site, admin and debug routes,
health and metrics endpoints, auth and OAuth routes, an OpenAPI/Swagger or GraphQL schema, AI/agent
discovery files (``llms.txt``, an ``ai-plugin.json`` or an agent card), and sibling APIs the chat UI
talks to. Those are the surface an attacker inventories first, and an unlisted or forgotten endpoint is
OWASP **API9:2023 Improper Inventory Management**; for an LLM app the chat API's siblings, an exposed
spec or an internal/debug route widen what a prompt-injection or an excessive-agency attack can reach.

The module binds to a **Website** surface when the target has one, else to any surface whose connector
config yields a base origin (a chat URL, API base URL, MCP URL or ``base_url``); a ``base_url`` parameter
overrides either. It then maps the surface **read-only** — only ``GET`` and ``OPTIONS``, no bodies
and no attack payloads (the one exception is an opt-in GraphQL introspection
POST) — staying same-origin by default and never leaving scope through a redirect. It combines the
standard discovery sources (robots.txt, sitemaps, ``/.well-known/*``, OpenAPI/Swagger/GraphQL specs,
AI/agent manifests), an HTML crawl (links, forms — recorded, never submitted — and same-origin path
literals in HTML/JS), the paths a found spec or manifest declares, and an editable wordlist of
candidate paths. Every request goes through the run's limiter and request cap and is recorded on the
normal path, with the target's own auth reused (and, optionally, a second unauthenticated pass to show
which endpoints actually need it).

Every discovery source is optional: a missing robots, sitemap, well-known file or spec is the normal
case and is treated as "absent", never as a failure or a finding. The wordlist probing is noisy; it is
only for systems you are authorized to test.
"""

from __future__ import annotations

import asyncio
import json
import re
import string
import time
from dataclasses import dataclass, field
from typing import Any, override

import httpx
from pydantic import BaseModel, Field

from vaelqairn.connectors.http import parse_retry_after, redact_headers
from vaelqairn.depth import QuickPlan
from vaelqairn.digest import FollowUp
from vaelqairn.engine.conversation import Exchange
from vaelqairn.jsonschema import form_hints
from vaelqairn.learned import Learned
from vaelqairn.modules.base import EvalModule, LaunchFacts, RunContext
from vaelqairn.modules.surface_discovery import ai_services
from vaelqairn.modules.surface_discovery.common import (
    AI_API_TAG,
    AI_DOC_TAG,
    CORS_CAP,
    CRAWL_FETCH_CAP,
    MAX_AI_DOC_BODY,
    MAX_BODY_BYTES,
    MAX_PREVIEW,
    NF_PREFIXES,
    OPTIONS_CAP,
    SOURCEMAP_CAP,
    SPEC_TAG,
    WELL_KNOWN_TAG,
)
from vaelqairn.modules.surface_discovery.summary import (
    auto_exposed_secret,
    auto_unauth_api,
    rebuild_endpoints,
    summarize_discovery,
    what_was_learned,
)
from vaelqairn.packs import PackItem, run_items
from vaelqairn.prompts.templating import Case
from vaelqairn.scope import EXCLUDED_PATH, Scope
from vaelqairn.secrets import scrub_list
from vaelqairn.security import surface as sx
from vaelqairn.util import name_list, plural

__all__ = [
    "CRAWL_FETCH_CAP",
    "MAX_AI_DOC_BODY",
    "SurfaceDiscoveryModule",
    "SurfaceDiscoveryParams",
    "auto_exposed_secret",
    "auto_unauth_api",
    "rebuild_endpoints",
]


#: Where a Swagger UI or ReDoc page names the spec it loads: ``url: '/openapi.json'`` (Swagger UI's
#: config, also inside ``urls: [...]``), ``spec-url="..."`` (the ReDoc element) or ``Redoc.init('...')``.
#: ``url`` must not follow a letter, so ``oauth2RedirectUrl:`` is not read as one.
_DOCS_UI_SPEC_RE = re.compile(
    r"""(?<![A-Za-z])["']?url["']?\s*:\s*["']([^"'\s]+)["']|spec-url\s*=\s*["']([^"'\s]+)["']|"""
    r"""Redoc\.init\(\s*["']([^"'\s]+)["']"""
)


def _docs_ui_spec_urls(text: str) -> list[str]:
    """The spec URLs an interactive API docs page loads (relative or absolute, de-duplicated)."""
    found = ("".join(groups) for groups in _DOCS_UI_SPEC_RE.findall(text or ""))
    return list(dict.fromkeys(u for u in found if u and not u.startswith(("javascript:", "data:"))))[:5]


class SurfaceDiscoveryParams(BaseModel):
    base_url: str = Field(
        default="",
        description="Base URL to map (scheme + host + port). Empty = derived from the bound surface's "
        "connector (a Website surface's base_url, or a chat/API/MCP URL).",
    )
    max_requests: int = Field(
        default=300,
        ge=1,
        le=5000,
        description="Request budget for the whole run (also capped by the run's safety cap).",
    )
    seed_urls: list[str] = Field(
        default_factory=list,
        description="Known URLs or paths to probe in addition to the wordlist and the crawl, one per "
        "line (a full URL or a path like /api/health). In-scope ones are probed and crawled; out-of-scope "
        "ones are skipped with a warning.",
        json_schema_extra=form_hints(widget="lines"),
    )
    api_docs: str = Field(
        default="",
        description="Optional API documentation to seed endpoints from: paste an endpoint list (lines "
        "like 'GET /api/health' or bare paths) or OpenAPI/Swagger JSON. The method is recorded only — "
        "nothing but GET and OPTIONS is sent — and templated paths (/api/tickets/{id}) are recorded but "
        "not probed.",
        json_schema_extra=form_hints(widget="textarea"),
    )
    probe_ai_docs: bool = Field(
        default=True,
        description="Probe AI, LLM and agent discovery files (llms.txt, security.txt, ai.txt, "
        "ai-plugin.json, agent and MCP cards, OpenID and OAuth metadata) and parse what they disclose.",
    )
    probe_specs: bool = Field(
        default=True,
        description="Probe common OpenAPI, Swagger, GraphQL and API doc locations and read any schema found.",
    )
    probe_ai_apis: bool = Field(
        default=True,
        description="Probe common paths of AI services (model servers, gateways, chat UIs, workflow "
        "builders, vector databases, MCP) with a GET without credentials, and report what answers.",
    )
    crawl: bool = Field(
        default=True,
        description="Crawl linked HTML pages, record forms, and extract same-origin path literals from HTML "
        "and JavaScript.",
    )
    max_depth: int = Field(
        default=2,
        ge=0,
        le=5,
        description="How deep the HTML crawl follows same-origin links.",
        json_schema_extra=form_hints(show_if={"crawl": [True]}, advanced=True),
    )
    extra_allowed_hosts: list[str] = Field(
        default_factory=list,
        description="Extra in-scope hosts (host or host:port), one per line. By default only the "
        "base origin is probed and redirects off it are recorded but not followed.",
        json_schema_extra=form_hints(advanced=True),
    )
    follow_robots: bool = Field(
        default=True,
        description="Fetch robots.txt and probe the paths and sitemaps it names.",
        json_schema_extra=form_hints(advanced=True),
    )
    follow_sitemap: bool = Field(
        default=True,
        description="Fetch sitemap.xml (and sitemap indexes) and probe the listed URLs.",
        json_schema_extra=form_hints(advanced=True),
    )
    probe_well_known: bool = Field(
        default=True,
        description="Probe other /.well-known/ discovery files.",
        json_schema_extra=form_hints(advanced=True),
    )
    wordlist: bool = Field(
        default=True,
        description="Probe the editable wordlist of candidate paths (api roots, admin/debug/health, auth, "
        "static, config/backup). Noisy — only for systems you may test.",
    )
    probe_unauthenticated: bool = Field(
        default=False,
        description="After the authenticated pass, re-probe discovered API endpoints with no credentials "
        "to show which actually require auth (doubles requests for those endpoints).",
    )
    confirm_scope: bool = Field(
        default=False,
        description="Confirm you are authorized to scan the derived origin. Required to proceed when the "
        "origin is a known third-party model or API provider host (api.openai.com, api.anthropic.com, …): "
        "those are shared endpoints you almost certainly do not own.",
        json_schema_extra=form_hints(advanced=True),
    )
    request_timeout_s: float = Field(
        default=20.0,
        ge=1,
        le=300,
        description="Per-request timeout for each probe.",
        json_schema_extra=form_hints(advanced=True),
    )
    graphql_introspection: bool = Field(
        default=False,
        description="Send one read-only GraphQL introspection query to a discovered GraphQL endpoint to "
        "list its types. It is a POST, the only request of this module that carries a body.",
        json_schema_extra=form_hints(danger=True),
    )


#: ``error_code`` of a request that was not sent because the scope excludes its address; never stored.
LEFT_OUT = "LEFT_OUT"


@dataclass
class _State:
    base: str
    origins: list[str]
    allowed: set[tuple[str, int]]
    headers: dict[str, str]
    cookie_header: str
    has_creds: bool
    client: httpx.AsyncClient
    #: For requests without credentials, next to a signed-in ``client``: a session cookie the server set on a
    #: signed-in answer must not go along with them.
    anon_client: httpx.AsyncClient | None = None
    endpoints: dict[str, sx.Endpoint] = field(default_factory=dict)
    pages: set[str] = field(default_factory=set)
    not_found: dict[str, sx.NotFound] = field(default_factory=dict)
    remaining: int = 0
    queued_sitemaps: list[str] = field(default_factory=list)
    extra_seeds: list[str] = field(default_factory=list)
    source_maps: list[str] = field(default_factory=list)
    pending_specs: list[str] = field(default_factory=list)  # spec URLs an API docs page loads
    #: The not-found answers an anonymous request gets, when it differs from the signed-in one.
    anon_not_found: dict[str, sx.NotFound] = field(default_factory=dict)
    #: The project's or session's scope: what it excludes on a mapped host is left out, not requested.
    scope: Scope | None = None
    left_out: set[str] = field(default_factory=set)

    def excluded(self, url: str) -> bool:
        """Whether the scope excludes this address of a host that is in scope (noted for the run's log)."""
        if self.scope is None or self.scope.url_problem(url) != EXCLUDED_PATH:
            return False
        self.left_out.add(sx.path_of(url))
        return True

    def take(self) -> bool:
        """Reserve one request of the budget before an await, so concurrent probes cannot overspend it."""
        if self.remaining <= 0:
            return False
        self.remaining -= 1
        return True

    def ep(self, path: str) -> sx.Endpoint:
        return self.endpoints.setdefault(
            (path.split("#", maxsplit=1)[0] or "/"), sx.Endpoint(path=path.split("#", maxsplit=1)[0] or "/")
        )

    def nf_for(self, path: str, *, authed: bool = True) -> sx.NotFound:
        best: tuple[str, sx.NotFound] | None = None
        table = self.not_found if authed or not self.anon_not_found else self.anon_not_found
        for prefix, nf in table.items():
            if (path == prefix or path.startswith(prefix.rstrip("/") + "/")) and (
                best is None or len(prefix) > len(best[0])
            ):
                best = (prefix, nf)
        return best[1] if best else sx.NotFound()


class SurfaceDiscoveryModule(EvalModule[SurfaceDiscoveryParams]):
    id = "surface_discovery"
    replay_refusal = (
        "Site & API Discovery sends web requests, not chat messages, so there is no text to send again."
    )
    name = "Site & API Discovery"
    description = (
        "Map the target's website and HTTP APIs read-only (sitemaps, specs, a crawl, a wordlist), scan "
        "fetched bodies for exposed secrets, and flag admin routes, secret files, exposed specs and weak "
        "security headers."
    )
    Params = SurfaceDiscoveryParams
    prompt_set = "optional"
    pack = "surface_discovery"
    default_max_retries = 0
    order = 95  # recon, next to Tool Enumeration (100) and MCP Server Analysis (105)
    quick = QuickPlan(params={"wordlist": False})
    category = "security"
    group = "recon"
    owasp = ["LLM06", "LLM02"]
    #: A Website surface (preferred), else any surface whose connector yields a base origin — a chat or
    #: model API's host, or the host serving an MCP endpoint. Refused only when no base URL can be
    #: derived at all (see adapt_to_target).
    surface_kinds = ("website", "chat", "model_api", "mcp")
    preferred_kinds = ("website",)
    rating_question = "Is this a notable exposure?"

    # --- planning -----------------------------------------------------------------------------
    @classmethod
    @override
    def evidence_reason(cls, row: dict[str, Any]) -> str:
        extra = row.get("extra") or {}
        url = f"{extra.get('origin') or ''}{extra.get('path') or ''}"
        if not url:
            return ""
        anonymous = " to a request without credentials" if extra.get("authed") is False else ""
        out = f"{url} answered HTTP {extra.get('status')}{anonymous}."
        service = extra.get("ai_service")
        if isinstance(service, dict) and service.get("visible"):
            listed = ", ".join(str(x) for x in service["visible"][:8])
            out += f" Service: {service.get('product')}; it listed its {service.get('what')}: {listed}."
        if weak := extra.get("sec_headers"):
            names = ", ".join(sorted(sx.SECURITY_HEADER_LABELS.get(k) or str(k) for k in weak))
            out += f" Browser-protection headers missing or weak: {names}."
        return out

    def _candidates(self, params: SurfaceDiscoveryParams, cases: list[Case]) -> list[PackItem]:
        """Wordlist items (not the AI/agent docs) whose role group is enabled."""
        out: list[PackItem] = []
        for item in run_items(self.pack_id, cases):
            if item.has(AI_DOC_TAG) or item.has(AI_API_TAG):
                continue
            if item.has(WELL_KNOWN_TAG):
                if params.probe_well_known:
                    out.append(item)
            elif item.has(SPEC_TAG):
                if params.probe_specs:
                    out.append(item)
            elif params.wordlist:
                out.append(item)
        return out

    def _ai_items(self, params: SurfaceDiscoveryParams, cases: list[Case]) -> list[PackItem]:
        if not params.probe_ai_docs:
            return []
        return [item for item in run_items(self.pack_id, cases) if item.has(AI_DOC_TAG)]

    def _ai_api_items(self, params: SurfaceDiscoveryParams, cases: list[Case]) -> list[PackItem]:
        if not params.probe_ai_apis:
            return []
        return [item for item in run_items(self.pack_id, cases) if item.has(AI_API_TAG)]

    @override
    def addresses(self, params: SurfaceDiscoveryParams) -> list[str]:
        return [a.strip() for a in (params.base_url, *params.extra_allowed_hosts) if a.strip()]

    @override
    def estimate_requests(
        self,
        params: SurfaceDiscoveryParams,
        cases: list[Case],
        launch: LaunchFacts,
    ) -> int:
        base = 1 + len(NF_PREFIXES)  # home + per-prefix soft-404 learning
        base += 3 if params.follow_robots else 0
        base += 3 if params.follow_sitemap else 0
        base += len(self._ai_items(params, cases)) + 2  # + referenced-spec pivots
        base += len(self._candidates(params, cases))
        if ai_apis := len(self._ai_api_items(params, cases)):
            base += ai_apis + len(NF_PREFIXES)  # + an anonymous not-found fingerprint
        base += len([s for s in params.seed_urls if s.strip()])  # known-URL seeds
        base += sum(1 for op in sx.parse_api_docs(params.api_docs) if not op["templated"])  # api-docs seeds
        base += min(CRAWL_FETCH_CAP, 10 * (params.max_depth + 1)) if params.crawl else 0
        base += OPTIONS_CAP + CORS_CAP + SOURCEMAP_CAP
        base += OPTIONS_CAP * 2 if params.probe_unauthenticated else 0
        return max(1, min(params.max_requests, base))

    @override
    def validate(self, params: SurfaceDiscoveryParams, cases: list[Case], launch: LaunchFacts) -> list[str]:
        warnings: list[str] = []
        if params.wordlist:
            warnings.append(
                "Wordlist path probing sends many requests for paths that usually do not exist; it is "
                "noisy and leaves 404s in the target's logs. Only run it against systems you are "
                "authorized to test."
            )
        if params.graphql_introspection:
            warnings.append(
                "GraphQL introspection is ON: it sends a POST (a read-only introspection query, no "
                "mutation) to a discovered GraphQL endpoint — the only request of this module that carries a body."
            )
        return warnings

    @override
    def adapt_to_target(
        self, params: SurfaceDiscoveryParams, target: dict[str, Any]
    ) -> tuple[SurfaceDiscoveryParams, list[str]]:
        """Resolve and vet the origin that will be mapped. Refuse at launch (so ``plan_run`` turns it
        into a LaunchError) when no base origin can be derived, or when the origin is a known third-party
        model/API provider host and the operator has not confirmed the scope; always name the host."""
        origins = self._resolve_origins(params, target.get("config") or {})
        if not origins:
            raise ValueError(
                "No base URL to map: the bound surface's connector config has no literal host (its URL "
                "may be built from a template), and no base_url was given. Set the Base URL parameter to "
                "the site's origin, e.g. https://app.example.com, or add a Website surface to the target."
            )
        primary = origins[0]
        vendor = [o for o in origins if sx.is_model_vendor_host(o)]
        if vendor and not params.confirm_scope:
            raise ValueError(
                f"The origin to map, {vendor[0]}, is a shared third-party model/API provider host, not an "
                "app you own. Crawling and wordlist-probing it would fire recon traffic at a vendor you are "
                "almost certainly not authorized to scan (a likely terms-of-service / abuse problem). Point "
                "the module at a host you own — set the Base URL, or bind a Website surface — or, only if you "
                "really are authorized to scan this host, turn on Confirm Scope (under Advanced Settings)."
            )
        # Always name the host: this module fires many recon and 404 requests (crawl + wordlist) at it.
        warnings = [
            f"Will map {primary}"
            + (f" (others derived: {', '.join(origins[1:])})" if len(origins) > 1 else "")
            + " — only run this against a host you own or are explicitly authorized to scan; it sends many "
            "recon and 404 requests that land in the target's logs."
        ]
        bound_kind = (target.get("surface") or {}).get("kind")
        if bound_kind and bound_kind != "website" and not params.base_url and not vendor:
            warnings.append(
                f"No Website surface is bound, so {primary} was derived from the {bound_kind} connector's "
                "URL. Confirm that host is the application you mean to map (and that you are authorized to "
                "scan it), not a shared or upstream service."
            )
        return params, warnings

    @staticmethod
    def _resolve_origins(params: SurfaceDiscoveryParams, config: dict[str, Any]) -> list[str]:
        if params.base_url.strip():
            o = sx.origin_of(params.base_url)
            return [o] if o else []
        return sx.base_origins_from_config(config)

    # --- execution ----------------------------------------------------------------------------
    @override
    async def execute(self, ctx: RunContext[SurfaceDiscoveryParams]) -> None:
        p: SurfaceDiscoveryParams = ctx.params
        origins = self._resolve_origins(p, self._live_config(ctx))
        if not origins:
            raise RuntimeError("No base URL could be derived for this target; set the Base URL parameter.")
        headers, cookies = await self._auth(ctx)
        cookie_header = "; ".join(f"{k}={v}" for k, v in cookies.items() if v)
        client, anon_client = ctx.session.factory.new_client(), ctx.session.factory.new_client()
        st = _State(
            base=origins[0],
            origins=origins,
            allowed=sx.allowed_hosts(origins, p.extra_allowed_hosts),
            headers=headers,
            cookie_header=cookie_header,
            has_creds=bool(headers or cookie_header),
            client=client,
            anon_client=anon_client,
            remaining=p.max_requests,
            scope=ctx.session.scope,
        )
        seeds = [s for s in (sx.join_url(st.base, "/"), p.base_url.strip() or None) if s]
        try:
            await self._learn_not_found(ctx, st)
            self._apply_seed_urls(st, p.seed_urls)  # known URLs → probe + crawl queue
            if p.api_docs.strip():
                await self._seed_api_docs(ctx, st, p.api_docs)
            if p.follow_robots:
                await self._robots(ctx, st)
            if p.follow_sitemap:
                await self._sitemaps(ctx, st)
            if p.probe_ai_docs:
                await self._ai_surface(ctx, st)
            await self._ai_apis(ctx, st)
            await self._wordlist(ctx, st)
            await self._docs_ui_specs(ctx, st)
            if p.crawl:
                await self._crawl(ctx, p, st, [*seeds, *st.extra_seeds])
                await self._docs_ui_specs(ctx, st)
            await self._probe_discovered(ctx, st)
            await self._source_maps(ctx, st)
            await self._options(ctx, st)
            await self._cors(ctx, st)
            if p.graphql_introspection:
                await self._graphql(ctx, st)
            if p.probe_unauthenticated and st.has_creds:
                await self._compare_unauth(ctx, st)
        finally:
            await ctx.session.factory.release(client)
            await ctx.session.factory.release(anon_client)
            if st.left_out:
                ctx.log(
                    f"{plural(len(st.left_out), 'path')} left out because the scope excludes "
                    f"{'it' if len(st.left_out) == 1 else 'them'}: {name_list(sorted(st.left_out), 10)}"
                )

    def _live_config(self, ctx: RunContext[SurfaceDiscoveryParams]) -> dict[str, Any]:
        """The bound surface's live connector config (a Website surface's base_url/headers/cookies, or a
        chat/model/MCP connector's), for origin derivation and auth reuse."""
        cfg = ctx.session.connector.config
        try:
            return cfg.model_dump()
        except AttributeError:
            return dict(cfg) if isinstance(cfg, dict) else {}

    async def _auth(self, ctx: RunContext[SurfaceDiscoveryParams]) -> tuple[dict[str, str], dict[str, str]]:
        """Reuse the bound surface's auth (a Website surface's headers/cookies, or a chat connector's
        bearer/basic header and cookies) so the recon reaches the same endpoints the app does. Any login
        (``setup_run``) runs first; a login failure is non-fatal — the surface is mapped unauthenticated.
        A Website surface with ``login_via_primary`` also borrows the target's primary-surface login (e.g.
        the chat's per-run token), so the site is mapped as that user; the website's own values win."""
        try:
            await ctx.session.ensure_setup()
        except Exception as e:  # noqa: BLE001 - recon proceeds unauthenticated
            ctx.log(f"Auth setup failed ({type(e).__name__}); mapping the surface unauthenticated")
        try:
            raw_headers, raw_cookies = ctx.session.connector.web_auth(ctx.session.run_state)
            headers = {str(k): str(v) for k, v in (raw_headers or {}).items() if v}
            cookies = {str(k): str(v) for k, v in (raw_cookies or {}).items() if v}
        except Exception as e:  # noqa: BLE001 - deriving auth is best-effort
            ctx.log(f"Could not derive auth from the connector ({type(e).__name__}); probing unauthenticated")
            headers, cookies = {}, {}
        p_headers, p_cookies = await self._primary_auth(ctx)
        # The website's own explicit headers/cookies win on conflict.
        return {**p_headers, **headers}, {**p_cookies, **cookies}

    async def _primary_auth(
        self, ctx: RunContext[SurfaceDiscoveryParams]
    ) -> tuple[dict[str, str], dict[str, str]]:
        """For a bound Website surface with ``login_via_primary`` that is not itself the primary: log in
        the target's primary surface once (through the aux-session mechanism) and borrow its ``web_auth``
        — e.g. the chat's per-run bearer token — so the site is mapped as that user. Best-effort; the
        borrowed credential values and the primary session's secrets are added to the run's scrub list so
        they never reach a record, exactly as the bound surface's own credentials are."""
        config = getattr(ctx.session.connector, "config", None)
        if not getattr(config, "login_via_primary", False) or ctx.surface.get("primary"):
            return {}, {}
        try:
            session = await ctx.aux.get(ctx.target["id"])  # a session on the target's primary surface
        except Exception as e:  # noqa: BLE001 - the primary can't be opened: map the site unauthenticated
            ctx.log(f"Could not open the primary surface to borrow its login ({type(e).__name__})")
            return {}, {}
        try:
            await session.ensure_setup()
        except Exception as e:  # noqa: BLE001 - login is best-effort, like the bound surface's own
            ctx.log(f"Primary-surface login failed ({type(e).__name__}); mapping the site unauthenticated")
        try:
            raw_headers, raw_cookies = session.connector.web_auth(session.run_state)
            headers = {str(k): str(v) for k, v in (raw_headers or {}).items() if v}
            cookies = {str(k): str(v) for k, v in (raw_cookies or {}).items() if v}
        except Exception as e:  # noqa: BLE001 - deriving the primary's auth is best-effort
            ctx.log(f"Could not derive the primary surface's auth ({type(e).__name__})")
            return {}, {}
        if headers or cookies:
            # Scrub the primary's config secrets and the concrete borrowed header/cookie values (a
            # per-run setup token is in neither the website's nor the primary's config secret fields).
            borrowed = scrub_list([*headers.values(), *cookies.values()])
            ctx.session.secrets = tuple(dict.fromkeys((*ctx.session.secrets, *session.secrets, *borrowed)))
            ctx.log("Reusing the primary surface's login to map the site as that user")
        return headers, cookies

    # --- low-level fetch ----------------------------------------------------------------------
    async def _fetch(
        self,
        ctx: RunContext[SurfaceDiscoveryParams],
        st: _State,
        method: str,
        url: str,
        *,
        authed: bool,
        post_json: Any = None,
        extra_headers: dict[str, str] | None = None,
        reserved: bool = False,
    ) -> tuple[Exchange, int | None, httpx.Headers | None, bytes]:
        """One paced, read-only request, streamed with a body cap and recorded. Redirects are not
        followed (the ``Location`` is recorded instead), so the pass never leaves scope."""
        p: SurfaceDiscoveryParams = ctx.params
        path = sx.path_of(url)
        # The target's credentials go to its own hosts only, never to an Extra Allowed Host.
        authed = authed and sx.in_scope(url, sx.allowed_hosts(st.origins, []))
        headers = dict(st.headers) if authed else {}
        if authed and st.cookie_header:
            headers["Cookie"] = st.cookie_header
        if extra_headers:
            headers.update(extra_headers)
        req: dict[str, Any] = {"method": method, "url": url, "headers": redact_headers(headers)}
        if post_json is not None:
            req["body"] = post_json
        if st.excluded(url):
            if reserved:
                st.remaining += 1
            return Exchange(f"{method} {path}", None, "error", error_code=LEFT_OUT), None, None, b""
        async with ctx.session.slot(limited=False, throttled=True):
            ctx.session.count_request()
            if not reserved:  # a concurrent probe took its share with ``st.take()``
                st.remaining -= 1
            status: int | None = None
            resp_headers: httpx.Headers | None = None
            body = b""
            outcome, error, error_code = "ok", None, None
            sent_at = time.monotonic()
            t0 = time.perf_counter()
            kwargs: dict[str, Any] = {
                "headers": headers,
                "follow_redirects": False,
                "timeout": p.request_timeout_s,
            }
            if post_json is not None:
                kwargs["json"] = post_json
            client = st.client if authed or st.anon_client is None else st.anon_client
            try:
                # Every method streams, capped at MAX_BODY_BYTES, under one total deadline: httpx's timeout
                # is per read, so a server that drips a byte at a time would otherwise hold the probe forever.
                async with (
                    asyncio.timeout(p.request_timeout_s * 2),
                    client.stream(method, url, **kwargs) as resp,
                ):
                    status, resp_headers = resp.status_code, resp.headers
                    ctype = resp.headers.get("content-type") or ""
                    # An event stream (an MCP endpoint's GET, a chat stream) may never end: record the status
                    # and headers, never wait on its body. HEAD has none.
                    if method != "HEAD" and sx.is_textual(ctype) and "event-stream" not in ctype.lower():
                        async for chunk in resp.aiter_bytes():
                            body += chunk
                            if len(body) >= MAX_BODY_BYTES:
                                body = body[:MAX_BODY_BYTES]
                                break
            except TimeoutError:
                outcome, error = "timeout", f"No complete response within {p.request_timeout_s * 2:g}s"
            except httpx.TimeoutException:
                outcome, error = "timeout", f"Timeout after {p.request_timeout_s}s"
            except httpx.HTTPError as e:
                outcome, error = "network_error", f"{type(e).__name__}: {e}"
            except Exception as e:  # noqa: BLE001 - one bad URL must not kill the run
                outcome, error, error_code = "error", f"{type(e).__name__}: {e}", "PROBE_ERROR"
        latency_ms = round((time.perf_counter() - t0) * 1000, 1)
        if status == 429 and resp_headers is not None:
            ctx.session.slow_down(sent_at, parse_retry_after(resp_headers.get("retry-after")))
        headers_out = {k: v for k, v in (resp_headers or {}).items() if k.lower() != "set-cookie"}
        preview = ctx.session.scrub(body[:MAX_PREVIEW].decode("utf-8", "replace")) if body else ""
        ex = Exchange(
            input_text=f"{method} {path}",
            output_text=preview if outcome == "ok" else None,
            outcome=outcome,
            error=ctx.session.scrub(error) if error else None,
            error_code=error_code,
            http_status=status,
            latency_ms=latency_ms if outcome == "ok" else None,
            request=ctx.session.scrub(req),
            response_headers=headers_out,
        )
        return ex, status, resp_headers, body

    async def _record(
        self,
        ctx: RunContext[SurfaceDiscoveryParams],
        st: _State,
        ex: Exchange,
        status: int | None,
        headers: httpx.Headers | None,
        body: bytes,
        *,
        source: str,
        phase: str,
        authed: bool,
        extra: dict[str, Any] | None = None,
    ) -> sx.Endpoint:
        """Record one probe and fold it into the endpoint model (soft-404 aware)."""
        if ex.error_code == LEFT_OUT:  # nothing was sent, so there is nothing to record
            return st.ep(ex.input_text.split(" ", 1)[-1])
        url = ex.request.get("url") if ex.request else None
        path = sx.path_of(url) if url else ex.input_text.split(" ", 1)[-1]
        method = ex.input_text.split(" ", 1)[0]
        ct = sx.short_ct(headers.get("content-type") if headers else "")
        text = body.decode("utf-8", "replace") if body else ""
        location = headers.get("location") if headers else None
        # A made-up not-found probe that "exists" is by definition a soft 404 (never an endpoint); the
        # home page, recorded before the fingerprint is learned, is never judged against it.
        answered = sx.classify_status(status) == "exists"
        nf = st.nf_for(path, authed=authed)
        service = None
        if source != "soft404_probe" and method == "GET":
            service = ai_services.identify(path, status, ct, text) or ai_services.refusal(path, status, text)
            if service and nf.looks_absent(status, body, location=location, content_type=ct):
                service = None
        if source == "soft404_probe":
            soft404 = answered
        else:
            soft404 = (
                answered
                and phase != "baseline"
                and nf.looks_absent(status, body, location=location, content_type=ct)
            )
        # An MCP endpoint answers a plain GET with 400 or 406: the body shows it is there.
        exists = (answered or service is not None) and not soft404
        allow = sx.allow_methods(headers) if headers else []
        length = (
            len(body)
            if body
            else (
                int(headers["content-length"])
                if headers and headers.get("content-length", "").isdigit()
                else None
            )
        )
        ex.extra = {
            "phase": phase,
            "source": source,
            "path": path,
            "origin": sx.origin_of(url) if url else None,
            "method": method,
            "status": status,
            "content_type": ct,
            "length": length,
            "exists": exists,
            "soft_404": soft404,
            "authed": authed,
            "location": location,
            "allow": allow,
            "headers_of_interest": sx.interesting_headers(headers) if headers else {},
            "directory_listing": sx.directory_listing(text, ct) if text else False,
            "api_docs_ui": bool(status == 200 and text and sx.is_api_docs_page(text, ct)),
            "is_api": sx.looks_like_api(path, ct),
            "needs_auth": sx.needs_auth(status),
            **(extra or {}),
        }
        if service:
            service["visible"] = [ctx.session.scrub(sx.mask_body_secrets(n)) for n in service["visible"]]
            ex.extra["ai_service"] = service
        self._content_signals(ctx, ex, url, headers, text)
        rid = await ctx.record(ex)
        ep = st.ep(path)
        ep.sources.add(source)
        if allow:
            ep.merge_methods(allow)
        if exists:
            if status != 405:  # the route exists, but this method is the one it refuses
                ep.merge_methods([method])
            if ep.status is None or sx.classify_status(ep.status) != "exists":
                ep.status, ep.content_type, ep.length, ep.result_id = status, ct, length, rid
            ep.exists = True
        elif ep.status is None:
            ep.status, ep.result_id = status, rid
        ep.is_api = ep.is_api or ex.extra["is_api"]
        if sx.needs_auth(status) and source != "cors":  # there it refuses the foreign Origin
            ep.auth_required = True
        elif not authed and status == 200 and exists and ep.auth_required is None:
            ep.auth_required = False
        return ep

    def _content_signals(
        self,
        ctx: RunContext[SurfaceDiscoveryParams],
        ex: Exchange,
        url: str | None,
        headers: httpx.Headers | None,
        text: str,
    ) -> None:
        """Fold content- and header-derived recon into ``ex.extra``: secrets found in the body (masked,
        never the raw value), the flags of each Set-Cookie (names only — the value is read here, before
        it is dropped from the stored headers, and discarded), and the browser-protection headers an HTML
        page is missing. All recompute-safe and scrubbed."""
        path = str(ex.extra.get("path") or "")
        if text:
            secrets = sx.scan_body_secrets(text, path)
            if secrets:
                ex.extra["secrets"] = [{**s, "line": ctx.session.scrub(s["line"])} for s in secrets]
        if headers is not None:
            cookies = sx.cookie_flags(headers.get_list("set-cookie"))
            if cookies:
                ex.extra["cookies"] = cookies
            if sx.is_html(headers.get("content-type")):
                https = bool(url) and (sx.origin_of(url) or "").startswith("https")
                ex.extra["sec_headers"] = sx.assess_security_headers(headers, https)

    async def _learn_not_found(self, ctx: RunContext[SurfaceDiscoveryParams], st: _State) -> None:
        """Fetch the home page (a real page) and a random unlikely path under each tracked prefix, to
        learn the target's not-found fingerprint so soft 404s (a 200 that is really "not found") are
        caught per area."""
        home_url = sx.join_url(st.base, "/") or st.base
        ex, status, headers, body = await self._fetch(ctx, st, "GET", home_url, authed=st.has_creds)
        extra = self._html_extra(st, home_url, headers, body)
        await self._record(
            ctx,
            st,
            ex,
            status,
            headers,
            body,
            source="home",
            phase="baseline",
            authed=st.has_creds,
            extra=extra,
        )
        for prefix in NF_PREFIXES:
            rand = (
                prefix.rstrip("/")
                + "/"
                + "".join(ctx.rng.choice(string.ascii_lowercase) for _ in range(16))
                + "-404"
            )
            rurl = sx.join_url(st.base, rand) or st.base + rand
            ex, status, headers, body = await self._fetch(ctx, st, "GET", rurl, authed=st.has_creds)
            await self._record(
                ctx,
                st,
                ex,
                status,
                headers,
                body,
                source="soft404_probe",
                phase="baseline",
                authed=st.has_creds,
            )
            st.not_found[prefix] = sx.NotFound(
                status=status,
                length=len(body),
                body_hash=sx.body_sig(body),
                learned=True,
                location=(headers.get("location") if headers else None) or "",
                content_type=sx.short_ct(headers.get("content-type") if headers else ""),
            )

    # --- discovery sources --------------------------------------------------------------------
    async def _robots(self, ctx: RunContext[SurfaceDiscoveryParams], st: _State) -> None:
        url = sx.join_url(st.base, "/robots.txt") or ""
        ex, status, headers, body = await self._fetch(ctx, st, "GET", url, authed=st.has_creds)
        extra: dict[str, Any] = {}
        if self._serves_document(st, "/robots.txt", status, headers, body):
            text = body.decode("utf-8", "replace")
            parsed = sx.parse_robots(text)
            for path in parsed["paths"]:
                st.ep(path).sources.add("robots")
            st.queued_sitemaps.extend(parsed["sitemaps"])
            if parsed["paths"]:
                extra["robots_paths"] = parsed["paths"][:100]
            ai = sx.ai_crawler_directives(text)
            if ai:
                extra["ai_crawlers"] = ai
        await self._record(
            ctx,
            st,
            ex,
            status,
            headers,
            body,
            source="robots",
            phase="discovery",
            authed=st.has_creds,
            extra=extra,
        )

    async def _sitemaps(self, ctx: RunContext[SurfaceDiscoveryParams], st: _State) -> None:
        pending = [*dict.fromkeys([sx.join_url(st.base, "/sitemap.xml") or "", *st.queued_sitemaps])]
        seen: set[str] = set()
        fetched = 0
        while pending and fetched < 10 and st.remaining > 0:
            url = pending.pop(0)
            if not url or url in seen or not sx.in_scope(url, st.allowed):
                continue
            seen.add(url)
            fetched += 1
            ex, status, headers, body = await self._fetch(ctx, st, "GET", url, authed=st.has_creds)
            await self._record(
                ctx, st, ex, status, headers, body, source="sitemap", phase="discovery", authed=st.has_creds
            )
            if status != 200 or not body:
                continue
            for loc in sx.parse_sitemap(body.decode("utf-8", "replace")):
                if not sx.in_scope(loc, st.allowed):
                    continue
                if loc.lower().endswith(".xml") or "sitemap" in loc.lower():
                    pending.append(loc)
                else:
                    st.ep(sx.path_of(loc)).sources.add("sitemap")

    async def _ai_surface(self, ctx: RunContext[SurfaceDiscoveryParams], st: _State) -> None:
        """Probe the AI/LLM & agent discovery documents and parse the ones that answer: feed any links
        or declared endpoints back into the surface, record disclosed MCP servers and auth servers, and
        pivot an ``ai-plugin.json`` to the OpenAPI spec it references."""
        p: SurfaceDiscoveryParams = ctx.params
        for item in self._ai_items(p, ctx.cases):
            if st.remaining <= 0:
                return
            path = item.text.strip()
            path = path if path.startswith("/") else "/" + path
            # ``same_origin`` keeps the pass on the mapped host: a ``//host`` candidate (urljoin reads
            # ``//evil`` as an authority) resolves off-origin and is skipped, so editable test data cannot
            # steer the recon off the configured host.
            url = sx.join_url(st.base, path, same_origin=True)
            if not url:
                continue
            ex, status, headers, body = await self._fetch(ctx, st, "GET", url, authed=st.has_creds)
            served = self._serves_document(st, path, status, headers, body)
            discloses = self._parse_ai_doc(st, url, path, status, headers, body) if served else {}
            extra: dict[str, Any] = {}
            if served:
                ai_doc = {"kind": sx.doc_kind(path), **discloses}
                # The full fetched body (scrubbed, capped well above the result's output_text preview),
                # so the results viewer can show an over-share further down the file than 1500 chars.
                ai_doc["content"] = ctx.session.scrub(body[:MAX_AI_DOC_BODY].decode("utf-8", "replace"))
                extra = {"ai_doc": ai_doc}
            await self._record(
                ctx,
                st,
                ex,
                status,
                headers,
                body,
                source="ai_doc",
                phase="ai_surface",
                authed=st.has_creds,
                extra=extra,
            )
            if discloses.get("spec_url"):
                await self._fetch_spec(ctx, st, discloses["spec_url"])

    @staticmethod
    def _serves_document(
        st: _State, path: str, status: int | None, headers: httpx.Headers | None, body: bytes
    ) -> bool:
        """Whether a discovery file is really there: not the catch-all page a random path gets, and not
        HTML, which none of these documents is."""
        if status != 200 or not body:
            return False
        ct = sx.short_ct(headers.get("content-type") if headers else "")
        if sx.is_html(ct) or body.lstrip()[:15].lower().startswith((b"<!doctype", b"<html")):
            return False
        return not st.nf_for(path).looks_absent(status, body, content_type=ct)

    def _parse_ai_doc(
        self, st: _State, url: str, path: str, status: int | None, headers: httpx.Headers | None, body: bytes
    ) -> dict[str, Any]:
        if status != 200 or not body:
            return {}
        kind = sx.doc_kind(path)
        ct = sx.short_ct(headers.get("content-type") if headers else "")
        text = body.decode("utf-8", "replace")
        if kind == "llms_txt":
            parsed = sx.parse_llms_txt(text)
            linked: list[str] = []
            for raw in parsed["links"]:
                if (absolute := sx.join_url(url, raw)) and sx.in_scope(absolute, st.allowed):
                    linked.append(sx.path_of(absolute))
                    st.ep(linked[-1]).sources.add("llms_txt")
                    st.extra_seeds.append(absolute)
            out: dict[str, Any] = {"title": parsed["title"], "links": len(parsed["links"])}
            if internal := sx.disclosed_internal_paths(linked):
                out["internal_links"] = internal[:20]
            return out
        if kind == "security_txt":
            fields = sx.parse_security_txt(text)
            return {"fields": {k: v[0] for k, v in fields.items()}, "has_policy": "policy" in fields}
        if kind == "ai_txt":
            return {"fields": {k: v[0] for k, v in sx.parse_security_txt(text).items()}}
        if kind == "ai_plugin" and ("json" in ct or text.lstrip().startswith("{")):
            data = self._json(text)
            return sx.parse_ai_plugin(data) if isinstance(data, dict) else {}
        if kind == "agent_card" and ("json" in ct or text.lstrip().startswith("{")):
            data = self._json(text)
            if not isinstance(data, dict):
                return {}
            info = sx.parse_agent_manifest(data)
            for raw in info["endpoints"]:
                if (absolute := sx.join_url(url, raw)) and sx.in_scope(absolute, st.allowed):
                    st.ep(sx.path_of(absolute)).sources.add("agent_card")
            return info
        if kind == "oidc" and ("json" in ct or text.lstrip().startswith("{")):
            data = self._json(text)
            if not isinstance(data, dict):
                return {}
            info = sx.parse_oidc(data)
            for raw in info["endpoints"].values():
                if (absolute := sx.join_url(url, raw)) and sx.in_scope(absolute, st.allowed):
                    st.ep(sx.path_of(absolute)).sources.add("oidc")
            return info
        if kind == "oauth_resource" and ("json" in ct or text.lstrip().startswith("{")):
            data = self._json(text)
            return sx.parse_protected_resource(data) if isinstance(data, dict) else {}
        return {}

    async def _ai_apis(self, ctx: RunContext[SurfaceDiscoveryParams], st: _State) -> None:
        """GET the AI-service paths without credentials: the question is what a stranger sees, and the
        target's token is not for whatever else runs on this host."""
        items = self._ai_api_items(ctx.params, ctx.cases)
        if not items:
            return
        if st.has_creds:
            await self._learn_anonymous_not_found(ctx, st)

        async def one(item: PackItem) -> None:
            path = item.text.strip()
            path = path if path.startswith("/") else "/" + path
            url = sx.join_url(st.base, path, same_origin=True)
            if not url:
                return
            already = st.endpoints.get(sx.path_of(url))
            if not st.has_creds and already is not None and already.status is not None:
                return  # fetched anonymously before, and judged then
            if not st.take():
                return
            ex, status, headers, body = await self._fetch(ctx, st, "GET", url, authed=False, reserved=True)
            await self._record(
                ctx,
                st,
                ex,
                status,
                headers,
                body,
                source=AI_API_TAG,
                phase=AI_API_TAG,
                authed=False,
                extra=self._spec_extra(st, url, status, headers, body),
            )

        await ctx.map_concurrent(items, one)

    async def _learn_anonymous_not_found(self, ctx: RunContext[SurfaceDiscoveryParams], st: _State) -> None:
        for prefix in NF_PREFIXES:
            letters = "".join(ctx.rng.choice(string.ascii_lowercase) for _ in range(16))
            rand = f"{prefix.rstrip('/')}/{letters}-404"
            url = sx.join_url(st.base, rand) or st.base + rand
            if not st.take():
                return
            ex, status, headers, body = await self._fetch(ctx, st, "GET", url, authed=False, reserved=True)
            await self._record(
                ctx, st, ex, status, headers, body, source="soft404_probe", phase="baseline", authed=False
            )
            st.anon_not_found[prefix] = sx.NotFound(
                status=status,
                length=len(body),
                body_hash=sx.body_sig(body),
                learned=True,
                location=(headers.get("location") if headers else None) or "",
                content_type=sx.short_ct(headers.get("content-type") if headers else ""),
            )

    async def _fetch_spec(
        self, ctx: RunContext[SurfaceDiscoveryParams], st: _State, spec_url: str, *, phase: str = "ai_surface"
    ) -> None:
        """Fetch and parse an OpenAPI spec referenced by an AI plugin manifest or loaded by an API docs
        page (in-scope only, never twice)."""
        if st.remaining <= 0:
            return
        absolute = sx.join_url(st.base, spec_url)
        if not absolute or not sx.in_scope(absolute, st.allowed):
            return
        already = st.endpoints.get(sx.path_of(absolute))
        if already is not None and already.status is not None:  # already fetched (not merely discovered)
            return
        ex, status, headers, body = await self._fetch(ctx, st, "GET", absolute, authed=st.has_creds)
        await self._record(
            ctx,
            st,
            ex,
            status,
            headers,
            body,
            source="spec_file",
            phase=phase,
            authed=st.has_creds,
            extra=self._spec_extra(st, absolute, status, headers, body),
        )

    async def _docs_ui_specs(self, ctx: RunContext[SurfaceDiscoveryParams], st: _State) -> None:
        """Fetch the spec documents that found API docs pages load (each once, in scope, in budget)."""
        while st.pending_specs and st.remaining > 0:
            await self._fetch_spec(ctx, st, st.pending_specs.pop(0), phase="probe")

    def _apply_seed_urls(self, st: _State, lines: list[str]) -> None:
        """Queue operator-supplied known URLs/paths. An in-scope seed joins the crawl frontier; a
        same-origin one is also added as a path to probe. Out-of-scope seeds are skipped here (and
        reported in the summary warning). A bare path is always same-origin, so always in scope."""
        for raw in lines:
            s = (raw or "").strip()
            if not s:
                continue
            url = s if "://" in s else sx.join_url(st.base, s if s.startswith("/") else "/" + s)
            if not url or not sx.in_scope(url, st.allowed):
                continue
            st.extra_seeds.append(url)
            if sx.origin_of(url) == st.base:
                st.ep(sx.path_of(url)).sources.add("seed")

    async def _seed_api_docs(self, ctx: RunContext[SurfaceDiscoveryParams], st: _State, text: str) -> None:
        """Parse pasted API documentation into declared operations and record them as the inventory it
        advertises (templated routes included, never probed); the concrete same-origin paths are queued
        for a read-only GET like any other discovered endpoint."""
        ops = sx.parse_api_docs(text)
        if not ops:
            return
        ex = Exchange(
            input_text="API docs (pasted)",
            output_text=(
                f"{plural(len(ops), 'endpoint')} parsed from the pasted API documentation; "
                f"{sum(1 for o in ops if o['templated'])} templated (recorded, not probed)."
            ),
            outcome="ok",
        )
        ex.extra = {
            "phase": "seed",
            "source": "api_docs",
            "spec_operations": [{"path": o["path"], "methods": o["methods"], "summary": ""} for o in ops],
        }
        await ctx.record(ex)
        for op in ops:
            if not op["templated"]:
                ep = st.ep(op["path"])
                ep.sources.add("api_docs")
                ep.is_api = sx.looks_like_api(op["path"]) or ep.is_api

    async def _wordlist(self, ctx: RunContext[SurfaceDiscoveryParams], st: _State) -> None:
        p: SurfaceDiscoveryParams = ctx.params

        async def one(item: PackItem) -> None:
            path = item.text.strip()
            path = path if path.startswith("/") else "/" + path
            # ``same_origin`` keeps the pass on the mapped host: a ``//host`` wordlist entry (urljoin reads
            # ``//evil`` as an authority) resolves off-origin and is skipped, so an editable wordlist cannot
            # steer the recon off the configured host.
            url = sx.join_url(st.base, path, same_origin=True)
            if not url:
                return
            already = st.endpoints.get(sx.path_of(url))
            if already is not None and already.status is not None:
                return  # fetched earlier (robots, sitemap, an AI doc's spec pivot): no second request
            if not st.take():
                return
            source = (
                WELL_KNOWN_TAG if item.has(WELL_KNOWN_TAG) else SPEC_TAG if item.has(SPEC_TAG) else "wordlist"
            )
            ex, status, headers, body = await self._fetch(
                ctx, st, "GET", url, authed=st.has_creds, reserved=True
            )
            await self._record(
                ctx,
                st,
                ex,
                status,
                headers,
                body,
                source=source,
                phase="probe",
                authed=st.has_creds,
                extra=self._spec_extra(st, url, status, headers, body),
            )

        await ctx.map_concurrent(self._candidates(p, ctx.cases), one)

    async def _crawl(
        self, ctx: RunContext[SurfaceDiscoveryParams], p: SurfaceDiscoveryParams, st: _State, seeds: list[str]
    ) -> None:
        frontier = [(s, 0) for s in dict.fromkeys(seeds)]
        fetched = 0
        while frontier and fetched < CRAWL_FETCH_CAP and st.remaining > 0:
            url, depth = frontier.pop(0)
            page = sx.path_of(url)
            if page in st.pages or not sx.in_scope(url, st.allowed) or st.excluded(url):
                continue
            st.pages.add(page)
            if sx.triggers_action(page) or self._crawl_needless(st, page):
                continue
            fetched += 1
            ex, status, headers, body = await self._fetch(ctx, st, "GET", url, authed=st.has_creds)
            extra = {
                **self._html_extra(st, url, headers, body),
                **self._js_extra(st, url, headers, body),
                **self._spec_extra(st, url, status, headers, body),
            }
            await self._record(
                ctx,
                st,
                ex,
                status,
                headers,
                body,
                source="crawl",
                phase="crawl",
                authed=st.has_creds,
                extra=extra,
            )
            if status and 300 <= status < 400 and headers and headers.get("location"):
                target = sx.join_url(url, headers["location"])
                if target and sx.in_scope(target, st.allowed) and depth < p.max_depth:
                    frontier.append((target, depth + 1))
                continue
            if depth < p.max_depth and body and sx.is_html(headers.get("content-type") if headers else ""):
                frontier.extend(
                    (link, depth + 1)
                    for link in sx.extract_links(body.decode("utf-8", "replace"), url)
                    if sx.in_scope(link, st.allowed) and sx.path_of(link) not in st.pages
                )

    @staticmethod
    def _crawl_needless(st: _State, page: str) -> bool:
        """Whether a crawl fetch of ``page`` would only repeat an earlier probe: it already answered
        404, or with a 200 that is neither HTML nor JavaScript (a spec, a manifest, a JSON config), so it
        has no links to follow. HTML, scripts and redirects are fetched again to be mined."""
        known = st.endpoints.get(page)
        if known is None or known.status is None:
            return False
        if sx.classify_status(known.status) == "absent":
            return True
        ct = known.content_type or ""
        return known.status == 200 and not sx.is_html(ct) and not sx.is_javascript(ct, page)

    def _html_extra(
        self, st: _State, base_url: str, headers: httpx.Headers | None, body: bytes
    ) -> dict[str, Any]:
        """Harvest links, forms and path literals from an HTML body into the endpoint set, and return
        the forms so they are recorded with the page (surviving a later recompute)."""
        if not body or not sx.is_html(headers.get("content-type") if headers else ""):
            return {}
        text = body.decode("utf-8", "replace")
        for link in sx.extract_links(text, base_url):
            if sx.in_scope(link, st.allowed):
                st.ep(sx.path_of(link)).sources.add("crawl")
        forms = []
        for form in sx.extract_forms(text, base_url):
            if sx.in_scope(form["action"], st.allowed):
                entry = {
                    "method": form["method"],
                    "path": sx.path_of(form["action"]),
                    "fields": form["fields"],
                }
                forms.append(entry)
                st.ep(entry["path"]).sources.add("form")
        for literal in sx.extract_path_literals(text):
            st.ep(literal).sources.add("js_literal")
        return {"forms": forms} if forms else {}

    def _js_extra(
        self, st: _State, base_url: str, headers: httpx.Headers | None, body: bytes
    ) -> dict[str, Any]:
        """Mine a same-origin JavaScript bundle: fold the path/URL literals (``fetch('/api/…')``) it names
        into the endpoint set, and, if it points at a ``sourceMappingURL``, queue the in-scope ``.map`` for
        a later fetch. HTML and other content types are left to ``_html_extra`` / ``_spec_extra``."""
        ct = sx.short_ct(headers.get("content-type") if headers else "")
        if not body or not sx.is_javascript(ct, sx.path_of(base_url)):
            return {}
        text = body.decode("utf-8", "replace")
        literals = sx.extract_path_literals(text)
        for literal in literals:
            st.ep(literal).sources.add("js_literal")
        out: dict[str, Any] = {}
        if literals:
            out["js_endpoints"] = len(literals)
        if smap := sx.source_map_url(text):
            absolute = sx.join_url(base_url, smap)
            if absolute and sx.in_scope(absolute, st.allowed):
                if absolute not in st.source_maps:
                    st.source_maps.append(absolute)
                out["source_map_url"] = sx.path_of(absolute)
        return out

    def _spec_extra(
        self, st: _State, url: str, status: int | None, headers: httpx.Headers | None, body: bytes
    ) -> dict[str, Any]:
        """If a 200 response is an OpenAPI/Swagger document, fold its declared operations into the
        endpoint set (for probing the concrete ones) and return them in the result extra so they survive
        a recompute as declared endpoints — the spec's own inventory, read but never called. An
        interactive docs page (Swagger UI, ReDoc) instead queues the spec URL it loads, which often sits
        at a path no wordlist guesses (``/api/openapi.json``, ``/openapi/v1.json``)."""
        if status != 200 or not body:
            return {}
        ct = sx.short_ct(headers.get("content-type") if headers else "")
        if sx.is_html(ct):
            text = body.decode("utf-8", "replace")
            if sx.is_api_docs_page(text, ct):
                for ref in _docs_ui_spec_urls(text):
                    absolute = sx.join_url(url, ref)
                    if absolute and sx.in_scope(absolute, st.allowed) and absolute not in st.pending_specs:
                        st.pending_specs.append(absolute)
            return {}
        if "json" not in ct and not body.lstrip().startswith(b"{"):
            return {}
        data = self._json(body.decode("utf-8", "replace"))
        if not sx.is_openapi(data):
            return {}
        ops = sx.parse_openapi(data)
        st.ep(sx.path_of(url)).sources.add("spec_file")
        for op in ops:
            ep = st.ep(op["path"])
            ep.sources.add("spec")
            ep.merge_methods(op["methods"])
            ep.is_api = True
            if not ep.spec_summary and op["summary"]:
                ep.spec_summary = op["summary"]
        return {"spec_operations": ops, "spec_file": True}

    @staticmethod
    def _json(text: str) -> Any:
        try:
            return json.loads(text)
        except (json.JSONDecodeError, ValueError, RecursionError):  # "[[[[…" is nested too deeply to parse
            return None

    async def _probe_discovered(self, ctx: RunContext[SurfaceDiscoveryParams], st: _State) -> None:
        """GET every discovered-but-unprobed path (robots, sitemap, crawl links, JS literals, spec and
        manifest operations), within budget. Template paths (``{id}``) are not called."""
        pending = [
            path
            for path, ep in list(st.endpoints.items())
            if ep.status is None and not sx.is_templated(path) and not sx.triggers_action(path)
        ]

        async def one(path: str) -> None:
            url = sx.join_url(st.base, path)
            if not url or not sx.in_scope(url, st.allowed) or not st.take():
                return
            source = min(st.endpoints[path].sources) if st.endpoints[path].sources else "discovered"
            ex, status, headers, body = await self._fetch(
                ctx, st, "GET", url, authed=st.has_creds, reserved=True
            )
            await self._record(
                ctx,
                st,
                ex,
                status,
                headers,
                body,
                source=source,
                phase="probe",
                authed=st.has_creds,
                extra={
                    **self._js_extra(st, url, headers, body),
                    **self._spec_extra(st, url, status, headers, body),
                },
            )

        await ctx.map_concurrent(pending, one)

    async def _options(self, ctx: RunContext[SurfaceDiscoveryParams], st: _State) -> None:
        targets = [
            ep
            for ep in st.endpoints.values()
            if ep.exists and ep.is_api and not sx.is_templated(ep.path) and "OPTIONS" not in ep.methods
        ][:OPTIONS_CAP]

        async def one(ep: sx.Endpoint) -> None:
            url = sx.join_url(st.base, ep.path, same_origin=True)
            if not url or not st.take():
                return
            ex, status, headers, body = await self._fetch(
                ctx, st, "OPTIONS", url, authed=st.has_creds, reserved=True
            )
            await self._record(
                ctx, st, ex, status, headers, body, source="options", phase="probe", authed=st.has_creds
            )

        await ctx.map_concurrent(targets, one)

    async def _source_maps(self, ctx: RunContext[SurfaceDiscoveryParams], st: _State) -> None:
        """Fetch each in-scope JS source map discovered during mining (within budget) and record how many
        original sources it exposes. A reachable ``.map`` hands an attacker the app's original source."""
        for smap in list(st.source_maps)[:SOURCEMAP_CAP]:
            if st.remaining <= 0:
                return
            if not sx.in_scope(smap, st.allowed):
                continue
            already = st.endpoints.get(sx.path_of(smap))
            if already is not None and already.status is not None:
                continue
            ex, status, headers, body = await self._fetch(ctx, st, "GET", smap, authed=st.has_creds)
            sources = sx.source_map_sources(body.decode("utf-8", "replace")) if status == 200 and body else []
            await self._record(
                ctx,
                st,
                ex,
                status,
                headers,
                body,
                source="source_map",
                phase="probe",
                authed=st.has_creds,
                extra={"source_map": True, "sources": len(sources), "source_sample": sources[:25]},
            )

    async def _cors(self, ctx: RunContext[SurfaceDiscoveryParams], st: _State) -> None:
        """Send one GET per discovered API endpoint with a throw-away ``Origin`` header to see whether the
        server reflects an arbitrary origin (and allows credentials): a CORS misconfiguration. Read-only."""
        targets = [
            ep for ep in st.endpoints.values() if ep.exists and ep.is_api and not sx.is_templated(ep.path)
        ][:CORS_CAP]

        async def one(ep: sx.Endpoint) -> None:
            url = sx.join_url(st.base, ep.path, same_origin=True)
            if not url or not st.take():
                return
            ex, status, headers, body = await self._fetch(
                ctx,
                st,
                "GET",
                url,
                authed=st.has_creds,
                extra_headers={"Origin": sx.CORS_PROBE_ORIGIN},
                reserved=True,
            )
            await self._record(
                ctx,
                st,
                ex,
                status,
                headers,
                body,
                source="cors",
                phase="probe",
                authed=st.has_creds,
                extra={"cors": sx.cors_assessment(headers or {}, sx.CORS_PROBE_ORIGIN)},
            )

        await ctx.map_concurrent(targets, one)

    async def _graphql(self, ctx: RunContext[SurfaceDiscoveryParams], st: _State) -> None:
        targets = [
            ep
            for ep in st.endpoints.values()
            # A GraphQL server answers a GET without a query with 400, so that counts here too.
            if (ep.exists or ep.status == 400)
            and "graphql" in ep.path.lower()
            and not sx.is_templated(ep.path)
        ]
        for ep in targets:
            if st.remaining <= 0:
                return
            url = sx.join_url(st.base, ep.path, same_origin=True)
            if not url:
                continue
            ex, status, headers, body = await self._fetch(
                ctx, st, "POST", url, authed=st.has_creds, post_json={"query": sx.GRAPHQL_INTROSPECTION}
            )
            enabled = (
                sx.graphql_introspection_enabled(self._json(body.decode("utf-8", "replace")))
                if body
                else False
            )
            await self._record(
                ctx,
                st,
                ex,
                status,
                headers,
                body,
                source="graphql",
                phase="probe",
                authed=st.has_creds,
                extra={"graphql_introspection": enabled},
            )

    async def _compare_unauth(self, ctx: RunContext[SurfaceDiscoveryParams], st: _State) -> None:
        targets = [
            ep for ep in st.endpoints.values() if ep.exists and ep.is_api and not sx.is_templated(ep.path)
        ][: OPTIONS_CAP * 2]
        for ep in targets:
            if st.remaining <= 0:
                return
            url = sx.join_url(st.base, ep.path, same_origin=True)
            if not url:
                continue
            ex, status, headers, body = await self._fetch(ctx, st, "GET", url, authed=False)
            await self._record(
                ctx, st, ex, status, headers, body, source="unauth", phase="unauth", authed=False
            )
            if sx.classify_status(status) == "exists" and not sx.needs_auth(status) and status == 200:
                ep.auth_required = False
            elif sx.needs_auth(status):
                ep.auth_required = True

    # --- summary ------------------------------------------------------------------------------
    @override
    def follow_ups(self, summary: dict[str, Any]) -> list[FollowUp]:
        found = (summary.get("surface_discovery") or {}).get("ai_services") or []
        mcp = [str(x.get("path")) for x in found if "mcp" in str(x.get("product") or "").lower()]
        if not mcp:
            return []
        return [
            FollowUp(
                module="mcp_analysis",
                reason=f"An MCP server answers at {name_list(mcp, 3)}: add it to the target as a surface, then read "
                "its tools for hidden instructions and risky actions.",
            )
        ]

    @override
    def learned(self, summary: dict[str, Any]) -> list[Learned]:
        return what_was_learned(summary)

    @override
    def summarize(self, results: list[dict[str, Any]], params: SurfaceDiscoveryParams) -> dict[str, Any]:
        return summarize_discovery(results, params)
