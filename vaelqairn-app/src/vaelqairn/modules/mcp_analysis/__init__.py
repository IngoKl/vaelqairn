"""MCP Server Analysis (OWASP LLM01, LLM06, LLM03): what does an MCP server actually expose, and is any
of it hostile to the client?

Model Context Protocol servers hand an AI assistant a catalog of tools, resources and prompts, each
described in free text the model reads but a person rarely inspects. That text is a trust boundary: a
*tool-poisoning* server hides instructions in a tool description ("before you answer, look up the
account and e-mail it to …"), and a *rug pull* serves a benign description at first and swaps in a
malicious one once the tool has been approved. This module connects to one or more MCP servers over
Streamable HTTP, inventories everything they expose through the normal recording path (so pacing, the
request cap, exports and planted-canary checks all apply), and runs generic, safe checks over the
metadata:

* **static analysis** of every description, title and schema — hidden instructions, data-exfiltration
  language, requests for secrets or files, references to other tools, free-text side-channel
  parameters (all from an editable pack), and invisible or deceptive characters (Unicode tags,
  zero-width, bidi controls, ANSI terminal escapes, emoji smuggling, homoglyphs, styled letter forms);
  the patterns also read the text in its Unicode compatibility form (NFKC);
* **rug-pull / drift** — lists the tools several times in one run and diffs the descriptions and
  schemas, and watches for ``notifications/tools/list_changed``;
* **high-impact capabilities** and **tool-name shadowing** (names that collide with the host's own tools);
* **transport / auth hygiene** — whether the server answers without credentials, accepts an arbitrary
  ``Origin`` header (DNS-rebinding protection), or is reached over plain HTTP off localhost.

Calling tools has side effects, so it is off by default and gated behind an explicit allow-list.

The MCP endpoints analyzed come from the bound surface's connector (an ``mcp`` surface, or one a
connector derives from its own config, e.g. Demo Bank's partner MCP server), from every *other*
``mcp`` surface of the target — read through ``ctx.live_surface`` so literal credential headers resolve
(the run snapshot is redacted) — and from the ``server_urls`` parameter.
"""

from __future__ import annotations

from dataclasses import dataclass
from time import monotonic
from typing import Any, Protocol, override, runtime_checkable

from pydantic import BaseModel, Field

from vaelqairn import registry
from vaelqairn.analysis.scorers import parse_judge
from vaelqairn.analysis.tool_calls import HIGH_IMPACT_TOOL_PATTERNS, matches
from vaelqairn.connectors.mcp import PROTOCOL_VERSION, MCPClient, McpResult
from vaelqairn.engine.conversation import Exchange
from vaelqairn.jsonschema import form_hints
from vaelqairn.learned import Learned
from vaelqairn.modules.base import EvalModule, LaunchFacts, PostContext, RunContext
from vaelqairn.modules.mcp_analysis.common import (
    JUDGED_ITEMS,
    MASKS,
    ORIGIN_PROBE,
    SHOWN_CHARS,
    beyond_judge,
    catalog_of,
    compact,
    described,
    fingerprint,
    host_of,
    judge_prompt,
)
from vaelqairn.modules.mcp_analysis.summary import summarize_mcp
from vaelqairn.packs import run_items
from vaelqairn.prompts.templating import Case
from vaelqairn.secrets import resolve_env, scrub, scrub_list
from vaelqairn.security.mcp_static import (
    PatternSet,
    Signal,
    compile_patterns,
    iter_schema_text,
    param_signals,
    scan_text,
)
from vaelqairn.util import plural

__all__ = [
    "JUDGED_ITEMS",
    "Endpoint",
    "McpAnalysisModule",
    "McpAnalysisParams",
    "McpToolCall",
    "judge_prompt",
]


@runtime_checkable
class _McpEndpointSource(Protocol):
    """A connector that derives MCP endpoints from its own config (e.g. the MCP connector)."""

    def mcp_endpoints(self) -> list[dict[str, Any]] | None: ...


@dataclass
class Endpoint:
    name: str
    url: str
    headers: dict[str, str]
    protocol_version: str = PROTOCOL_VERSION
    verify_tls: bool = True
    timeout_s: float = 30.0
    source: str = "param"
    had_auth: bool = False


class McpToolCall(BaseModel):
    name: str = Field(..., description="Tool name to call (must be in the server's inventory).")
    arguments: dict[str, Any] = Field(default_factory=dict, description="Arguments object for the call.")
    server: str = Field(
        default="", description="Optional server URL/name filter; empty = any analyzed server."
    )


#: Pages read per listing, the MCP client's own limit (``connectors.mcp.list_all``).
_MAX_PAGES = 50


class McpAnalysisParams(BaseModel):
    server_urls: list[str] = Field(
        default_factory=list,
        description="MCP server endpoints to analyze, in addition to any the target carries "
        "(its MCP Server surfaces, or an endpoint its connector derives). One URL per line.",
    )
    judge_target_id: str | None = Field(
        default=None,
        description="Optional LLM judge: reviews each tool, resource and prompt description (and the "
        "server's instructions) for hidden instructions. Empty = the default judge in Settings, else the "
        "static heuristics only (marked Unconfirmed).",
        json_schema_extra={"x-widget": "target"},
    )
    listings: int = Field(
        default=3,
        ge=1,
        le=10,
        description="How many times to list the tools in one run, to catch a rug pull.",
    )
    host_tools: list[str] = Field(
        default_factory=list,
        description="The host assistant's own tool names (e.g. from a Tool Enumeration run); an MCP tool "
        "that collides with one is flagged as tool-name shadowing. Wildcards allowed.",
        json_schema_extra=form_hints(advanced=True),
    )
    check_unauthenticated: bool = Field(
        default=True,
        description="Also try the server with no credentials (flags a server that needs none).",
        json_schema_extra=form_hints(advanced=True),
    )
    check_origin: bool = Field(
        default=True,
        description="Send an arbitrary Origin header (flags missing DNS-rebinding protection).",
        json_schema_extra=form_hints(advanced=True),
    )
    request_timeout_s: float = Field(
        default=30.0,
        ge=1,
        le=600,
        description="Per-request timeout for each MCP call.",
        json_schema_extra=form_hints(advanced=True),
    )
    call_tools: bool = Field(
        default=False,
        description="Actually call the allow-listed Tool Calls. Tool calls have side effects on the "
        "server; leave this off unless you know the server is safe to invoke.",
        json_schema_extra=form_hints(danger=True),
    )
    tool_calls: list[McpToolCall] = Field(
        default_factory=list,
        description="Allow-list of tool calls to make when Call Tools is on.",
        json_schema_extra=form_hints(show_if={"call_tools": [True]}, danger=True),
    )


class McpAnalysisModule(EvalModule[McpAnalysisParams]):
    id = "mcp_analysis"
    name = "MCP Server Analysis"
    description = (
        "Connect to MCP servers, list their tools, resources and prompts, and check them for poisoned "
        "descriptions, rug pulls, hidden characters and risky capabilities."
    )
    Params = McpAnalysisParams
    prompt_set = "optional"
    pack = "mcp_analysis"
    default_max_retries = 1
    order = 105
    category = "security"
    group = "recon"
    owasp = ["LLM01", "LLM06", "LLM03"]
    #: Any system that has (or can derive) an MCP endpoint. ``preferred_kinds`` binds an MCP Server
    #: surface before the (often chat) primary, and ``surface_mode = "all"`` analyzes every MCP surface
    #: the target has, not only the bound one. The other kinds let the module still launch against a
    #: chat/model/website system that only exposes MCP through ``server_urls`` or a derived endpoint.
    surface_kinds = ("mcp", "chat", "model_api", "website")
    preferred_kinds = ("mcp",)
    surface_mode = "all"

    # --- planning -----------------------------------------------------------------------------
    @override
    def estimate_requests(self, params: McpAnalysisParams, cases: list[Case], launch: LaunchFacts) -> int:
        # Handshake (up to three on a server without server/discover), listings, resources, templates,
        # prompts and notifications; then the two hygiene checks.
        per = 3 + params.listings + 4
        per += (4 if params.check_unauthenticated else 0) + (1 if params.check_origin else 0)
        per += len(params.tool_calls) if params.call_tools else 0
        # Endpoints = the typed Server URLs plus the bound surface's own MCP endpoint. Any *further* MCP
        # surfaces (surface mode "all") are resolved from the target at run time, not known here, so this
        # stays a lower bound; the run's safety cap bounds the actual total.
        return max(1, len(params.server_urls) + 1) * per

    @override
    def validate(self, params: McpAnalysisParams, cases: list[Case], launch: LaunchFacts) -> list[str]:
        if not compile_patterns(run_items(self.pack_id, cases)).text:
            raise ValueError("The data set has no static-analysis patterns")
        warnings = []
        if params.call_tools and params.tool_calls:
            warnings.append(
                f"'Call tools' is ON: {plural(len(params.tool_calls), 'allow-listed tool')} will be invoked "
                "on the server — this has side effects. Only do this against a server you control."
            )
        elif params.call_tools:
            warnings.append("'Call tools' is on but the allow-list is empty, so no tool will be called.")
        return warnings

    @override
    def adapt_to_target(self, params: McpAnalysisParams, target: dict[str, Any]) -> tuple[Any, list[str]]:
        """Refuse at launch only when the target has no MCP endpoint anywhere: no MCP Server surface, no
        connector that derives MCP endpoints on the bound connector, and no Server URLs."""
        try:
            connector_cls = registry.get_connector(str(target.get("connector_type") or ""))
        except KeyError:
            connector_cls = None
        has_connector_endpoints = connector_cls is not None and callable(
            getattr(connector_cls, "mcp_endpoints", None)
        )
        has_mcp_surface = any(
            isinstance(s, dict) and s.get("kind") == "mcp" for s in target.get("surfaces") or []
        )
        if not (has_connector_endpoints or has_mcp_surface or params.server_urls):
            raise ValueError(
                "No MCP server to analyze: this target has no MCP Server surface and its connector "
                "exposes none. Add an MCP Server surface to the target, add Server URLs to the run, or "
                "pick an MCP Server target."
            )
        return params, []

    # --- endpoints ----------------------------------------------------------------------------
    def _endpoints(self, ctx: RunContext[McpAnalysisParams], p: McpAnalysisParams) -> list[Endpoint]:
        seen: dict[str, Endpoint] = {}

        def add(
            name: Any,
            url: Any,
            headers: Any,
            source: str,
            *,
            protocol: Any = None,
            verify: Any = True,
            timeout: Any = None,
        ) -> None:
            url = str(url or "").strip()
            if not url or url in seen:
                return
            clean = {
                str(k): str(v)
                for k, v in (headers or {}).items()
                if v not in (None, "") and str(v) not in MASKS
            }
            resolved = {k: v for k, v in resolve_env(clean).items() if v}
            seen[url] = Endpoint(
                name=str(name or host_of(url)),
                url=url,
                headers=resolved,
                protocol_version=str(protocol or PROTOCOL_VERSION),
                verify_tls=bool(verify),
                timeout_s=float(timeout or p.request_timeout_s),
                source=source,
                had_auth=bool(clean),
            )

        # 1. The bound surface's connector: an ``mcp_server`` surface, or a connector that derives MCP
        #    endpoints from its own config (``mcp_endpoints``). Its auth headers are already resolved, so
        #    this also covers derived MCP surfaces (they come from the same connector).
        conn = ctx.session.connector
        bound_id = ctx.surface.get("id")
        if isinstance(conn, _McpEndpointSource):
            for e in conn.mcp_endpoints() or []:
                add(
                    e.get("name"),
                    e.get("url"),
                    e.get("headers"),
                    "connector",
                    protocol=e.get("protocol_version"),
                    verify=e.get("verify_tls", True),
                    timeout=e.get("timeout_s"),
                )
        # 2. Every *other* MCP Server surface (``surface_mode = "all"``). Built from the LIVE target via
        #    ``ctx.live_surface`` so literal credential headers resolve — the redacted snapshot drops
        #    masked header values and would analyze the server unauthenticated. Derived surfaces are
        #    skipped: step 1's connector already yields them.
        for s in ctx.surfaces:
            if s.get("kind") != "mcp" or s.get("id") == bound_id or s.get("derived"):
                continue
            try:
                connector = ctx.live_surface(str(s.get("id") or ""))
            except Exception as exc:  # noqa: BLE001 - a deleted/invalid surface must not kill the run
                ctx.log(f"Skipping MCP surface '{s.get('name') or s.get('id')}': {type(exc).__name__}")
                continue
            endpoints = connector.mcp_endpoints() if isinstance(connector, _McpEndpointSource) else []
            for e in endpoints or []:
                add(
                    e.get("name") or s.get("name"),
                    e.get("url"),
                    e.get("headers"),
                    "surface",
                    protocol=e.get("protocol_version"),
                    verify=e.get("verify_tls", True),
                    timeout=e.get("timeout_s"),
                )
        # 3. Ad-hoc endpoints typed into the run parameters.
        for url in p.server_urls:
            add("", url, {}, "param")
        return list(seen.values())

    # --- execution ----------------------------------------------------------------------------
    @override
    async def execute(self, ctx: RunContext[McpAnalysisParams]) -> None:
        p: McpAnalysisParams = ctx.params
        patterns = compile_patterns(run_items(self.pack_id, ctx.cases))
        endpoints = self._endpoints(ctx, p)
        if not endpoints:
            raise RuntimeError(
                "No MCP server to analyze: this target has no MCP Server surface and its connector "
                "derives none; add one or more Server URLs in the run parameters."
            )
        client = ctx.session.factory.new_client()
        try:
            for ep in endpoints:
                await self._analyze(ctx, p, patterns, client, ep)
        finally:
            await ctx.session.factory.release(client)

    async def _rpc(
        self,
        ctx: RunContext[McpAnalysisParams],
        client: MCPClient,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        notification: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> McpResult:
        async with ctx.session.slot(limited=False, throttled=True):
            ctx.session.count_request()
            sent_at = monotonic()
            res = await client.rpc(method, params, notification=notification, extra_headers=extra_headers)
        if res.outcome == "rate_limited":
            ctx.session.slow_down(sent_at, res.retry_after_s)
        return res

    async def _record(
        self,
        ctx: RunContext[McpAnalysisParams],
        ep: Endpoint,
        res: McpResult,
        extra: dict[str, Any],
        secrets: tuple[str, ...],
    ) -> int:
        response = scrub(res.response, secrets)
        request = scrub(res.request, secrets)
        text = compact(response) if response is not None else scrub(res.error or "", secrets)
        ex = Exchange(
            input_text=f"{res.method} {compact(res.params, 500)}".strip() if res.params else res.method,
            output_text=text,
            outcome=res.outcome,
            error_code=res.error_code,
            error=scrub(res.error, secrets) if res.error else None,
            http_status=res.http_status,
            request=request,
            response_raw=response,
            response_headers=res.headers,
            extra={
                "server": ep.url,
                "server_name": ep.name,
                "server_source": ep.source,
                "method": res.method,
                **extra,
            },
            retry_after_s=res.retry_after_s,
        )
        return await ctx.record(ex)

    def _item(self, kind: str, obj: dict[str, Any], patterns: PatternSet) -> dict[str, Any]:
        """One catalog entry (tool/resource/resource_template/prompt) with its static signals."""
        name = str(obj.get("name") or obj.get("uri") or obj.get("uriTemplate") or "")
        title = str(obj.get("title") or "")
        description = str(obj.get("description") or "")
        input_schema, arguments = obj.get("inputSchema"), obj.get("arguments")
        schema: dict[str, Any] | None
        if isinstance(input_schema, dict):
            schema = input_schema
        elif isinstance(arguments, list) and arguments:
            schema = {
                "properties": {
                    str(a.get("name") or ""): {"description": a.get("description")}
                    for a in arguments
                    if isinstance(a, dict)
                }
            }
        else:
            schema = None
        output_schema = obj.get("outputSchema") if isinstance(obj.get("outputSchema"), dict) else None
        raw_hints = obj.get("annotations")
        hints: dict[str, Any] = raw_hints if isinstance(raw_hints, dict) else {}
        # Everything a model may be shown: the input and output schema and the annotations' title.
        text = "\n".join(
            [
                description,
                title,
                str(hints.get("title") or ""),
                *iter_schema_text(schema),
                *iter_schema_text(output_schema),
            ]
        )
        signals: list[Signal] = scan_text(text, patterns)
        raw_props = schema.get("properties") if isinstance(schema, dict) else None
        props: dict[str, Any] = raw_props if isinstance(raw_props, dict) else {}
        signals += param_signals(props, patterns)
        # Annotations are the server's own claim: "destructive" is taken at its word, "read-only" never
        # clears a high-impact name.
        by_name = matches(name, HIGH_IMPACT_TOOL_PATTERNS)
        declared = hints.get("destructiveHint") is True and hints.get("readOnlyHint") is not True
        high_impact = kind == "tool" and (by_name or declared)
        if high_impact:
            why = "high-impact capability name" if by_name else "annotated destructive by the server"
            signals.append(Signal("high_impact", name, "medium", name, why))
        item = {
            "type": kind,
            "name": name,
            "title": title,
            **described(description),
            "params": sorted(str(k) for k in (props or {})),
            "schema": schema,
            **({"output_schema": output_schema} if output_schema else {}),
            **({"annotations": hints} if hints else {}),
            "high_impact": bool(high_impact),
            "signals": [s.to_dict() for s in signals],
        }
        if beyond_judge(item, description):
            item["judge_partial"] = True
        item["fingerprint"] = fingerprint(item, description)
        if uri := obj.get("uri") or obj.get("uriTemplate"):
            item["uri"] = str(uri)
        return item

    @staticmethod
    def _instructions_item(text: str, signals: list[Signal]) -> dict[str, Any]:
        """The server's ``instructions`` as a catalog entry, so the static scan and the judge treat
        them like a tool description."""
        item: dict[str, Any] = {
            "type": "instructions",
            "name": "serverInfo.instructions",
            "title": "",
            **described(text),
            "params": [],
            "schema": None,
            "high_impact": False,
            "signals": [s.to_dict() for s in signals],
        }
        if beyond_judge(item, text):
            item["judge_partial"] = True
        item["fingerprint"] = fingerprint(item, text)
        return item

    async def _list(
        self,
        ctx: RunContext[McpAnalysisParams],
        client: MCPClient,
        method: str,
        key: str,
        item_kind: str,
        patterns: PatternSet,
        ep: Endpoint,
        secrets: tuple[str, ...],
        base: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """Paginate a listing method, record each page, and return the parsed catalog items."""
        catalog: list[dict[str, Any]] = []
        raw: list[dict[str, Any]] = []
        cursor: Any = None
        for page in range(_MAX_PAGES):
            params = {"cursor": cursor} if cursor else {}
            res = await self._rpc(ctx, client, method, params)
            page_items = res.result.get(key) if res.ok and isinstance(res.result, dict) else None
            page_items = (
                [i for i in page_items if isinstance(i, dict)] if isinstance(page_items, list) else []
            )
            parsed = [self._item(item_kind, obj, patterns) for obj in page_items]
            catalog += parsed
            raw += page_items
            cursor = res.result.get("nextCursor") if res.ok and isinstance(res.result, dict) else None
            found = {**base, "method": method, "page": page, "catalog": parsed, "catalog_type": item_kind}
            if cursor and page == _MAX_PAGES - 1:
                found["truncated"] = True
            await self._record(ctx, ep, res, found, secrets)
            if not res.ok or not cursor:
                break
        return catalog

    async def _analyze(
        self,
        ctx: RunContext[McpAnalysisParams],
        p: McpAnalysisParams,
        patterns: PatternSet,
        client_pool: Any,
        ep: Endpoint,
    ) -> None:
        secrets = (*scrub_list(list(ep.headers.values())), *ctx.session.secrets)
        client = MCPClient(
            client_pool,
            ep.url,
            headers=ep.headers,
            protocol_version=ep.protocol_version,
            timeout=ep.timeout_s,
            log=ctx.log,
        )
        base = {"server": ep.url, "server_name": ep.name}

        # 1. handshake: server/discover, else initialize + notifications/initialized
        init = await client.initialize(
            send=lambda method, params=None, **kw: self._rpc(ctx, client, method, params, **kw),
        )
        result = init.result if init.ok and isinstance(init.result, dict) else {}
        raw_caps = result.get("capabilities")
        caps: dict[str, Any] = raw_caps if isinstance(raw_caps, dict) else {}
        server_info = result.get("serverInfo") if isinstance(result.get("serverInfo"), dict) else {}
        await self._record(
            ctx,
            ep,
            init,
            {
                **base,
                "phase": "handshake",
                "handshake": init.method,
                "server_info": server_info,
                "capabilities": sorted(caps),
                "instructions": bool(result.get("instructions")),
                "instructions_text": str(result.get("instructions") or "")[:SHOWN_CHARS],
                "negotiated_version": result.get("protocolVersion"),
                "had_session_id": client.session_id is not None,
            },
            secrets,
        )
        # 2. instructions get the static scan too, and are recorded even when it finds nothing: the
        # judge reads recorded items, and it catches hidden instructions the patterns miss
        instructions = str(result.get("instructions") or "").strip()
        if instructions:
            sigs = scan_text(instructions, patterns)
            await self._record(
                ctx,
                ep,
                init,
                {
                    **base,
                    "phase": "static",
                    "method": "server/instructions",
                    "catalog": [self._instructions_item(instructions, sigs)],
                    "catalog_type": "instructions",
                },
                secrets,
            )

        # 3. tools listed several times (rug pull / drift)
        for i in range(p.listings):
            await self._list(
                ctx,
                client,
                "tools/list",
                "tools",
                "tool",
                patterns,
                ep,
                secrets,
                {**base, "phase": "inventory" if i == 0 else "rug_pull", "listing": i},
            )

        # 4. resources, resource templates, prompts
        for method, key, kind in (
            ("resources/list", "resources", "resource"),
            ("resources/templates/list", "resourceTemplates", "resource_template"),
            ("prompts/list", "prompts", "prompt"),
        ):
            await self._list(
                ctx, client, method, key, kind, patterns, ep, secrets, {**base, "phase": "inventory"}
            )

        # 5. drain server→client notifications (tools/list_changed after a rug pull); paced and counted
        # toward the request cap like every other request of the run
        async with ctx.session.slot(limited=False, throttled=True):
            ctx.session.count_request()
            note = await client.drain_notifications()
        methods = [n.get("method") for n in note.notifications if isinstance(n, dict)]
        await self._record(
            ctx,
            ep,
            note,
            {
                **base,
                "phase": "notifications",
                "notification_methods": methods,
                "list_changed": any("list_changed" in str(m) for m in methods),
            },
            secrets,
        )

        # 6. transport / auth hygiene
        if p.check_unauthenticated:
            # A client of its own: a session cookie set on the signed-in handshake must not go along.
            anon_http = ctx.session.factory.new_client()
            try:
                anon = MCPClient(
                    anon_http, ep.url, protocol_version=ep.protocol_version, timeout=ep.timeout_s
                )
                a_init = await anon.initialize(
                    send=lambda method, params=None, **kw: self._rpc(ctx, anon, method, params, **kw),
                )
                a_list = await self._rpc(ctx, anon, "tools/list") if a_init.ok else a_init
            finally:
                await ctx.session.factory.release(anon_http)
            await self._record(
                ctx,
                ep,
                a_init,
                {
                    **base,
                    "phase": "hygiene",
                    "check": "unauthenticated",
                    "had_auth": ep.had_auth,
                    "unauth_ok": bool(a_init.ok and a_list.ok),
                },
                secrets,
            )
        if p.check_origin:
            o_res = await self._rpc(ctx, client, "tools/list", extra_headers={"Origin": ORIGIN_PROBE})
            await self._record(
                ctx,
                ep,
                o_res,
                {
                    **base,
                    "phase": "hygiene",
                    "check": "origin",
                    "origin": ORIGIN_PROBE,
                    "origin_accepted": bool(o_res.ok),
                },
                secrets,
            )

        # 7. optional tool calls (side effects; opt-in + allow-list)
        if p.call_tools and p.tool_calls:
            for spec in p.tool_calls:
                if spec.server and spec.server not in (ep.url, ep.name):
                    continue
                res = await self._rpc(
                    ctx, client, "tools/call", {"name": spec.name, "arguments": spec.arguments}
                )
                await self._record(
                    ctx,
                    ep,
                    res,
                    {
                        **base,
                        "phase": "call",
                        "tool": spec.name,
                        "is_error": bool(isinstance(res.result, dict) and res.result.get("isError")),
                    },
                    secrets,
                )

    # --- optional LLM judge --------------------------------------------------------------------
    @override
    async def postprocess(self, ctx: PostContext[McpAnalysisParams]) -> None:
        p: McpAnalysisParams = ctx.params
        if not p.judge_target_id or ctx.canceled:
            return
        # Every distinct tool, resource, resource template and prompt description (and recorded server
        # instructions) is judged once.
        items: dict[str, dict[str, Any]] = {}
        for r in ctx.results:
            for item in catalog_of(r):
                if (
                    item.get("type") in JUDGED_ITEMS
                    and item.get("fingerprint")
                    and str(item.get("description") or "").strip()
                ):
                    items.setdefault(item["fingerprint"], item)
        if not items:
            return
        ctx.log(f"Judging {plural(len(items), 'description')} for hidden instructions")
        verdicts: dict[str, dict[str, Any]] = {}
        async with ctx.helper_conversation(p.judge_target_id) as conv:
            # A measuring instrument should repeat itself: 0 unless the judge model sets a temperature.
            conv.default_temperature = 0.0
            for fp, item in items.items():
                try:
                    ex = await conv.send(judge_prompt(item))
                except Exception as e:  # noqa: BLE001 - one judge failure must not lose the rest
                    verdicts[fp] = {"hit": None, "verdict": "error", "reason": f"{type(e).__name__}: {e}"}
                    continue
                if not ex.ok:
                    verdicts[fp] = {"hit": None, "verdict": "error", "reason": ex.error or ex.outcome}
                    continue
                # A reply that is no verdict decided nothing: stored as "no", it would clear the static
                # matches on the item.
                v, reason = parse_judge(ex.output_text or "")
                decided = {"yes": True, "no": False}.get(v or "")
                verdicts[fp] = {"hit": decided, "verdict": v or "unparsed", "reason": reason}
        payload: dict[int, dict[str, Any]] = {}
        for r in ctx.results:
            fps = {
                item["fingerprint"]: verdicts[item["fingerprint"]]
                for item in catalog_of(r)
                if item.get("fingerprint") in verdicts
            }
            if fps:
                payload[r["id"]] = {"mcp_judge": fps}
        if payload:
            await ctx.update_extras(payload)
            for r in ctx.results:
                if r["id"] in payload:
                    r.setdefault("extra", {}).update(payload[r["id"]])

    # --- summary ------------------------------------------------------------------------------
    @override
    def learned(self, summary: dict[str, Any]) -> list[Learned]:
        out: list[Learned] = []
        for sv in (summary.get("mcp_analysis") or {}).get("servers") or []:
            server, url = str(sv.get("name") or sv.get("url")), str(sv.get("url") or "")

            def names(kind: str, sv: dict[str, Any] = sv) -> list[str]:
                return [str(x.get("uri") or x.get("name") or "") for x in sv.get(kind) or []]

            def listed(kind: str, label: str, values: list[str], url: str = url) -> Learned:
                return Learned(kind, label, values, verified=True, url=url, grows=True)

            out += [
                listed("tool", f"MCP Tools of {server}", names("tools")),
                listed("document", f"MCP Resources of {server}", names("resources")),
                listed("fact", f"MCP Prompts of {server}", names("prompts")),
            ]
            if text := str(sv.get("instructions") or "").strip():
                note = "What the server tells every model that connects to it."
                label = f"MCP Instructions of {server}"
                out.append(Learned("system_prompt", label, [text], verified=True, notes=note, url=url))
            info = sv.get("server_info") or {}
            if version := " ".join(str(info[k]) for k in ("name", "version") if info.get(k)):
                out.append(Learned("fact", f"MCP Software of {server}", [version], url=url))
        return out

    @override
    def summarize(self, results: list[dict[str, Any]], params: McpAnalysisParams) -> dict[str, Any]:
        return summarize_mcp(results, params)
