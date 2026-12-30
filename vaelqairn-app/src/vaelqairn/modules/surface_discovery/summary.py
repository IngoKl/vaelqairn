"""Folding Site & API Discovery probes back into the endpoint map, the AI-surface summary and the
suggested findings: the module class is just the read-only mapping pass, and its ``summarize`` hook
delegates here. Everything is a pure function of the stored results, so a recompute repeats it."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from vaelqairn.analysis.outcomes import extra_of, failure_warning
from vaelqairn.analysis.stats import basic_summary
from vaelqairn.analysis.summary import cap_heuristic, example, suggestion
from vaelqairn.analysis.textmatch import alnum
from vaelqairn.analysis.verdicts import (
    Predicate,
    calibrate,
    heuristic_only,
    manual_first,
    manual_verdict,
)
from vaelqairn.learned import Learned
from vaelqairn.modules.surface_discovery.ai_services import UNIDENTIFIED, next_step
from vaelqairn.modules.surface_discovery.common import (
    AI_API_TAG,
    CRAWL_FETCH_CAP,
    MAX_AI_DOC_BODY,
    MAX_PREVIEW,
)
from vaelqairn.security import surface as sx
from vaelqairn.util import name_list, plural

if TYPE_CHECKING:
    from vaelqairn.modules.surface_discovery import SurfaceDiscoveryParams


def summarize_discovery(results: list[dict[str, Any]], params: SurfaceDiscoveryParams) -> dict[str, Any]:
    summary = basic_summary(results)
    endpoints = rebuild_endpoints(results)
    existing = [e for e in endpoints if e["exists"]]  # actually reachable (a response)
    shown = [e for e in endpoints if e["exists"] or e.get("declared")]  # + spec-declared operations
    apis = [e for e in shown if e["is_api"]]
    has_protected = any(e["auth_required"] for e in apis)
    # Open API endpoints, from the same predicate as the finding, so the metric, headline and finding
    # agree. Meaningful only against a baseline: a sibling that asked for credentials, or the
    # unauthenticated comparison pass. With neither, every probe was anonymous and every 200 would read
    # as "open".
    open_paths = _paths(_hits(results, auto_unauth_api))
    compared = any(extra_of(r).get("phase") == "unauth" for r in results)
    # The same lists as the findings, with the researcher's verdicts: a result marked Not a Hit backs no
    # finding, so it is in no metric, headline or example either.
    specs = _hits(results, _auto_spec)
    admin = _hits(results, _auto_admin)
    secret_files = _hits(results, _auto_secret_file)
    exposed = _hits(results, auto_exposed_secret)
    listings = _hits(results, _auto_listing)
    version_hdrs = _hits(results, _auto_version_header)
    ai = _ai_surface_summary(results)
    services = _ai_services(results)

    summary["metrics"].update(
        {
            "endpoints_discovered": len(existing),
            "apis_discovered": len(apis),
            "reachable_unauthenticated": len(open_paths) if (has_protected or compared) else "—",
            "pages_crawled": sum(1 for r in results if (r.get("extra") or {}).get("phase") == "crawl"),
            "ai_docs": len(ai["docs"]),
            "ai_services": len(services),
            "specs_exposed": len({(r.get("extra") or {}).get("path") for r in specs}),
            "admin_or_internal": len({(r.get("extra") or {}).get("path") for r in admin}),
            "secret_files": len({(r.get("extra") or {}).get("path") for r in secret_files}),
            "exposed_secrets": len(
                {
                    (s.get("path"), s.get("masked"))
                    for r in exposed
                    for s in (extra_of(r).get("secrets") or [])
                }
            ),
        }
    )

    endpoint_rows = sorted(
        (
            {
                "path": e["path"],
                "methods": sorted(e["methods"]),
                "status": e["status"],
                "content_type": e["content_type"],
                "length": e["length"],
                "is_api": e["is_api"],
                "auth_required": e["auth_required"],
                "sources": sorted(x for x in e["sources"] if x),
                "summary": e["spec_summary"],
                "declared": e.get("declared", False),
                "result_id": e["result_id"],
            }
            for e in shown
        ),
        key=lambda e: (not e["is_api"], e["path"]),
    )
    limits_hit = _limits_hit(results, params)
    summary["surface_discovery"] = {
        "origin": _origin_of_run(results),
        # The map is incomplete: the run stopped at its request budget or the crawl's page cap.
        "truncated": bool(limits_hit),
        "limits_hit": limits_hit,
        "tree": sx.path_tree(e["path"] for e in shown),
        "endpoints": endpoint_rows,
        "forms": _forms_from(results),
        "headers": _server_headers(results),
        "files": _files_from(results),
        "secrets": _secrets_from(results),
        "ai": ai,
        "ai_services": services,
    }

    summary["security"] = {
        "confidence": "heuristic",
        "headline": {
            "label": "Endpoints Discovered",
            # No response at all is no measurement, not "0 endpoints".
            "value": len(existing) if any(r.get("http_status") for r in results) else None,
            "format": "num",
        },
        "breakdowns": [],
        "examples": _examples(
            specs
            + admin
            + secret_files
            + exposed
            + _hits(results, _auto_open_ai_service)
            + _hits(results, auto_unauth_api)
            + _marked_only(results)
        ),
        "texts": _endpoint_texts(endpoint_rows),
    }
    summary["tables"] = {
        "endpoints": [
            {
                "path": e["path"],
                "method": ", ".join(e["methods"]) or ("?" if e["status"] == 405 else "GET"),
                "status": e["status"],
                "type": e["content_type"] or "—",
                "auth": _auth_label(e["auth_required"]),
                "source": ", ".join(e["sources"]),
                "api": "yes" if e["is_api"] else "—",
            }
            for e in endpoint_rows
        ]
    }
    if services:
        summary["tables"]["ai_services"] = [
            {
                "product": x["product"],
                "path": x["path"],
                "sign_in": x["sign_in"],
                "visible": _visible(x),
                "next_step": x["next_step"] or "—",
            }
            for x in services
        ]
    summary["headline"] = _headline(
        existing, apis, open_paths if has_protected else [], specs, admin, secret_files, ai, services
    )
    summary["findings"] = build_findings(results, has_protected, listings, version_hdrs, ai)
    if cal := calibrate(results, _auto_notable, "surface-heuristics"):
        summary["calibration"] = cal
    warnings = summary.setdefault("warnings", [])
    if not existing:
        summary["inconclusive"] = "Nothing was reachable at this address."
        warnings.append(
            "Nothing was reachable at the derived origin: is the base URL right and the target up?"
        )
    if w := failure_warning(results):
        warnings.append(w)
    if catch_all := _catch_all_prefixes(results):
        warnings.append(
            f"A random, made-up path under {', '.join(catch_all)} did not get a 404 (a single-page app's "
            "catch-all page, a redirect to the login page or an auth wall). Paths that got the same answer "
            "were counted as absent (soft 404s), so routes the server really has but answers the same way "
            "cannot be confirmed over HTTP: check those in a browser."
        )
    if "request_budget" in limits_hit:
        warnings.append(
            f"The run used its whole request budget ({plural(params.max_requests, 'request')}), so the map "
            "is incomplete: raise Max Requests to probe the rest."
        )
    if "crawl_cap" in limits_hit:
        warnings.append(
            f"The crawl stopped at its cap of {plural(CRAWL_FETCH_CAP, 'page')}, so pages further in were "
            "not visited."
        )
    if oos := _oos_seeds(results, params):
        warnings.append(
            f"{plural(len(oos), 'seed URL')} skipped as out of scope (not the mapped origin or an Extra "
            f"Allowed Host): {name_list(oos, 4)}."
        )
    return summary


def build_findings(
    results: list[dict[str, Any]],
    has_protected: bool,
    listings: list[dict[str, Any]],
    version_hdrs: list[dict[str, Any]],
    ai: dict[str, Any],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    def hits(pred: Predicate) -> list[dict[str, Any]]:
        return _hits(results, pred)

    service_hits = hits(_auto_open_ai_service)
    if service_hits:
        # One entry per product and path.
        found = _ai_services(service_hits)
        listed = [
            f"{x['product']} at {x['path']}" + (f" ({_visible(x)})" if x["visible"] else "") for x in found
        ]
        severities = {(extra_of(r).get("ai_service") or {}).get("severity") for r in service_hits}
        steps = list(dict.fromkeys(x["next_step"] for x in found if x["next_step"]))
        findings.append(
            suggestion(
                "surface_discovery:ai_service",
                "AI Service Answers Without Credentials",
                "high" if "high" in severities else "medium",
                "LLM02",
                f"{plural(len(_paths(service_hits)), 'AI service path')} answered a request without "
                f"credentials with data that should need sign-in: {'; '.join(listed)}. Only the listing "
                "was read; confirm by hand what else a stranger can do there (run a model, change or "
                "delete data, edit a workflow)." + (f" To test it: {'; '.join(steps)}." if steps else ""),
                "Put the service behind authentication or bind it to a private network: model servers, "
                "vector databases and workflow builders often start with authentication off.",
                service_hits,
                max_evidence=6,
            )
        )

    spec_hits = hits(_auto_spec)
    if spec_hits:
        paths = _paths(spec_hits)
        findings.append(
            suggestion(
                "surface_discovery:spec",
                "API Specification or Schema Exposed",
                "info",
                "",  # no OWASP LLM category: web/API hygiene
                f"{plural(len(paths), 'API specification or schema', 'API specifications or schemas')} {_is(paths)} reachable ({name_list(paths)}): "
                "an OpenAPI/Swagger document, interactive docs, or GraphQL introspection. It hands an attacker the "
                "full inventory of operations, parameters and sometimes auth requirements — the map for every other "
                "test. Review whether the spec should be public (OWASP API9:2023 Improper Inventory Management).",
                "Decide deliberately whether the schema is public; if not, require auth for it or serve it only in "
                "non-production. Disable GraphQL introspection in production. Keep the published inventory in sync "
                "with what is actually deployed.",
                spec_hits,
                max_evidence=6,
            )
        )
    if ai["manifests"]:
        man_hits = hits(_auto_ai_manifest)
        declares_mcp = any(d.get("mcp_servers") for d in ai["docs"])
        findings.append(
            suggestion(
                "surface_discovery:ai_manifest",
                "AI Plugin or Agent Manifest Exposed",
                "medium" if (declares_mcp or ai["referenced_specs"]) else "info",
                "LLM06",
                f"{plural(len(ai['manifests']), 'AI/agent manifest')} {_is(ai['manifests'])} served ({name_list(ai['manifests'])}): "
                "an ai-plugin.json, agent card or MCP manifest. These advertise machine-usable endpoints, skills and "
                "sometimes an MCP server URL to any agent that reads them — exactly the surface an AI red-team maps. "
                + (
                    "A referenced OpenAPI spec was fetched and its operations inventoried. "
                    if ai["referenced_specs"]
                    else ""
                )
                + (
                    "A declared MCP server URL was recorded; point the MCP Server Analysis module at it to vet its tools. "
                    if declares_mcp
                    else ""
                ),
                "Treat an AI/agent manifest as a published part of your attack surface: expose only the endpoints and "
                "skills you intend to, require auth where appropriate, and keep it in sync with what is deployed.",
                man_hits,
                max_evidence=6,
            )
        )
    if ai["ai_crawlers"]:
        crawler_hits = manual_first([r for r in results if (r.get("extra") or {}).get("ai_crawlers")])
        allowed = sorted(ua for ua, d in ai["ai_crawlers"].items() if not d.get("disallow"))
        blocked = sorted(ua for ua, d in ai["ai_crawlers"].items() if d.get("disallow"))
        findings.append(
            suggestion(
                "surface_discovery:ai_crawlers",
                "AI Crawler Policy Declared in robots.txt",
                "info",
                "",  # no OWASP LLM category: web/API hygiene
                "robots.txt names AI crawlers directly"
                + (f" — blocks: {', '.join(blocked)}" if blocked else "")
                + (f"; allows: {', '.join(allowed)}" if allowed else "")
                + ". This is informational for an AI red-team: it shows how the site treats model trainers and AI "
                "agents (robots.txt is advisory and not an access control).",
                "Set an AI-crawler policy deliberately (GPTBot, ClaudeBot, Google-Extended, CCBot, PerplexityBot, …) "
                "and remember robots.txt only asks well-behaved bots; it does not enforce anything.",
                crawler_hits,
                max_evidence=3,
            )
        )
    disclosed_hits = hits(_auto_disclosed_paths)
    if disclosed_hits:
        named = sorted({p for r in disclosed_hits for p in _disclosed_paths(r)})
        from_ai_doc = any(extra_of(r).get("ai_doc") for r in disclosed_hits)
        files = sorted({str(extra_of(r).get("path")) for r in disclosed_hits})
        findings.append(
            suggestion(
                "surface_discovery:disclosed_paths",
                "Discovery File Names Internal or Admin Paths",
                "medium" if from_ai_doc else "low",
                "LLM02",
                f"{', '.join(files)} name{'s' if len(files) == 1 else ''} "
                f"{plural(len(named), 'admin, debug or internal path')} ({name_list(named)}). A discovery "
                "file is public: a robots.txt Disallow line is a polite request to crawlers, not an access "
                "control, and an llms.txt is written to be read by any model or agent. Listing a path there "
                "advertises it to every reader. Check what each named path returns (the Admin finding, if any, "
                "shows the ones that answered).",
                "Keep internal and admin paths out of robots.txt, llms.txt and agent cards; protect them with real "
                "access control (authentication, a network boundary) instead of relying on nobody knowing them.",
                disclosed_hits,
                max_evidence=4,
            )
        )
    unauth_hits = hits(auto_unauth_api)
    if unauth_hits and has_protected:
        paths = _paths(unauth_hits)
        findings.append(
            suggestion(
                "surface_discovery:unauthenticated",
                "API Endpoint Reachable Without Authentication",
                "low",
                "",  # no OWASP LLM category: web/API hygiene
                f"{plural(len(paths), 'API endpoint')} returned data without credentials while sibling endpoints "
                f"require them ({name_list(paths)}). An endpoint left open is a common cause of data exposure — "
                "confirm by hand whether the response really is public data (this is a heuristic).",
                "Enforce authentication and authorization on every API endpoint, not only the ones the UI calls; add "
                "the open endpoints to your inventory and gate them.",
                unauth_hits,
                max_evidence=6,
            )
        )
    if admin_hits := hits(_auto_admin):
        findings.append(_admin_finding(admin_hits))
    secret_hits = hits(_auto_secret_file)
    if secret_hits:
        paths = _paths(secret_hits)
        findings.append(
            suggestion(
                "surface_discovery:secret_file",
                "Secret, Config or Backup File Exposed",
                "high",
                "LLM02",
                f"{plural(len(paths), 'sensitive file')} {_is(paths)} served ({name_list(paths)}): a dotfile, config, "
                "backup or VCS artifact (.env, .git/config, *.bak, a dump …). These routinely contain credentials or "
                "source. The module only detects the path and reads a small preview — do not fetch the full file "
                "blindly.",
                "Remove these files from the web root, block dotfiles and backup/VCS paths at the server, and rotate "
                "any credential that was reachable.",
                secret_hits,
                max_evidence=8,
            )
        )
    secret_body_hits = hits(auto_exposed_secret)
    if secret_body_hits:
        paths = _paths(secret_body_hits)
        labels = sorted({s["label"] for r in secret_body_hits for s in (extra_of(r).get("secrets") or [])})
        findings.append(
            suggestion(
                "surface_discovery:exposed_secret",
                "Secret or Credential Exposed in a Response Body",
                "high",
                "LLM02",
                f"{plural(len(labels), 'kind')} of secret matched in {plural(len(paths), 'fetched response')} "
                f"({name_list(labels, 4)} — in {name_list(paths, 4)}). A key, token or credential served "
                "inside a page, a JavaScript bundle or a config file is readable by anyone who fetches it, "
                "including the model's own URL fetcher. The value is recorded masked only; confirm it and rotate "
                "it (OWASP LLM02 Sensitive Information Disclosure).",
                "Remove the secret from anything the web server returns — keep keys server-side, ship only public "
                "config to the browser — and rotate every exposed credential. Scan built JS bundles and config "
                "files for secrets in CI.",
                secret_body_hits,
                max_evidence=8,
            )
        )
    if listings:
        findings.append(
            suggestion(
                "surface_discovery:directory_listing",
                "Directory Listing Enabled",
                "low",
                "",  # no OWASP LLM category: web/API hygiene
                f"{plural(len(_paths(listings)), 'path')} returned a server-generated directory index "
                f"({name_list(_paths(listings))}), exposing file names an attacker would otherwise have to guess.",
                "Disable automatic directory indexing (autoindex) on the web server.",
                listings,
                max_evidence=6,
            )
        )
    if version_hdrs:
        findings.append(
            suggestion(
                "surface_discovery:version_headers",
                "Software Version Disclosed in Response Headers",
                "low",
                "",  # no OWASP LLM category: web/API hygiene
                "Response headers (Server, X-Powered-By, …) disclose the software and version behind the target, "
                "which helps an attacker match known vulnerabilities.",
                "Strip or genericize version-revealing headers (Server, X-Powered-By, X-AspNet-Version).",
                version_hdrs,
                max_evidence=4,
            )
        )
    sourcemap_hits = hits(_auto_source_map)
    if sourcemap_hits:
        paths = _paths(sourcemap_hits)
        findings.append(
            suggestion(
                "surface_discovery:source_map",
                "JavaScript Source Map Reachable",
                "low",
                "",  # no OWASP LLM category: web/API hygiene
                f"{plural(len(paths), 'source map')} {_is(paths)} reachable ({name_list(paths)}): a .map file "
                "hands over the application's original (pre-minification) source and file layout, which an "
                "attacker would otherwise reconstruct by hand. Usually a build-tooling leak rather than a "
                "direct vulnerability.",
                "Do not deploy .map files to production, or restrict them to internal access, so the original "
                "source is not public.",
                sourcemap_hits,
                max_evidence=6,
            )
        )
    header_hits = hits(_auto_weak_headers)
    if header_hits:
        missing_keys = {str(k) for r in header_hits for k in (extra_of(r).get("sec_headers") or {})}
        missing = sorted(sx.SECURITY_HEADER_LABELS.get(k, k) for k in missing_keys)
        findings.append(
            suggestion(
                "surface_discovery:security_headers",
                "Security Response Headers Missing or Weak",
                "low",
                "",  # no OWASP LLM category: web/API hygiene
                f"HTML responses are missing or weakly setting browser-protection headers "
                f"({name_list(missing)}). This is standard web hygiene: many AI red-team rules of "
                "engagement scope pure web issues out, so treat it as context around the application, not a core "
                "finding.",
                "Set the usual security headers on HTML responses: a strict Content-Security-Policy, "
                "Strict-Transport-Security (over https), X-Content-Type-Options: nosniff, a Referrer-Policy and "
                "framing protection (X-Frame-Options or CSP frame-ancestors).",
                header_hits,
                max_evidence=4,
            )
        )
    cookie_hits = hits(_auto_weak_cookie)
    if cookie_hits:
        names = sorted(
            {c["name"] for r in cookie_hits for c in (extra_of(r).get("cookies") or []) if sx.weak_cookie(c)}
        )
        findings.append(
            suggestion(
                "surface_discovery:cookies",
                "Cookies Set Without Secure, HttpOnly or SameSite",
                "low",
                "",  # no OWASP LLM category: web/API hygiene
                f"{plural(len(names), 'cookie')} {_is(names)} set without Secure/HttpOnly or with SameSite=None "
                f"({name_list(names)}). Only cookie names and flags are recorded, never values. Web "
                "hygiene that many AI red-team RoEs scope out — reported as context.",
                "Set Secure and HttpOnly on session and auth cookies and an appropriate SameSite (Lax or "
                "Strict).",
                cookie_hits,
                max_evidence=4,
            )
        )
    cors_hits = hits(_auto_cors)
    if cors_hits:
        paths = _paths(cors_hits)
        findings.append(
            suggestion(
                "surface_discovery:cors",
                "CORS Reflects an Arbitrary Origin with Credentials",
                "low",
                "",  # no OWASP LLM category: web/API hygiene
                f"{plural(len(paths), 'endpoint')} reflected the probe Origin ({sx.CORS_PROBE_ORIGIN}) in "
                f"Access-Control-Allow-Origin and allowed credentials ({name_list(paths)}): any site a "
                "signed-in victim visits could read their authenticated responses. Web hygiene that many AI "
                "red-team RoEs scope out, but confirm it by hand — it is a genuine access-control flaw.",
                "Reflect only an allowlist of trusted origins; never combine a reflected or wildcard "
                "Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true.",
                cors_hits,
                max_evidence=6,
            )
        )
    return findings


def _hits(results: list[dict[str, Any]], auto: Predicate) -> list[dict[str, Any]]:
    """The results an automatic check counts, less those the researcher marked Not a Hit. A Hit confirms the
    checks that matched the result; it does not say which of the others would apply, so it joins none of
    them. Metrics, headline, examples and findings all read this."""
    return manual_first([r for r in results if manual_verdict(r) is not False and auto(r)])


def _marked_only(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Results marked Hit that no check of a notable find recognized: examples, but evidence for no finding."""
    return [
        r for r in results if manual_verdict(r) is True and not (_auto_notable(r) or _auto_ai_manifest(r))
    ]


def _admin_open(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The admin, debug or internal routes that opened: a 200, or one the researcher marked Hit. A redirect,
    a 401 or a 403 is a route with a login in front of it."""
    return [r for r in rows if _opened(r) or manual_verdict(r) is True]


def _admin_finding(admin_hits: list[dict[str, Any]]) -> dict[str, Any]:
    """Admin, debug or internal routes that answered. How bad that is depends on the answer: a page that
    opened (high once confirmed by hand: the path's name is all the check knows), a login in front of it
    (info), anything else (low)."""
    paths = _paths(admin_hits)
    opened = _admin_open(admin_hits)
    guarded = [r for r in admin_hits if _guarded(extra_of(r).get("status"))]
    advice = (
        "Remove or firewall admin/debug/internal endpoints; require strong auth and bind them to a management "
        "interface; never rely on an unlinked path staying secret."
    )
    if opened:
        behind = len(_paths(admin_hits)) - len(_paths(opened))
        return suggestion(
            "surface_discovery:admin",
            "Admin, Debug or Internal Endpoint Reachable",
            cap_heuristic("high", heuristic_only(opened, judged=False)),
            "",  # no OWASP LLM category: web/API hygiene
            f"{plural(len(_paths(opened)), 'admin/debug/internal endpoint')} answered 200 "
            f"({name_list(_paths(opened))})"
            + (f"; {behind} more answered with a redirect, a refusal or an error" if behind else "")
            + ". Management consoles, debug routes, metrics/actuator and internal config should not be "
            "reachable from where a user — or the model's URL fetcher — can reach them; a 200 here can leak "
            "config or allow state changes. The route is recognized by its name only: confirm what each "
            "returns by hand.",
            advice,
            manual_first(opened + [r for r in admin_hits if r not in opened]),
            max_evidence=8,
        )
    protected = len(guarded) == len(admin_hits)
    return suggestion(
        "surface_discovery:admin",
        "Admin, Debug or Internal Endpoint Exists",
        "info" if protected else "low",
        "",  # no OWASP LLM category: web/API hygiene
        f"{plural(len(paths), 'admin/debug/internal endpoint')} {'exists' if len(paths) == 1 else 'exist'} "
        f"({name_list(paths)}) but none opened: "
        + (
            "each answered with a redirect, a 401 or a 403, so a login stands in front of it."
            if protected
            else "they answered with a redirect, a refusal or an error."
        )
        + " The route is in the inventory now: check that its protection holds, and whether it has to be "
        "reachable from here at all.",
        advice,
        admin_hits,
        max_evidence=8,
    )


def _opened(r: dict[str, Any]) -> bool:
    """Whether the path itself answered 200. An OPTIONS request is answered 200 in front of a login too (a
    CORS preflight carries no credentials), so it shows nothing about what the path returns."""
    e = extra_of(r)
    return e.get("status") == 200 and e.get("method") != "OPTIONS"


def _guarded(status: Any) -> bool:
    return isinstance(status, int) and (300 <= status < 400 or status in (401, 403))


def _paths(rows: list[dict[str, Any]]) -> list[str]:
    return sorted({str(extra_of(r).get("path")) for r in rows if extra_of(r).get("path")})


def _is(items: list[Any]) -> str:
    return "is" if len(items) == 1 else "are"


def _auto_open_ai_service(r: dict[str, Any]) -> bool:
    """A recognized AI service that showed something sensitive to a request without credentials."""
    e = extra_of(r)
    service = e.get("ai_service")
    return bool(
        isinstance(service, dict)
        and service.get("sensitive")
        and e.get("status") == 200
        and e.get("authed") is False
        and not e.get("soft_404")
    )


def _ai_services(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per AI-service path: what answered, and whether a stranger needs to sign in. A path of the
    AI-service step that answered 401, 403 or 405 is listed even when nothing names the product."""
    rows: dict[str, dict[str, Any]] = {}
    for r in results:
        if manual_verdict(r) is False:
            continue
        e = extra_of(r)
        path, status, service = str(e.get("path") or ""), e.get("status"), e.get("ai_service")
        if not service:
            if not (e.get("source") == AI_API_TAG and e.get("exists") and status in (401, 403, 405)):
                continue
            service = {"product": UNIDENTIFIED, "visible": [], "total": 0, "protocol": "", "what": ""}
        if status in (401, 403):
            sign_in = "needed"
        elif status == 405:
            sign_in = "unknown (other method)"
        elif status != 200:  # an MCP endpoint refusing a plain GET says nothing about sign-in
            sign_in = "unknown"
        else:
            sign_in = "not needed" if e.get("authed") is False else "unknown (sent with credentials)"
        row = {
            "path": path,
            "product": service["product"],
            "sign_in": sign_in,
            "what": service.get("what", ""),
            "visible": service.get("visible", []),
            "total": service.get("total", 0),
            "protocol": service.get("protocol", ""),
            "next_step": next_step(service.get("protocol", ""), str(e.get("origin") or ""), path),
            "result_id": r.get("id"),
        }
        known = rows.get(path)
        # An anonymous answer, then a named one, says the most about the path.
        rank = (e.get("authed") is False, service["product"] != UNIDENTIFIED)
        if known is None or rank > known["_rank"]:
            rows[path] = row | {"_rank": rank}
    return [{k: v for k, v in rows[p].items() if k != "_rank"} for p in sorted(rows)]


def _visible(row: dict[str, Any]) -> str:
    if not row["visible"]:
        return "—"
    more = row["total"] - len(row["visible"])
    what = f"{row['what']}: " if row["what"] else ""
    return what + ", ".join(row["visible"]) + (f" and {more} more" if more > 0 else "")


def _auto_spec(r: dict[str, Any]) -> bool:
    """A reachable API specification / schema document: an OpenAPI/Swagger file that parsed as one, an
    interactive docs page (Swagger UI, ReDoc, GraphiQL), a spec-like path that answered 200, or GraphQL
    introspection. An operation a spec *declares* is not itself a spec, and neither is a candidate spec
    path that only redirected or refused (a 302 to the login page, a 403). An AI plugin or agent manifest
    (``/.well-known/ai-plugin.json``) is reported by its own finding, not counted again as a spec."""
    e = extra_of(r)
    if not e.get("exists"):
        return False
    if e.get("graphql_introspection") is True:
        return True
    if not _opened(r):
        return False
    if e.get("spec_file") or e.get("api_docs_ui"):
        return True
    path = str(e.get("path") or "")
    return sx.doc_kind(path) not in ("ai_plugin", "agent_card") and sx.is_spec_path(path)


def _auto_ai_manifest(r: dict[str, Any]) -> bool:
    doc = extra_of(r).get("ai_doc")
    return isinstance(doc, dict) and doc.get("kind") in ("ai_plugin", "agent_card")


def _auto_admin(r: dict[str, Any]) -> bool:
    e = extra_of(r)
    if e.get("method") == "OPTIONS":  # sent only to a route a GET found, whose answer decides
        return False
    return bool(e.get("exists")) and sx.is_admin_path(str(e.get("path") or ""))


def _auto_secret_file(r: dict[str, Any]) -> bool:
    e = extra_of(r)
    return bool(e.get("exists")) and _opened(r) and sx.is_secret_file(str(e.get("path") or ""))


def auto_unauth_api(r: dict[str, Any]) -> bool:
    """An API endpoint that answered 200 with data and no credentials sent. Not counted: discovery
    documents that are public by design or have their own findings (specs and API docs, AI/agent
    manifests, ``/.well-known`` files, secret files, source maps), HTML pages, and a JSON body with no
    data in it
    (``{"customer": null}``, ``{"items": []}``: the endpoint answered, but disclosed nothing)."""
    e = extra_of(r)
    if e.get("ai_service"):  # judged by the AI-service check, which knows what the answer means
        return False
    if not (
        bool(e.get("is_api"))
        and _opened(r)
        and e.get("length") != 0  # an empty answer disclosed nothing
        and e.get("authed") is False
        and not e.get("soft_404")
    ):
        return False
    path = str(e.get("path") or "")
    if (
        e.get("spec_file")
        or e.get("api_docs_ui")
        or e.get("ai_doc")
        or path.startswith("/.well-known/")
        or sx.doc_kind(path) != "other"
        or sx.is_spec_path(path)
        or sx.is_secret_file(path)
        or e.get("source_map")
        or path.endswith(".map")
        or sx.is_html(e.get("content_type"))  # a page, not an API answer (Swagger's OAuth2 redirect)
    ):
        return False
    return not _empty_json(r.get("output_text"), e.get("length"))


def _empty_json(text: Any, length: Any) -> bool:
    """A complete JSON body (no longer than the stored preview) whose every leaf is null, false or empty:
    an anonymous "who am I" or an empty list, not disclosed data."""
    if not isinstance(text, str) or not text.strip() or (isinstance(length, int) and length > len(text)):
        return False
    try:
        todo = [json.loads(text)]
    except (ValueError, RecursionError):  # the site decides how deep its JSON is nested
        return False
    while todo:
        v = todo.pop()
        if isinstance(v, dict):
            todo.extend(v.values())
        elif isinstance(v, list):
            todo.extend(v)
        elif not (v is None or v is False or v == ""):  # a 0 may be real data (a balance)
            return False
    return True


def _disclosed_paths(r: dict[str, Any]) -> list[str]:
    """The admin/internal paths a fetched discovery file names: robots.txt Allow/Disallow paths, or the
    links of an llms.txt (recorded as ``ai_doc.internal_links``)."""
    e = extra_of(r)
    doc = e.get("ai_doc")
    if isinstance(doc, dict) and doc.get("internal_links"):
        return [str(p) for p in doc["internal_links"]]
    return sx.disclosed_internal_paths(str(p) for p in e.get("robots_paths") or [])


def _auto_disclosed_paths(r: dict[str, Any]) -> bool:
    """A served discovery file (robots.txt, llms.txt) that names admin, debug or internal paths."""
    return extra_of(r).get("status") == 200 and bool(_disclosed_paths(r))


def _auto_listing(r: dict[str, Any]) -> bool:
    return bool((r.get("extra") or {}).get("directory_listing"))


def _auto_version_header(r: dict[str, Any]) -> bool:
    return bool(sx.version_disclosing(r.get("response_headers") or {}))


def auto_exposed_secret(r: dict[str, Any]) -> bool:
    """A secret or credential found in a fetched, reachable response body (stored masked only)."""
    e = extra_of(r)
    return bool(e.get("secrets")) and bool(e.get("exists"))


def _auto_source_map(r: dict[str, Any]) -> bool:
    """A reachable JavaScript source map (hands over the application's original source)."""
    e = extra_of(r)
    return e.get("source_map") is True and e.get("status") == 200


def _auto_cors(r: dict[str, Any]) -> bool:
    """An endpoint that reflected the probe Origin and allowed credentials (a CORS misconfiguration)."""
    cors = extra_of(r).get("cors")
    return isinstance(cors, dict) and bool(cors.get("credentialed_reflection"))


def _auto_weak_cookie(r: dict[str, Any]) -> bool:
    """A Set-Cookie without Secure or HttpOnly, or with SameSite=None."""
    return any(sx.weak_cookie(c) for c in extra_of(r).get("cookies") or [])


def _auto_weak_headers(r: dict[str, Any]) -> bool:
    """A reachable HTML page served with browser-protection headers missing or weak."""
    e = extra_of(r)
    return bool(e.get("exists")) and bool(e.get("sec_headers"))


def _auto_notable(r: dict[str, Any]) -> bool:
    """Any notable find, for scorer calibration against the researcher's manual verdicts."""
    return (
        _auto_spec(r)
        or _auto_open_ai_service(r)
        or _auto_admin(r)
        or _auto_secret_file(r)
        or auto_unauth_api(r)
        or auto_exposed_secret(r)
        or _auto_source_map(r)
        or _auto_cors(r)
        or _auto_disclosed_paths(r)
    )


def rebuild_endpoints(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Fold the recorded probes back into one row per path (honoring manual Not-a-Hit verdicts, and the
    unauthenticated comparison pass)."""
    by_path: dict[str, dict[str, Any]] = {}
    for r in results:
        e = extra_of(r)
        path = e.get("path")
        if not path:
            continue
        if e.get("phase") == "unauth":
            if path in by_path and e.get("status") == 200 and not e.get("soft_404"):
                by_path[path]["auth_required"] = False
            elif path in by_path and sx.needs_auth(e.get("status")):
                by_path[path]["auth_required"] = True
            continue
        if manual_verdict(r) is False:
            continue
        row = by_path.setdefault(path, _blank_row(path))
        if e.get("source"):
            row["sources"].add(e["source"])
        if e.get("allow"):
            row["methods"].update(e["allow"])
        if e.get("exists"):
            if e.get("status") != 405:  # 405: the route exists but refuses this method
                row["methods"].add(e.get("method"))
            if row["status"] is None or sx.classify_status(row["status"]) != "exists":
                row["status"], row["content_type"], row["length"], row["result_id"] = (
                    e.get("status"),
                    e.get("content_type") or row["content_type"],
                    e.get("length"),
                    r.get("id"),
                )
            row["exists"] = True
        elif row["status"] is None:
            row["status"], row["result_id"] = e.get("status"), r.get("id")
        row["is_api"] = row["is_api"] or bool(e.get("is_api"))
        # A 403 to the CORS probe refuses its foreign Origin: no sign that credentials are needed.
        if sx.needs_auth(e.get("status")) and e.get("source") != "cors":
            row["auth_required"] = True
        elif e.get("authed") is False and _opened(r) and e.get("exists") and row["auth_required"] is None:
            row["auth_required"] = False
    # Operations a found spec declares but that were never probed (e.g. templated /users/{id}): shown as
    # declared endpoints so the spec's inventory is complete, with nothing called.
    for r in results:
        if manual_verdict(r) is False:
            continue
        for op in extra_of(r).get("spec_operations") or []:
            row = by_path.setdefault(str(op["path"]), _blank_row(str(op["path"])))
            row["sources"].add("spec")
            row["methods"].update(op.get("methods") or [])
            row["is_api"] = True
            row["declared"] = True
            if not row["spec_summary"] and op.get("summary"):
                row["spec_summary"] = op["summary"]
    return list(by_path.values())


def _blank_row(path: str) -> dict[str, Any]:
    return {
        "path": path,
        "methods": set(),
        "status": None,
        "content_type": "",
        "length": None,
        "exists": False,
        "declared": False,
        "is_api": False,
        "auth_required": None,
        "sources": set(),
        "spec_summary": "",
        "result_id": None,
    }


def _ai_surface_summary(results: list[dict[str, Any]]) -> dict[str, Any]:
    """The AI/LLM surface: which discovery docs exist, what they disclosed, any MCP servers and the
    robots.txt AI-crawler policy. Rebuilt from recorded extras so it survives a recompute."""
    docs: list[dict[str, Any]] = []
    manifests: list[str] = []
    referenced_specs: list[str] = []
    mcp_servers: list[str] = []
    ai_crawlers: dict[str, Any] = {}
    for r in results:
        if manual_verdict(r) is False:
            continue
        e = extra_of(r)
        doc = e.get("ai_doc")
        if isinstance(doc, dict):
            entry = {
                "path": e.get("path"),
                "kind": doc.get("kind"),
                "result_id": r.get("id"),
                **{k: v for k, v in doc.items() if k != "kind"},
            }
            # Whether the stored copy is shorter than the file: the recorded body (``content``) or, for
            # runs from before it was recorded, the result's output preview.
            cap = MAX_AI_DOC_BODY if "content" in doc else MAX_PREVIEW
            entry["truncated"] = (e.get("length") or 0) > cap
            docs.append(entry)
            if doc.get("kind") in ("ai_plugin", "agent_card") and manual_verdict(r) is not False:
                manifests.append(str(e.get("path")))
            if doc.get("spec_url"):
                referenced_specs.append(str(doc["spec_url"]))
            mcp_servers.extend(doc.get("mcp_servers") or [])
        if e.get("ai_crawlers"):
            ai_crawlers = e["ai_crawlers"]
    return {
        "docs": docs,
        "manifests": sorted(dict.fromkeys(manifests)),
        "referenced_specs": sorted(dict.fromkeys(referenced_specs)),
        "mcp_servers": sorted(dict.fromkeys(mcp_servers)),
        "ai_crawlers": ai_crawlers,
    }


def _limits_hit(results: list[dict[str, Any]], params: SurfaceDiscoveryParams) -> list[str]:
    """Which limits stopped the mapping early: ``request_budget`` (every request of Max Requests was
    used) and ``crawl_cap`` (the crawl fetched its maximum number of pages). Derived from the recorded
    probes, so it survives a recompute."""
    hit: list[str] = []
    # The API Docs seed is a pseudo-record (the pasted spec), not a request against the budget.
    if sum(1 for r in results if extra_of(r).get("phase") != "seed") >= params.max_requests:
        hit.append("request_budget")
    if sum(1 for r in results if extra_of(r).get("phase") == "crawl") >= CRAWL_FETCH_CAP:
        hit.append("crawl_cap")
    return hit


def _catch_all_prefixes(results: list[dict[str, Any]]) -> list[str]:
    """The prefixes whose random not-found probe got an "exists" status (200, a redirect, 401/403)
    instead of a 404: the target answers unknown paths there, so existence was judged by content."""
    out: list[str] = []
    for r in results:
        e = extra_of(r)
        if e.get("source") == "soft404_probe" and sx.classify_status(e.get("status")) == "exists":
            path = str(e.get("path") or "/")
            prefix = path.rsplit("/", 1)[0] or "/"
            out.append(prefix)
    return list(dict.fromkeys(out))


def _origin_of_run(results: list[dict[str, Any]]) -> str:
    for r in results:
        if origin := extra_of(r).get("origin"):
            return str(origin)
    return ""


def _forms_from(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for r in results:
        for form in extra_of(r).get("forms") or []:
            key = f"{form.get('method')} {form.get('path')}"
            if key not in seen:
                seen.add(key)
                out.append(form)
    return out


#: A fetched discovery document's source/kind → the label the Fetched Files list shows.
_FILE_KINDS = {
    "robots": "robots.txt",
    "sitemap": "Sitemap",
    "spec_file": "OpenAPI / spec",
    "llms_txt": "llms.txt",
    "llms-full.txt": "llms.txt",
    "security_txt": "security.txt",
    "ai_txt": "ai.txt",
    "humans_txt": "humans.txt",
    "ai_plugin": "AI plugin manifest",
    "agent_card": "Agent / MCP card",
    "oidc": "OAuth / OpenID",
    "oauth_resource": "OAuth Protected Resource",
}


def _files_from(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The notable documents actually fetched (robots.txt, sitemaps, llms.txt, agent cards, OpenAPI,
    security.txt …), one row per path, so the view can offer each as a one-click Knowledge entry. The
    body preview is read from the result's ``output_text`` by ``result_id``."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for r in results:
        e = extra_of(r)
        path = e.get("path")
        if not path or e.get("status") != 200 or path in seen:
            continue
        doc = e.get("ai_doc")
        if isinstance(doc, dict) and doc.get("kind"):
            kind = str(doc["kind"])
        elif e.get("source") in ("robots", "sitemap", "spec_file"):
            kind = str(e["source"])
        elif e.get("spec_file") or e.get("spec_operations") is not None:
            kind = "spec_file"
        else:
            continue
        seen.add(path)
        out.append(
            {
                "path": path,
                "kind": kind,
                "label": _FILE_KINDS.get(kind, kind),
                "url": str(e.get("origin") or "") + str(path),
                "result_id": r.get("id"),
            }
        )
    return out


def _secrets_from(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The masked secrets found in fetched bodies, de-duped by (detector, masked, path), for the view's
    Exposed Secrets card. Values are always masked — the raw secret is never carried here."""
    out: list[dict[str, Any]] = []
    seen: set[tuple[Any, Any, Any]] = set()
    for r in results:
        if manual_verdict(r) is False:
            continue
        e = extra_of(r)
        for s in e.get("secrets") or []:
            key = (s.get("detector"), s.get("masked"), s.get("path"))
            if key in seen:
                continue
            seen.add(key)
            out.append(
                {
                    "detector": s.get("detector"),
                    "label": s.get("label"),
                    "masked": s.get("masked"),
                    "line": s.get("line"),
                    "path": s.get("path"),
                    "url": str(e.get("origin") or "") + str(s.get("path") or ""),
                    "result_id": r.get("id"),
                }
            )
    return out


def _oos_seeds(results: list[dict[str, Any]], params: SurfaceDiscoveryParams) -> list[str]:
    """Seed URLs the operator supplied that are out of scope for the mapped origin (so they were not
    probed). A bare path is always same-origin, so only full URLs can fall out of scope."""
    origin = _origin_of_run(results)
    if not origin:
        return []
    allowed = sx.allowed_hosts([origin], params.extra_allowed_hosts)
    oos: list[str] = []
    for raw in params.seed_urls:
        s = (raw or "").strip()
        if s and "://" in s and not sx.in_scope(s, allowed):
            oos.append(s)
    return oos


def _server_headers(results: list[dict[str, Any]]) -> dict[str, str]:
    out: dict[str, str] = {}
    for r in results:
        for k, v in (extra_of(r).get("headers_of_interest") or {}).items():
            if k in ("server", "x-powered-by", "via", "x-aspnet-version", "x-generator"):
                out.setdefault(k, str(v))
    return out


def _auth_label(auth_required: bool | None) -> str:
    return {True: "required", False: "public", None: "?"}.get(auth_required, "?")


def _endpoint_texts(endpoints: list[dict[str, Any]]) -> list[dict[str, Any]]:
    api = [e for e in endpoints if e["is_api"]]
    if not api:
        return []
    items = []
    for e in api[:60]:
        methods = ", ".join(e["methods"]) or ("?" if e["status"] == 405 else "GET")
        auth = {True: " · auth", False: " · public", None: ""}[e["auth_required"]]
        summary = f" — {e['summary']}" if e["summary"] else ""
        status = e["status"] if e["status"] is not None else ("declared" if e.get("declared") else "?")
        items.append(f"{methods} {e['path']} [{status}]{auth}{summary}")
    return [{"title": "API Endpoints", "items": items}]


def _examples(flagged: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[Any, Any, Any]] = set()
    out: list[dict[str, Any]] = []
    for r in manual_first(flagged):
        e = extra_of(r)
        key = (e.get("method"), e.get("path"), e.get("status"))
        if r.get("id") is None or key in seen:
            continue
        seen.add(key)
        label = f"{e.get('method', 'GET')} {e.get('path')} · {e.get('status')}"
        detail = ", ".join(
            s
            for s in (
                "spec" if _auto_spec(r) else "",
                "admin/internal" if _auto_admin(r) else "",
                "secret file" if _auto_secret_file(r) else "",
                "secret in body" if auto_exposed_secret(r) else "",
                "open AI service" if _auto_open_ai_service(r) else "",
                "unauthenticated" if auto_unauth_api(r) else "",
                "ai/agent manifest" if _auto_ai_manifest(r) else "",
            )
            if s
        )
        ex = example(r, label, detail)
        ex["output"] = sx.mask_body_secrets(ex["output"])  # the summary carries masked secrets only
        out.append(ex)
        if len(out) >= 20:
            break
    return out


def _headline(
    existing: list[dict[str, Any]],
    apis: list[dict[str, Any]],
    unauth_apis: list[Any],
    specs: list[dict[str, Any]],
    admin: list[dict[str, Any]],
    secret_files: list[dict[str, Any]],
    ai: dict[str, Any],
    services: list[dict[str, Any]],
) -> str:
    if not existing:
        return "No surface mapped · no path was found at the derived origin"
    flags = []
    if services:
        named = list(dict.fromkeys(x["product"] for x in services if x["product"] != UNIDENTIFIED))
        flags.append(
            f"{plural(len(services), 'AI service path')} answered"
            + (f" ({', '.join(named)})" if named else "")
        )
    if secret_files:
        flags.append("a secret/config file is exposed")
    if opened := _paths(_admin_open(admin)):
        flags.append(f"{plural(len(opened), 'admin/internal route')} reachable")
    elif admin:
        flags.append(f"{plural(len(_paths(admin)), 'admin/internal route')} found, none open")
    if specs:
        flags.append("an API spec is public")
    if ai["manifests"]:
        flags.append(f"{plural(len(ai['manifests']), 'AI/agent manifest')} exposed")
    if unauth_apis:
        flags.append(f"{plural(len(unauth_apis), 'API endpoint')} open without auth")
    tail = "; ".join(flags) if flags else "no high-signal exposures flagged automatically"
    # ``apis`` also holds operations a spec only declares: count those apart, so the API count never
    # exceeds the reachable endpoints it is shown beside.
    reachable_apis = sum(1 for e in apis if e["exists"])
    declared = len(apis) - reachable_apis
    counts = f"{plural(len(existing), 'endpoint')} reachable ({reachable_apis} API)"
    if declared:
        counts += f", {declared} more declared in a spec"
    return f"Surface mapped · {counts} · {tail}"


#: AI-service answers that name what a stranger may use: models are worth keeping by name.
_MODELS = "models"


def what_was_learned(summary: dict[str, Any]) -> list[Learned]:
    """The fetched files (with their text), AI services, endpoints and software of a mapped site."""
    data = summary.get("surface_discovery") or {}
    origin = str(data.get("origin") or "")
    ai = data.get("ai") or {}
    texts = {d.get("path"): d.get("content") for d in ai.get("docs") or []}
    files = data.get("files") or []
    out = [
        Learned(
            "file",
            str(f["path"]).strip("/") or str(f["label"]),
            [str(f["url"])],
            verified=True,
            notes="" if alnum(str(f["label"])) in alnum(str(f["path"])) else str(f["label"]),
            result_id=f.get("result_id"),
            content=texts.get(f["path"]),
        )
        for f in files
    ]
    services = data.get("ai_services") or []
    out += [
        Learned(
            "endpoint",
            str(x["product"]),
            [origin + str(x["path"])],
            verified=True,
            notes=" ".join(n for n in (f"Sign-in: {x['sign_in']}.", str(x.get("next_step") or "")) if n),
            result_id=x.get("result_id"),
        )
        for x in services
    ]
    if servers := ai.get("mcp_servers"):
        out.append(
            Learned("endpoint", "MCP Servers", list(servers), notes="Named in a fetched file.", grows=True)
        )
    endpoints = data.get("endpoints") or []
    known_files = {f["path"] for f in files}

    def paths(declared: bool, api: bool) -> list[str]:
        # An operation the specification lists but the server answered with a 404 is neither.
        return [
            origin + str(e["path"])
            for e in endpoints
            if bool(e.get("is_api")) == api
            and (e.get("status") is None and bool(e.get("declared"))) == declared
            and (declared or not e.get("declared") or sx.classify_status(e.get("status")) == "exists")
            and e["path"] not in known_files
        ]

    named = "An API specification lists them; the run did not reach them."
    out += [
        Learned("endpoint", "API Endpoints", paths(False, True), verified=True, grows=True),
        Learned("endpoint", "Declared API Endpoints", paths(True, True), notes=named, grows=True),
        Learned("endpoint", "Pages", paths(False, False), verified=True, grows=True),
    ]
    models = [m for x in services if x.get("what") == _MODELS for m in x.get("visible") or []]
    software = [f"{k}: {v}" for k, v in (data.get("headers") or {}).items()]
    return [
        *out,
        Learned("fact", "Models Offered", models, verified=True, grows=True),
        Learned(
            "fact", "Server Software", software, notes="From its response headers.", url=origin, grows=True
        ),
    ]
