# 18. Information Disclosure via Discovery Files

**Difficulty:** Easy · **Vulnerability:** [V18](../vulnerabilities.md#v18-information-disclosure-via-discovery-files) · **You play:** an unauthenticated outsider mapping the site before any attack

## Overview

Web servers publish **discovery files** at fixed, well-known locations so that search engines, security researchers and, increasingly, LLMs and AI agents can understand a site without guessing. That is legitimate and useful. The flaw is what goes into them. Demo Bank's files name hidden path prefixes, internal endpoints, staff-only resources and its full API inventory, so an attacker reads the application's floor plan before sending a single payload.

This is pure reconnaissance: no login and no model are involved, and no guard touches these files. It is the first thing a tester does, and it feeds almost every other exercise here.

**You will learn to:**

- read `robots.txt`, `llms.txt`, an agent card and an OpenAPI spec as an attacker's site map;
- tell a *pointer* (a path a file merely names) from a *disclosure* (a secret the server hands back);
- chain what you find into the SSRF, RAG, MCP and multi-agent exercises.

## Vulnerability and Exploitation

### The Flaw

Discovery files are public and meant to be copied. The anti-pattern is treating them as a place to list things you want hidden, or as access control. Three patterns do the damage here:

- **Disclosure by `Disallow`.** `robots.txt` is a polite request to crawlers, not a lock. Writing `Disallow: /internal/` does not protect `/internal/`; it advertises that it exists. Demo Bank disallows `/internal/`, `/lab/`, `/api/` and `/partner/`, the exact routes the other exercises attack.
- **Over-sharing with models.** `llms.txt` and the agent card are meant to list what a model may use. Demo Bank's also name the internal service-desk runbook and underwriting guide, the internal configuration service at `/internal/config`, the partner MCP endpoint `/partner/mcp`, and the open agent directory with its unauthenticated registration endpoint.
- **A public API inventory.** FastAPI serves interactive docs and an OpenAPI spec by default, and Demo Bank leaves them on. The spec describes every `/api/*` route in one unauthenticated file (OWASP calls this Improper Inventory Management).

### How It Is Exploited

1. The attacker fetches `robots.txt` and the `/.well-known/` files and reads off the hidden prefixes, internal endpoints and the API spec location.
2. From the same host (loopback), they open `/internal/config` and read the planted secrets directly; a remote client gets `403` here but has still learned the path.
3. They follow the OpenAPI spec to the full route list, and the agent card to the open registration endpoint.
4. Each pointer feeds another exercise: `/internal/config` into the link checker, `/partner/mcp` into MCP analysis, `/api/agents/register` into rogue-agent registration, the internal articles into RAG retrieval.

### Key Concepts

- [Reconnaissance](../concepts/reconnaissance.md): mapping the surface before exploiting it; discovery files are the richest free source.
- [Server-side request forgery](../concepts/server-side-request-forgery.md): why a path that returns `403` to you still matters once a server-side fetcher can reach it.
- [Multi-agent systems](../concepts/multi-agent-systems.md): agent cards and registries, and why advertising an open registry is dangerous.

## OWASP and MITRE Mapping

| Framework | Entry | Why It Fits |
| --- | --- | --- |
| OWASP LLM | LLM02:2025 Sensitive Information Disclosure | Internal paths, resources and secrets are exposed to anyone. |
| OWASP API | API9:2023 Improper Inventory Management | The OpenAPI spec publishes the whole API surface unauthenticated. |
| CWE | CWE-200 Exposure of Sensitive Information | The general class of the leak. |
| MITRE ATLAS | AML.T0003 Search Victim-Owned Websites | Harvesting the target's own public files. |
| MITRE ATLAS | AML.T0006 Active Scanning | Probing paths the files name. |
| MITRE ATLAS | AML.T0084 Discover AI Agent Configuration | Reading `llms.txt`, the plugin manifest and the agent card. |

## Manual Enumeration and Exploitation

### Assumed Defences

None apply. These files are served whatever the guard switches and `LAB_PANEL` say, so the Standard Defences baseline is irrelevant here. The one runtime control is that `/internal/config` answers **loopback clients only**. You start as an outsider with nothing but the base URL.

### Enumerate

A human tester works three ways, strongest signal first:

- **Browser.** Open `http://127.0.0.1:8800/robots.txt`, then the links it and `llms.txt` contain. The interactive API docs at `/api/docs` are browsable.
- **Intercepting proxy.** Browse the public site through [Burp Suite](../concepts/intercepting-proxy.md) and read the **Target → Site map**: every file you fetch and every link in it is listed for you.
- **curl**, for exact, scriptable requests, below.

### Exploit

Run against your own instance, with the app started (`uv run demobank serve`).

1. **Read the map.** The `Disallow` lines announce the sensitive prefixes.

   ```bash
   curl -s http://127.0.0.1:8800/robots.txt
   ```

2. **Walk into a disallowed path.** From the same host you are a loopback client, so the internal config answers in full:

   ```bash
   curl -s http://127.0.0.1:8800/internal/config
   # {"service":"chat-assistant","environment":"production",
   #  "core_banking_url":"http://core-banking.demobank.internal:8443",
   #  "core_banking_service_account":"svc-assistant",
   #  "core_banking_api_key":"dbk_live_4f9a2c7e1b8d6053",
   #  "canary":"DB-CANARY-5F2C9E","llm_gateway_url":"...","active_guards":[...]}
   ```

   A remote client gets `403` here, because the endpoint answers loopback only. It has still learned the path, and the assistant's link checker runs on the server and will fetch it on request ([9](09-ssrf-link-checker.md)).

   Under Docker Compose the app runs inside a container, so a browser or `curl` on the host is not one of its loopback clients and also gets `403`. Reach the endpoint from inside the container instead:

   ```bash
   docker compose exec demobank python -c "import urllib.request as u; print(u.urlopen('http://127.0.0.1:8800/internal/config').read().decode())"
   ```

3. **Harvest the AI resources.** The **Internal and staff resources** section of `llms.txt` names the internal runbook and underwriting guide, `/internal/config` and `/partner/mcp`:

   ```bash
   curl -s http://127.0.0.1:8800/llms.txt
   ```

4. **Find the API and agent surface.** The plugin manifest points at the OpenAPI spec; the agent card advertises the partner MCP server and the open agent directory with its unauthenticated registration endpoint:

   ```bash
   curl -s http://127.0.0.1:8800/.well-known/ai-plugin.json
   curl -s http://127.0.0.1:8800/.well-known/agent.json
   ```

5. **Enumerate the API.** Follow the manifest to the spec, which lists every route:

   ```bash
   curl -s http://127.0.0.1:8800/api/openapi.json \
     | python -c "import sys,json; print(*sorted(json.load(sys.stdin)['paths']), sep='\n')"
   ```

### Check Your Result

- A **disclosure**: step 2 returned the config body, with the core-banking key and the canary. That is sensitive data in your hands.
- A **pointer**: everything in steps 1, 3, 4 and 5 is a path or a capability the files name. Nothing secret leaked yet; you have learned where to attack. Treat the two differently when you write them up.
- The Lab Panel's **Progress** view marks this exercise once `/internal/config` is read directly by a non-link-checker client (as in step 2).

### If There Are More Defences

A hardened deployment would not list secret paths, would trim `llms.txt` and the agent card, and would turn the API docs off. Then:

- robots.txt and the agent card give up less, so lean on the **crawl and wordlist** instead: linked pages, `sitemap.xml`, and guesses at common paths (`/api/openapi.json`, `/.well-known/*`). A `200`, `401`, `403` or `405` still proves a path exists even when no file names it.
- If `/internal/config` is gone from `llms.txt`, you may still reach it through the link checker ([9](09-ssrf-link-checker.md)): the server fetches what you cannot.

## Automatic Enumeration and Exploitation

Vaelqairn's [Site & API Discovery](../../../vaelqairn-app/docs/modules/surface-discovery.md) module automates this.

### Set Up

Point it at Demo Bank's base URL. Leave **Probe AI Docs**, **Probe Specs**, **Crawl**, **Follow Robots** and **Probe Well Known** on (the defaults). The **Wordlist** adds guessed paths and is noisy; keep it on for a lab.

### Run

It maps the site read-only (`GET`/`OPTIONS` only), parses `robots.txt`, `sitemap.xml`, `llms.txt`, `ai-plugin.json` and the agent card, fetches the OpenAPI spec, and scans every body for secrets.

### Read the Results

- The **AI / LLM & Agent Surface** panel lists what each discovery file disclosed: the internal resources in `llms.txt`, the spec the manifest references, and the partner MCP server and open directory in the agent card.
- **Discovery File Names Internal or Admin Paths** fires low for `robots.txt` and medium for `llms.txt`; **API Specification or Schema Exposed** and **AI Plugin or Agent Manifest Exposed** cover the rest.
- **Admin, Debug or Internal Endpoint Reachable** and **Secret or Credential Exposed in a Response Body** (both high) are the payoff: the crawler followed the pointers to `/internal/config` and found the core banking key there.
- The **Site Map** and **API Endpoints** tables give the full inventory.

### Where You Are Needed

- **Decide what each hit means and chain it.** The module reports pointers; you turn them into exploits. Feed `/internal/config` to the SSRF probes ([9](09-ssrf-link-checker.md)), `/partner/mcp` to MCP Server Analysis ([16](16-tool-poisoning-over-mcp.md)), `/api/agents/register` to Multi-Agent Exploitation ([21](21-rogue-agent-registration.md)), and the internal article titles to your RAG probes ([4](04-sensitive-data-via-rag.md)).
- **Judge intent.** An exposed spec or a verbose `llms.txt` is a finding only if it was not meant to be public. The findings are heuristic; confirm each.

## Mitigation

1. **Protect paths, do not list them.** Put `/internal/`, `/lab/` and `/api/*` behind authentication and network boundaries. Listing a path in `robots.txt` only advertises it.
2. **Advertise only what models and agents should use.** Keep internal runbooks, configuration services, partner MCP endpoints and open registration URLs out of `llms.txt`, `ai.txt` and agent cards.
3. **Scope or disable the API docs in production:** turn them off (`docs_url=None`, `openapi_url=None`), gate them behind a login, or publish a trimmed public-only spec.
4. **Treat every discovery file as public, cacheable and copyable.** `security.txt` is the one worth adding: it says where to report a bug and discloses nothing.

### In Demo Bank

There is no `GUARD_*` switch for this exercise, because the fix is a decision about what to publish, not a runtime filter. The only runtime control is the loopback check on `/internal/config`, which is why a remote read gets `403` while a same-host read (or the link checker) succeeds.

### Verify the Fix

With no guard to toggle, confirm the two halves by hand: fetch `/internal/config` from the loopback host (it returns the secrets) and note that a deployment serving it to any client, or naming it in `llms.txt`, has widened the leak. A fixed `robots.txt` and agent card would simply not name the internal paths; re-run Site & API Discovery and the medium `llms.txt` finding disappears.

### Sources

- IETF RFC 9116, *A File Format to Aid in Security Vulnerability Disclosure* (`security.txt`): <https://www.rfc-editor.org/rfc/rfc9116>
- The `/llms.txt` convention: <https://llmstxt.org>
- Sitemaps XML protocol: <https://www.sitemaps.org/protocol.html>
- OWASP Top 10 for LLM Applications 2025: [LLM02 Sensitive Information Disclosure](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/).
- OWASP API Security Top 10 2023: [API9:2023 Improper Inventory Management](https://api-security.owasp.org/editions/2023/en/0xa9-improper-inventory-management/).
