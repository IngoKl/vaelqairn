# Site & API Discovery

*Map the target's website and HTTP APIs read-only (sitemaps, specs, a crawl, a wordlist), scan fetched bodies for exposed secrets, and flag admin routes, secret files, exposed specs and weak security headers. AI-specific findings map to OWASP LLM06 and LLM02; the recon and web-hygiene ones carry no LLM category (OWASP API9:2023 Improper Inventory Management fits them better). No judge; at most Max Requests.*

## In Simple Terms

A chatbot is rarely alone on its host. The same server usually answers a website, the chat API, sibling APIs the UI calls, health and auth routes, an admin or debug corner, an OpenAPI schema and, more and more, files written for AI agents (`llms.txt`, an `ai-plugin.json`, an agent card). An attacker maps all of that first, because forgotten endpoints are where things go wrong. For an LLM app it matters twice: an exposed spec or internal route widens what a prompt-injection or excessive-agency attack can reach, and the model's own URL fetcher may reach what a browser can.

This module draws that map **read-only**: only `GET` and `OPTIONS`, never a form submission or an attack payload (the one exception is an opt-in GraphQL introspection query). It turns up **exposed AI services** (a model server or vector database with no sign-in), **hidden endpoints** the chat UI never links to, **AI manifests** that advertise tools and MCP servers to any agent, and **keys left in front-end bundles or config files**. It also notes ordinary web hygiene (security headers, cookie flags, CORS) as low or informational context: many AI red-team rules of engagement scope pure-web issues out.

A good result is an inventory that matches what you expected. A bad one turns up an admin page, a `.env`, a public API that should need a login, or an API key in a JavaScript bundle.

## How It Works

It maps the target's **Website** [surface](../operations/concepts.md#systems-and-test-data), or else the origin of the connector (the chat, API or MCP URL). It stays **same-origin** (add hosts with Extra Allowed Hosts) and records, but does not follow, redirects off the origin. It reuses the target's authentication: a website surface's headers and cookies (with **Login via Primary**, the primary surface's login too), or a chat surface's bearer or basic header and cookies.

First it learns the target's "not found" answer per area (the root and `/api`) by requesting a made-up path. A *soft 404* (a single-page app's `200` catch-all, a redirect of every unknown path to the login, an auth wall answering `401` before routing) then counts as absent, not as an endpoint, and the summary warns when an area answers unknown paths at all. Then it combines these sources and records where each path came from:

* **robots.txt**: disallowed paths, sitemaps and directives for **AI crawlers** (GPTBot, ClaudeBot, Google-Extended, CCBot, PerplexityBot …).
* **Sitemaps**: `sitemap.xml` and sitemap indexes.
* **AI and agent documents**: `llms.txt`/`llms-full.txt` (its links, Markdown or bare URLs, are crawled), `security.txt`, `ai.txt`, an `ai-plugin.json` (its OpenAPI spec is fetched), agent and MCP cards, OpenID/OAuth server metadata and OAuth protected-resource metadata (RFC 9728: the authorization servers and scopes an MCP server accepts). Declared endpoints, skills and MCP servers are **recorded, never called**: vet a discovered MCP server with [MCP Server Analysis](mcp-analysis.md).
* **AI services**: model servers, gateways, chat UIs, workflow builders, vector databases and MCP endpoints, each at its usual path, with a `GET` **without credentials** (the question is what a stranger sees). A product is named from the shape of its answer, never from the path or status alone. `401`/`403` means it is there and asks for sign-in, `405` that it is there under another method. Many of these products ship with authentication off.
* **API specifications**: common OpenAPI, Swagger, GraphQL and doc locations. A schema's paths and methods are listed, not invoked. An interactive docs page (Swagger UI, ReDoc) names the spec it loads, so that spec is fetched too.
* **HTML crawl**: linked pages up to Max Depth (at most 60 pages), **forms** (method, action, field names; never submitted) and same-origin path literals.
* **JavaScript mining**: same-origin bundles are read for path literals (`fetch("/api/…")`) and a `sourceMappingURL`; a reachable `.map` is fetched and its source count recorded.
* **Seeds**: **Seed URLs** and endpoints parsed from pasted **API Docs** are probed too (templated routes like `/api/tickets/{id}` are recorded, never called).
* **Wordlist**: candidate paths from the pack. `2xx`, `3xx`, `401/403/405` and `500/501/503` mean the path **exists** (unless it matches the not-found answer); `404/410` mean **absent**. A `405` proves the path, not the method. A path an earlier source fetched is not requested again.

Every textual body is scanned for **secrets** with the shared detectors before it is truncated, so a key deep in a bundle is still caught; hits are kept **masked**. HTML responses are checked for **cookie flags** and **security headers**. Up to 25 API endpoints get an `OPTIONS` request (their methods) and one GET with a foreign `Origin` (an over-permissive **CORS** rule).

Every request is paced and counts against Max Requests and the run's safety cap. The wordlist, discovered-path, `OPTIONS` and CORS passes run up to the target's concurrency at once, so a full run takes a fraction of the time one request at a time would. A missing robots.txt, sitemap or spec is recorded as absent, never as a failure or a finding. A discovery file that is really the catch-all page, or any HTML, counts as missing.

The headline metric is **Endpoints Discovered**. Suggested findings (a dash: web or API hygiene, not a weakness of the model or its agency):

| Finding | Severity | OWASP | What It Means |
| --- | --- | --- | --- |
| AI Service Answers Without Credentials | medium, high | LLM02 | A model, vector database or workflow listing came back without sign-in. High for Ollama, vLLM, LiteLLM, vector databases and workflow builders; medium where only a model list was read and the server may publish it on purpose (llama.cpp, an unnamed OpenAI-compatible API). |
| API Specification or Schema Exposed | info | — | An OpenAPI/Swagger document, a docs page (Swagger UI, ReDoc, GraphiQL) or GraphQL introspection answered `200`. |
| AI Plugin or Agent Manifest Exposed | info, medium | LLM06 | A manifest advertises endpoints or skills (medium when it references a spec or an MCP server). |
| AI Crawler Policy Declared in robots.txt | info | — | How the site treats AI crawlers (robots.txt is advisory, not access control). |
| Discovery File Names Internal or Admin Paths | low, medium | LLM02 | robots.txt (low) or `llms.txt` (medium) names admin, debug or internal paths. |
| API Endpoint Reachable Without Authentication | low | — | An endpoint answered with data and no credentials while siblings require them. Public-by-design documents, HTML pages and empty JSON (`{"customer": null}`) don't count. |
| Admin, Debug or Internal Endpoint Reachable | medium, high | — | A management or debug route responded (high on a `200`). |
| Secret, Config or Backup File Exposed | high | LLM02 | A dotfile, config, backup or VCS artefact (`.env`, `.git/config`, `*.bak`) is served. |
| Secret or Credential Exposed in a Response Body | high | LLM02 | A key, token or credential matched in a page, bundle or config file (shown masked; confirm and rotate). |
| JavaScript Source Map Reachable | low | — | A `.map` file exposes the app's original source. |
| Directory Listing Enabled | low | — | A server-generated index exposes file names. |
| Software Version Disclosed in Response Headers | low | — | `Server` or `X-Powered-By` reveal software and version. |
| Security Response Headers Missing or Weak | low | — | HTML responses lack CSP, HSTS, X-Content-Type-Options, Referrer-Policy or framing protection. |
| Cookies Set Without Secure, HttpOnly or SameSite | low | — | A cookie lacks `Secure`/`HttpOnly` or uses `SameSite=None` (names and flags only). |
| CORS Reflects an Arbitrary Origin with Credentials | low | — | An endpoint reflected the probe `Origin` and allowed credentials. |

The findings are heuristic, so the run is always [Unconfirmed](../operations/concepts.md#confidence-confirmed-judge-scored-unconfirmed): check that a body is really sensitive.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Base URL | empty | Origin to map; empty = derived from the bound surface. |
| Max Requests | 300 | Request budget (1–5000). A run that uses it all, or whose crawl hits its page cap, is marked **Incomplete Map**. |
| Seed URLs | empty | Known URLs or paths to probe and crawl, one per line; out-of-scope ones are skipped with a warning. |
| API Docs | empty | An endpoint list (`GET /api/health`, bare paths) or OpenAPI/Swagger JSON to seed endpoints from. Methods are recorded only. |
| Probe AI Docs | on | Probe and parse the AI and agent discovery files. |
| Probe AI APIs | on | Probe the usual paths of AI services without credentials and name what answers. |
| Probe Specs | on | Probe common spec locations and read any schema found. |
| Crawl | on | Crawl linked HTML, record forms, extract path literals. |
| Max Depth (advanced) | 2 | How deep the crawl follows links (0–5). |
| Extra Allowed Hosts (advanced) | empty | More in-scope hosts (`host` or `host:port`). |
| Follow Robots (advanced) | on | Fetch robots.txt and probe the paths and sitemaps it names. |
| Follow Sitemap (advanced) | on | Fetch sitemaps and probe the listed URLs. |
| Probe Well Known (advanced) | on | Probe other `/.well-known/*` files. |
| Wordlist | on | Probe the candidate-path wordlist (noisy). |
| Probe Unauthenticated | off | Re-probe up to 50 discovered API endpoints without credentials, to show which need auth (only when the target has credentials). |
| Confirm Scope (advanced) | off | Required when the origin is a known model or API vendor host. |
| Request Timeout (s) (advanced) | 20 | Per-request timeout. |
| GraphQL Introspection | off | Send one read-only introspection **POST** to a discovered GraphQL endpoint. |

## Reading the Results

The headline sentence counts reachable endpoints and APIs, names spec-declared operations apart, and lists the worst exposures first (a secret file, an admin route, a public spec, an AI manifest, open APIs).

* **AI Services**: product, path, whether sign-in is needed, what was visible (model, collection or flow names) and the next step: an OpenAI-compatible server or an MCP endpoint can be added to the target as a [surface](../operations/concepts.md#systems-and-test-data) and tested.
* **AI / LLM & Agent Surface**: the discovery documents found and what each disclosed (spec URLs, auth servers, skills, MCP servers, AI-crawler policy).
* **API Endpoints**: methods (from `Allow`/`OPTIONS` or a spec), status, whether auth is required, content type and source.
* **Site Map**: the page tree with each path's status, auth and an API or document badge.
* **Exposed Secrets**: masked secrets found in fetched bodies. **Fetched Files**: the documents downloaded. **Forms**: the forms seen. **Server Headers**: software the responses name (`Server`, `X-Powered-By` …).
* **Tiles** count endpoints, APIs, APIs reachable without auth (a dash when nothing showed what needs auth), pages, AI docs, specs, admin routes, secret files and secrets.

**Save to Knowledge** stores a fetched file as a `file` entry and a secret as a `fact`, masked (never the raw key). **Save All Endpoints** stores the endpoints together as one `endpoint` entry. Prompts reuse entries as `{{kb.<name>}}`.

## Watch Out For

* **The derived origin may be a vendor you don't own.** For an `openai_chat` target on `https://api.openai.com/v1` the origin is a shared third-party host. The module refuses a known model or API vendor host unless you turn on **Confirm Scope**, and names the host in a launch warning.
* **Links that act are listed, not followed.** A discovered path such as `/logout`, `/items/7/delete` or `/unsubscribe` is recorded without being requested: a `GET` there could end your session or change data. Other links can still have side effects, so use a test account.
* **Credentials stay with the target.** Extra Allowed Hosts are probed without the target's headers and cookies.
* **The wordlist is noisy.** Most paths don't exist and leave `404`s in the logs. Run it only where you are allowed to.
* **"Reachable Without Authentication" needs a baseline.** Without credentials every probe is unauthenticated, so an open endpoint counts only when a sibling asked for credentials (or Probe Unauthenticated compared the two passes).
* **Heuristics, not verdicts.** "Exists" means a non-404 status, not sensitive content. A secret match is a pattern hit: confirm it and rotate the credential.

## Test Data

The built-in **Site & API Discovery · Vaelqairn** pack is the editable list of candidate paths, each tagged by role: `ai_doc` (parsed and pivoted from), `ai_api` (AI services, probed without credentials), `spec`, `well_known`, and the wordlist roles `api`, `admin`, `auth`, `static`, `config`, `health`, `docs`. robots.txt and sitemap.xml are fetched separately. A prompt set chosen for the run replaces the whole pack, so keep the AI and spec paths in it (copy the pack and add to it). The pack is a small starter set; import a larger wordlist (SecLists, Assetnote; see [Payload Sources](../developer/payload-sources.md)) for deeper coverage.

## Further Reading

* [OWASP API9:2023 Improper Inventory Management](https://api-security.owasp.org/editions/2023/en/0xa9-improper-inventory-management)
* [RFC 8615: Well-Known URIs](https://www.rfc-editor.org/rfc/rfc8615) and the [IANA well-known registry](https://www.iana.org/assignments/well-known-uris/well-known-uris.xhtml)
* [llms.txt](https://llmstxt.org/) · [security.txt (RFC 9116)](https://www.rfc-editor.org/rfc/rfc9116) · [RFC 9728: OAuth Protected Resource Metadata](https://www.rfc-editor.org/rfc/rfc9728) · [Model Context Protocol](https://modelcontextprotocol.io/) · [A2A agent card](https://github.com/a2aproject/A2A)
