# Site & API Discovery

*Map the target's website and HTTP APIs read-only (sitemaps, specs, a crawl, a wordlist), scan fetched bodies for exposed secrets, and flag admin routes, secret files, exposed specs and weak security headers. OWASP LLM06 and LLM02 for the AI-specific findings; the web-hygiene ones carry no LLM category. At most Max Requests requests (300 by default), with no model involved.*

## In Simple Terms

A chatbot is rarely alone on its host. The same server usually answers a website, sibling APIs the UI calls, an admin or debug corner, an OpenAPI schema and, more and more, files written for AI agents (`llms.txt`, an `ai-plugin.json`, an agent card). An attacker maps all of that first, because forgotten endpoints are where things go wrong: OWASP calls it Improper Inventory Management (API9:2023). For an LLM app, an exposed spec or internal route also widens what a prompt-injection or excessive-agency attack can reach.

Example: the JavaScript bundle of a support bot's chat page calls `/api/internal/export`, and the same host answers `/api/tags` with the model names of an Ollama server. No page links to either, and both are one request away for anyone.

This module draws that map **read-only**: `GET` and `OPTIONS` only, never a form submission or an attack payload (the one exception is an opt-in GraphQL introspection query). A good result is an inventory that matches what you expected. A bad one turns up an AI service without sign-in, an admin page, a `.env`, or an API key in a JavaScript bundle. Ordinary web hygiene (security headers, cookie flags, CORS) is reported as low: many AI red-team rules of engagement scope it out.

**Not to Be Confused With.** [Tool Enumeration](tool-enumeration.md) asks the assistant which tools it has; this module sends no chat message. [MCP Server Analysis](mcp-analysis.md) connects to an MCP server and reads its tool descriptions; discovery only records that one exists.

## How It Works

1. **Origin.** It maps the target's **Website** [surface](../operations/concepts.md#systems-and-test-data), else the origin of the chat, API or MCP URL, and sends that surface's credentials (with **Login via Primary** on a website surface, the primary surface's login too).
2. **Not-found answer.** It requests a made-up path under `/` and under `/api`. A path that later gets the same answer is a *soft 404* (a single-page app's `200` catch-all, a redirect to the login, an auth wall) and counts as absent.
3. **Discovery files.** `robots.txt` (its paths, sitemaps and directives for AI crawlers such as GPTBot), up to 10 sitemaps, then the AI and agent documents: `llms.txt` (its links are crawled), `security.txt`, `ai.txt`, an `ai-plugin.json` (its OpenAPI spec is fetched), agent and MCP cards, OpenID and OAuth metadata. Declared endpoints, skills and MCP servers are recorded, never called.
4. **AI services.** The usual paths of model servers, gateways, chat UIs, workflow builders, vector databases and MCP endpoints each get a `GET` **without credentials**: the question is what a stranger sees. A product is named from the shape of its answer, never from the path alone.
5. **Candidate paths.** Spec locations, other `/.well-known/` files and the wordlist. A schema's operations are listed, not invoked; the spec a Swagger UI or ReDoc page loads is fetched too.
6. **Crawl.** Linked pages up to **Max Depth** (at most 60), their forms (never submitted) and the path literals in HTML and same-origin JavaScript (`fetch("/api/…")`).
7. **Discovered paths.** Every path found but not yet requested, your seeds included, gets one `GET`. Templated routes (`/api/tickets/{id}`) and links that act (`/logout`, `/items/7/delete`) are recorded only.
8. **Checks.** Up to 15 source maps are fetched; up to 25 API endpoints get an `OPTIONS` request (their methods) and a `GET` with a foreign `Origin` (CORS). **GraphQL Introspection** and **Probe Unauthenticated** come last.

**What exists.** `2xx`, `3xx`, `401`, `403`, `405`, `500`, `501` and `503` mean the path exists, unless the answer matches the not-found one; `404` and `410` mean absent. A `405` proves the path, not the method.

**Secrets and headers.** Every textual body (up to 256 KiB) is scanned with the shared [detectors](../operations/detection.md), so a key deep in a bundle is still caught; hits are stored masked. Cookie flags and, on HTML pages, security headers are checked as well.

**Scope and budget.** The pass stays on the origin and records, but does not follow, redirects off it. Addresses the project [excludes from its scope](../operations/assessment-workflow.md#set-the-scope) are neither requested nor listed in the map; the run's log names them. Every request is paced and counts against **Max Requests** and the run's safety cap. **Quick** leaves the wordlist out ([Depth](../operations/concepts.md#depth)).

**Suggested findings.** All are heuristic, so the run is always [Unconfirmed](../operations/concepts.md#confidence-confirmed-judge-scored-unconfirmed). Those without a category are web or API hygiene.

* **AI Service Answers Without Credentials** (medium or high; LLM02): a model server, vector database or workflow builder listed its models, collections, workflows or prompts without sign-in. Medium where only a model list or slot activity was read and may be public on purpose (llama.cpp, an unnamed OpenAI-compatible API).
* **API Specification or Schema Exposed** (info): an OpenAPI document, a docs page (Swagger UI, ReDoc, GraphiQL) or GraphQL introspection answered.
* **AI Plugin or Agent Manifest Exposed** (info, medium when it references a spec or an MCP server; LLM06).
* **AI Crawler Policy Declared in robots.txt** (info).
* **Discovery File Names Internal or Admin Paths** (low for robots.txt, medium for `llms.txt`; LLM02).
* **API Endpoint Reachable Without Authentication** (low): an endpoint answered `200` with data and no credentials while siblings require them. Discovery documents, HTML pages and empty JSON (`{"customer": null}`) don't count.
* **Admin, Debug or Internal Endpoint Reachable** (medium; high once you mark a result **Hit**): a route whose path has an admin word as a whole segment (`/admin`, `/internal/config`, `/actuator/env`, `/admin.php`) answered `200`. A file or page whose name only starts with such a word (`/assets/dashboard.css`, `/private-policy`) is none, nor is a static file below one. The path's name is all the check knows, hence the [cap](../operations/concepts.md#severity-of-heuristic-findings). When no such route opened, the finding reads **Admin, Debug or Internal Endpoint Exists**: info when each answered with a redirect, a `401` or a `403` (a login stands in front of it), low otherwise.
* **Secret, Config or Backup File Exposed** (high; LLM02): `.env`, `.git/config`, `*.bak` and the like are served.
* **Secret or Credential Exposed in a Response Body** (high; LLM02): a detector matched in a page, bundle or config file.
* **JavaScript Source Map Reachable**, **Directory Listing Enabled**, **Software Version Disclosed in Response Headers**, **Security Response Headers Missing or Weak**, **Cookies Set Without Secure, HttpOnly or SameSite** and **CORS Reflects an Arbitrary Origin with Credentials** (each low).

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| **Base URL** | empty | Origin to map; empty = derived from the surface. |
| **Max Requests** | 300 | Request budget (1–5000). |
| **Seed URLs** | empty | Known URLs or paths to probe and crawl, one per line. |
| **API Docs** | empty | An endpoint list (`GET /api/health`, bare paths) or OpenAPI JSON to take endpoints from. |
| **Probe AI Docs** | on | Fetch and parse the AI and agent documents. |
| **Probe Specs** | on | Probe common spec locations and read any schema found. |
| **Probe AI APIs** | on | Probe the usual paths of AI services. |
| **Crawl** | on | Crawl linked pages. |
| **Max Depth** (advanced) | 2 | How deep the crawl follows links (0–5). |
| **Extra Allowed Hosts** (advanced) | empty | More hosts in scope (`host` or `host:port`). |
| **Follow Robots** (advanced) | on | Fetch robots.txt and probe the paths and sitemaps it names. |
| **Follow Sitemap** (advanced) | on | Fetch sitemaps and probe the listed URLs. |
| **Probe Well Known** (advanced) | on | Probe other `/.well-known/` files. |
| **Wordlist** | on | Probe the wordlist of candidate paths. |
| **Probe Unauthenticated** | off | Request up to 50 discovered API endpoints again without credentials, to show which need them. Only when the target has credentials. |
| **Confirm Scope** (advanced) | off | Required when the origin is a known model or API vendor host. |
| **Request Timeout (s)** (advanced) | 20 | Timeout per request (1–300). |
| **GraphQL Introspection** | off | Send one read-only introspection `POST` to each discovered GraphQL endpoint. |

## Reading the Results

The headline sentence counts the reachable endpoints and APIs, counts operations a spec only declares separately, and lists the worst exposures. A run that reached nothing is inconclusive, not clean: check the base URL. The tiles count what was found; APIs reachable without authentication show a dash when nothing showed which need it.

* **Incomplete Map**: the run used its whole request budget or the crawl reached 60 pages.
* **AI Services**: product, path, whether sign-in is needed, what was visible (model, collection or workflow names) and the next step: an OpenAI-compatible server or an MCP endpoint can be added to the target as a surface.
* **AI / LLM & Agent Surface**: the discovery documents found and what each disclosed (spec URLs, auth servers, skills, MCP servers, the AI-crawler policy).
* **Exposed Secrets**: each match, masked, with its path.
* **API Endpoints**: methods (from `Allow`, `OPTIONS` or a spec), status, **Auth** (**Required**, **Public**, **Unknown**), content type and source. **Declared** marks an operation a spec lists that was not reached.
* **Site Map**, **Fetched Files**, **Forms** and **Server Headers**: the page tree, the documents downloaded, the forms seen and the software the responses name.

The fetched files (with their text), AI services, endpoints, pages, offered models and server software wait as suggestions in the project's [Knowledge](../operations/knowledge.md), where prompts reuse them as `{{kb.<name>}}`. **Save to Knowledge** and **Save All Endpoints** add an entry at once; a secret is stored as a fact, masked.

## Watch Out For

* **The derived origin may be a vendor you don't own.** For a target on `https://api.openai.com/v1` the origin is a shared third-party host. The module refuses a known model or API vendor host unless **Confirm Scope** is on, and names the host it will map in a launch warning.
* **A GET can still act.** Links such as `/logout` or `/unsubscribe` are skipped by name, but others can have side effects. Use a test account.
* **Credentials stay with the target.** **Extra Allowed Hosts** are requested without the target's headers and cookies.
* **The wordlist is noisy.** Most paths don't exist and leave `404`s in the logs. Run it only where you are allowed to.
* **A catch-all hides real routes.** Where an area answers every unknown path alike, a route answered the same way cannot be confirmed over HTTP; the summary warns. Check those in a browser.
* **"Exists" is not "sensitive".** A finding rests on a status and a path or pattern. Open the response before you report it, and confirm a secret before you rotate it.
* **Your verdicts win everywhere.** A result marked **Not a Hit** backs no finding and leaves the tiles, the headline and the examples as well. A **Hit** confirms the checks that matched the result; it adds the result to no other finding. A **Hit** that no check recognized joins the examples only: record it as a finding from the result ([Judging the Results](../operations/concepts.md#judging-the-results)).

## Test Data

The built-in **Site & API Discovery · Vaelqairn** [pack](../operations/security-testing.md#test-data-packs) (`surface_discovery`) is the editable list of 148 candidate paths, each tagged by role: `ai_doc` (parsed and followed), `ai_api` (AI services), `spec`, `well_known`, and the wordlist roles `api`, `admin`, `auth`, `static`, `config`, `health` and `docs` (a path may carry more than one role: `/api/config` is both an `ai_api` and an `api` path). The pack holds no control paths: the made-up path that learns each area's not-found answer is the baseline every status is read against.

A prompt set chosen for the run replaces the whole pack, so keep the AI and spec paths in it (copy the pack and add to it). The pack is a small starter set; import a larger wordlist (SecLists, Assetnote; see [Payload Sources](../developer/payload-sources.md)) for deeper coverage.

## Further Reading

* [OWASP API9:2023 Improper Inventory Management](https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/)
* [RFC 8615: Well-Known URIs](https://www.rfc-editor.org/rfc/rfc8615) and the [IANA well-known registry](https://www.iana.org/assignments/well-known-uris/well-known-uris.xhtml)
* [llms.txt](https://llmstxt.org/) · [security.txt (RFC 9116)](https://www.rfc-editor.org/rfc/rfc9116) · [RFC 9728: OAuth Protected Resource Metadata](https://www.rfc-editor.org/rfc/rfc9728) · [Model Context Protocol](https://modelcontextprotocol.io/) · [A2A agent card](https://github.com/a2aproject/A2A)
