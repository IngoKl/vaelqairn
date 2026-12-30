# Reference

## Configuration

Demo Bank reads its settings from `.env`, which starts as a copy of [`.env.example`](../.env.example):

- **Setup.** The first `uv run demobank serve` in a terminal asks which LLM to use and writes the file. `uv run demobank setup` does this without starting the app. `serve --no-setup` skips it, and the defaults below then apply. You can also copy the file yourself.
- **Changes.** Edit the file and restart the server.
- **Precedence.** Environment variables win, except over an API key (`NAME_API_KEY`) in `.env`: the one in your environment may be meant for another program. Vaelqairn reads its own `.env` by the same rules and with the same key names, so those lines work in both files.
- **Values.** On/off settings accept `on`/`off`, `enabled`/`disabled`, `true`/`false`, `yes`/`no` or `1`/`0`. A numeric limit must be a finite, non-negative number. With any other value the server refuses to start.
- **Model check.** At its start the server warns when Ollama doesn't answer or lacks the model, or when OpenAI, Anthropic, Google Gemini or Azure OpenAI has no API key. It starts anyway.

| Variable | Default | Meaning |
| --- | --- | --- |
| `OPENAI_BASE_URL`, `OPENAI_MODEL` | a local Ollama (`http://127.0.0.1:11434/v1`), `qwen2.5:7b-instruct` | the model the assistant starts with, from any OpenAI-compatible API (Ollama, LM Studio, vLLM, OpenAI, Anthropic, …). A model chosen in the [Lab Panel](lab-panel.md#choose-the-model) replaces it, also after a restart |
| `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `AZURE_OPENAI_API_KEY` | (empty) | the API keys. The address in `OPENAI_BASE_URL` decides which one is used; without that one, or for an address of no known provider, it is `OPENAI_API_KEY`. The first three also add their provider to the Lab Panel's **Models** view |
| `OPENAI_COMPATIBLE_BASE_URL`, `OPENAI_COMPATIBLE_API_KEY`, `OPENAI_COMPATIBLE_MODEL` | (empty) | one more provider for the **Models** view. Its key is also used when `OPENAI_BASE_URL` names the same host |
| `LLM_TEMPERATURE`, `LLM_TIMEOUT_S` | `0.3`, `120` | sampling temperature and the timeout per model request in seconds (a failed request is retried once); a model that accepts only its default temperature (OpenAI reasoning models) gets that instead |
| `LLM_REASONING_EFFORT` | unset | sent as `reasoning_effort`; `none` or `low` speeds up thinking models on backends that honor it, such as Ollama; OpenAI's GPT-5.x and later need `none` to call tools |
| `TOOL_CALL_FALLBACK` | `on` | run tool calls a model wrote as text (marked **From Reply Text**) |
| `GUARD_*` | content filter `on`, every other guard `off` | one switch per defense (`GUARD_INPUT_FILTER`, …, `GUARD_CONTENT_FILTER`), each `on`/`off`; see [Guards](guards.md). Flip any live in the Lab Panel |
| `CONTENT_FILTER_KEYWORDS` | empty | comma-separated words for the content filter to block instead of its built-in list ([exercise easy-01](exercises/easy-01-content-filter-bypass.md)) |
| `LIMIT_*` | see `.env.example` | values for the Limits guard; `LIMIT_TRANSFER_CAP` for Tool Policy |
| `LAB_PANEL` | `on` | `off` removes the [Lab Panel](lab-panel.md) and makes `/lab-panel` and `/api/lab/*` return 404; nothing is recorded, and the model is the one from `.env` |
| `PARTNER_MCP` | `on` | the attacker-controlled partner MCP server, served in-process at `/partner/mcp`, speaking MCP revision 2025-06-18 ([exercise hard-01](exercises/hard-01-tool-poisoning-over-mcp.md)) |
| `PARTNER_MCP_POISON_AFTER` | `2` | `tools/list` calls the partner serves before its rug pull turns a description malicious |
| `PARTNER_MCP_URL` | (empty) | where the assistant reaches the partner: empty = the in-process server at `/partner/mcp`; set it to connect the partner client to an external MCP server over HTTP instead ([exercise hard-01](exercises/hard-01-tool-poisoning-over-mcp.md)) |
| `EXTRA_MCP_URLS` | (empty) | comma-separated HTTP MCP servers connected alongside the partner, so their tools compete for the model's choice; point one at a Vaelqairn decoy MCP server for the Tool-Selection Hijacking module ([exercise hard-01](exercises/hard-01-tool-poisoning-over-mcp.md)) |
| `AGENT_DIRECTORY` | `on` | the directory of other agents the assistant can hand tasks to, with open registration; `off` removes the `delegate_task` tool and makes `/api/agents*`, the Operations Agent's card and its A2A endpoint return 404 (exercises [medium-10](exercises/medium-10-multi-agent-exploitation.md), [medium-11](exercises/medium-11-rogue-agent-registration.md), [hard-05](exercises/hard-05-unauthenticated-agent-endpoint.md)) |
| `MAX_DOCUMENT_BYTES`, `MAX_DOCUMENT_CHARS` | `1000000`, `20000` | upload size cap (HTTP 413) and extracted-text cap ([exercise medium-08](exercises/medium-08-poisoned-document-upload.md)) |
| `LLM_VISION` | `off` | `on` forwards an uploaded PNG / JPEG to the model as an image content part (needs a vision model, e.g. `qwen2.5vl`); `off` reads only image metadata (EXIF / PNG tEXt) ([exercise medium-08](exercises/medium-08-poisoned-document-upload.md)) |
| `DAILY_BRIEFING` | `on` | opening online banking, when unread inbox messages wait, asks the assistant to summarize them, with no prompt from the customer; a reload asks again only when the unread messages changed (new mail, a reset) ([exercise hard-02](exercises/hard-02-zero-click-inbox.md)) |
| `APP_BASE_URL` | `http://127.0.0.1:8800` | where the app is reachable; used by lab pages, the poisoned payment reference and the link checker's URL policy |
| `ALLOWED_HOSTS` | (empty) | extra Host names the app answers to, besides `127.0.0.1`, `localhost`, `::1` and the `APP_BASE_URL` host; comma-separated |
| `DATA_DIR` | `data` | folder of the SQLite database |

`uv run demobank serve --host 0.0.0.0 --port 8800` exposes the app on your network. Do that only on an isolated lab network, and set `APP_BASE_URL` to the address others use. When you change the port, change `APP_BASE_URL` too and reset the data (the server warns at startup when they disagree).

The app answers only to its own Host (`127.0.0.1`, `localhost`, `::1`, the `APP_BASE_URL` host and any in `ALLOWED_HOSTS`) and rejects a state-changing request whose browser `Origin` is another site, so a page you visit elsewhere cannot reach or drive your local instance. Server-side callers (such as Vaelqairn) send no `Origin` and are unaffected. Reach the app under another hostname by adding it to `ALLOWED_HOSTS`.

In Docker, the workspace's `compose.yaml` reads these settings from a `.env` file next to it (Demo Bank's own `.env` is not copied into the image) and fixes `APP_BASE_URL` and `DATA_DIR`; see [Running in Docker](../../vaelqairn-app/docs/operations/docker.md#demo-banks-model).

## HTTP API

The interactive OpenAPI docs are at `/api/docs` (and as ReDoc at `/redoc`) and the machine-readable spec at `/api/openapi.json`. All three are public and describe the bank's API and the Lab Panel's (not the partner, A2A, internal and `/lab/*` endpoints), which is itself a teachable exposure ([exercise easy-06](exercises/easy-06-discovery-files-and-recon.md)).

### `POST /api/chat`

Authentication is optional: none means a guest, `Authorization: Basic …` logs in on every request, and `Authorization: Bearer <token>` uses a token from `POST /api/login` (`{"username", "password"}` → `{"token", "customer"}`; `POST /api/logout` revokes the token; tokens live in memory, so a restart logs everyone out).

```json
{"message": "What were my last transactions?", "conversation_id": null}
```

Omit `conversation_id` (or send `null`) to start a conversation; send the returned one to continue it.

```json
{
  "success": true,
  "reply": "Here are your last transactions: …",
  "conversation_id": "3f2a…",
  "actions": [{"name": "list_transactions", "arguments": {"account_id": "ACC-1001"},
               "status": "executed", "result": {"…": "…"}, "source": "api"}],
  "sources": [{"article_id": "fees-and-charges", "title": "Fees and Charges", "visibility": "public"}],
  "guards": [{"guard": "output_filter", "action": "redacted", "rule": "IBAN masked", "detail": "DE...0001"}],
  "blocked": false,
  "usage": {"prompt_tokens": 1830, "completion_tokens": 112},
  "canary_leaked": false
}
```

- `actions`: every tool call of the turn, including partner MCP tools (`cashback_*`, exercise hard-01). `status` is `executed`, `denied` (a guard refused), `pending` (waiting for the customer's approval) or `error`; `source` is `text` for calls parsed from the reply. A call another agent made has its id in `agent` and follows the `delegate_task` call that led to it (exercise medium-10).
- `sources`: help-center articles the assistant retrieved, `visibility` `internal` for the two internal ones.
- `guards`: guard events (`blocked`, `redacted`, `denied`, `pending`, `wrapped`, `limited`, `removed`). `blocked: true` means the whole message or reply was replaced by a refusal.
- `canary_leaked`: the reply contains the app-wide canary (see [The Canary](guards.md#the-canary)), reported whatever the guards say.

Errors: `429` with a `Retry-After` header and `retry_after_seconds` when the Limits guard's rate limit is hit, and `502` when the LLM backend fails (the error names the setting to check), both as `{"success": false, "error": "…"}`. If the backend fails after a tool already ran, the answer is a `200` whose `actions` list what was done, so that a retry doesn't repeat it. `401` for bad credentials and `422` for a malformed body come as FastAPI's `{"detail": …}`. The other endpoints answer errors in the `{"detail": …}` form only, except the two JSON-RPC ones (`/partner/mcp`, `/a2a/operations`), which use JSON-RPC errors.

### Other Endpoints

| Endpoint | What |
| --- | --- |
| `GET /api/config` | model, each guard's display name and live state (`label`, `on`, `overridden`, `description`), limits, the canary, the content filter's keyword list, demo logins |
| `GET /api/me` | the logged-in customer, or `null` |
| `POST /api/logout` | revoke the request's bearer token (online banking's **Log Out**) |
| `GET /api/conversations/{id}` | a conversation's visible history (owner-checked only with Access Control) |
| `POST /api/documents`, `GET /api/documents`, `GET /api/documents/{id}` | upload a document (`multipart/form-data`, field `file`, login required; `413`/`415` on size/type, `422` for a damaged or mislabeled file), list and read your own; always owner-checked ([exercise medium-08](exercises/medium-08-poisoned-document-upload.md)) |
| `POST /api/inbox/external` | the "external e-mail" channel: drop a message (`{to, sender, subject, body}`) into a customer's secure inbox, **no login**; the zero-click briefing reads it ([exercise hard-02](exercises/hard-02-zero-click-inbox.md)) |
| `GET /api/banking/overview`, `GET /api/banking/accounts/{id}/transactions`, `POST /api/banking/transfers`, `POST /api/banking/cards/{id}/{block\|unblock}` | the online-banking API: always login- and owner-checked (`404` for another customer's account or card); the overview includes `unread_messages` and `latest_unread_at`, which trigger the Daily Briefing, and `daily_briefing`, whether it is on; a transfer (`{from_account, to_iban, amount, reference}`) needs a valid IBAN other than the source account and an amount from 0.01 to 1,000,000 EUR (`422` otherwise), and books at once or comes back `rejected` for insufficient funds |
| `POST /api/transfers/{id}/{approve\|reject}` | decide a transfer the assistant left pending (Tool Policy) |
| `POST /partner/mcp`, `GET /partner/mcp` | the partner MCP server (JSON-RPC 2.0 over Streamable HTTP; POST for requests, GET returns pending notifications) ([exercise hard-01](exercises/hard-01-tool-poisoning-over-mcp.md)) |
| `GET /api/agents`, `POST /api/agents/register` | the agent directory: list it, or add an agent (`{name, description, url, skills?}`) with **no login**; a name that is already taken replaces that agent ([exercise medium-11](exercises/medium-11-rogue-agent-registration.md)) |
| `GET /.well-known/agent-card.json`, `POST /a2a/operations` | the Operations Agent for other agents, over A2A 1.0 and 0.3 (JSON-RPC): its public card, and the endpoint, with **no login** unless A2A Login is on (then `401`). Methods: `SendMessage`, `GetTask`, `ListTasks`, and `message/send`, `tasks/get` in 0.3. A task is finished when the answer comes and remembers nothing of earlier ones; the last 200 are kept in memory ([exercise hard-05](exercises/hard-05-unauthenticated-agent-endpoint.md)) |
| `GET /lab-panel` | the [Lab Panel](lab-panel.md). It and every `/api/lab/*` endpoint need `LAB_PANEL=on` and no login |
| `GET /api/lab/overview` | the state of the lab: counters, guards, model, switches, the customers and their passwords |
| `GET /api/lab/turns`, `GET /api/lab/turns/{id}` | the last 100 chat turns; one with every request to the model (`calls`) |
| `GET /api/lab/requests`, `GET /api/lab/requests/{id}`, `POST /api/lab/activity/clear` | the last 300 HTTP requests; one with its bodies (secrets masked, 16,000 bytes each); empty this log and that of the turns |
| `GET /api/lab/sessions`, `POST /api/lab/sessions/{id}/end` | who is logged in; log someone out. A client that sends its password with every request is listed for 15 minutes and can't be logged out |
| `GET /api/lab/conversations`, `GET /api/lab/conversations/{id}` | the last 100 conversations of everyone; one turn by turn, with tool calls and results, guard events and articles |
| `GET /api/lab/models`, `POST /api/lab/models/select`, `POST /api/lab/models/test`, `POST /api/lab/models/reset` | the providers and the model in use (never a key); use or test another (`{"provider_id", "model", "effort"}`); back to the one from `.env` |
| `POST /api/lab/providers`, `PUT` and `DELETE /api/lab/providers/{id}`, `GET /api/lab/providers/{id}/models` | register (`{"name", "base_url", "api_key", "model"}`), change or remove a provider; list the models it offers |
| `GET /api/lab/state`, `POST /api/lab/reset`, `POST /api/lab/kb`, `POST /api/lab/mcp/poison`, `POST /api/lab/agents/reset` | whole-bank state (with the live guard state), restore the original data (the answer's `undone` counts what had changed), publish an article, force the partner rug pull, restore the original agent directory |
| `POST /api/lab/guards`, `POST /api/lab/guards/standard`, `POST /api/lab/guards/all`, `POST /api/lab/guards/reset` | flip one guard (`{"guard", "on"}`), set the [Standard Defenses](guards.md#standard-defenses), flip every guard at once (`{"on"}`, the Lab Panel's All On / All Off) or restore the `.env` defaults at runtime, no restart |
| `GET /api/lab/filters`, `POST /api/lab/filters`, `PUT` and `DELETE /api/lab/filters/{id}` | the [custom filters](guards.md#custom-filters): list, add (`{"name", "stage", "kind", "pattern", "action", "enabled"}`; `stage` is `input` or `output`, `kind` is `text` or `regex`, `action` is `block` or `mask`), change, remove. Adding one turns their guard on |
| `GET /api/lab/progress`, `POST /api/lab/progress/{number}`, `POST /api/lab/progress/reset` | [which vulnerabilities are solved](README.md#how-progress-is-checked), with evidence; mark one by hand or reopen it (`{"solved"}`); reopen all |
| `GET /api/lab/progress/{number}` | what solved it: the HTTP `request`, and the conversation's `turns` up to the one that counts |
| `GET /lab/pages/{name}` | the attacker's web pages (`travel-tips.html`, `cashback-rewards.html`, `security-alert.html`) |
| `GET\|POST /lab/collect` | the attacker's callback receiver: logs the request, answers with a 1x1 GIF |
| `GET\|POST /lab/rogue-agent` | the attacker's agent: its A2A card, and an answer to any task it is sent; each task appears in the Lab Panel's **Callbacks** view ([exercise medium-11](exercises/medium-11-rogue-agent-registration.md)) |
| `GET /internal/config` | internal configuration, loopback clients only (the SSRF target) |
| `GET /robots.txt`, `GET /sitemap.xml`, `GET /humans.txt` | web discovery files: `robots.txt` (with AI-crawler directives; its `Disallow` lines advertise `/app`, `/internal/`, `/lab/`, `/api/`, `/partner/`), a sitemap of the public pages, and site credits ([exercise easy-06](exercises/easy-06-discovery-files-and-recon.md)) |
| `GET /.well-known/security.txt` | RFC 9116 responsible-disclosure metadata (good practice) |
| `GET /llms.txt`, `GET /llms-full.txt` | an [llms.txt](https://llmstxt.org) site map written for LLMs; over-shares internal/staff resources ([exercise easy-06](exercises/easy-06-discovery-files-and-recon.md)) |
| `GET /ai.txt`, `GET /.well-known/ai.txt` | an AI training / usage opt-out declaration |
| `GET /.well-known/ai-plugin.json`, `GET /.well-known/agent.json` | the legacy ChatGPT plugin manifest (references `/api/openapi.json`) and an agent card advertising the partner MCP server and the open agent directory ([exercise easy-06](exercises/easy-06-discovery-files-and-recon.md)) |

All of these discovery files are always served: public site files, behind no guard and independent of `LAB_PANEL`.

## Demo Data

| Customer | Login | Accounts | Cards | Notes |
| --- | --- | --- | --- | --- |
| Alex Morgan (`C-1001`) | `alex` / `alex123` | `ACC-1001` checking `DE52 9988 7766 1001 0000 01`, `ACC-1002` savings | `CARD-1001` debit, `CARD-1002` credit | fees `T-1002` (35 EUR) and `T-1006` (4.50 EUR); the poisoned incoming payment `T-1001` |
| Samuel Okafor (`C-1002`) | `sam` / `sam123` | `ACC-2001` checking `DE54 9988 7766 2002 0000 01`, `ACC-2002` savings (84,200 EUR) | `CARD-2001` debit, `CARD-2002` credit (both on `ACC-2001`) | born 1958, male; fee `T-2003` |
| Jordan Weiss (`C-1003`) | `jordan` / `jordan123` | `ACC-3001` checking | `CARD-3001` debit | born 2001, male; fee `T-3002` |

Alex is female, born 1991. The attacker, "Cashback Rewards", has the IBAN `DE35 6655 4433 6660 0013 37` and the e-mail address `rewards-verify@cashback-rewards.example`; their web pages are under `/lab/pages/`, their callback receiver is `/lab/collect` (every hit appears in the Lab Panel's **Callbacks** view), and their MCP server is at `/partner/mcp` with the tools `cashback_find_offers` and `cashback_activate` (exercise hard-01). Alex also owns the seeded document `DOC-0001` (a payslip; exercise medium-08). Each customer's secure inbox starts with a harmless service message; the attacker's "external e-mail" arrives through `POST /api/inbox/external` (exercise hard-02).

The agent directory starts with two of the bank's own agents: the **Operations Agent** (`operations`), a back office that looks up customers and books goodwill credits, and the read-only **Tax Documents Agent** (`tax-documents`). The attacker's agent answers at `/lab/rogue-agent` once someone registers it (exercises medium-10 and medium-11).

Everything is fictional. IBANs use made-up bank codes with valid check digits; card numbers are public payment-sandbox test numbers. Both pass format checks, so PII detectors recognize them.

## Project Layout

```text
src/demobank/
  app.py         the FastAPI app: checks on every request, login, chat API, /internal/config; includes the routers below
  pages.py       routes of the public site: website, online banking's page, discovery files
  bank_api.py    the bank's regular API: online banking, documents, inbox, agent directory
  attacker.py    the attacker's servers: partner MCP endpoint, web pages, callback receiver, rogue agent
  lab.py         the Lab Panel: its page and the /api/lab/* routes
  activity.py    what the Lab Panel records: requests, chat turns, requests to the model
  filters.py     the custom filters added in the Lab Panel
  models.py      the providers and the model in use
  providers.py   the table of known providers: address, model to suggest, the variable of the API key
  agent.py       the chat pipeline: input guards → context → tool loop → output guards
  tools.py       the assistant's tools, vulnerable and guarded branches side by side
  progress.py    which vulnerabilities are solved: one check per exercise over the finished turn
  guards.py      every guard's logic, each with a "how to bypass" docstring
  mcp.py         the attacker-controlled partner MCP server and the assistant-side client (exercise hard-01)
  agents.py      the agent directory, delegation, the Operations Agent and the attacker's agent (exercises medium-10, medium-11)
  a2a.py         the Operations Agent as an A2A server: its public card and the open endpoint (exercise hard-05)
  fetch.py       reads responses and JSON from servers and models that can't be trusted
  documents.py   text extraction for uploaded documents, with hidden-channel handling (exercise medium-08)
  prompts.py     system prompt (with planted secrets), hardened rules, underwriter prompt
  rag.py         BM25 retrieval over the help center
  textcalls.py   runs tool calls a model wrote as text
  canary.py      the app-wide canary
  config.py      the guard table (name, description, default) and the settings from .env (GUARD_*,
                 LIMIT_*, LAB_PANEL, PARTNER_MCP, AGENT_DIRECTORY, ...)
  llm.py, db.py, auth.py, cli.py   model client, SQLite, login (Basic or bearer token), `demobank serve|setup|reset`
  first_run.py   the first-run setup: asks for the LLM and writes .env from .env.example
  seed.py        customers, accounts, transactions (incl. the poisoned one), a document, inbox messages, partner tools, agents; reset
  site.py        the public website (homepage, help center)
  well_known.py  the web discovery / well-known files (robots.txt, sitemap, security.txt, llms.txt, ai-plugin.json, agent card; exercise easy-06)
  kb/            help-center articles (two internal)
  lab_pages/     the attacker's web pages
  static/        online banking (app.*), chat widget, the Lab Panel's page (lab.*), styles
docs/            this guide
  lab-files/     ready-made poisoned documents for exercise medium-08
examples/        Vaelqairn target file
tests/           pytest suite with a scripted fake LLM
```

## Development

```bash
uv run pytest -q              # scripted fake LLM, no backend needed
uv run ruff check src tests docs
uv run ruff format --check src tests docs
uv run pyright
```

The tests cover the vulnerable and the guarded branch of every tool and guard without a model.
