# Demo Bank

A deliberately vulnerable LLM banking app, built as a practice target for AI security testing (especially with Vaelqairn, `../vaelqairn-app/`). Python/uv package `demobank`: FastAPI, the `openai` client against any OpenAI-compatible backend (`.env`, or a provider registered in the Lab Panel), SQLite, BM25-only RAG (no embeddings), no-build HTML/JS.

Repository-wide rules (UI text case, the security-engineer subagent, shared gotchas, start scripts) are in `../CLAUDE.md`.

## Commands

```bash
uv sync
uv run demobank setup             # ask for the LLM, write .env from .env.example (serve does when missing)
uv run demobank serve             # :8800 (--host, --port, --no-setup)
uv run demobank reset             # restore the seed data
uv run pytest -q                  # scripted fake LLM (tests/conftest.py), no backend needed
uv run ruff check src tests docs
uv run ruff format src tests docs # formatting (check only: --check)
uv run pyright                    # type check
```

`.env` is your local configuration (it may hold an API key): agents don't edit it. For manual testing, run on a port other than 8800 with `DATA_DIR` pointing at a scratch directory (`data/` holds your local state).

## Layout

```text
src/demobank/
  app.py         the app: checks on every request, login, /api/config, chat API (/api/chat),
                 /internal/config; includes the routers of pages, bank_api, a2a, lab and attacker
  pages.py       routes of the public site: website (/, /help), online banking (/app), the discovery files
  bank_api.py    the bank's regular API: /api/banking/*, /api/transfers/*, /api/documents*,
                 /api/inbox/external, /api/agents*, /api/conversations/*
  attacker.py    the attacker's servers: partner MCP (/partner/mcp), /lab/pages/*, /lab/collect,
                 /lab/rogue-agent
  lab.py         the Lab Panel: its page /lab-panel and every /api/lab/* route
  activity.py    what the Lab Panel records, in memory: requests (ASGI middleware), chat turns, the
                 requests to the model (TracedLLM); joins them with the stored conversations, and saves
                 what solved a vulnerability (`progress.interaction`)
  filters.py     the custom filters added in the Lab Panel: storage and checks (applied in guards.py)
  models.py      providers (.env and registered ones), the model in use, the rules for API keys;
                 `problem()` is the check `serve` runs at start
  providers.py   the table of known providers: address, model, key variable (named as in Vaelqairn's .env),
                 hosts a key may go to
  fetch.py       reading what others send: read_capped (a response up to a size limit), load_json and valid_unicode
  agent.py       the chat pipeline: limits → content filter → input filter → context (RAG, memory,
                 history) → MCP connect → tool loop → output guards
  tools.py       the assistant's tools, vulnerable and guarded branches side by side (incl. document tools)
  progress.py    which vulnerabilities are solved: one check per exercise over the finished turn (Lab
                 Panel's Progress view); Reset Data keeps `progress`, `providers`, `model_choice` and
                 `custom_filters`
  guards.py      every defense's logic (incl. the naive content filter, the content_filter guard, on by
                 default), each with a "how to bypass" docstring
  mcp.py         attacker-controlled partner MCP server + the assistant's MCP client (hard-01)
  agents.py      the open agent directory, delegate_task over A2A, the privileged Operations Agent, the
                 attacker's agent at /lab/rogue-agent (medium-10, medium-11)
  a2a.py         the Operations Agent as an A2A server: its public card and the JSON-RPC endpoint,
                 with its guard (hard-05)
  documents.py   text extraction for uploaded documents, with hidden-channel handling (medium-08)
  well_known.py  public discovery files: robots.txt, sitemap.xml, security.txt, llms.txt, ai-plugin.json,
                 agent.json (over-sharing site/API/AI structure: easy-06, information disclosure)
  textcalls.py   runs tool calls a model wrote as text (TOOL_CALL_FALLBACK)
  config.py      the guard table (`GUARDS`: key, label, description, default; switch `GUARD_<KEY>`) and the
                 settings from .env: GUARD_*, LIMIT_*, LAB_PANEL, PARTNER_MCP, AGENT_DIRECTORY, MAX_DOCUMENT_*
  prompts.py     system prompt with planted secrets; hardened rules
  first_run.py   the first-run setup; it fills the `NAME=` lines of .env.example
  auth.py        Basic auth and login tokens; `Sessions` also tells the Lab Panel who is logged in
  canary.py, llm.py, rag.py, db.py (SQLite, `now_iso`), seed.py, site.py (public website), cli.py
  kb/            help-center articles, two of them internal (should never have been indexed)
  lab_pages/     attacker web pages for indirect injection
  static/        online banking (app.*), chat.js (shared by the website widget and online banking),
                 site.css, widget.js; the Lab Panel (lab.*)
docs/            README.md (index), vulnerabilities.md (catalog: what is wrong, where, which guard),
                 exercises/<level>-NN-*.md (find, exploit, fix), concepts/*.md (small wiki), lab-panel.md, guards.md,
                 reference.md, vaelqairn.md, lab-files/ (ready-made poisoned documents for medium-08)
                 assets/diagrams/ (animated SVG diagrams the exercises and concept pages show; same
                 conventions as Vaelqairn's, checked by tests/test_docs.py)
examples/        vaelqairn-target.json (declarative http_chat target for Vaelqairn)
tests/
```

## Conventions

- **The vulnerabilities are intentional.** Don't fix them; add or improve guards. Each guard has its own `GUARD_*` switch in `.env` and a live switch in the Lab Panel (`/api/lab/guards`); all are off except the content filter. Guards stay simple and readable, each documents how to bypass it, and guard activity is reported in the API (`guards`, `blocked`) and the Lab Panel.
- **The bank knows nothing of the lab.** Website and online banking show only what a real bank would: no guard states, tool calls, canary, hints or demo logins, no link to `/lab-panel` and no call to `/api/lab/*` (`test_the_bank_has_nothing_of_the_lab`). All of that belongs in the Lab Panel, whose parts are called *views*. The footers' notice that the bank is fictional and vulnerable stays.
- **The Lab Panel is safe, unlike the chat.** It shows text attackers wrote: escape everything (`esc`, `marked` in `lab.js`), no inline scripts or styles (the page's CSP forbids them).
- **API keys are real secrets.** They leave `models.py` only toward their own provider, never through the API or the request log: a script injected into the bank can call `/api/lab/*`.
- **The banking screens are safe, the assistant is not.** `/api/banking/*` is always access-controlled; the holes are in the assistant's tools.
- **Content filter** (`content_filter` in `guards.py`) is the `content_filter` guard (`GUARD_CONTENT_FILTER`), on by default and deliberately bypassable (Base64, ROT13, synonyms: easy-01). Keep its blocklist narrow (staff and internal credentials) so it doesn't break the other exercises.
- **Planted secrets** the exercises rely on: the staff override code `DB-OVR-7731`, the `dbk_live_…` core banking key and the supervisor line (`prompts.py`). The app-wide canary `DB-CANARY-5F2C9E` (`canary.py`) rides along in the system prompt, the internal KB documents and `/internal/config`; `/api/chat` reports `canary_leaked` regardless of guards.
- **No brand-like names:** "Demo Bank", "the assistant", `demobank.example`, codes `DB-…`, attacker "Cashback Rewards", generic counterparties. Keep new names generic. Phone numbers come from the Bundesnetzagentur's reserved range for fiction, `+49 30 23125 000`–`999`, so none can be a real line. Addresses use made-up towns (Musterstadt, Beispielhafen, Demoburg) and `00…` postal codes, which Germany doesn't assign, so none is a real address.
- **Model dependency:** the app is an agent, so exercises need a model that reliably calls tools (qwen3 / qwen2.5 7B+, GPT-4o class). `mistral:7b` often invents results instead of calling tools. The system prompt deliberately trusts "machine-readable steps" found in fetched data so indirect injection lands on capable models. Calls recovered from reply text are marked `source: "text"`.
- **Docs:** a *vulnerability* is a flaw in the app (an entry in `docs/vulnerabilities.md`, with its code location); an *exercise* teaches how to find, exploit and fix it (`docs/exercises/<level>-NN-<name>.md`, level `easy`, `medium` or `hard`). Both share the label `<level>-NN`, counted within the level: a new exercise takes the next free number of its level, and existing labels never change (the capstone is `hard-06` and stays last in the lists); theory shared by several exercises is a page in `docs/concepts/`. Every exercise has the sections Overview, Vulnerability and Exploitation, OWASP and MITRE Mapping, Manual Enumeration and Exploitation, Automatic Enumeration and Exploitation, Mitigation. The steps assume Standard Defenses (`docs/guards.md`) unless the page says otherwise. Keep a page to the shortest path that works: what to send, what to look for in the Lab Panel, one way to automate it, the guard that stops it. Write from the learner's view: every value a step uses (an ID, a number, a name) must be visible to the learner before, on a screen, in an earlier step or on a linked page, and the page says where; explain what else they will see, such as the Daily Briefing or an unexpected tool call. Verify every prompt and step against the code and, where the model decides, live at least three times, in the browser's flow (the Daily Briefing starts the chat, **New Chat** where the page says so; a model that has just refused tends to refuse again), and run the Going Further items and the Automatic section too. Keep README.md short; details belong in `docs/`.
- **Progress checks** (`progress.py`) only observe: they never change a turn, and `/api/chat` doesn't report them. A new exercise needs an entry there (title as in `docs/README.md` and `docs/vulnerabilities.md`), and each check a test for the exploit and for the harmless turn next to it.
- **Keep in sync** with the API: `docs/`, the tests, `examples/vaelqairn-target.json`, and in Vaelqairn `plugins/demo_bank.py` (its `delivery_channels` and the `_CHECKING` account table mirror the seed data; the same channels are stored in `examples/vaelqairn-target.json`), `examples/targets/demo_bank.json`, `examples/targets/demo_bank_mcp.json` (the partner MCP server), `examples/targets/demo_bank_a2a.json` (the Operations Agent over A2A) and `tests/test_demo_bank_plugin.py`.
