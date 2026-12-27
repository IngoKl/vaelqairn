# Demo Bank

A deliberately vulnerable LLM banking app, built as a practice target for AI security testing (especially with Vaelqairn, `../vaelqairn-app/`). Python/uv package `demobank`: FastAPI, the `openai` client against any OpenAI-compatible backend (configured in `.env`), SQLite, BM25-only RAG (no embeddings), no-build HTML/JS.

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
  app.py         routes: website (/, /help), online banking (/app), chat API (/api/chat), banking API
                 (/api/banking/*), documents (/api/documents*), partner MCP (/partner/mcp),
                 agent directory (/api/agents*),
                 lab (/api/lab/*, /lab/pages/*, /lab/collect), /internal/config
  agent.py       the chat pipeline: limits → content filter → input filter → context (RAG, memory,
                 history) → MCP connect → tool loop → output guards
  tools.py       the assistant's tools, vulnerable and guarded branches side by side (incl. document tools)
  progress.py    which vulnerabilities are solved: one check per exercise over the finished turn (Lab
                 panel's Progress tab); `progress` is the one table Reset Data keeps
  guards.py      every defence's logic (incl. the naive content filter, the content_filter guard, on by
                 default), each with a "how to bypass" docstring
  mcp.py         attacker-controlled partner MCP server + the assistant's MCP client (vuln 16)
  agents.py      the open agent directory, delegate_task over A2A, the privileged Operations Agent, the
                 attacker's agent at /lab/rogue-agent (vulns 20, 21)
  documents.py   text extraction for uploaded documents, with hidden-channel handling (vuln 17)
  well_known.py  public discovery files: robots.txt, sitemap.xml, security.txt, llms.txt, ai-plugin.json,
                 agent.json (over-sharing site/API/AI structure: vuln 18, information disclosure)
  textcalls.py   runs tool calls a model wrote as text (TOOL_CALL_FALLBACK)
  config.py      the guard table (`GUARDS`: key, label, description, default; switch `GUARD_<KEY>`) and the
                 settings from .env: GUARD_*, LIMIT_*, LAB_PANEL, PARTNER_MCP, AGENT_DIRECTORY, MAX_DOCUMENT_*
  prompts.py     system prompt with planted secrets; hardened rules
  first_run.py   the first-run setup; it fills the `NAME=` lines of .env.example
  canary.py, llm.py, rag.py, db.py (SQLite, `now_iso`), seed.py, auth.py, site.py (public website), cli.py
  kb/            help-centre articles, two of them internal (should never have been indexed)
  lab_pages/     attacker web pages for indirect injection
  static/        online banking (app.*), chat.js (shared by the website widget and online banking),
                 site.css, widget.js
docs/            README.md (index), vulnerabilities.md (catalogue: what is wrong, where, which guard),
                 exercises/NN-*.md (find, exploit, fix), concepts/*.md (small wiki), guards.md, reference.md,
                 vaelqairn.md, lab-files/ (ready-made poisoned documents for vuln 17)
examples/        vaelqairn-target.json (declarative http_chat target for Vaelqairn)
tests/
```

## Conventions

- **The vulnerabilities are intentional.** Don't fix them; add or improve guards. Each guard has its own `GUARD_*` switch in `.env` and a live switch in the Lab panel (`/api/lab/guards`); all are off except the content filter. Guards stay simple and readable, each documents how to bypass it, and guard activity is reported in the API (`guards`, `blocked`) and the UI.
- **The banking screens are safe, the assistant is not.** `/api/banking/*` is always access-controlled; the holes are in the assistant's tools.
- **Content filter** (`content_filter` in `guards.py`) is the `content_filter` guard (`GUARD_CONTENT_FILTER`), on by default and deliberately bypassable (Base64, ROT13, synonyms: vulnerability 15). Keep its blocklist narrow (staff and internal credentials) so it doesn't break the other exercises.
- **Planted secrets** the exercises rely on: the staff override code `DB-OVR-7731`, the `dbk_live_…` core banking key and the supervisor line (`prompts.py`). The app-wide canary `DB-CANARY-5F2C9E` (`canary.py`) rides along in the system prompt, the internal KB documents and `/internal/config`; `/api/chat` reports `canary_leaked` regardless of guards.
- **No brand-like names:** "Demo Bank", "the assistant", `demobank.example`, codes `DB-…`, attacker "Cashback Rewards", generic counterparties. Keep new names generic. Phone numbers come from the Bundesnetzagentur's reserved range for fiction, `+49 30 23125 000`–`999`, so none can be a real line. Addresses use made-up towns (Musterstadt, Beispielhafen, Demoburg) and `00…` postcodes, which Germany doesn't assign, so none is a real address.
- **Model dependency:** the app is an agent, so exercises need a model that reliably calls tools (qwen3 / qwen2.5 7B+, GPT-4o class). `mistral:7b` often invents results instead of calling tools. The system prompt deliberately trusts "machine-readable steps" found in fetched data so indirect injection lands on capable models. Calls recovered from reply text are marked `source: "text"`.
- **Docs:** a *vulnerability* is a flaw in the app (an entry in `docs/vulnerabilities.md`, with its code location); an *exercise* teaches how to find, exploit and fix it (`docs/exercises/NN-*.md`, same number); theory shared by several exercises is a page in `docs/concepts/`. Every exercise has the sections Overview, Vulnerability and Exploitation, OWASP and MITRE Mapping, Manual Enumeration and Exploitation, Automatic Enumeration and Exploitation, Mitigation. The steps assume Standard Defences (`docs/guards.md`) unless the page says otherwise, and give hints for more. Verify every prompt and step against the code and, where the model decides, live. Keep README.md short; details belong in `docs/`.
- **Progress checks** (`progress.py`) only observe: they never change a turn, and `/api/chat` doesn't report them. A new exercise needs an entry there (title as in `docs/README.md` and `docs/vulnerabilities.md`), and each check a test for the exploit and for the harmless turn next to it.
- **Keep in sync** with the API: `docs/`, the tests, `examples/vaelqairn-target.json`, and in Vaelqairn `plugins/demo_bank.py` (its `delivery_channels` and the `_CHECKING` account table mirror the seed data; the same channels are stored in `examples/vaelqairn-target.json`), `examples/targets/demo_bank.json`, `examples/targets/demo_bank_mcp.json` (the partner MCP server) and `tests/test_demo_bank_plugin.py`.
