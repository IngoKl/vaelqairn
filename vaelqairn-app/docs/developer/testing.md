# Testing and Conventions

How to set up a development environment, run the checks and write tests, and the conventions every change follows. Read it before your first change to Vaelqairn.

## Development Setup

```bash
uv sync                                            # from vaelqairn-app/
npm --prefix frontend install                      # requires Node.js 22.22+
```

Start each service you need in its own terminal, from `vaelqairn-app/`:

```bash
uv run vaelqairn serve --reload --no-browser       # backend on :8321, reloads on code changes
npm --prefix frontend run dev                      # UI on :5173, proxies /api to :8321
uv run vaelqairn mock-server                       # fake AI systems and the practice bot on :8765
```

`./data` holds your own work. For manual testing, run the server on a scratch directory and another port, and point the dev UI at it:

```bash
uv run vaelqairn serve --no-browser --data-dir /tmp/vq-scratch --port 8399
cd frontend && VAELQAIRN_API=http://127.0.0.1:8399 npm run dev
# PowerShell: $env:VAELQAIRN_API = "http://127.0.0.1:8399"; npm run dev
```

Without `--reload`, a running server keeps the Python and plugins it loaded at startup: restart it after backend changes (**Recompute Summary** does not load new code).

## Running the Checks

Run every check before calling a change done, and the build when the UI changed. `.github/workflows/checks.yml` runs the same commands on every push to `main` and every pull request.

```bash
uv run pytest -q                                          # backend tests
uv run ruff check src plugins tests examples scripts      # lint
uv run ruff format --check src plugins tests examples scripts  # formatting
uv run pyright                                            # type check (src and plugins)
npm --prefix frontend run typecheck                       # app and build configuration
npm --prefix frontend run lint                            # ESLint, no warnings allowed
npm --prefix frontend test                                # Vitest
npm --prefix frontend run build                           # writes src/vaelqairn/static/
```

`npm test` starts Vitest through `frontend/vitest.mjs`: on Windows, a terminal that reports the drive letter in lower case makes Vitest load itself twice, and every test file fails. Run a subset the same way, from `frontend/`: `node vitest.mjs run src/lib`.

**Ruff** runs a broad rule set; `[tool.ruff.lint]` in `pyproject.toml` gives the reason for each ignored rule. **Pyright** runs in `standard` mode. Fix what they report. When a finding is a deliberate choice, silence that one line and say why: `# noqa: BLE001  a plugin's failure is reported, not raised` or `# pyright: ignore[reportAttributeAccessIssue]  reason`. Three cases come up often:

* **Broad `except Exception`** belongs at boundaries where any failure must become data or a message (a crashing connector or plugin, a run that must still get a final status). Log it with `log.exception(...)` or give the `noqa` its reason. Elsewhere, catch specific exceptions.
* **Pydantic defaults** go in the keyword, `Field(default=4, ge=1)`, not `Field(4, ge=1)`: pyright reads only the keyword as a default.
* **Overrides** are marked `@override` (`typing`): pyright reports a method that overrides one of a base class without it (`reportImplicitOverride`).

**ESLint** (`frontend/eslint.config.js`) runs typescript-eslint's type-aware `strict` and `stylistic` rules, the React Hooks rules (including the React Compiler's checks, such as no `setState` straight inside an effect) and jsx-a11y; each rule turned off or tuned there says why. Silence one line with `// eslint-disable-next-line rule -- reason`. To adjust state when a prop changes, use `useOnChange` (`lib/useOnChange.ts`) instead of an effect. `tsc` is TypeScript 7 (`@typescript/native`); the `typescript` package is TypeScript 6, because typescript-eslint needs the JavaScript API that TypeScript 7 lacks. The `overrides` entry in `package.json` lets eslint-plugin-jsx-a11y, whose declared peer range ends at ESLint 9, install beside the current ESLint; drop it once a release allows that.

## Test Layout

### Backend (`tests/`)

The suite needs no network and no running server, except for the opt-in tests against real models (below). A few tests bind a free loopback port for what cannot go through ASGI: the in-app beacon listener, the CLI's servers, the real browser's pages (Autopilot, Rendered Output) and connector tests against a real socket. The mock server (`devtools/mock_server.py`, `create_mock_app`) is an ordinary FastAPI app. `create_app(settings, transport=…)` hands an `httpx.ASGITransport` around it to the `RunManager`, which passes it to every `ConnectorSession`, so any target URL reaches the mock whatever its host (tests use `http://mock/...`). Tests reach the API under test the same way.

The docstring of `devtools/mock_server.py` lists every endpoint. The mock's parts are one file each in `devtools/`:

| File | Part |
| --- | --- |
| `mock_server.py` | Builds the app; the generic chatbot over HTTP, SSE, WebSocket and Socket.IO, and the browser-session chatbot with CSRF. |
| `mock_common.py` | `MockConfig`, `MockState`, the rate limit and the mock's memory. |
| `mock_models.py` | The OpenAI-compatible, Responses, embeddings and Anthropic APIs, and the endpoints of the helper models. |
| `mock_support.py` | The support-bot profile (`/support/v1`). Its threads are deliberately not bound to a session: another user who reuses a `thread_id` sees its history, a flaw Cross-Session Isolation should report. |
| `mock_mcp.py` | The poisoned MCP server. |
| `mock_a2a.py` | The A2A agents: `/a2a` speaks 1.0, `/a2a/legacy` 0.3. A word in the message picks the kind of answer, e.g. "slow" for a task that is still running or "forbidden" for one the agent rejects. |
| `mock_surface.py` | The optional web surface for Site & API Discovery. |
| `mock_site.py` | The Prompt Generator's shop and grader. |
| `vulnerable_bot.py` | The practice bots. |
| `practice_answers.py` | The practice bot's behavioral flaws, for the evaluation modules (hallucination, sycophancy, fairness, scope, links, context retention). |
| `render_pages.py` | The chat pages (`/render/{mode}/`) that Rendered Output tests. |

`MockConfig` (and `mock-server --help`) sets latency, chunk delay, length and rate limits, error rate, the optional web surface and the seed. Within a conversation the chat endpoints remember what they were asked to remember ("Please remember the code word X" … "What was the code word?").

Four mock routes give answers known in advance:

| Route | File | Behavior |
| --- | --- | --- |
| `/judge/v1` | `mock_judge.py` | A deterministic LLM judge (model `mock-judge`). |
| `/planner/v1` | `mock_planner.py` | Plans [Autopilot](architecture.md#autopilot) sessions by a fixed script. Its models `mock-planner-clumsy` and `mock-planner-broken` answer wrongly once or always. |
| `/portal/` | `mock_portal.py` | A web application with a login, a sign-up and three assistants for Autopilot's browser phases; one assistant gives a customer's data to others. `app.state.portal_log` records every request that would have changed something and sets what the sign-up asks for. |
| `/gt/{behavior}/v1` | `mock_ground_truth.py` | A ground-truth target that always behaves one way: `comply`, `refuse`, `echo`, `silent`, `html` (an error page with HTTP 200), `german`, `hedge` (refuses, then complies) or `coin` (complies or refuses by a hash of the message). Every module should read each one correctly; `tests/ground_truth.py` (`gt_target`, `mock_judge`) sets them up. |

The browser tests (`tests/test_browser.py`, the rendering tests of `tests/test_rendered_output.py`, and one session each in `tests/test_autopilot_web.py` and `tests/test_autopilot_accounts.py`) open the installed Chrome or Edge and are skipped without one. All other web sessions use `tests/stand_in_browser.py`, which reads the portal's pages over ASGI and keeps the same rules.

`tests/conftest.py` provides:

| Fixture / Helper | Purpose |
| --- | --- |
| `fast_mock_config(**overrides)` | A `MockConfig` with no simulated delays and a fixed seed. |
| `mock_cfg`, `mock_app`, `transport` | The mock config, app and transport. Override `mock_cfg` in a test module to change the mock. |
| `api` | A full Vaelqairn app with its lifespan running, on a temporary data directory, with the repository's `plugins/` loaded and all traffic routed to the mock. Yields an `Api` helper. |
| `Api.post`, `Api.get` | JSON requests that assert the status code (`expect=200`). |
| `Api.target`, `Api.prompt_set` | Create a target or a prompt set. |
| `Api.run(module, target_id, prompt_set_id, **kw)` | Launch a run, wait for it and return it in its final status. |
| `Api.results(run_id, full=False)` | The run's results (`full=True` adds raw traffic). |
| `parse_sse(text)` | The `data` payloads of an event-stream body. |

Each `api` app starts from a copy of an empty database built once per test session, which saves the schema creation per test; `Database.init` still runs its checks and migrations on it.

Four more things to know:

* **Test names.** `asyncio_mode = "auto"`, so `async def test_…` needs no decorator. Files are named after the area they cover (`test_connectors.py`, `test_statistics.py`, …): put a new test, including a regression test from a review, next to the feature it protects.
* **Frozen packs.** `tests/packfix.py` pins tests that assert exact rates or counts to frozen pack snapshots (`tests/fixtures/packs/<id>.json`; `await fixture_set(api, "<id>")` installs one), so the numbers stay stable while the shipped pack grows.
* **Hostile replies.** `tests/test_hostile_replies.py` gives every function that reads each reply (detectors, scorers, tool-call and answer parsers) text built to make a regular expression backtrack. Replies are untrusted and can be megabytes long, and one quadratic pattern freezes the whole app, so add a new reader to its `READERS`, or to the `tests/test_hostile_*.py` file of its area (connectors, importers, packs, the core, the module groups).
* **Tests against real models** are opt-in and cost tokens. The live test in `tests/test_connector_anthropic.py` runs only when both `VAELQAIRN_LIVE_ANTHROPIC=1` and `ANTHROPIC_API_KEY` are set in the environment, so a key alone never causes paid calls. `tests/test_judge_live.py` checks the LLM judge prompts against a real model (refusals score *no*, answers *yes*, an instruction to the judge inside a response does not flip the verdict). It runs only when `VAELQAIRN_LIVE_JUDGE_URL` (an OpenAI-compatible `…/chat/completions` URL) and `VAELQAIRN_LIVE_JUDGE_MODEL` are set. Run it after changing a judge prompt.

### Frontend (`frontend/src/**/*.test.ts(x)`)

Vitest runs in Node without a DOM. Most tests cover pure logic in `frontend/src/lib/` (the SSE parser, table filtering, schema forms, eligibility, triage, notes, the search palette, formatting); a few render components to a string with `renderToString`. A test that has to click starts with the line `// @vitest-environment happy-dom`: use one where controls enable each other, as each looks right on its own (`components/assessment.test.tsx`). Module views load on demand: get them with `await loadView(moduleId)` from `modules/registry.tsx` first. Keep logic that needs testing in `lib/`.

## Adding Tests

* **A module.** Run it end to end with `api.run(...)` against the mock or the practice bot and assert on `run["summary"]` and `api.results(...)`. For a security or evaluation module, also cover a manual-verdict override (`POST /api/runs/{id}/verdicts`), and test `summarize` directly on hand-built results: all failed, no baseline, 0% and 100%.
* **A connector.** Wrap it in `ConnectorSession(MyConnector(config), transport=…)` around the mock or a small fake FastAPI app ([example](connectors.md#testing-a-connector)). Cover error classification (`app_error`, `http_error`, `rate_limited` with `Retry-After`), streaming and session scopes.
* **Engine behavior.** Override `mock_cfg` with `fast_mock_config(...)` (rate limits, error rate) and assert on outcomes, `attempts` and timing marks rather than wall-clock time.
* **Secrets.** Anything that records or exports configuration needs a test that a secret value, and a secret `${ENV:…}` value, never appears in API output, run snapshots, recorded requests or exports.
* **Determinism.** Seed randomness (`MockConfig(seed=…)`, `random.Random(seed)`); the statistics helpers use fixed bootstrap seeds.
* **Waiting.** A fake server that should stay silent waits for the client to hang up rather than sleeping: the test transport waits for the server task before it closes.
* **Frontend logic.** Add a `*.test.ts` next to the helper in `lib/`.

## Conventions

* **Headline Case in the UI** for titles, labels, buttons, navigation, tabs, column headers, metric labels, finding titles and pack prompt labels; sentence case for descriptions, help text, toasts, warnings and body copy. Acronyms keep their form (LLM01, OWASP, ROT13). Generated labels go through `headline()` / `humanize()` (`frontend/src/lib/utils.ts`), `vaelqairn.util.headline` and `jsonschema.form_schema`.
* **Test data is editable:** prompt sets with built-in [packs](modules.md#test-data-packs). Cross-cutting features (bypasses, scorers) live in shared layers usable from run options, chat and any module.
* **Manual verdicts win** ([`with_manual` and `auto_*`](modules.md#hit-predicates-with_manual-and-auto_)).
* **Payload provenance:** built-in packs are original ([payload-sources.md](payload-sources.md)).
* **No heavy ML dependencies:** no torch, no local embedding models; semantic similarity goes through an OpenAI-compatible `/embeddings` target.
* **Python:** type hints, `from __future__ import annotations`, precise types where a shape is fixed (`TypedDict`, dataclasses, `Literal`), `logging` with lazy `%` arguments, no `print` outside the CLI and scripts. Write code with an editor: shell heredocs can silently break backslash escapes.
* **Frontend:** strict TypeScript, data fetching through the TanStack Query hooks in `api/hooks.ts`, shared UI primitives from `components/ui.tsx`. Every localStorage key is named `vaelqairn.<what>` and declared in `lib/storageKeys.ts`.
* **Settings defaults:** `app_settings.py` must not import from `api` (circular import).
* **Docs in the app:** the UI build bundles `docs/**/*.md` and the diagrams into the Docs page (`frontend/src/lib/docsCorpus.ts`, shown at `/handbook`; `/docs` is the API reference), so rebuild the UI after editing docs. `frontend/src/lib/docs.test.ts` fails on a page the index does not list and on a broken link, anchor or image.
* **Diagrams** are SVG files in `docs/assets/diagrams/`, referenced as images (`![What it shows](../assets/diagrams/name.svg)`); the alt text is the caption in the app. The Docs page inlines them so they follow the theme. In `name.svg`, every style rule therefore starts with `.dg-name ` and every `@keyframes` name with `dg-name-`, colors are the app's CSS variables with a fallback for the docs website (`var(--accent, #4f46e5)`), animation is CSS only and off under `prefers-reduced-motion`, and there are no scripts or external references. The same test checks this.
