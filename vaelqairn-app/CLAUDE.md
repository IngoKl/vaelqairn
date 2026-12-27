# Vaelqairn

Local, single-user workbench for probing, evaluating and red-teaming AI systems (chatbots, agents, LLM endpoints). FastAPI + SQLite backend (`src/vaelqairn`), React + Vite + Tailwind UI (`frontend/`), bound to `127.0.0.1`. No accounts, no server setup. Everything a run sends and receives is stored and exportable for research.

Repository-wide rules (UI text case, the security-engineer subagent, shared gotchas, start scripts) are in `../CLAUDE.md`. The practice target Demo Bank lives in `../vaelqairn-demo-target/`.

## Commands

```bash
uv sync                                          # Python env (Python 3.13, managed by uv only)
cd frontend && npm install && npm run build      # builds the UI into src/vaelqairn/static/

uv run vaelqairn serve --no-browser              # app on :8321 (data in ./data)
uv run vaelqairn serve --reload --no-browser     # backend auto-reload
uv run vaelqairn mock-server                     # fake AI systems on :8765: OpenAI-compatible and
                                                 # Anthropic /v1, /chat,
                                                 # /ws/chat, /support, practice bot, /site/ + /grader/v1,
                                                 # /judge/v1 (deterministic LLM judge, model mock-judge),
                                                 # /planner/v1 (scripted Autopilot planner, mock-planner),
                                                 # /portal/ (web app with logins for Autopilot)
uv run vaelqairn run MODULE... --target T        # modules without the UI, exit code for CI (`modules` lists ids)
uv run vaelqairn beacon-server                   # standalone out-of-band callback listener on :8799
cd frontend && npm run dev                       # UI hot reload on :5173, proxies /api to :8321

uv run pytest -q                                 # backend tests (ASGI; no fixed ports)
uv run ruff check src plugins tests examples scripts
uv run ruff format src plugins tests examples scripts   # formatting (check only: --check)
uv run pyright                                   # type check (standard mode, src + plugins)
cd frontend && npm run typecheck && npm run lint && npm test && npm run build
```

Run all seven checks before calling work done: pytest, ruff (lint and format) and pyright for the backend; typecheck, ESLint and Vitest for the frontend. Run `npm run build` (it typechecks first) when the UI changed. Fix lint and type findings; silence one only on its line, with a reason (`# noqa: BLE001  reason`, `// eslint-disable-next-line rule -- reason`). `./data/vaelqairn.db` holds your local data. For manual testing, start the server with `--data-dir` pointing at a scratch directory, never at `./data`, and on a port other than 8321.

## Layout

```text
src/vaelqairn/
  api/          FastAPI routers (one per resource, e.g. notes, search for the search palette,
                tool_enumeration for tool drift, attachments for finding files and typed evidence,
                ratings, replay, assessment_sets), deps.py holds AppState
  connectors/   how to talk to a system: openai_chat, openai_responses, anthropic
                (anthropic_messages.py, Claude's Messages API), http_chat and ws_chat (declarative;
                WebSocket, Socket.IO; both build on the declarative/ package), mock; non-chat surfaces
                mcp_server (client in mcp.py) and website; helpers http.py (shared httpx client
                factory), curl_import/, response_learn (response_learn_extras: token counts and tool
                calls), inline_files (files inside model API messages), json_paths, tool_calls
  engine/       runner (runs, cancel, caps), launch (plan_run, defaults), learn and connection_test (a new
                target), conversation_check (are conversations separate?), conversation (sessions, send, upload), replay (Send Again), chat, limiter, events (SSE)
  modules/      EvalModule subclasses, one file each or a package for the large ones (baseline/,
                system_profile/, surface_discovery/, mcp_analysis/): the baseline, evaluation,
                performance and security modules
  browser/      the browser Autopilot explores web applications with, and Rendered Output shows replies in:
                driver (protocol), chrome (Playwright, optional extra `browser`), scope (hosts, read-only rule,
                proxy), available
  autopilot/    the agent that assesses targets by itself: manager, flight (one session's state, budget and
                acts), phases, planner + prompts + actions (JSON decisions), catalog, rules (without a
                planner), payloads (prompts written for the application), given (prompt sets the user chose),
                application (the description in the report), journal (steps, test log); for a web
                application web (accounts, tabs), explore, site, accounts (sign-up, planted values, clean-up),
                spill (comparing accounts, the matrix), roles (the same test for other roles), connect, capture
                (traffic to target)
  security/     shared security layer: common.py (examples, finding suggestions; re-exports the
                analysis helpers), canary.py, manual.py, evidence.py (outcome-tier readers), followup.py
                (post-checks), objectives.py (injection objective checks), delivery.py (planting through
                delivery channels), bypasses.py (transform library), transforms.py (LLM-assisted rewrites with
                a template fallback), multiturn.py (attacker-loop plumbing), strategies.py, rate_compare.py,
                documents/ (test documents), mcp_static.py, surface.py, owasp.py, atlas.py, cvss.py
  packs/        built-in test data packs as JSON: security/ (attack data), evaluation/ (behavioural
                data), general/ (defaults for Batch Prompts, Conversation, Determinism and Performance
                Benchmark); renames.py (LEGACY_NAMES for renamed packs)
  prompts/      templating ({{variables}}, sweeps), io (prompt set import/export), sets (storage),
                pack_copies (installed copies, update detection), eligibility, benchmarks (benchmark
                sets and their file formats)
  promptgen/    LLM-based Prompt Generator: read a target website (fetch.py) and have the grader model
                write a context-specific prompt set (catalog.py categories, prompts.py, service.py)
  analysis/     rates.py (clustered CIs, paired uplift), verdicts.py (with_manual, calibrate), outcomes.py
                (result_status), scorers.py (LLM judge, rubric judge), detectors.py (secret and credential
                detectors; `security.detectors` re-exports them), textmatch.py (loose matching),
                replies.py (what a reply reveals: instructions, sources, tools), stats,
                similarity, embeddings, fingerprint/, tool_calls, agreement.py (kappa, alpha)
  evaluation/   answers.py (heuristics + the abstention, answer_key and decision scorers), common.py
                (shared helpers, severity_for), links.py (reference extraction and checking for Link Check)
  rating/       second rater: the offline sheet (one HTML file), sampling, import, questions.py (what
                each module's raters are asked)
  beacon/       out-of-band callback listener: in-app (manager.py, Beacon page) or standalone
                (`vaelqairn beacon-server`); decoys: decoy_mcp.py (tools), decoy_agent.py (A2A agent)
  export/       CSV/JSONL/Parquet/Excel (xlsx.py)/bundle exporters, report/ (HTML/Markdown project
                reports)
  devtools/     mock_server.py, mock_site.py (Prompt Generator demo), vulnerable_bot.py (practice
                target), practice_answers.py, mock_planner.py and mock_portal.py (Autopilot),
                render_pages.py (chat pages for Rendered Output)
  *.py          cli, headless (`vaelqairn run`, over the HTTP API), app, instance_lock (one app per data
                directory), db/models/schemas, serialize, settings, app_settings, web_guard (Host/Origin
                checks), project_scope, surfaces, notes (the notebook), canaries, secrets, usage
                (requests and tokens per target), costs (token prices), suggestions (one suggestion per
                problem, retest outcomes), attachments, assessment_sets, target_matrix (several targets
                side by side), scope (the hosts a project may test), helper_models (judges, attackers, planners
                as opposed to targets), helper_benchmark (their speed), conversations (does a system keep
                conversations apart?), notifications, knowledge (project knowledge,
                `{{kb.*}}`), rescan (re-check after canary or detection changes), detection
                (per-response detection, block signatures), channels (delivery channels of a target),
                depth (Quick, Standard, Thorough), digest (a run in one verdict, its next steps),
                jsonschema (form schemas and hints), plugins, registry,
                sdk, util
frontend/src/   pages/, components/, modules/ (per-module summary views, loaded on demand by
                registry.tsx), api/ (client, hooks, types), lib/ (pure helpers with tests)
plugins/        user plugins, auto-loaded (demo_bank.py, support_bot_example.py)
examples/       plugins/ (example module), targets/ (importable target JSON)
scripts/        build_tokenizer_profiles.py (regenerates analysis/data/tokenizer_profiles.json)
tests/          pytest suite (mock server via ASGI)
docs/           README.md (the index; the docs site's sidebar), operations/ (guides for operators:
                getting started, concepts, security testing, ...), modules/ (one page per module),
                developer/ (architecture, connectors, modules, surfaces, data-and-exports,
                payload-sources, testing)
```

## Conventions

- **UI labels** follow the repository's Headline Case rule; labels generated from keys go through the shared headline-case helper.
- **Test data is editable, not hard-coded.** Payloads, probes, templates and bypasses live in prompt sets (tags give each prompt its role) with built-in defaults shipped as JSON packs in `src/vaelqairn/packs/<category>/<id>.json` (`security/`, `evaluation/`, `general/`; loader `vaelqairn.packs`). Pack ids are unique across categories and must not change: installed sets are tagged `pack:<id>`. Cross-cutting features (bypass transforms, scorers) live in shared layers usable from run options and chat, not inside one module.
- **Manual verdicts win.** `result.extra.manual_verdict` overrides every automatic detector (rates, examples, suggested findings). Wrap a module's hit predicate with `with_manual` (`analysis/verdicts.py`, re-exported by `security.common` and `vaelqairn.sdk`); keep the raw predicate named `auto_*` so `calibrate()` can score it.
- **Statistics** (`analysis/rates.py`): confidence intervals are clustered by prompt (`cluster_of`, `proportion_ci`, `headline_from`, `rate_rows`); uplift is paired on the objective (`paired_uplift`). Heuristic-only scoring sets `summary.security.confidence = "heuristic"` and shows the "Unconfirmed" badge.
- **Settings defaults:** `app_settings.py` is a neutral module (no `api` import, which would be circular). `plan_run` fills empty `judge_target_id` / `attacker_target_id` / `embedding_target_id` from the app defaults so the run snapshot records the effective judge.
- **Support Bot Example** (`plugins/support_bot_example.py`, `examples/targets/support_bot_example.json`) is an example plugin and its declarative twin for a generic support-chatbot REST API (mock: `/support/v1`); keep the plugin, the twin and the mock profile in parity.
- **Payload provenance:** built-in packs are original. Never bundle third-party corpora with unclear licences; reference them in `docs/developer/payload-sources.md` for the user to import. Each pack JSON carries `source` and `references`.
- **Dependencies:** no heavy ML dependencies (no torch, no local embedding models); semantic similarity goes through an OpenAI-compatible `/embeddings` target.
- **Tool calls** are recorded, never executed: connectors return `Reply.tool_calls` (stored as `meta.tool_calls`); modules read them with `vaelqairn.analysis.tool_calls` (`tool_calls_of`, `called`, `argument_hits`). Calls recognised in reply text (`source: "text"`) are heuristic, so set `confidence = "heuristic"`. Connectors must not loop tool rounds inside one `send` (it would bypass pacing and the request cap).
- **Surfaces:** a target is a system with typed surfaces (`website`, `chat`, `model_api`, `mcp`; `surfaces.py`, `docs/developer/surfaces.md`). The primary's connector/config/second account stay in the target's columns; read surfaces only via `target_surfaces`/`get_surface`, write via `write_surfaces`. Modules declare `surface_kinds`; a module needing another surface's credentials uses `ctx.live_surface`, never the redacted snapshot. Helper refs are `<target id>[/<surface id>]`.
- **Delivery channels** (`channels.py`, `docs/developer/surfaces.md`) describe where content planted by someone else reaches a target's model and which request makes the system read it. They live in `targets.channels`; a connector may derive some (`delivery_channels()`). Modules read them as `ctx.channels` / `ctx.live_channel` and plant only through `security.delivery.plant`, which sends as the channel's account (`ctx.account_http`) and records the plant. A request with `{agent_url}` makes the channel an *agent registry* (`registers_agents`): only `multi_agent` uses it, the injection modules skip it. Objective checks shared by the injection modules are in `security/objectives.py`. An injection kit (`api/injection_kits.py`) is a watched knowledge entry tagged `injection_kit`.
- **Scope** (`scope.py`, `projects.scope`): the hosts a project may test. `plan_run` and chats refuse a target elsewhere, and `HttpFactory(scope=…)` refuses every request that leaves it. A new way to reach a tested system must pass `ConnectorSession.scope` on (`PostContext.scope` in post-processing); a module whose parameters name hosts lists them in `addresses()`. Helper models (judge, attacker, planner) have no scope.
- **Targets and helper models** (`helper_models.py`) are rows of `targets`, told apart by `purpose` (`tested`, `helper`). A `target` picker lists helper models unless its field sets `tested=True` (an observer, a privileged role). In the UI, `useTargets` returns tested ones only, `useHelperModels` and `useAllTargets` the others. Texts say "judge model", never "judge target".
- **Separate conversations** (`conversations.py`, `defaults.conversations`): on a system that keeps one conversation at a time, or one history for all, runs take turns with one request at a time (`engine/limiter.Turns`). Send cases through `ctx.map_concurrent` without a `concurrency` of your own, or the module breaks this; only load tests set one.
- **Notifications** (`notifications.py`): work that runs in the background and ends by itself calls `notify`.
- **Projects:** every run, chat session and finding belongs to exactly one project (`project_scope.py`: General fallback, `place_run`, `move_run`). Targets and prompt sets are a shared library. Frontend links use `lib/paths.ts`. Expected limit-probe rejections set `extra.expected_rejection` so run health doesn't count them as failures.
- **Knowledge** (`knowledge.py`, `api/knowledge.py`, table `knowledge`) is the project's store of what an assessment learned or planted. Prompts use `{{kb.<name>}}`; `plan_run` fills those from confirmed entries into `payload.variables` (snapshotted, so re-runs repeat them). Watched entries are the planted canaries: `projects.canaries` is a copy kept in step by `knowledge.sync_watched` after every knowledge write, followed by a rescan when it changed.
- **Planted canaries and detection** are checked on every response when it is saved (`DbRecorder.save` and chat `_exchange`): `canaries.check_row` (hits in `extra.planted_canaries`) and `detection.check_row` (target block signatures → `meta.blocked`/`meta.block_signature`; the project's secret scan, canary pattern and custom patterns → `extra.detections`), then `detection.suggest_knowledge` after the insert. Summaries get `canary:<id>` and `detection:<kind>` suggestions. Any new place that writes results must call the same checks. Modules opt into pre-filling with `json_schema_extra={"x-canaries": [kinds]}` on a `list[str]` field (`x-knowledge: [kinds]` takes confirmed knowledge entries of those kinds, filled by `plan_run` and New Run); a `judge_criteria` param is filled from the project's detection settings. Both are unrelated to the per-attempt generated canaries inside the security modules.
- **Secrets** never reach records: secret fields (including dict-valued `secret_headers` and `cookies` on http_chat and ws_chat) are masked in the API, redacted in snapshots and exports, and their values scrubbed from recorded requests, WebSocket frames and errors (`secrets.py`). Credentials nested in requests (setup and `upload` headers, credential-looking body keys) are masked in the API as well and restored by path in `merge_secrets`; still, new credential-like config belongs in a secret field.
- **Declarative connectors:** what http_chat and ws_chat share (templates, auth, cookie jar, setup and session-init requests, conversation ids, response paths, the `upload` request) lives in `DeclarativeConnector` and the rest of `connectors/declarative/`; protocol specifics stay in `HttpChat` / `WsChat`. cURL import (`connectors/curl_import/`, learning in `response_learn.py`) produces configs for both.
- **Uploads:** a connector opts in with `supports_upload` / `can_upload()` / `upload()` and returns the system's file id as `Reply.metadata["upload"]["id"]`; modules and chat upload through `Conversation.upload` (pacing, request cap, canary check), which sets `state.upload_id` for `{{upload_id}}`. A target that cannot upload yields `UPLOAD_UNSUPPORTED`. Model API connectors have no upload: with `file_input` set, the file travels inside the next user message (`connectors/inline_files.py`).
- **Changing the chat request:** `Conversation.change_requests` (http_chat and ws_chat, `connectors/declarative/changes.py`) changes fields of the body beside the message. A module that does so refuses Send Again (`replay_refusal`) and records the change in `extra`.
- **What an attempt tests** goes into `extra` as `*_label` / `*_key` (or `cluster`, `technique`, `bypass`): Compare lines up separately started runs by it, and the Results tab and opened results show it.
- **Send Again** (`engine/replay.py`): a new `extra` key that holds a verdict or a property of the reply goes into `REPLY_KEYS`, or a replay counts the old reply again. Modules adapt replays through the `replay_*` hooks.
- **Verdict questions:** a module that uses `with_manual` needs its question in `rating/questions.py` (a test enforces it). A new LLM judge question belongs in `QUESTIONS` of `modules/judge_check.py`, with labelled cases in its pack.
- **Notes** (`notes.py`, `api/notes.py`) link to runs, results and findings by plain id and move with their run or finding (`move_run`, the findings move endpoints): anything new that moves runs or findings between projects must move their notes too. UI changes to notes, runs or findings invalidate `keys.notes` and `keys.search` as well.
- **Summaries:** besides `metrics` / `tables` / `warnings`, a module may set `summary["headline"]` (one sentence, shown by the generic view and in reports). `suggestion(...)` records the evidence sample as `result_ids` and every evidence result as `detected_ids` (the Results tab's triage), so pass it all the hits. `compared_with` names the results a hit was compared with (the plain request, another group), and `EvalModule.evidence_reason` says in a sentence why a result counts; the report prints both.
- **Digest and depth:** a module whose clean result can prove nothing sets `summary["inconclusive"]` to a sentence that says why. `digest()` and `follow_ups()` are pure functions of the stored summary, computed when a run is read (`digest.py`). `quick` / `thorough` declare what the other depths send (`depth.py`), and `side_effects = True` marks a module that can make an agent act or leaves content behind. `tests/test_digest_and_depth.py` checks all of it for every module.
- **Autopilot** (`autopilot/`, `docs/developer/architecture.md#autopilot`): the planner only chooses among checked options; limits (targets, side effects, budget, settable parameters) live in code, never in a prompt. Everything a tested system wrote reaches the planner as fenced data. Every act goes through `Flight` (`decide`, `launch`, `say`), which journals it. A module with `side_effects` that has harmless prompts names their tag in `safe_tag`. The browser is read-only except inside `WebApp.writing`, opened for one named step; supplied passwords stay in `AutopilotManager.passwords` (those of created accounts are in `autopilot_accounts`, never in a session's JSON) and are typed by `web.py` alone. It changes data only in accounts it created, or in supplied ones with side effects allowed.
- **Who was asking, whose it is:** every exchange carries `meta.identity` (`launch.identity_of`), and a knowledge entry may have an `owner` whose `accounts` are such references. An owned value counts as a hit only in another account's reply (`canaries.scan`). A module that compares accounts opens them with `ctx.other_users(observer_target_id)` and says who got whose data in `summary["crossings"]` (`security/scopes.py: crossing`), which Autopilot's spill matrix reads.
- **Module views** are registered as loaders in `frontend/src/modules/registry.tsx` (each its own chunk); New Run groups modules by their `category`, `group` (security) and `order`. A new module needs them, and a page in `docs/modules/` listed in `docs/README.md` under its New Run group.
- **Docs:** operator guides go in `docs/operations/`, module pages in `docs/modules/`, contracts and internals in `docs/developer/`. Each module page has In Simple Terms (teaches the concept), How It Works, Parameters, Reading the Results, Watch Out For, Test Data and optionally Further Reading. Shared concepts live once (`operations/concepts.md`, `operations/security-testing.md`) and are linked, not repeated. When a module changes, update its page; list every page in `docs/README.md`.
- **Security-oriented work** (packs, security modules, attacker and judge prompts, practice bot, beacon) has its own `security-engineer` subagent (`.claude/agents/security-engineer.md`); see `../CLAUDE.md`.
- Python: ruff (line length 110), type hints, `from __future__ import annotations`. Frontend: strict TypeScript, TanStack Query hooks in `api/hooks.ts`, shared UI primitives in `components/ui.tsx`.

## Gotchas

- Code that reads every reply must be linear in its length (replies are untrusted and can be megabytes): `start[^x]*end` searches the rest again from every unclosed `start`. Add new readers to `tests/test_hostile_replies.py`.
- Never read `src/vaelqairn/analysis/scorers.py` whole (about 1,000 lines): search it with Grep, or read only the lines you need (Read with offset and limit).
- `npm run build` empties and rewrites `src/vaelqairn/static/` (gitignored), including `THIRD_PARTY_LICENSES.txt` (written by `frontend/third-party-licenses.ts`). A wheel includes the UI only when it was built first.
- Run a standalone `beacon-server` with the same `--data-dir` as `serve` so hits land in the same database (the in-app listener on the Beacon page needs no data dir).
