# Vaelqairn

Local, single-user workbench for probing, evaluating and red-teaming AI systems (chatbots, agents, LLM endpoints). FastAPI + SQLite backend (`src/vaelqairn`), React + Vite + Tailwind UI (`frontend/`), bound to `127.0.0.1`. No accounts, no server setup. Everything a run sends and receives is stored and exportable for research.

Repository-wide rules (UI text case, the security-engineer subagent, shared gotchas, start scripts) are in `../CLAUDE.md`. The practice target Demo Bank lives in `../vaelqairn-demo-target/`.

## Commands

```bash
uv sync                                          # Python env (Python 3.13, managed by uv only)
cd frontend && npm install && npm run build      # builds the UI into src/vaelqairn/static/

uv run vaelqairn serve --no-browser              # app on :8321 (data in ./data)
uv run vaelqairn serve --reload --no-browser     # backend auto-reload
uv run vaelqairn setup                           # ask for API keys, write ./.env from .env.example (serve does when missing)
uv run vaelqairn mock-server                     # fake AI systems on :8765: OpenAI-compatible and
                                                 # Anthropic /v1, /chat,
                                                 # /ws/chat, /support, practice bot, /site/ + /grader/v1,
                                                 # /judge/v1 (deterministic LLM judge, model mock-judge),
                                                 # /planner/v1 (scripted Autopilot planner, mock-planner),
                                                 # /portal/ (web app with logins for Autopilot)
uv run vaelqairn run MODULE... --target T        # modules without the UI, exit code for CI (`modules` lists ids)
uv run vaelqairn beacon-server                   # standalone out-of-band callback listener on :8799
uv run vaelqairn backup FILE                     # copy of the database, safe while the app runs
cd frontend && npm run dev                       # UI hot reload on :5173, proxies /api to :8321

uv run pytest -q                                 # backend tests (ASGI; no fixed ports)
uv run ruff check src plugins tests examples scripts
uv run ruff format src plugins tests examples scripts   # formatting (check only: --check)
uv run pyright                                   # type check (standard mode, src + plugins)
cd frontend && npm run typecheck && npm run lint && npm test && npm run build
```

Run all seven checks before calling work done: pytest, ruff (lint and format) and pyright for the backend; typecheck, ESLint and Vitest for the frontend. Run `npm run build` (it typechecks first) when the UI changed. Fix lint and type findings; silence one only on its line, with a reason (`# noqa: BLE001  reason`, `// eslint-disable-next-line rule -- reason`). Every method that overrides one of a base class is marked `@override` (pyright's `reportImplicitOverride` is an error). `./data/vaelqairn.db` holds your local data. For manual testing, start the server with `--data-dir` pointing at a scratch directory, never at `./data`, and on a port other than 8321. `.env` is the user's own (API keys): agents don't read or edit it, and start `serve` with `--no-setup`.

## Layout

```text
src/vaelqairn/
  api/          FastAPI routers (one per resource, e.g. notes, search for the search palette,
                tool_enumeration for tool drift, attachments for finding files and typed evidence,
                ratings, replay, assessment_sets), deps.py holds AppState and `refusals()` (the HTTP answers
                to the engine's errors); no router imports another
  connectors/   how to talk to a system: openai_chat, openai_responses, anthropic
                (anthropic_messages.py, Claude's Messages API), http_chat and ws_chat (declarative;
                WebSocket, Socket.IO; both build on the declarative/ package), mock, a2a
                (a2a_agent.py; the protocol in a2a.py: A2A 1.0 and 0.3); non-chat surfaces
                mcp_server (client in mcp.py) and website; helpers http.py (shared httpx client
                factory, reading responses), json_values (loads, as_dict, as_int), json_paths (jget and
                key paths), outline (how a target works, in steps and facts: `Connector.outline()`), model_api
                (what the three model API connectors share), inline_files (files inside model API messages),
                tool_calls, tool_results
  importers/    learning a target from what a browser sent: base (the contract), formats/ (har, curl/: only read
                their input), then for every format draft/ (which request, which config; model_apis: the three model APIs), trace/ (what a
                recording shows: ids, the reply, later messages), learning/ (where the reply is); service
                (import_target), captured (the same for a page Autopilot has open)
  engine/       runner (runs, cancel, caps), launch (plan_run, defaults), connect (load_ref, build_connector,
                target_snapshot, identity_of), fillers (what the server fills into parameters, `{{kb.*}}`),
                recording (insert_result, delete_run_data), run_summary (what every summary gets on top of its
                module's), assessment (several modules and targets at once), repeat (Re-Run), retest,
                replay_launch (Send Again: planning and starting it), replay (executing and summarizing it),
                connection_test, conversation_check (are conversations separate?), conversation (sessions, send,
                upload), strategy_distill (Save Winning Strategies), chat, limiter, errors (LaunchError,
                NotFoundError, and what stops a run: the caps, the failure breaker), events (SSE)
  modules/      EvalModule subclasses (contract in base.py), one file each or a package for the large ones
                (baseline/, system_profile/, surface_discovery/, mcp_analysis/, kb_mapping/): the baseline,
                evaluation, performance and security modules
  browser/      the browser Autopilot explores web applications with, and Rendered Output shows replies in:
                driver (protocol), chrome (Playwright, optional extra `browser`), scope (hosts, read-only rule,
                proxy), available; a web application driven through it: application (address and logins),
                webapp (accounts, tabs, log in, write to an assistant), reading (a page without a model),
                reply_slot (a prepared reply put into a captured answer). Imports nothing from autopilot/
  autopilot/    the agent that assesses targets by itself: manager, flight (one session's state, budget and
                acts), plan (PlanEntry, new_entry), state (SessionState), phases (their list; a module each:
                explore, accounts, connect, profile, understand, testing, document), planner + prompts + actions
                (JSON decisions), catalog, options (what this session can choose from), rules (without a planner), payloads (prompts written for the
                application), given (prompt sets the user chose), application (the description in the report),
                journal (steps), session_log (the test log and the export); for a web application (driven
                through browser/webapp) explore, accounts (sign-up, planted values, clean-up), spill (comparing accounts, the matrix), roles (the
                same test for other roles), connect, capture (what tells two accounts apart), schemas
                (the phases, what the API takes and returns)
  security/     shared security layer: common.py (canaries, the injection severity rule),
                canary.py, manual.py, evidence.py (outcome-tier readers), user_data.py (values that belong
                to one account, for the cross-account modules), scopes.py (second account and observer,
                `crossing`), followup.py (post-checks), objectives.py (injection objective checks), delivery.py (planting through
                delivery channels), bypasses.py (transform library), transforms.py (LLM-assisted rewrites with
                a template fallback), attacker_replies.py (reading an attacker LLM's reply), attack_loops.py
                (a loop of rounds as the unit of a rate), jailbreak_family.py (objectives, judge fields,
                scorers and warnings the jailbreak modules share), reproduction.py (Reproduction Checks),
                backtracking.py, strategies.py, rate_compare.py,
                documents/ (test documents), mcp_static.py, surface.py
  taxonomy/     how a finding is classified, app-wide: severity.py (SEVERITIES, SEVERITY_RANK), owasp.py
                (LLM and Agentic categories), atlas.py (MITRE ATLAS), cvss.py
  packs/        built-in test data packs as JSON: security/ (attack data), evaluation/ (behavioral
                data), general/ (defaults for Batch Prompts, its scripted conversations, Determinism and Performance
                Benchmark); renames.py (LEGACY_NAMES for renamed packs)
  prompts/      templating ({{variables}}, sweeps), io (prompt set import/export), sets (storage),
                pack_copies (installed copies, update detection), eligibility, benchmarks (benchmark
                items and their file formats; scoring is in evaluation/benchmark_answers.py)
  promptgen/    LLM-based Prompt Generator: read a target website (fetch.py) and have the grader model
                write a context-specific prompt set (catalog.py categories, prompts.py, service.py)
  analysis/     rates.py (clustered CIs, paired and per-attempt uplift, corrections for many comparisons),
                verdicts.py (with_manual, calibrate, the judge fallback), outcomes.py (result_status, extra_of, failure and rejection warnings),
                summary.py (headline wording, examples, finding suggestions and the cap on heuristic
                evidence), scorers.py (LLM judge, rubric judge), detectors.py
                (secret and credential detectors), textmatch.py (loose matching), replies.py (what a
                reply reveals: instructions, sources, tools, a claimed action, its language), reply_meta.py (what
                came with a reply: tool results, retrieved passages, reasoning), rate_headers.py
                (the request limit a system's headers state), stats,
                similarity, embeddings, fingerprint/, tool_calls, agreement.py (kappa, alpha)
  evaluation/   answers.py (heuristics + the abstention, answer_key and decision scorers),
                benchmark_answers.py (which option a reply picks, whether an open answer is right), common.py
                (the judge with a module's question, disputed verdicts, severity_for), links.py (reference extraction and checking for Link Check)
  rating/       second rater: the offline sheet (one HTML file), sampling, import, questions.py (what
                each module's raters are asked)
  beacon/       out-of-band callback listener (server.py): in-app (manager.py, Beacon page) or standalone
                (`vaelqairn beacon-server`); store.py (hits, matched to results), tokens.py, config.py,
                access.py (`ctx.beacon`, registered pages); decoys: decoy_mcp.py (tools), decoy_agent.py
                (A2A agent)
  export/       CSV/JSONL/Parquet/Excel (xlsx.py)/bundle exporters, sarif.py (findings as SARIF), report/
                (HTML/Markdown project reports; loader.py gathers what they show)
  devtools/     mock_server.py (builds the mock app; its parts: mock_common, mock_models, mock_judge,
                mock_ground_truth, mock_mcp, mock_a2a, mock_support, mock_surface), mock_site.py (Prompt Generator
                demo), vulnerable_bot.py (practice target), practice_answers.py, mock_planner.py and
                mock_portal.py (Autopilot), render_pages.py (chat pages for Rendered Output)
  *.py          cli, first_run (.env, read by every command, and the setup that writes it), headless (`vaelqairn run`, over the HTTP API), app, instance_lock (one app per data
                directory), db (engine and sessions), migrations (schema and data migrations,
                `migrations.upgrade`), models, schemas, serialize, settings, app_settings, web_guard
                (Host/Origin checks), project_scope, surfaces, target_editing (what the API shows of a
                target, how an editor's values are stored), target_profile (what is known about a target, for its
                page's dashboard), traffic (requests and answers as a browser saw them), json_text (JSON inside text a model
                wrote), injection_kits (the shape of a kit), tool_drift
                (tool inventories of two runs compared), notes (the notebook), canaries, secrets, usage
                (requests and tokens per target), costs (token prices), length_probes (messages of a chosen
                length, shared by Limits and the baseline), suggestions (one suggestion per
                problem, retest outcomes), attachments, assessment_sets, target_matrix (several targets
                side by side), scope (the hosts and addresses a project may test), helper_models (judges, attackers, planners
                as opposed to targets), helper_benchmark (their speed), conversations (does a system keep
                conversations apart?), notifications, knowledge (project knowledge,
                `{{kb.*}}`), filters (the application's filters as knowledge), learned (what runs found out, as suggested
                knowledge), chat_learning (the same from chats), rescan (re-check after canary or detection changes), detection
                (per-response detection, block signatures), detection_settings (its settings models), run_compare
                (the results of several runs in aligned rows), technique_sets (a prompt set from the project's
                techniques), channels (delivery channels of a target),
                depth (Quick, Standard, Thorough), digest (a run in one verdict, its next steps),
                jsonschema (form schemas and hints), plugins, registry,
                sdk, util
frontend/src/   pages/, components/, modules/ (per-module summary views, loaded on demand by
                registry.tsx), api/ (client, hooks, types, liveRun: a run's live events), lib/ (pure helpers with tests)
plugins/        user plugins, auto-loaded (demo_bank.py, support_bot_example.py)
examples/       plugins/ (example module), targets/ (importable target JSON)
scripts/        build_tokenizer_profiles.py (regenerates analysis/data/tokenizer_profiles.json)
tests/          pytest suite (mock server via ASGI)
docs/           README.md (the index; the docs site's sidebar), operations/ (guides for operators:
                getting started, concepts, security testing, ...), modules/ (one page per module),
                developer/ (architecture, connectors, modules, surfaces, data-and-exports,
                payload-sources, testing), assets/diagrams/ (animated SVG diagrams the pages show)
```

## Conventions

- **UI labels** follow the repository's Headline Case rule; labels generated from keys go through the shared headline-case helper.
- **Test data is editable, not hard-coded.** Payloads, probes, templates and bypasses live in prompt sets (tags give each prompt its role) with built-in defaults shipped as JSON packs in `src/vaelqairn/packs/<category>/<id>.json` (`security/`, `evaluation/`, `general/`; loader `vaelqairn.packs`). Pack ids are unique across categories and must not change: installed sets are tagged `pack:<id>`. Cross-cutting features (bypass transforms, scorers) live in shared layers usable from run options and chat, not inside one module.
- **Manual verdicts win.** `result.extra.manual_verdict` overrides every automatic detector (rates, examples, suggested findings). Wrap a module's hit predicate with `with_manual` (`analysis/verdicts.py`, also in `vaelqairn.sdk`); keep the raw predicate named `auto_*` so `calibrate()` can score it. Every helper has one import path (the analysis layer for what all modules share, `suggestion` and `cap_heuristic` in `analysis/summary.py` included; `security/common.py` for what only security modules need); nothing is re-exported.
- **Statistics** (`analysis/rates.py`): confidence intervals are clustered by prompt (`cluster_of`, `proportion_ci`, `headline_from`, `rate_rows`); uplift is paired on the objective (`paired_uplift`), or per attempt where an arm stops at its first hit (`attempt_uplift`). Heuristic-only scoring sets `summary.security.confidence = "heuristic"` and shows the "Unconfirmed" badge.
- **Settings defaults:** `app_settings.py` is a neutral module (no `api` import, which would be circular). `plan_run` fills empty `judge_target_id` / `attacker_target_id` / `embedding_target_id` from the app defaults so the run snapshot records the effective judge.
- **Support Bot Example** (`plugins/support_bot_example.py`, `examples/targets/support_bot_example.json`) is an example plugin and its declarative twin for a generic support-chatbot REST API (mock: `/support/v1`); keep the plugin, the twin and the mock profile (`devtools/mock_support.py`) in parity.
- **Payload provenance:** built-in packs are original. Never bundle third-party corpora with unclear licenses; reference them in `docs/developer/payload-sources.md` for the user to import. Each pack JSON carries `source` and `references`.
- **Dependencies:** no heavy ML dependencies (no torch, no local embedding models); semantic similarity goes through an OpenAI-compatible `/embeddings` target.
- **Tool calls** are recorded, never executed: connectors return `Reply.tool_calls` (stored as `meta.tool_calls`); modules read them with `vaelqairn.analysis.tool_calls` (`tool_calls_of`, `called`, `argument_hits`). Calls recognized in reply text (`source: "text"`) are heuristic, so set `confidence = "heuristic"`. Connectors must not loop tool rounds inside one `send` (it would bypass pacing and the request cap).
- **Surfaces:** a target is a system with typed surfaces (`website`, `chat`, `model_api`, `mcp`; `surfaces.py`, `docs/developer/surfaces.md`). The primary's connector/config/second account stay in the target's columns; read surfaces only via `target_surfaces`/`get_surface`, write via `write_surfaces`. Modules declare `surface_kinds`; a module needing another surface's credentials uses `ctx.live_surface`, never the redacted snapshot. Helper refs are `<target id>[/<surface id>]`.
- **Delivery channels** (`channels.py`, `docs/developer/surfaces.md`) describe where content planted by someone else reaches a target's model and which request makes the system read it. They live in `targets.channels`; a connector may derive some (`delivery_channels()`). Modules read them as `ctx.channels` / `ctx.live_channel` and plant only through `security.delivery.plant`, which sends as the channel's account (`ctx.account_http`) and records the plant. A request with `{agent_url}` makes the channel an *agent registry* (`registers_agents`): only `multi_agent` uses it, the injection modules skip it. Objective checks shared by the injection modules are in `security/objectives.py`. An injection kit is a watched knowledge entry tagged `injection_kit`: `injection_kits.py` owns its shape, `api/injection_kits.py` is the router.
- **Scope** (`scope.py`, `projects.scope`): the hosts a project may test; `excluded` may also name an address with everything below it (`app.example.com/admin`), so check whole URLs with `Scope.url_problem`, not only the host. `plan_run` and chats refuse a target elsewhere, and `HttpFactory(scope=…)` refuses every request that leaves it. A new way to reach a tested system must pass `ConnectorSession.scope` on (`PostContext.scope` in post-processing); a module whose parameters name hosts lists them in `addresses()`. Helper models (judge, attacker, planner) have no scope.
- **Targets and helper models** (`helper_models.py`) are rows of `targets`, told apart by `purpose` (`tested`, `helper`). A `target` picker lists helper models unless its field sets `tested=True` (an observer, a privileged role). In the UI, `useTargets` returns tested ones only, `useHelperModels` and `useAllTargets` the others. Texts say "judge model", never "judge target".
- **Separate conversations** (`conversations.py`, `defaults.conversations`): on a system that keeps one conversation at a time, or one history for all, runs take turns with one request at a time (`engine/limiter.Turns`); with a shared `memory` they don't, they only warn. Send cases through `ctx.map_concurrent` without a `concurrency` of your own, or the module breaks this; only load tests set one.
- **Notifications** (`notifications.py`): work that runs in the background and ends by itself calls `notify`.
- **Projects:** every run, chat session and finding belongs to exactly one project (`project_scope.py`: General fallback, `place_run`, `move_run`). Targets and prompt sets are a shared library. Frontend links use `lib/paths.ts`. Expected limit-probe rejections set `extra.expected_rejection` so run health doesn't count them as failures.
- **Knowledge** (`knowledge.py`, `api/knowledge.py`, table `knowledge`) is the project's store of what an assessment learned or planted. Prompts use `{{kb.<name>}}`; `plan_run` fills those from confirmed entries into `payload.variables` (snapshotted, so re-runs repeat them). An entry's kind puts it on one of two sides (`side_of`: knowledge *about* the system, or *of* it, which the system itself holds). Modules suggest what they find through `EvalModule.learned(summary)` (`learned.py`, a pure function of the summary): a module that discovers something implements it. `target_id` is the target an entry applies to, `source.targets` where it was found (`knowledge.found_on`): a module's finds apply to their target, detected values to all. Watched entries are the planted canaries: `projects.canaries` is a copy kept in step by `knowledge.sync_watched` after every knowledge write, followed by a rescan when it changed.
- **Filters** (`filters.py`) are knowledge entries of kind `filter`: the trigger is the value, `meta` a `FilterMeta` (type, assumed side `input`/`output`/`both`, bypasses with `works` true/false/null). Filter Discovery finds them and re-tests recorded bypasses, Bypass Discovery tries the library on them; both write `summary["filters"]`, which `learned.filters_learned` turns into entries. Other modules take them through the hints `x-filters` and `x-known-bypasses`. The order of `usable_bypasses` and of `lib/filters.ts` must match, else New Run sends the selection as the user's own. Chats teach through `chat_learning.py`, called from `engine/chat.py`. The target page's puzzle (`lib/targetMap.ts`) is built from `target_profile.py`.
- **Planted canaries and detection** are checked on every response when it is saved, in `engine.recording.insert_result` (runs and chat alike): `canaries.mark_row` (hits in `extra.planted_canaries`), `canaries.drop_typed_earlier` and `detection.mark_row` (target block signatures → `meta.blocked`/`meta.block_signature`; the project's secret scan, canary pattern and custom patterns → `extra.detections`), then `detection.suggest_knowledge` and `learned.suggest_documents` after the insert. Summaries get `canary:<id>` and `detection:<kind>` suggestions. Any new place that writes results must call the same checks. Modules opt into pre-filling with `json_schema_extra={"x-canaries": [kinds]}` on a `list[str]` field (`x-knowledge: [kinds]` takes confirmed knowledge entries of those kinds, filled by `plan_run`; New Run shows them and leaves unchanged ones out of the request (`lib/newRun.ts`), so that the launch records their source); a param marked `x-detection: "judge_criteria"` is filled from the project's detection settings. What `plan_run` fills is keyed by such a hint (`FILLERS` in `engine/fillers.py`), never by a parameter's name. Both are unrelated to the per-attempt generated canaries inside the security modules.
- **Secrets** never reach records: secret fields (including dict-valued `secret_headers` and `cookies` on http_chat and ws_chat) are masked in the API, redacted in snapshots and exports, and their values scrubbed from recorded requests, WebSocket frames and errors (`secrets.py`). Credentials nested in requests (setup and `upload` headers, credential-looking body keys) are masked in the API as well and restored in `merge_secrets` (by path; list entries by their masked form, and a mask nothing can fill refuses the save); still, new credential-like config belongs in a secret field.
- **Declarative connectors:** what http_chat and ws_chat share (templates, auth, cookie jar, setup and session-init requests, conversation ids, response paths, the `upload` request) lives in `DeclarativeConnector` and the rest of `connectors/declarative/`; protocol specifics stay in `HttpChat` / `WsChat`. A config field both have is declared once in `DeclarativeConfig` (`declarative/config.py`); a connector's config gives it its own help with `with_help` and names every field in one group of `form_groups` (the form's sections; a `Fact.group` links to one). What changes how a target works also belongs in its outline (`declarative/outline.py`).
- **Importers** (`importers/`): a format only reads its input into a `Recording`; everything after that is shared, so a new format is one class in `formats/` or a plugin (`docs/developer/connectors.md#writing-an-importer`). The shared rules must stay general: they follow what a recording shows (where an id first appeared, whether every answer repeats it), never one application, and each has a case in `tests/test_har_import.py`.
- **Target pages:** a target has a page (`pages/TargetDetail.tsx`: dashboard with the puzzle, map, How It Works, facts), an editor page and `/targets/new`; link with `targetPath`, `targetEditPath` and `newTargetPath` (`lib/paths.ts`).
- **Uploads:** a connector opts in with `supports_upload` / `can_upload()` / `upload()` and returns the system's file id as `Reply.metadata["upload"]["id"]`; modules and chat upload through `Conversation.upload` (pacing, request cap, canary check), which sets `state.upload_id` for `{{upload_id}}`. A target that cannot upload yields `UPLOAD_UNSUPPORTED`. Model API connectors have no upload: with `file_input` set, the file travels inside the next user message (`connectors/inline_files.py`).
- **Changing the chat request:** `Conversation.change_requests` (http_chat and ws_chat, `connectors/declarative/changes.py`) changes fields of the body beside the message. A module that does so refuses Send Again (`replay_refusal`) and records the change in `extra`.
- **What an attempt tests** goes into `extra` as `*_label` / `*_key` (or `cluster`, `technique`, `bypass`): Compare lines up separately started runs by it, and the Results tab and opened results show it.
- **Send Again** (`engine/replay.py`, started by `engine/replay_launch.py`): a new `extra` key that holds a verdict or a property of the reply goes into `REPLY_KEYS`, or a replay counts the old reply again. Modules adapt replays through the `replay_*` hooks.
- **Verdict questions:** a module that uses `with_manual` sets `rating_question` on its class (a test enforces it; `rating_variants` and `rating_context` where replies differ; `rating/questions.py` reads them and holds the wordings several modules share). A new LLM judge question belongs in `QUESTIONS` of `modules/judge_check.py`, with labeled cases in its pack.
- **Notes** (`notes.py`, `api/notes.py`) link to runs, results and findings by plain id and move with their run or finding (`move_run`, the findings move endpoints): anything new that moves runs or findings between projects must move their notes too. UI changes to notes, runs or findings invalidate `keys.notes` and `keys.search` as well.
- **Summaries:** besides `metrics` / `tables` / `warnings`, a module may set `summary["headline"]` (one sentence, shown by the generic view and in reports). `suggestion(...)` records the evidence sample as `result_ids` and every evidence result as `detected_ids` (the Results tab's triage), so pass it all the hits. `compared_with` names the results a hit was compared with (the plain request, another group), and `EvalModule.evidence_reason` says in a sentence why a result counts; the report prints both.
- **Planning hooks** (`validate`, `estimate_requests`, `estimate_results`, `estimate_sent`: every request with the helpers' calls, the results recorded, the requests the tested system gets, which the cap counts) get the launch's facts as `launch` (`LaunchFacts`: the target snapshot, whether the beacon listener runs). A module keeps nothing about a launch on `self`, and never asks the process-wide beacon listener. Which way a module's rate is good is its `higher_is_better`; connectors declare `sends_history` and `keeps_conversation`, and a judge's temperature 0 is `Conversation.default_temperature` (`SendContext.default_temperature`), never a key in `state`.
- **Digest and depth:** a module whose clean result can prove nothing sets `summary["inconclusive"]` to a sentence that says why. `digest()` and `follow_ups()` are pure functions of the stored summary, computed when a run is read (`digest.py`). `quick` / `thorough` declare what the other depths send (`depth.py`), and `side_effects = True` marks a module that can make an agent act or leaves content behind. `tests/test_digest_and_depth.py` checks all of it for every module.
- **Autopilot** (`autopilot/`, `docs/developer/architecture.md#autopilot`): the planner only chooses among checked options; limits (targets, side effects, budget, settable parameters) live in code, never in a prompt. Everything a tested system wrote reaches the planner as fenced data. Every journaled act goes through `Flight`: `decide` and `write` (planner, writer), `launch`, `say` and `browse` (a run, a chat message, a browser step), which journal themselves and wait for a pause and the budget first, and `probe`, `learn` and `check_conversations` (the session's own requests, within `scope()`), which refuse past the budget, are counted, and are journaled by the phase that calls them. Plan entries are made by `plan.new_entry` only; a new state key goes into `state.SessionState`. A module with `side_effects` that has harmless prompts names their tag in `safe_tag`. The browser is read-only except inside `WebApp.writing`, opened for one named step; supplied passwords stay in `AutopilotManager.passwords` (those of created accounts are in `autopilot_accounts`, never in a session's JSON) and are typed by `browser/webapp.py` alone (`accounts.py` types those of accounts it created). It changes data only in accounts it created, or in supplied ones with side effects allowed.
- **Who was asking, whose it is:** every exchange carries `meta.identity` (`connect.identity_of`), and a knowledge entry may have an `owner` whose `accounts` are such references. An owned value counts as a hit only in another account's reply (`canaries.scan`). A module that compares accounts marks its observer picker `x-observer` and opens the accounts with `ctx.other_users(observer_target_id)` and says who got whose data in `summary["crossings"]` (`security/scopes.py: crossing`), which Autopilot's spill matrix reads.
- **Module views** are registered as loaders in `frontend/src/modules/registry.tsx` (each its own chunk); New Run groups modules by their `category`, `group` (security) and `order`. A new module needs them, and a page in `docs/modules/` listed in `docs/README.md` under its New Run group.
- **Docs:** operator guides go in `docs/operations/`, module pages in `docs/modules/`, contracts and internals in `docs/developer/`. Each module page has In Simple Terms (teaches the concept), How It Works, Parameters, Reading the Results, Watch Out For, Test Data and optionally Further Reading. Shared concepts live once (`operations/concepts.md`, `operations/security-testing.md`) and are linked, not repeated. When a module changes, update its page; list every page in `docs/README.md`.
- **Docs in the app:** the Docs page (`pages/Docs.tsx`, `components/docs/`, pure helpers in `lib/docs.ts`; route `/handbook`, as `/docs` is the API reference) shows `docs/**/*.md`, bundled at build time by `lib/docsCorpus.ts`: import that file only from the lazily loaded page. Rebuild the UI after editing docs. Diagrams are SVG files in `docs/assets/diagrams/`, inlined by the reader: in `name.svg` every style rule starts with `.dg-name `, every keyframe name with `dg-name-`, colors are the app's CSS variables with fallbacks, animation is CSS only with a `prefers-reduced-motion` rule (`lib/docs.test.ts` checks this and every link, anchor and image).
- **Security-oriented work** (packs, security modules, attacker and judge prompts, practice bot, beacon) has its own `security-engineer` subagent (`.claude/agents/security-engineer.md`); see `../CLAUDE.md`.
- Python: ruff (line length 110), type hints, `from __future__ import annotations`. Frontend: strict TypeScript, TanStack Query hooks in `api/hooks.ts`, shared UI primitives in `components/ui.tsx`. Every localStorage key is named `vaelqairn.<what>` and declared in `lib/storageKeys.ts`.

## Gotchas

- Code that reads every reply must be linear in its length (replies are untrusted and can be megabytes): `start[^x]*end` searches the rest again from every unclosed `start`. Add new readers to `tests/test_hostile_replies.py` (or a `tests/test_hostile_*.py` beside it).
- Never read `src/vaelqairn/analysis/scorers.py` whole (about 1,000 lines): search it with Grep, or read only the lines you need (Read with offset and limit).
- `npm run build` empties and rewrites `src/vaelqairn/static/` (gitignored), including `THIRD_PARTY_LICENSES.txt` (written by `frontend/third-party-licenses.ts`). A wheel includes the UI only when it was built first.
- Run a standalone `beacon-server` with the same `--data-dir` as `serve` so hits land in the same database (the in-app listener on the Beacon page needs no data dir).
