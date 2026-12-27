# Architecture

One FastAPI process serves the React UI and stores data in SQLite. The beacon listener, started in the app (Beacon page) or as the separate `vaelqairn beacon-server` process, records callbacks in the same database. Extend Vaelqairn with [connectors](connectors.md) and [modules](modules.md).

```mermaid
flowchart TD
  UI["React UI<br/>frontend/src"] -- "/api (JSON, SSE)" --> API["api/<br/>one router per resource"]
  API --> Launch["engine/launch.py<br/>plan_run"]
  API --> Runs["engine/runner.py<br/>RunManager"]
  API --> Chat["engine/chat.py<br/>ChatManager"]
  Runs --> Mod["modules/<br/>EvalModule.execute"]
  Mod --> Conv["engine/conversation.py<br/>ConnectorSession, Conversation"]
  Chat --> Conv
  Conv --> Conn["connectors/<br/>Connector.send"]
  Conn -- "HTTP, WebSocket" --> SUT[("System under test")]
  Runs --> Post["postprocess, summarize<br/>analysis/, evaluation/, security/"]
  Runs --> DB[("SQLite<br/>data/vaelqairn.db")]
  API --> DB
  API --> Export["export/<br/>exporters, report"]
  Beacon["Beacon listener<br/>(in-app or beacon-server)"] --> DB
  SUT -. "fetches a beacon URL" .-> Beacon
```

## Backend Layers

All paths are under `src/vaelqairn/`.

| Package / File | Role |
| --- | --- |
| `app.py` | `create_app(settings, transport=None)`. Startup loads the built-ins and plugins, takes the data directory's lock (`instance_lock.py`), initialises the database, marks stale runs, builds the `RunManager`, `ChatManager` and `AutopilotManager` and autostarts the beacon listener if set. Serves the API under `/api` (reference at `/docs`) and the UI everywhere else. |
| `cli.py`, `headless.py` | `vaelqairn serve` (the default), `run`, `modules`, `backup`, `mock-server`, `beacon-server`. `run` ([Automation and CI](../operations/automation.md)) is a client of the HTTP API, against the app in its own process or, with `--url`, a running one: it has no launch logic of its own. |
| `settings.py` | Data and plugin directories (argument, then `VAELQAIRN_DATA_DIR` / `VAELQAIRN_PLUGINS_DIR`, then `./data` and `./plugins`) and the [allowed host names](#security-notes). |
| `api/` | One router per resource. `deps.py` holds `AppState` (settings, database, run, chat and Autopilot managers, plugin statuses) and shared helpers (`project_or_404`, `project_out`, `add_prompt_set`, `safe_filename`). |
| `engine/` | `launch.py` (validation and planning), `runner.py` (`RunManager`), `conversation.py` (sessions, conversations, retries, timing), `limiter.py` (pacing, runs that take turns), `conversation_check.py` (are conversations separate?), `events.py` (live updates), `chat.py` (interactive chat). |
| `connectors/`, `modules/` | Built-in connectors and modules; `base.py` in each defines the extension API. `http_chat` and `ws_chat` share `DeclarativeConnector`. |
| `analysis/` | Outcomes, verdicts and calibration, clustered rates, scorers and the LLM judge, loose text matching, latency statistics, tool-call reading, similarity, embeddings, `fingerprint/`. |
| `security/`, `evaluation/` | Manual verdicts, evidence tiers, follow-up checks, canary obedience, rate comparison, bypasses, OWASP and ATLAS labels (`common.py` re-exports the analysis helpers); the behavioural modules' scorers. |
| `autopilot/`, `browser/` | The [Autopilot](#autopilot) agent: sessions, planner, phases, journal. The browser it explores web applications with, and its scope. |
| `packs/`, `prompts/`, `promptgen/` | Built-in packs and their loader; prompt set storage, `{{variable}}` expansion into `Case`s, import and export, eligibility, installed pack copies, benchmark sets; the Prompt Generator. |
| `export/`, `beacon/`, `devtools/` | Exporters and the project report; the out-of-band listener; the mock server and the practice bot. |
| Top level | `models.py` (tables), `db.py` (engine, migrations), `schemas.py` (API models), `serialize.py` (row serialisers for the API and exports), `surfaces.py`, `project_scope.py`, `scope.py` (which hosts a project may test), `conversations.py` (what a system does with several conversations), `helper_models.py` and `helper_benchmark.py` (judges, attackers and their speed), `notifications.py`, `canaries.py`, `knowledge.py`, `detection.py`, `notes.py`, `usage.py`, `secrets.py`, `web_guard.py`, `registry.py`, `plugins.py`, `sdk.py`, `jsonschema.py` (form schemas), `util.py`, and `app_settings.py` (app-wide defaults; outside `api/` because the engine reads them and importing `api` would be circular). |

## The Run Lifecycle

**Plan.** `POST /api/runs/estimate` and `POST /api/runs` both call `plan_run` (`engine/launch.py`), which builds a `PlannedRun` without starting anything. A `LaunchError` returns HTTP 400.

Nothing a request asks for is dropped silently: launch, edit and notebook bodies (`schemas.Strict`) refuse an unknown field with HTTP 422, and a parameter the module does not have is a `LaunchError`, both naming the closest known name. The same holds for a target's pacing defaults and connector settings at any depth (`unread_settings` in `api/targets.py`); a target import leaves them out instead and lists them in `import_warnings`, as the file may come from another version. A new field or parameter therefore needs no client-side care, but a removed one must be left out of stored values before they are sent again (Re-Run does this with `known_params`).

1. Resolve the module, target and [surface](surfaces.md#binding-a-module). Interactive modules such as `chat` have their own endpoints.
2. Fill missing helper models from Settings and a missing beacon URL from the running listener. Validate `Params` and each `x-widget: target` reference.
3. Apply the [depth](modules.md#depth-quick-and-thorough) to the parameters, snapshot the prompt set (for a Quick run, its sample) and expand its cases. A module that takes no set rejects one; an ineligible set gets a warning.
4. Call `adapt_to_target`, `validate` and `estimate_requests`; resolve run options and the bypass chain.

On launch, `make_run` saves the [snapshots and parameters](data-and-exports.md#reproducibility) and sets `progress_total` to the expected number of results (`estimate_results`: the module's own count, else the request estimate without judge and attacker calls), capped at `max_total_requests`. The cap, its warning and the duration estimate count only requests to the system under test. Progress thus counts results, while New Run's cost estimate also counts helper calls. Re-Run (`POST /api/runs/{id}/rerun`) plans again with the saved parameters (as requested, before `adapt_to_target`), run options, prompts and custom bypasses, against the current configuration of the original target and surface. Items resolved from library data at launch (a strategy set's prompts, an injection kit's payloads) keep their snapshotted values.

**Execute.** `RunManager.launch(run_id, after=None)` runs the run as an asyncio task, after the run `after` if given. A project assessment (`POST /api/projects/{id}/assessment`) plans every module first, so nothing starts if one is invalid, then chains its runs this way (or starts them all at once when `sequential` is false). The task builds the connector (`build_connector` resolves `${ENV:…}` and applies the run's timeout), opens a `ConnectorSession`, stores `system_info`, awaits `module.execute(RunContext)`, closes every session and finalises.

Final statuses: `completed`; `failed` (an exception in the module, or the target or surface was deleted); `cancelled` (`POST /api/runs/{id}/cancel`); `stopped` (request or token cap, or failure breaker); `interrupted` (the app stopped mid-run). On a clean stop `RunManager.shutdown` sets `interrupted` and the run is still summarised. After a crash, `Database.mark_stale_runs` sets it at the next start, with `finished_at` at the last result so the duration leaves out the downtime; `summarize_interrupted` then summarises what was recorded, without post-processing (Recompute Summary catches up). A failed, cancelled or interrupted run starts out of its project's report, as does a completed run without one successful request (`outcome_totals.ok` and `.blocked` are 0).

**Record.** `ctx.record(...)` hands the row to `DbRecorder.save`, which stores it with `runner.insert_result` under the write lock and publishes `result` and `progress` events. The run row's `progress_done` is written now and then while it runs (live views get every event), and exactly when it ends. `insert_result` is the one way results are written (the chat engine uses it too). In one query it reads the project's canaries and detection settings and the target's block signatures (live, so a canary planted mid-run applies to the next response). It checks the row against the planted canaries (`canaries.mark_row`, hits in `extra.planted_canaries`), applies detection (`detection.mark_row`: block signatures, then the project's scan into `extra.detections`), inserts the row and adds knowledge suggestions for new detected values (`detection.suggest_knowledge`). Anything new that writes results must call it.

**Finalise.** `_post_process` loads the results (without `request` and `response_raw`) and runs `module.postprocess(PostContext)`. `_summarise` then reloads them, links beacon hits recorded meanwhile (`beacon/store.py:reconcile_results`), calls `module.summarize(results, params)` in a worker thread (over thousands of results it takes seconds, which would freeze the UI and distort the latencies other runs measure) and adds the shared parts: `apply_manual_verdicts`, the canary and detection suggestions (`canaries.refresh_summary`, `detection.refresh_summary`) and `outcome_totals` ([summary contract](modules.md#the-summary-contract)). A failing post-process is logged and skipped; a failing summary falls back to `basic_summary` plus `summary_error`. The last 300 log entries are kept as `summary.log`. Closing the sessions and storing the final summary and status finish even when a Cancel arrives meanwhile (`_uninterrupted`); such a Cancel only skips post-processing.

**Recompute.** `RunManager.recompute(run_id, params_override)` repeats both steps on the stored results (`POST /api/runs/{id}/recompute`, and after `POST /api/runs/{id}/verdicts`). Recomputes of one run read, summarise and store in turn, so the last summary includes every verdict; post-processing is outside that lock, so setting a verdict never waits for another recompute's LLM judge. The system under test is never contacted; only missing or outdated asynchronous verdicts (LLM judge) and embeddings are fetched. A changed helper model in `params_override` is checked as at launch (`check_helper_targets`). A run stopped during post-processing says so in its log, and Recompute Summary finishes the job. A verdict set while a run is active (`RunManager.mark_stale`) is summarised again when the run ends.

### Conversations and Exchanges

Modules never call a connector directly. A `ConnectorSession` (one per run, plus one per auxiliary target) owns the HTTP clients, `run_state`, the rate limiter, the concurrency semaphore, retries, the request and token caps, the bypass chain and the secrets to scrub. It calls `setup_run` lazily, once; a transient failure is retried on the next request, any other is recorded on every exchange.

A `Conversation` holds the history and the per-conversation `state`. `send(text)` applies the bypass chain and returns an `Exchange`, the future [`results` row](data-and-exports.md#results-one-row-per-exchange). It never raises for a failure of the system under test: a `ConnectorError` keeps its outcome, `httpx` timeouts become `timeout`, other `httpx` errors `network_error`, anything else `error`. Only cancellation and `RequestCapReached` propagate. Block signatures are applied as the exchange arrives (`ConnectorSession.mark_blocked`), so `Exchange.status` (`ok`, `blocked` or `failed`, as `result_status` will classify the stored result) is right before the module records it. `upload` works the same way ([File Uploads](modules.md#file-uploads)). `ConnectorSession.aclose` calls the connector's `close_run` (e.g. to close WebSockets).

### Live Updates and Chat

`EventHub` is an in-process publish/subscribe hub keyed by run id. Each subscriber's queue holds 10,000 events and drops the oldest when full. Event types: `result`, `progress`, `log`, `status`, `summary` and `annotation`. `GET /api/runs/{id}/events` streams a `snapshot` (the run and its log), then events until a final `status`, with a keep-alive comment every 15 seconds.

`ChatManager` stores each chat session as a run of the `chat` module (status `completed` from the start) and keeps one live session per chat (paced by the target's rate limit, no retries). It rebuilds the history, a server-assigned conversation id and the upload ids from the stored results after a restart, a target edit, or an hour without use (`ChatManager.close_idle`, never while an exchange is in flight; cookies and WebSockets start afresh). Replies stream over `POST /api/chat/sessions/{id}/messages` (`chunk` events, then the saved `result`); files go to `POST /api/chat/sessions/{id}/uploads` (raw body, `?filename=`). Each exchange runs in its own task, so a reply is saved even if the browser disconnects.

### Autopilot

[Autopilot](../operations/autopilot.md) (`autopilot/`) sits on top of the engine and has no launch logic of its own: its runs go through `plan_run`, `add_run` and `RunManager.launch`, its conversations through `ChatManager`.

| File | Role |
| --- | --- |
| `manager.py` | `AutopilotManager` (in `AppState`): starts, pauses, resumes, guides and stops sessions, one per project. A session is an asyncio task; on shutdown it ends `interrupted`, before the runs and chats it uses. |
| `phases.py` | What each phase does, and the checks of a decision against the session. |
| `flight.py` | `Flight`: one session's working state, its budget, and the ways it acts (`decide`, `write`, `launch`, `say`). Each is journaled; `launch` and `say`, which reach a tested system, check the limits first (`checkpoint`), and the phases do so before they ask the planner. |
| `planner.py`, `prompts.py`, `actions.py` | The planner's connection, what it is asked, and the Pydantic models its JSON answers must match. |
| `web.py`, `explore.py`, `site.py` | A web application's accounts and their browser tabs (log in, write to an assistant); the Explore phase; what can be told about a page without a model. |
| `accounts.py` | The Accounts phase: sign-up, planted values and ids with their owner, the hand-over to Knowledge and delivery channels once the targets exist, and the clean-up. |
| `spill.py` | The comparisons between accounts: which tests they need, and the matrix read from the runs' `summary["crossings"]` and the planted values found in any reply. |
| `connect.py`, `capture.py` | The Connect phase and the renewal of logins; from captured traffic to a target, and what tells two accounts apart. |
| `catalog.py`, `rules.py` | The tests on offer and the parameters a planner may set; the choice of tests without a planner. |
| `payloads.py` | Prompts written for the application: the App Model as a Prompt Generator profile, the sets, and what a further round learns from the last one. |
| `roles.py` | Repeats a test that found a weakness for the assistant's other roles, and builds their table. The runs share a `compare:<id>` tag, so `target_matrix.py` can compare them. |
| `journal.py` | Writes and publishes the steps; the test log and the export. |

* **The planner only chooses.** `parse_action` checks the form of an answer, `phases.py` whether it is possible: a known option, an allowed parameter (`catalog.settable_params` leaves out hosts, accounts, helper models and `x-danger` switches), enough budget. An `ActionError` goes back to the planner as the reason for another attempt.
* **It reads digests, not summaries.** `run_digest` and `next_steps` ([modules.md](modules.md)) tell it what a run came to and what is worth running next.
* **Written prompts are data, too.** `Flight.write` asks the attacker model (else the planner) with `promptgen`'s own prompt, in which the App Model and earlier replies are fenced. `parse_generated` drops what the module could not use. A refusal does not count as a failed decision.
* **Untrusted text** is JSON between markers with a random id; what the user typed stands outside it.
* **The browser** (`browser/`) is a protocol (`driver.py`: `Browser`, `Tab`) with one implementation, `Chrome` (Playwright with the installed Chrome or Edge; optional extra `browser`). It runs in a thread of its own, as Playwright starts a process, which not every event loop on Windows can.
* **Its scope is checked twice** (`scope.py`). `judge` decides per request in Playwright's routing, where method and resource type are known. `ScopeProxy`, a local proxy that all of the browser's traffic goes through, connects only to hosts in scope: that also covers what routing does not show, such as redirect hops and WebSockets. WebSocket frames pass through Python, which drops them unless the step writes.
* **From page to target.** A captured request goes through the same analysis as a pasted cURL command (`analyze_requests`), the reply path is learned as in the import (`engine/learn.py`), and `engine/connection_test.py` checks the result. Comparing the requests of several accounts shows which fields are credentials (`capture.align`, `difference`).
* **A page can be answered here.** `Tab.stand_in` answers a page's own chat request in the browser and catches every request to a made-up host (`Traffic.trapped`). [Rendered Output](../modules/rendered-output.md) shows a page prepared replies that way (`connectors/response_rewrite.py` puts them into the captured answer).
* **Writing** happens only inside `WebApp.writing(tab)`, opened for one named step on one page.
* **Who was asking.** Every exchange records its account as `meta.identity` (`{ref, label}`, `launch.identity_of`), and a Knowledge entry may have an `owner` with such references. `canaries.scan` counts an owned value only in somebody else's reply.
* **Supplied passwords** live in `AutopilotManager.passwords` only; those of created accounts are in `autopilot_accounts`, returned by one endpoint of their own. `Journal` scrubs them from every step, and `Flight` from every prompt.
* **State** is saved after every step, so a session can continue where the app stopped. A phase records in it what is finished.
* **Events:** `GET /api/autopilot/sessions/{id}/events` sends a `snapshot`, then each `step`, `session` and `accounts` as it changes.

## Pacing and Retries

What pacing, retries, the request cap and the failure breaker do is in [Concepts](../operations/concepts.md#pacing-and-limits); this is where they live. A target's `TargetDefaults` (`max_concurrency` 4, unlimited rate, `timeout_s` the connector's own), with a surface's overrides on top, apply unless the run's `RunOptions` override them (`rate_limit` `0` turns the target's limit off; `rate_unit` applies only with the run's own `rate_limit`). The effective values are stored as `params.resolved`.

* **Rate limit and concurrency.** `RateLimiter` spaces request starts evenly; `pause_for(seconds)`, called for every retry wait of a paced conversation, holds back every paced request of the session. A semaphore caps requests in flight, and `ctx.map_concurrent` also limits the module's own tasks. `ctx.new_conversation(paced=False)` skips the rate limit and, by default, the semaphore. `WindowLimiter` (SDK) allows bursts of up to N per sliding window, for limits such as "5 logins per minute".
* **Shared pacing.** `RunManager.pacing` (a `PacingPool`) gives every session on the same surface at the same setting one rate limiter and one semaphore, keyed by `"<target id>/<surface id>"`, or by the application for a target that names one.
* **Overlap.** Pacing does not isolate runs: two runs on one surface load it together. `RunManager.activity` (a `SurfaceActivity`) records which runs and chats used each surface at the same time, in `params.shared_surface`. Runs of the modules in `runner.TIMING_MODULES`, whose result is a timing or a limit, warn about it, before launch when the surface is in use and in their summary afterwards. Two targets that point at the same system are recognised as one only when they name the same application.
* **Taking turns.** Where a surface's `conversations` is `one_at_a_time` or `shared`, `plan_run` sets `params.resolved.concurrency` to 1 and warns, and `RunManager.turns` (`limiter.Turns`, with the keys of the pacing pool) lets one run at a time use the system: the others stay `queued`. Chats check the same lock and refuse a message. `map_concurrent(concurrency=…)` keeps an explicit value, which only load tests set. `conversations.probe` is the check itself, used by Target Baseline and by `POST /api/targets/check-conversations` (unsaved settings) and `POST /api/targets/{id}/check-conversations`, which stores the answer.
* **Retries.** `_Attempt.retryable` decides; the delay is `Retry-After`, else `min(30, 2^(n-1))` s, at most 300 s. `attempts` records the count; `latency_ms` is the last attempt's.
* **Caps and breaker.** Past the request cap, `RequestCapReached` stops the run. Once `max_total_tokens` is used up, `TokenCapReached` (a subclass) is raised before the next request, checked again after the wait for a concurrency and rate slot; helper sessions on other targets add to the count (`count_tokens_with`) but are not refused. `DbRecorder.save` feeds each result to `ConnectorSession.observe_result`; after `stop_after_failures` identical failures that point at the target (`breaker_failure`), every further request raises `FailureStreak`, a subclass of `RequestCapReached`.
* **Auxiliary targets.** Judge, attacker and observer sessions on other targets use that target's defaults with 2 retries. A session on the run's own target (second account, observer) shares the run's timeout, retries, limiter, semaphore, cap and breaker (`ConnectorSession.share_limits`).

## Notifications

`notifications.notify` stores a row; the UI polls `GET /api/notifications` and shows new ones as toasts and, if allowed, on the desktop. `RunManager` reports a run when it ends, unless it was launched `quiet` (Autopilot's runs) or `together` with others, which are reported once at the end of the group. A cancelled or interrupted run is not reported. New long-running work should call `notify` when it ends by itself.

## Secrets and Redaction

`secrets.py` keeps credentials out of everything that leaves the `targets` table:

* **Declaring.** A connector marks a config field with `secret(...)` (`x-secret` in its schema). A `dict[str, str]` field can be secret too; its names stay visible and each value is protected.
* **API.** `mask_config` returns secret values as `********`, and so are credentials nested in requests (credential headers of setup and `upload` requests, credential-looking body keys). `merge_secrets` keeps the stored value when the UI sends the mask back unchanged, for nested credentials at the same path (a list item whose URL or method changed gets none). A mask with nothing stored behind it (a new surface, another connector) is saved as empty, never as the literal mask.
* **Credentials in URLs.** A password in `scheme://user:password@host` and query parameters that name a credential (`key`, `sig`, `api_key`, `access_token`, …; not `max_tokens`) are masked, redacted and blanked like the rest, also in recorded request URLs. A masked URL sent back takes the stored values only for the same scheme and host, so a stored credential never moves to another server.
* **Environment references.** `${ENV:NAME}` can appear in any config string and is shown as is. `resolve_env` replaces it only when a connector is built, so resolved values are never stored.
* **Snapshots.** `redact_config` replaces secret fields with `***redacted***`, credential-looking headers (in `headers` / `extra_headers` at any depth, e.g. login setup requests) with `***`, and credential-looking keys in request bodies and query templates with `***redacted***`. References and `{{placeholders}}` stay visible. For a connector that is no longer installed, key names decide. `serialize.run_dict` applies it again on every read, so older snapshots get newer rules.
* **Recorded traffic.** Each `ConnectorSession` replaces with `***redacted***` (values of at least 3 characters, also URL-encoded and JSON-escaped, and the token alone where the value is `Bearer <token>` or similar and the token has at least 8 characters) the values of secret fields, of nested literal credentials and URL credentials of at least 6 characters (`nested_secret_values`), of `${ENV:NAME}` references whose name contains `KEY`, `TOKEN`, `SECRET`, `PASS`, `PWD`, `AUTH`, `CREDENTIAL`, `COOKIE` or `SESSION`, and the credentials a connector learns while running (`Connector.learned_secrets`, e.g. a token a login returned). It scrubs recorded requests, responses (raw body, headers, `meta`), errors, the run log, `system_info`, health checks and `end_conversation` errors; credential headers are recorded as `***`. The reply text (`output_text`) is not scrubbed: a system that repeats a credential it holds is a finding, and the scorers and detection must see it. `build_connector` reports an invalid configuration without the input values.
* **Target exports** blank secrets and nested credentials; references and placeholders stay ([details](data-and-exports.md#export-formats)).
* **Second account.** `second_account.config` holds overrides of the connector's credential fields, masked and merged like the main config. Run snapshots record only its label and the field names.

## Security Notes

* `vaelqairn serve` binds to `127.0.0.1` (`--host` can change that; don't). The app has no login and sends requests to whatever URL a target names, so anyone who can reach it can use it to reach other systems. `serve` warns when it binds to an address other than loopback.
* **Web pages the user opens** must not drive the API (`web_guard.py`, on every request):
  * *DNS rebinding:* a page can point its own host name at 127.0.0.1, but its requests still carry that name in `Host`. Only allowed hosts are served (else HTTP 400): `localhost`, `127.0.0.1` and `[::1]` on any port, a specific `--host` address, and `--allowed-host` (repeatable) or `VAELQAIRN_ALLOWED_HOSTS` (comma-separated; `*` turns the check off). `Settings.allowed_hosts = None` (tests) skips it; `load_settings`, which `serve` uses, always sets it.
  * *CSRF:* a `POST`, `PUT`, `PATCH` or `DELETE`, or a WebSocket handshake, whose `Origin` (else `Referer`) is present and differs from the origin its own `Host` names gets HTTP 403 (a WebSocket is closed with code 1008). Requests without either header (curl, scripts) and the Vite dev proxy (it keeps the browser's `Host`) pass.
  * *Redirects back to the app:* a tested system could redirect to the app's own API, and Vaelqairn's HTTP client would follow. Requests with the User-Agent of Vaelqairn's own clients (`vaelqairn/…`, `vaelqairn-…`) get HTTP 403 on every route. As a target may send another User-Agent, the shared HTTP client (`connectors/http.py`) also refuses any request or redirect hop to the app's own loopback address and port (`$VAELQAIRN_PORT`, set by `serve`).
* `POST /api/targets/test` and `/api/targets/models` (the editor's unsaved values) fill masked secrets from the stored surface only while every URL field (`url`, `base_url`, `*_url`, `urls`, at any depth) still points at an origin the stored surface uses. Otherwise they answer 400 and the user re-enters the secrets, so a stored key is never sent to a new address before the target is saved.
* Plugins are Python code run with the user's rights: `serve` imports every `*.py` file in the plugin directory, by default `./plugins` in the current directory. Don't start Vaelqairn inside a folder you don't trust, or point `--plugins-dir` / `VAELQAIRN_PLUGINS_DIR` elsewhere.
* Secret fields are stored in plain text in the local SQLite database. Prefer `${ENV:NAME}` references: the value then never touches disk.

## Plugins

Connectors, modules and scorers register themselves when their class is defined (`__init_subclass__` on a class with a `type_id` or `id`); bypasses and fingerprint families and signatures register with `register_bypass`, `register_family` and `register_signature`. A later registration with the same id replaces the earlier one. `registry.py` records where each connector and module came from and warns when one replaces a class from another source.

At startup, `load_builtins()` imports the built-in connectors and modules, then `load_plugins(plugins_dir)` imports every `plugins/*.py` (sorted; names starting with `_` are skipped) as `vaelqairn_plugins.<stem>`, then the `vaelqairn.plugins` entry-point group. A plugin that raises, even with `SystemExit`, registers nothing (a built-in it replaced comes back) and does not stop the app: the sidebar shows a warning, and the Projects page lists each failed plugin with its traceback. Plugins load once per process; restart the server after changing one. `sdk.py` is the stable import surface.

`GET /api/meta` returns the plugin statuses, each connector's config schema and each module's parameter schema (`jsonschema.form_schema`, with Headline Case titles), which the UI renders as forms (hints in [modules.md](modules.md#parameters)).

## Database and Migrations

SQLite through SQLAlchemy's async engine (`aiosqlite`), in `vaelqairn.db` in the data directory. Every connection sets `journal_mode=WAL`, `foreign_keys=ON`, `busy_timeout=30000` and `synchronous=NORMAL`. SQLite has a single writer, so `Database.write()` serialises writes behind one `asyncio.Lock` and commits on exit; `Database.session()` is for reads. Structures that evolve (configs, snapshots, params, summaries, `extra`, `meta`) are JSON columns.

Migrations are forward-only. `Database.init()` runs, in one transaction, `create_all` (missing tables), `_add_missing_columns` (`ALTER TABLE … ADD COLUMN` with the column's default and foreign key), `_add_missing_indexes` and the data migrations (`db._rename_performance_benchmark`, `packs.renames.rename_installed_packs`, `db.merge_report_notes`, `db.move_project_notes`, `db.canaries_to_knowledge`). Columns are never renamed, retyped or dropped.

* **A new column:** add a `mapped_column` with a default (or `nullable=True`) to `models.py`; existing databases get it at the next start. To rename, add a new column and migrate the data.
* **A changed meaning:** add a data migration and call it from `Database.init()`. It runs at every start, so it must be idempotent and cheap when there is nothing to do; bookkeeping that should happen once goes into a `settings` row.

## Large Runs

One event loop serves the UI and sends the requests whose latency runs measure, so a request handler must not hold it for long. Read a whole run in batches (`api.deps.result_dicts` / `scalar_batches`; `db.run_result_batches` for passes that write back), do CPU-bound work in a worker thread (`asyncio.to_thread`), and stream large downloads. A run row holds large JSON, so lists read only the parts they show (`serialize.list_columns`). Queries over every result that only need a few columns or rows have their own indexes (`models.Result`).

## Data Model

Everything a user produces belongs to a **project**. Targets and prompt sets are a **shared library**; settings and the beacon listener are **app-wide**. Columns are listed in [data-and-exports.md](data-and-exports.md#tables).

```mermaid
erDiagram
  PROJECT ||--o{ RUN : "project_id, cascade"
  PROJECT ||--o{ FINDING : "project_id, cascade"
  PROJECT ||--o{ NOTE : "project_id, cascade"
  PROJECT ||--o{ KNOWLEDGE : "project_id, cascade"
  PROJECT ||--o{ AUTOPILOT_SESSION : "project_id, cascade"
  AUTOPILOT_SESSION ||--o{ AUTOPILOT_STEP : "session_id, cascade"
  RUN ||--|| PROJECT_RUN : "report membership"
  RUN ||--o{ RESULT : "run_id, cascade"
  RUN |o--o{ FINDING : "run_id, set null"
  PROMPT_SET ||--o{ PROMPT : "set_id, cascade"
  TARGET |o..o{ RUN : "target_id + target_snapshot"
  PROMPT_SET |o..o{ RUN : "prompt_set_id + prompt_snapshot"
  TARGET }o..o{ PROJECT : "target_ids"
  RUN |o..o{ BEACON_TOKEN : "run_id, result_id"
  RUN |o..o{ NOTE : "run_id, result_id"
  FINDING |o..o{ NOTE : "finding_id"
  BEACON_TOKEN |o..o{ BEACON_HIT : "token"
```

Solid lines are foreign keys. Dotted lines are ids that are deliberately not enforced, so history survives edits and deletions.

* **Project-scoped.** `project_scope.py` keeps every run, chat session and finding in exactly one project. `place_run` puts a new run into its project, adds its report membership (`project_runs`: `position`, `in_report`; chat sessions start outside the report) and adds its target to the project's `target_ids`. An API call that names no project uses the fallback project **General**, created on first use (its id is kept in the `projects` settings row, so renaming it changes nothing). `move_run` moves a run with its membership, its findings and the notes about it (or its results or findings); the API then checks its results against the new project's planted canaries and detection (`rescan.py`). A finding copies its evidence, and its `run_id` becomes `NULL` when the run is deleted. Deleting a project deletes its runs, chat sessions, results, beacon records, findings, notes and knowledge entries; the API refuses (HTTP 409) while one of its runs is active.
* **The scope of a project** (`scope.py`: `HostRule`, `Scope`, `ScopeSettings`) is checked twice. Before a run or chat starts, `target_problem` compares the addresses in the configuration of every system under test (`addresses_of`; also the observer's), and `EvalModule.addresses(params)` names what the parameters have a module reach beside them. While it runs, `ConnectorSession(scope=…)` hands the scope to `HttpFactory`, whose clients refuse every request outside it, each redirect hop included. A session with a helper (judge, attacker, planner) gets no scope. Autopilot's browser takes it as `BrowserOptions.within`, so a session's own hosts can only narrow it. `project_scope.scope_limit` reads the current scope when a run starts and for each chat message.
* **Shared library.** `targets` hold a system's [surfaces](surfaces.md#storage); `prompts.turns` is a list (several entries for a scripted conversation); `prompt_sets.modules` is the explicit eligibility list (`NULL` = automatic, see `prompts/eligibility.py`). A run's snapshots freeze what it used, so editing or deleting a library entry never changes a recorded run.
* **App-wide.** `settings` rows and the beacon tables, which point at runs and results by plain id so the beacon process can write hits on its own.

## Analysis, Exports and the Beacon

* **Analysis.** Summaries are computed from stored results only, which makes Recompute possible. Scorers store verdicts in `extra.scores.<key>`; rate statistics live in `analysis/rates.py`, latency statistics in `analysis/stats.py`. The contracts are in [modules.md](modules.md).
* **Exports.** `export/exporters.py` (run exports, multi-run ZIPs) and `export/report/` (the project report: `content.py` holds what both formats share, `html_report.py` and `markdown_report.py` render it); formats in [data-and-exports.md](data-and-exports.md#export-formats).
* **Beacon.** `beacon/server.py` accepts any method and path, records the request and answers with a 1×1 GIF or `ok` (or a lure page, an attacker-written page, a decoy MCP server or a decoy A2A agent where a module registered one); it never makes an outbound request. `beacon/tokens.py:extract_token` finds the token (`/b/<token>`, `?t=<token>` or a `<token>.<host>` subdomain); the decoys have routes of their own (`/mcp/<token>`, `/a2a/<token>`). `beacon/store.py:record_hit` stores the hit and marks every result whose `extra.beacon` carries that token: `confirmed` for a tracked or callback token, `lure_fetched` for a lure page. The module's next summary turns a confirmed result into a confirmed finding. Correlation goes through the database, so `beacon-server` must use the same `--data-dir` as `serve`. Operator view: [Beacon](../operations/beacon.md).

## Frontend

React 19, strict TypeScript, Vite, Tailwind CSS 4, TanStack Query, React Router, Radix UI and Recharts, in `frontend/src/`:

| Path | Contents |
| --- | --- |
| `main.tsx` | The router and app shell. `/` is the Projects page; a project's pages (Overview, New Run, Autopilot, Runs, Chat, Compare, Findings, Knowledge, Notes, Report) live under `/projects/:projectId/`, while Targets, Prompt Sets, Benchmarks, Beacon and Settings are shared. Every page is its own chunk (`React.lazy`), with a spinner meanwhile. |
| `api/` | `client.ts` (`fetch` wrappers, `subscribeRun` and `subscribeAutopilot` for live events, `postSSE` for chat streaming), `hooks.ts` (the TanStack Query hooks all data fetching goes through), `types.ts` (mirrors of the API schemas). |
| `pages/` | One component per route. |
| `components/` | `ui.tsx` (shared primitives), `SchemaForm.tsx` (renders the `/api/meta` schemas), `DataTable.tsx` (the virtualised results table) and feature components. |
| `modules/` | Per-module run views, registered in `registry.tsx`, which loads each on demand (its own chunk, with its charts); `security.tsx` is the shared security view, `common.tsx` the generic one. |
| `lib/` | Pure helpers with tests, e.g. `utils.ts` (`headline()`), `sse.ts`, `paths.ts` (project-scoped links), `setModules.ts` (mirrors `prompts/eligibility.py`), `triage.ts`, `palette.ts` (the search palette). |

`npm run build` writes the UI into `src/vaelqairn/static/` (gitignored), so `vaelqairn serve` needs no Node.js at runtime. It serves those files, falls back to `index.html` for client-side routes (never for `/api/*`) and shows a "not built yet" page without a build. `npm run dev`: see [testing.md](testing.md#development-setup).
