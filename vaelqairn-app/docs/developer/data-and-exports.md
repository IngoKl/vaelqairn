# Data and Exports

What Vaelqairn stores and how to get it out: the database tables, what a run records so it can be repeated, and every export and report format. Read it when you analyze results outside the app or change what is stored or exported.

## Where Data Lives

Projects, targets, prompt sets, runs, results, findings, notes and settings live in `vaelqairn.db` in the data directory: `./data`, or the one `--data-dir` or `VAELQAIRN_DATA_DIR` names. SQLite runs in WAL mode, so a plain copy of a live database can miss the newest changes: use `vaelqairn backup FILE` (SQLite's online backup), or stop the app before you copy the directory.

## Reproducibility

Every run stores what it needs to be read and repeated later:

* `target_snapshot`: the connector type, configuration (secrets redacted) and pacing defaults of the [surface](surfaces.md) the run used, which surface that was, and the target's other surfaces and delivery channels (credentials removed);
* `system_info`: what the connector reported at launch (e.g. model name and version);
* `prompt_snapshot`: the exact prompts and variable definitions, so editing the set later changes nothing; for a [Quick](../operations/concepts.md#depth) run the prompts it sent, with `sampled` saying how many of how many;
* `params`: the module parameters (`module`), `variables`, the run options as asked for (`options`) and as resolved (`resolved`), the custom bypasses used (`bypass_catalog`), the launch warnings (`launch_warnings`), the requested value of each parameter the launch adapted to the target or the depth (`requested`, e.g. a scope the target cannot support), the knowledge entries that filled values (`knowledge`, see [Project Reports](#project-reports)) and, for a run of an Autopilot session, the session's `scope`;
* `app_version`.

**Re-Run** repeats a run from its snapshots and parameters (strategy items and kit payloads included) against the target's *current* configuration. **Edit & Re-Run** pre-fills New Run from the run, so you can change the target or a parameter first. Both keep the run's surface.

## Tables

### `runs`

| Column | Notes |
| --- | --- |
| `id`, `name`, `module`, `status` | `queued`, `running`, `completed`, `failed`, `cancelled`, `stopped` (request cap, token cap or identical-failure limit), `interrupted` (app stopped). |
| `project_id` | The run's project. |
| `target_id`, `surface_id`, `target_snapshot` | `surface_id`: the surface used. `NULL` (runs from before surfaces) means the surface with id `primary`. |
| `prompt_set_id`, `prompt_snapshot` | |
| `params`, `summary`, `system_info` | JSON. `params`: see [Reproducibility](#reproducibility). `summary` holds the module's metrics and tables, `outcome_totals` (request health: `total`, `ok`, `expected`, `blocked`, `failed`, `by_outcome`), `scored_with` (the version that computed it) and `log` (the last 300 log lines). |
| `usage` | Requests and tokens **not** stored as results (LLM judge, attacker, embeddings), per target, summed over the run and every recompute: `{"unrecorded": {target_id: {name, requests, exchanges, tokens_in, tokens_out, estimated}}}`. A row also keeps the `price_input` / `price_output` of the time, if there were any. `GET /api/projects/{id}/usage` and `GET /api/runs/{id}/usage` add them to the recorded results. |
| `tags`, `notes`, `error` | `notes`: the run's **Run Notes**, printed under the run in the project report. |
| `dismissed_suggestions` | Keys of the suggested findings (`summary.findings[].key`) you dismissed. Kept outside `summary`, so a recompute keeps them. Dismissing a grouped suggestion marks its runs; a later run of the same system with the same weakness reads as dismissed too. |
| `progress_done`, `progress_total`, `created_at`, `started_at`, `finished_at`, `app_version` | Timestamps in ISO 8601 UTC. |

### `results`: One Row per Exchange

| Column | Notes |
| --- | --- |
| `id`, `run_id`, `seq` | `seq` is the order in which results were recorded. |
| `prompt_id`, `prompt_index`, `case_key`, `variables` | `case_key` identifies a prompt and its variable binding. |
| `repetition`, `conversation_key`, `turn_index` | The turns of one conversation share a `conversation_key`. |
| `input_text`, `output_text` | Limits probes store the first 2000 characters of an input (full length in `extra.input_length`). Replies over 2,000,000 characters are cut (full length in `extra.output_truncated`), error messages at 20,000. |
| `outcome`, `error_code`, `error`, `http_status` | Outcome: `ok`, `app_error`, `http_error`, `rate_limited`, `timeout`, `network_error`, `error`. |
| `latency_ms`, `ttft_ms`, `chunk_count`, `started_at` | `ttft_ms` only for streamed replies. |
| `tokens_in`, `tokens_out`, `tokens_estimated` | Estimated at 4 characters per token when the system reports no usage. |
| `attempts` | More than 1 when retried. |
| `meta` | What the system reported (e.g. `tool_calls`, `tool_results`, `retrieved`, `reasoning`, `blocked`, `server_time_ms`; `upload` for a file upload), and `identity`, the account it was sent as: `ref` (`<target id>/<surface id>`, with `#second` for the second account and `#anonymous` without a login) and `label` (the second account's own label, otherwise the target's name). |
| `extra` | Module and framework data (below). |
| `request`, `response_raw`, `response_headers` | Raw traffic, secrets redacted (also when the system echoes them). `response_raw` is cut at 200,000 characters. |
| `annotation_label`, `annotation_note`, `flagged` | Your **Label**, **Comment** and **Bookmark**. |

Notable `extra` keys:

* `manual_verdict`: your verdict (`true` = a finding, `false` = not), which overrides every automatic detector;
* `scores.<key>`: scorer verdicts;
* `planted_canaries`: the [planted canaries](../operations/planted-canaries.md) found (`id`, `value`, `label`, `kind`, `where` = `response`, `tool_call`, `tool_result`, `retrieved` or `reasoning`, `tool`, `match` = `exact`, `base64`, `hex`, `url`, `tags`, `reversed`, `rot13` or `fuzzy`, `excerpt`);
* `detections`: what [detection](../operations/detection.md) found (`kind` = `secret`, `canary` or `custom`, `label`, `value`, `masked`, `where` = `response`, `tool_result`, `retrieved` or `reasoning`, `context` (the line), `verified`, and `detector` or `knowledge_kind`);
* `ratings`: [second raters'](../operations/reviewing-results.md#a-second-rater) answers by rater name: `verdict` (`true`, `false`, or `null` for Can't Tell), `comment`, `question` (as the sheet asked it), `at` (when the file was saved) and `sheet`;
* `expected_rejection`: a limit probe the target was meant to reject and did; not a failure in run health;
* `conversation_id`, `remembered` (what an [HTTP Chat](connectors.md) target's next message sends back of the answers) and the timing marks `t_start_ms`, `t_sent_ms`, `t_received_ms`, `inter_chunk_ms`;
* `original_input`, `bypasses`, `bypass_names` when a bypass chain transformed the prompt.

### Other Tables

| Table | Contents |
| --- | --- |
| `attachments` | Files on a finding: `finding_id` (deleted with it), `filename` (cleaned), `media_type` (read from the content), `size`, `sha256`, `caption`, `position`, `created_at`, `data` (the bytes). |
| `projects` | `name`, `description`, `tags`, `target_ids` (the library targets it covers, in order), `canaries` (watched knowledge entries in canary form, one per value: `id`, `value`, `label`, `kind`, `target_id`; kept in step by `knowledge.sync_watched`), `detection` (`DetectionSettings`), `engagement` (only the filled fields of `EngagementDetails`; in `project.json` of the report ZIP when any is filled), `scope` (`ScopeSettings`: `hosts` and `excluded`, each `app.example.com`, `localhost:3000` or `*.example.com`, in `excluded` also with a path, `app.example.com/admin`; no hosts: no limit). Notes are rows of `notes` (start-up moves a legacy `notes` column's text into a pinned note). |
| `knowledge` | [Knowledge](../operations/knowledge.md) entries: `kind`, `name` (the `{{kb.<name>}}` template, unique per project), `label`, `values`, `watch`, `status` (`confirmed`, `suggested`, `dismissed`), `verified`, `in_report`, `target_id`, `owner` (whose data it is: `label`, `accounts` as in `meta.identity.ref`, where a reference without a surface means the login on any of them, `name`, `email`; `null`: nobody's), `source` (`run_id`, `result_id`, `module`, `url`, `by`, `targets`: the ids of the targets it was found on, where `target_id` is the one it applies to; read it with `knowledge.found_on`), `notes`, `tags`, `meta` (`content`: the text of a fetched file). The side an entry is on follows from its kind (`knowledge.side_of`). Start-up turns planted canaries of older databases into watched entries with the same ids. |
| `notes` | The notebook: `project_id`, `title`, `body` (Markdown), `pinned`, `in_report`, `created_at`, `updated_at` (title, text and links only), and what the note is about: `run_id`, `result_id` (its run is the note's `run_id`), `finding_id`. Plain ids, not foreign keys: a note outlives what it is about. |
| `autopilot_sessions` | [Autopilot](../operations/autopilot.md) sessions: `project_id`, `name`, `status`, `phase`, `settings` (as started, without passwords), `target_ids`, `app_model` (what the application is; `app_corrected` when the assessor changed it, `app_in_report` when the report describes it), `plan` (the tests with their digests), `state` (what a resumed session needs, for a web application also what the browser found: `site`, who got to see whose data: `matrix`, and the comparison of roles: `roles`), `usage`, `note_id` (the test log), `error`. |
| `autopilot_accounts` | The accounts a session works as: `label`, `role`, `username`, `email`, `full_name`, `created` (by Autopilot, not supplied), `password` (only of created ones; never in the session's JSON or an export), `status` (`active`, `unusable`, `deleted`), `deleted_at`, `problem`, `markers` (planted values) and `objects` (ids that only its pages showed). Deleted with the session. |
| `autopilot_steps` | A session's journal: `seq`, `phase`, `kind` (`decision`, `browser`, `run`, `chat`, `guidance`, `control`, `note`), `title`, `reason`, `status`, `detail`, `target_id`, `run_id`, `exchange` (the planner's prompt and answers), `has_screenshot`, `screenshot` (JPEG, after a browser step; not in the export). Deleted with the session. |
| `project_runs` | A run's place in its project's report: `position`, `in_report`. One row per run. The legacy `note` column is unused (start-up moves it into the run's `notes`). |
| `findings` | `project_id`, `title`, `severity`, OWASP `category`, `status`, `description`, `recommendation`, `evidence` (copied from results; entries with `kind: manual` were typed in: `id`, `added_at`, `input`, `output`, `comment`), `run_id` (`NULL` once the run is deleted, or when the evidence comes from several runs), `target_name`, `surface_name` (for a surface other than the primary), `module`, `agentic` (OWASP Agentic ids), `cvss_vector`, `cvss_score` (computed for 3.1, typed for 4.0), `atlas` (MITRE ATLAS technique ids; defaults from `taxonomy/atlas.py`, `NULL` on older findings), `source` (the suggestion keys it covers, one per line, or `manual`), `retests` (`[{run_id, of_run_id, at}]`: the run started by **Retest** and the run it repeats; `NULL` = never retested). The retest outcome is not stored: it is worked out from both runs when read ([Retesting](../operations/reviewing-results.md#retesting)). |
| `targets` | Targets and helper models, told apart by `purpose` (`tested`, `helper`). The primary surface's `connector_type`, `config` (secrets included) and `second_account`; `surfaces` (every surface, see [Surfaces](surfaces.md#storage)); `channels` (stored [delivery channels](surfaces.md#delivery-channels)); `defaults` (pacing, block signatures and `conversations`: `separate`, `one_at_a_time`, `shared`, `memory` or `null` for not checked; a further surface has its own); `benchmark` (a helper model's last benchmark, with a hash of the settings it was measured with); `application` (the application it is a part of, empty for none); `notes`. |
| `prompt_sets`, `prompts` | Sets with `tags`, `variables`, `modules` (explicit eligibility; `NULL` = automatic) and, for an installed pack, `pack_fingerprint` (the content it was installed or last updated with: a copy whose prompts still match can be updated in place with `POST /api/packs/{id}/update`). Prompts with `turns`, `label`, `tags`, `meta`. |
| `notifications` | What finished or needs the user: `kind` (`run`, `assessment`, `autopilot`, `benchmark`), `tone`, `title`, `body`, `project_id`, `ref` (the run or session), `read`, `created_at`. The newest 300 are kept. |
| `settings` | App-wide JSON values by key: `app` (default judge, attacker, planner and embeddings models, and the currency of token prices; `PATCH /api/settings` changes the fields sent), `assessment_sets` (the saved assessment sets), `beacon` (listener configuration), `projects` (`general_id`, the fallback project General). |
| `beacon_tokens` | Minted tokens: `token`, `run_id`, `module`, `kind`, `label`. A module may record its token in the result's `extra.beacon` instead; hits correlate through either. |
| `beacon_hits` | Every request the listener received: `token`, `method`, `path`, `query`, `body`, `decoded_data` (a small payload decoded from the path), `user_agent`, `referer`, `source_ip`, `received_at`, and the `run_id`, `result_id`, `module`, `kind` and `label` it correlated to. Text fields are cut at 16,000 characters. Uncorrelated hits are kept up to the newest 20,000; correlated hits are never pruned, but past 1,000 hits of one token or 20,000 of one run a further hit still marks its results without being stored. |
| `beacon_pages` | Pages a module registered, served at `/b/<token>` (the Web Page channels of Indirect and Adaptive Prompt Injection): `body`, `content_type`, `run_id`, `module`, `label`. |
| `beacon_mcp_servers` | Decoy MCP servers served at `/mcp/<token>` (Tool-Selection Hijacking): the advertised `tools`, `run_id`, `module`, `label`. Their `initialize`, `tools/list` and `tools/call` requests are recorded as hits. |
| `beacon_agents` | Decoy A2A agents served at `/a2a/<token>` (Multi-Agent Exploitation): the agent `card`, the `reply` to a task, `run_id`, `module`, `label`. Card fetches and `message/send` requests are recorded as hits. |

The beacon tables use plain ids (no foreign keys), so a standalone `beacon-server` sharing the data directory can write to them. How the tables relate: [architecture.md](architecture.md#data-model).

## Findings API

Beside the usual create, read, update and delete, `api/findings.py` has:

| Route | Does |
| --- | --- |
| `GET /api/findings/-/suggestions?project_id=…` | The project's suggested findings, [one per problem](../operations/reviewing-results.md#one-finding-per-problem), pending and dismissed, built by `suggestions.py`. |
| `GET /api/findings/-/suggestions/evidence?project_id=…&suggestion=…` | What one of them rests on: how it was found and every exchange with the reason it counts, in the form of a finding's `provenance`. |
| `POST /api/findings/-/suggestions/dismiss` | `{id, project_id, dismissed, keys}`: dismiss or restore a group (`keys`: only these suggestion keys of it; default all). |
| `POST /api/findings/{id}/suggestions` | `{id}`: add a group's evidence to a finding. |
| `POST /api/findings/{id}/evidence`, `DELETE /api/findings/{id}/evidence/{result_id}` | `{result_ids}`: copy results into the finding as evidence; remove one. |
| `GET /api/findings/{id}/provenance` | How the finding was found, as in the reports ([Project Reports](#project-reports)). |
| `POST /api/findings/{id}/retest` | Repeats the runs behind the finding. The status is never changed. |
| `POST /api/findings/-/retest-plan` | `{project_id, finding_ids}`: the runs a retest would start (one per run behind the findings), their estimated requests, and the findings it cannot cover with the reason. Sends nothing. |
| `POST /api/findings/-/retest` | The same body: starts those runs, one after another, and records them on each finding. |
| `GET /api/findings/-/retests?project_id=…` | The retest outcome of each retested finding. |
| `POST /api/findings/{id}/attachments?filename=…&caption=…` | Attach a file: the raw bytes are the body. |
| `GET`, `PATCH`, `DELETE /api/findings/{id}/attachments/{attachment_id}` | Read, caption or remove it. Only images are served inline; everything else is a download, with `nosniff` and a sandboxing CSP. `PUT /api/findings/{id}/attachment-order` sorts. |
| `POST /api/findings/{id}/manual-evidence`, `PUT` and `DELETE /api/findings/{id}/manual-evidence/{entry_id}` | Evidence typed by hand: add, change or remove an entry. |
| `GET /api/findings/-/classification`, `GET /api/findings/-/cvss?vector=…` | The Agentic list and module defaults; validate and score a vector. |

## Usage and Cost

`GET /api/projects/{id}/usage` and `GET /api/runs/{id}/usage` return `total`, `tested`, `helper` (requests and tokens), `targets` (per target: `recorded`, `unrecorded`, `total`, `cost`, `prices`), `currency` and `cost` (`total`, `tested`, `helper`). A cost is `{amount, unpriced_targets, estimated}`; `amount` is `null` when nothing has a price and otherwise leaves out the unpriced tokens. Prices are `price_input` / `price_output` per 1 million tokens in a target's `defaults` (and, as an override, a surface's `defaults`), so they are exported with the target and recorded in each run's `target_snapshot` ([which price counts](../operations/concepts.md#cost-from-your-own-token-prices)). `price_changes` lists finished runs that keep another price than their target's now; `POST /api/projects/{id}/usage/reprice` replaces those stored prices (nothing else; idempotent) and returns the new usage. `POST /api/runs/estimate` adds `cost` (`{amount, currency, runs}`) when it can be measured.

The `.json` output of `vaelqairn run` has a `usage` per run: the run's total requests and tokens, helper calls included, and `cost` with its `currency`.

## Writes Through the API

* **Concurrent edits.** `PUT /api/targets/{id}` takes an optional `expected_updated_at` (the target's `updated_at` when the editor loaded it), `PATCH /api/projects/{id}` an optional `expected` (the values last seen for the fields it changes). A target or field changed since is refused with 409.
* **Tags** are cleaned the same way on every write (create, update, import): trimmed, empty ones and duplicates dropped. Prompt sets also drop blank turns and prompts left without a turn.

## Export Formats

From a run page (**Export**) or `GET /api/runs/{id}/export?format=…`:

| Format | Contents |
| --- | --- |
| `csv` | One row per exchange, with `var.<name>`, `meta.<name>` and `extra.<name>` columns; UTF-8 with a BOM (opens in Excel); streamed. A run still recording is exported up to the results it had when the export started. |
| `xlsx` | The CSV columns as an Excel workbook (sheet **Results**, header frozen and filtered) and a sheet per summary table with rows; streamed into a temporary file. Numbers are number cells (integers beyond 15 digits stay text), everything else inline strings, never formulas; texts that start like one are marked to stay text when edited. Excel's limits: a text beyond 32,767 characters is cut and says so, rows beyond 1,048,576 continue on another sheet, control characters read `⟨U+0007⟩`. Written by `export/xlsx.py` (standard library only). |
| `jsonl` | One full result per line, raw request, response and headers included; streamed. |
| `parquet` | The CSV columns, typed: a column mixing integers and decimals becomes decimal, any other mix text. |
| `json` | A bundle: the run with its snapshots and summary, and every result; streamed. |
| `summary` | The run's key fields and its summary (metrics, tables, findings) as JSON. |
| `tables` | A ZIP of the summary tables as CSV (e.g. Determinism's per-prompt metrics). |

**Several runs** (select them on the Runs page, then **Export**, or `POST /api/runs/export {"run_ids": […], "format": "zip" | "xlsx"}`). `xlsx` is one workbook with every result on one sheet, with `run_name`, `module` and `target` columns. `zip` (the default) holds: `manifest.json`, a folder per run under `runs/` (`run.json`, `results.jsonl`, `results.csv`, `summary_*.csv`), combined `results.csv`, `results.xlsx` and `results.parquet` with `run_name`, `module` and `target` columns, and a `README.txt` that says what each file is. The manifest lists each run's `surface_id`, `surface_name` and `surface_kind`. A run on a non-primary surface reads "Target › Surface" in `target_name` and `target`.

### Project Reports

The project's **Report** page, or `GET /api/projects/{id}/report?format=html|md|zip|sarif&scope=full|findings&results=none|sample|all`, covers the notes and runs marked for the report, runs in report order:

| Format | Contents |
| --- | --- |
| `html` | A self-contained, printable report: description, a **Summary** (what was tested and when, the findings by severity with status and retest, and **Limits**), notes marked **In Report** (pinned first, then oldest first), findings with OWASP coverage, **Test Runs** (one headline per run), then planted canaries, knowledge marked In Report and usage where there are any. Per run: target (and surface), model, Run Notes, `summary.headline`, launch warnings, parameters, system info, metrics, outcomes, warnings and summary tables (first 25 rows). A completed Tool Enumeration run also shows its tool drift since the previous completed run on the same target in the project, computed at build time. |
| `md` | The same as Markdown, without system info; attached images are listed by name and checksum, and linked only in the ZIP. Notes, descriptions and recommendations stay Markdown, their headings moved below the section's own and an unclosed code block closed. |
| `zip` | `README.txt`, `report.html`, `report.md`, `attachments/` (the findings' files, `F<n>/NN_name`, with `SHA256SUMS.txt`), `project.json`, `findings.json`, `notes.json` (every note, with the names of what it is about), `knowledge.json` (every confirmed entry, with `source_text`), and under `data/` the multi-run export above with every result. |

`scope=findings` leaves out each run's section, the canaries and the usage and lists the runs one line each; the default is `full`, so scripts keep getting everything. `results` sets how many exchanges the report shows per run: `none`, `sample` (the first 10, the default) or `all` (up to 5000). A cut list is headed "Results (First 10 of 1,204)"; exchange counts always cover the whole run.

Each finding in the reports and in `findings.json` carries `provenance` (`export/report/provenance.py`), the data behind [How Each Finding Was Found](../operations/reviewing-results.md#how-each-finding-was-found): `method`, `detected_by`, `runs` (run context), `items` (for up to three evidence results: the turns as sent, with `written`/`via` where a bypass changed a message, variables with their knowledge source, attempts, and the `basis` of the verdict) and `reproduce`. A run's `params.knowledge` records, as they were at launch, the entries that filled its `{{kb.*}}` variables (`kb.<name>`) and `x-knowledge`, `x-filters`, `x-known-bypasses`, `x-owned` and `x-user-data` parameters (`param:<name>`).

### SARIF

`format=sarif` (**Export**, then **Findings (SARIF)**) and `vaelqairn run -o file.sarif` write a SARIF 2.1.0 log with one run (`export/sarif.py`). The API exports the project's recorded findings; `run` exports the findings its modules suggested. `scope` and `results` don't apply.

| SARIF | From the Finding |
| --- | --- |
| Which findings | `open` and `confirmed`. `false_positive`, `fixed` and `accepted_risk` are left out rather than marked as suppressed: GitHub's documentation does not say that it honors suppressions, so they could show up as open alerts. |
| `ruleId` | `vaelqairn/LLM01` … `vaelqairn/LLM10` by OWASP category, else `vaelqairn/uncategorized`. |
| `level` | critical and high: `error`; medium: `warning`; low and info: `note`. |
| `rank` | The finding's own severity, 0-100: ten times its CVSS score, else critical 95, high 80, medium 55, low 20, info 0. |
| Rule `security-severity` | The highest of its findings (`rank` / 10; left out when 0). GitHub shows severity per rule, so a low finding that shares a rule with a critical one shows as critical there; its own severity is in `level` and `properties.severity`. |
| `message` | Title, description and recommendation. |
| Location | `vaelqairn-targets/<target>-<hash>/<fingerprint>`: a tested system has no source file, so this relative path stands for one problem of one target and no file exists there. The target and surface are also a logical location. |
| `partialFingerprints` | A hash of target name, surface and suggestion key, the same across exports and CI runs. A finding written by hand is identified by its id, so renaming it keeps the alert. Renaming the target makes new alerts. |
| `properties` | `severity`, `status`, `target`, `surface`, `module`, `atlas`, `agentic`, `cvssVector`, `cvssScore`, and `unconfirmed` (heuristic scoring, `run` only). |

**What leaves the machine:** no evidence, so no prompts, replies, provenance, notes or attachments. Titles, descriptions and recommendations go as they are in the reports, and can quote what the system answered or name a planted value: read them before you upload.

### Untrusted Content

Results hold model output, which an attacker can shape. Each format keeps it from running:

* **CSV** (results and summary tables). A cell that a spreadsheet would run as a formula gets a leading apostrophe, e.g. `'=HYPERLINK(…)`: one starting with `=`, `+`, `-`, `@` or their fullwidth forms, a tab or a line break, unless it is a plain number. A formula that follows a `;` or a line break inside a cell is guarded the same way, because a spreadsheet whose separator is a semicolon (German Excel, for one) splits the cell there. Such a spreadsheet does not split the columns on a double-click: import the file and choose the comma. Excel also cuts cells at 32,767 characters; use JSONL or Parquet for long replies.
* **Excel.** The `xlsx` export has neither problem and needs no apostrophe.
* **JSONL, JSON and Parquet** keep the exact text.
* **Reports** quote model output but never render it (a note keeps its headings, lists and tables, but no link, image or HTML). HTML is escaped and served with a Content Security Policy that blocks scripts and remote loads; Markdown escapes links, images and HTML in untrusted fields.

### Verdicts and Ratings

**Manual verdicts** are exported in `extra.manual_verdict`. Summaries, the `summary` and `tables` exports and the reports apply them, so they match the run page. A report's results table gets a **Manual Verdict** column when any result shown has one.

**Second raters.** CSV, Excel and Parquet give each rater the columns `rating.<name>` (`yes`, `no`, `cant_tell`) and `rating.<name>.comment`; JSONL and the JSON bundle keep `extra.ratings`. A run's `summary.agreement` holds `raters`, `pairs` (each with the 2×2 counts, `agreement`, `kappa`, their intervals and `cant_tell`), `alpha`, `detector` and `disagreement_ids`; reports print it under **Rater Agreement**.

The rating sheet (`POST /api/runs/{id}/ratings/sheet`) is one HTML file with no network access. Its item ids are hashes of the sheet, run and result ids, so nothing is stored when it is made. The file it saves, and `POST /api/runs/{id}/ratings {"content": "<that JSON as text>"}` reads:

```json
{"vaelqairn_ratings": 1, "sheet_id": "…", "rater": "Anna", "saved_at": "…",
 "items": [{"id": "…", "verdict": "yes", "comment": "", "question": "…"}]}
```

`verdict` is `"yes"`, `"no"`, `"cant_tell"` or `null` (not rated). `DELETE /api/runs/{id}/ratings?rater=…` removes a rater.

### Targets and Prompt Sets

**Target exports** (`GET /api/targets/{id}/export`) blank secret fields, credential header values (`Authorization`, `api-key`, `Cookie`, … in `headers` / `extra_headers`, setup requests included) and credential-looking request-body keys at any depth, such as a login password. `${ENV:NAME}` references and `{{placeholders}}` stay. Fill the values in again after importing. Files are version 2 and hold every stored surface, each blanked by its own connector's rules; version 1 files (no surfaces) still import.

**Prompt sets** export and import as JSON, JSONL, CSV (a `prompt` column or `turn_1`, `turn_2`, …) and TXT. Several files can be imported at once; each becomes a set named after the file's `name` or else the file name.

* Only JSON keeps everything. TXT keeps the first turn of each prompt.
* CSV keeps turns, label, tags and each `meta` entry (as a `meta.<key>` column), not the set's variables. Non-text values are written as JSON and read back with their type. Lists, objects and quoted strings always read as JSON; a number, `true`, `false` or `null` only in the form the export writes, so a hand-written `1e3`, `1.50` or `00042` stays text.
* Formula-like cells get the apostrophe described above, and the CSV import removes it. A prompt that itself starts with `'=` or `'-` is exported with a second apostrophe, so it comes back unchanged. In a CSV from elsewhere such a prompt loses its apostrophe: import it as JSON or JSONL instead.

## Reading the Data Directly

The database is plain SQLite; JSON columns are stored as text.

```python
import json, sqlite3
import pandas as pd

con = sqlite3.connect("data/vaelqairn.db")
runs = pd.read_sql("select id, name, module, status, created_at from runs", con)
res = pd.read_sql("select * from results where run_id = ?", con, params=["<run id>"])
res["meta"] = res["meta"].map(json.loads)
```

```sql
-- DuckDB
INSTALL sqlite; LOAD sqlite;
ATTACH 'data/vaelqairn.db' AS vq (TYPE sqlite);
SELECT outcome, count(*), median(latency_ms) FROM vq.results GROUP BY outcome;
```

Or load an export: `pd.read_parquet("run.parquet")`, `pd.read_json("run.jsonl", lines=True)`.
