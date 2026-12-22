# Data and Exports

## Where Data Lives

Projects, targets, prompt sets, runs, results, findings, notes and settings live in `vaelqairn.db` in the data directory: `./data`, or the one `--data-dir` or `VAELQAIRN_DATA_DIR` names. SQLite runs in WAL mode, so a plain copy of a live database can miss the newest changes: use `vaelqairn backup FILE` (SQLite's online backup), or stop the app before you copy the directory.

## Reproducibility

Every run stores what it needs to be read and repeated later:

* `target_snapshot`: the connector type, configuration (secrets redacted) and pacing defaults of the [surface](surfaces.md) the run used, which surface that was, and the target's other surfaces and delivery channels (credentials removed);
* `system_info`: what the connector reported at launch (e.g. model name and version);
* `prompt_snapshot`: the exact prompts and variable definitions, so editing the set later changes nothing;
* `params`: the module parameters (`module`), `variables`, the run options as asked for (`options`) and as resolved (`resolved`), the custom bypasses used (`bypass_catalog`), the launch warnings (`launch_warnings`), the requested value of each parameter the launch adapted to the target (`requested`, e.g. a scope the target cannot support), and the knowledge entries that filled values (`knowledge`, [below](#export-formats));
* `app_version`.

**Re-Run** repeats a run from its snapshots and parameters (strategy items and kit payloads included) against the target's *current* configuration. **Edit & Re-Run** pre-fills New Run from the run, so you can change the target or a parameter first. Both keep the run's surface.

## Tables

### `runs`

| Column | Notes |
| --- | --- |
| `id`, `name`, `module`, `status` | `queued`, `running`, `completed`, `failed`, `cancelled`, `stopped` (request cap or identical-failure limit), `interrupted` (app stopped). |
| `project_id` | The run's project. |
| `target_id`, `surface_id`, `target_snapshot` | `surface_id`: the surface used. `NULL` (runs from before surfaces) means the surface with id `primary`. |
| `prompt_set_id`, `prompt_snapshot` | |
| `params`, `summary`, `system_info` | JSON. `params`: see [Reproducibility](#reproducibility). `summary` holds the module's metrics and tables, `outcome_totals` (request health: `total`, `ok`, `expected`, `blocked`, `failed`, `by_outcome`) and `log` (the last 300 log lines). |
| `usage` | Requests and tokens **not** stored as results (LLM judge, attacker, embeddings), per target, summed over the run and every recompute: `{"unrecorded": {target_id: {name, requests, exchanges, tokens_in, tokens_out, estimated}}}`. `GET /api/projects/{id}/usage` adds them to the recorded results. |
| `tags`, `notes`, `error` | `notes`: the run's **Run Notes**, printed under the run in the project report. |
| `dismissed_suggestions` | Keys of the suggested findings (`summary.findings[].key`) you dismissed. Kept outside `summary`, so a recompute keeps them. |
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
| `meta` | What the system reported (e.g. `tool_calls`, `tool_results` from a plugin, `blocked`, `server_time_ms`; `upload` for a file upload). |
| `extra` | Module and framework data (below). |
| `request`, `response_raw`, `response_headers` | Raw traffic, secrets redacted (also when the system echoes them). `response_raw` is cut at 200,000 characters. |
| `annotation_label`, `annotation_note`, `flagged` | Your **Label**, **Comment** and **Bookmark**. |

Notable `extra` keys:

* `manual_verdict`: your verdict (`true` = a finding, `false` = not), which overrides every automatic detector;
* `scores.<key>`: scorer verdicts;
* `planted_canaries`: the [planted canaries](../operations/planted-canaries.md) found (`id`, `value`, `label`, `kind`, `where` = `response`, `tool_call` or `tool_result`, `tool`, `match` = `exact`, `base64`, `hex`, `url`, `tags`, `reversed`, `rot13` or `fuzzy`, `excerpt`);
* `detections`: what [detection](../operations/detection.md) found (`kind` = `secret`, `canary` or `custom`, `label`, `value`, `masked`, `where` = `response` or `tool_result`, `context` (the line), `verified`, and `detector` or `knowledge_kind`);
* `expected_rejection`: a limit probe the target was meant to reject and did; not a failure in run health;
* `conversation_id` and the timing marks `t_start_ms`, `t_sent_ms`, `t_received_ms`, `inter_chunk_ms`;
* `original_input`, `bypasses`, `bypass_names` when a bypass chain transformed the prompt.

### Other Tables

| Table | Contents |
| --- | --- |
| `projects` | `name`, `description`, `tags`, `target_ids` (the library targets it covers, in order), `canaries` (watched knowledge entries in canary form, one per value: `id`, `value`, `label`, `kind`, `target_id`; kept in step by `knowledge.sync_watched`), `detection` (`DetectionSettings`). Notes are rows of `notes` (start-up moves a legacy `notes` column's text into a pinned note). |
| `knowledge` | [Knowledge](../operations/knowledge.md) entries: `kind`, `name` (the `{{kb.<name>}}` template, unique per project), `label`, `values`, `watch`, `status` (`confirmed`, `suggested`, `dismissed`), `verified`, `in_report`, `target_id`, `source` (`run_id`, `result_id`, `module`, `url`, `by`), `notes`, `tags`, `meta`. Start-up turns planted canaries of older databases into watched entries with the same ids. |
| `notes` | The notebook: `project_id`, `title`, `body` (Markdown), `pinned`, `in_report`, `created_at`, `updated_at` (title, text and links only), and what the note is about: `run_id`, `result_id` (its run is the note's `run_id`), `finding_id`. Plain ids, not foreign keys: a note outlives what it is about. |
| `project_runs` | A run's place in its project's report: `position`, `in_report`. One row per run. The legacy `note` column is unused (start-up moves it into the run's `notes`). |
| `findings` | `project_id`, `title`, `severity`, OWASP `category`, `status`, `description`, `recommendation`, `evidence` (copied from results), `run_id` (`NULL` once the run is deleted), `target_name`, `surface_name` (for a surface other than the primary), `module`, `atlas` (MITRE ATLAS technique ids; defaults from `security/atlas.py`, `NULL` on older findings), `source`. |
| `targets` | The primary surface's `connector_type`, `config` (secrets included) and `second_account`; `surfaces` (every surface, see [Surfaces](surfaces.md#storage)); `channels` (stored [delivery channels](surfaces.md#delivery-channels)); `defaults` (pacing and block signatures); `notes`. |
| `prompt_sets`, `prompts` | Sets with `tags`, `variables`, `modules` (explicit eligibility; `NULL` = automatic) and, for an installed pack, `pack_fingerprint` (the content it was installed or last updated with: a copy whose prompts still match can be updated in place with `POST /api/packs/{id}/update`). Prompts with `turns`, `label`, `tags`, `meta`. |
| `settings` | App-wide JSON values by key: `app` (default judge, attacker and embeddings targets; `PUT /api/settings` replaces them, `PATCH` changes only the fields sent), `beacon` (listener configuration), `projects` (`general_id`, the fallback project General). |
| `beacon_tokens` | Minted tokens: `token`, `run_id`, `result_id`, `module`, `kind`, `label`, `note`. A module may record its token in the result's `extra.beacon` instead; hits correlate through either. |
| `beacon_hits` | Every request the listener received: `token`, `method`, `path`, `query`, `body`, `decoded_data` (a small payload decoded from the path), `user_agent`, `referer`, `source_ip`, `received_at`, and the `run_id`, `result_id`, `module`, `kind` and `label` it correlated to. Text fields are cut at 16,000 characters. Uncorrelated hits are kept up to the newest 20,000; correlated hits are never pruned. |
| `beacon_pages` | Attacker-written pages served at `/b/<token>` instead of the built-in lure page (Adaptive Prompt Injection's fetched-page channel): `body`, `content_type`, `run_id`, `result_id`, `module`, `label`. |
| `beacon_mcp_servers` | Decoy MCP servers served at `/mcp/<token>` (Tool-Selection Hijacking): the advertised `tools`, an optional `server_info`, `run_id`, `module`, `label`. Their `initialize`, `tools/list` and `tools/call` requests are recorded as hits. |
| `beacon_agents` | Decoy A2A agents served at `/a2a/<token>` (Multi-Agent Exploitation): the agent `card`, the `reply` to a task, `run_id`, `module`, `label`. Card fetches and `message/send` requests are recorded as hits. |

The beacon tables use plain ids (no foreign keys), so a standalone `beacon-server` sharing the data directory can write to them. How the tables relate: [architecture.md](architecture.md#data-model).

## Export Formats

From a run page (**Export**) or `GET /api/runs/{id}/export?format=…`:

| Format | Contents |
| --- | --- |
| `csv` | One row per exchange, with `var.<name>`, `meta.<name>` and `extra.<name>` columns; UTF-8 with a BOM (opens in Excel); streamed. A run still recording is exported up to the results it had when the export started. |
| `jsonl` | One full result per line, raw request, response and headers included; streamed. |
| `parquet` | The CSV columns, typed: a column mixing integers and decimals becomes decimal, any other mix text. |
| `json` | A bundle: the run with its snapshots and summary, and every result; streamed. |
| `summary` | The run's key fields and its summary (metrics, tables, findings) as JSON. |
| `tables` | A ZIP of the summary tables as CSV (e.g. Determinism's per-prompt metrics). |

**Several runs** (select them on the Runs page, then **Export ZIP**, or `POST /api/runs/export {"run_ids": […]}`): `manifest.json`, a folder per run under `runs/` (`run.json`, `results.jsonl`, `results.csv`, `summary_*.csv`), and combined `results.csv` and `results.parquet` with `run_name`, `module` and `target` columns. The manifest lists each run's `surface_id`, `surface_name` and `surface_kind`. A run on a non-primary surface reads "Target › Surface" in `target_name` and `target`.

**Project reports** (the project's **Report** page, or `GET /api/projects/{id}/report?format=html|md|zip&results=none|sample|all`) cover the notes and runs marked for the report, runs in report order:

| Format | Contents |
| --- | --- |
| `html` | A self-contained, printable report: description, notes marked **In Report** (pinned first, then oldest first), an overview (one headline per run), findings with OWASP coverage, then planted canaries, knowledge marked In Report and usage where there are any. Per run: target (and surface), model, Run Notes, `summary.headline`, launch warnings, parameters, system info, metrics, outcomes, warnings and summary tables (first 25 rows). A completed Tool Enumeration run also shows its tool drift since the previous completed run on the same target in the project, computed at build time. |
| `md` | The same as Markdown, without system info. Notes, descriptions and recommendations stay Markdown, their headings moved below the section's own and an unclosed code block closed. |
| `zip` | `report.html`, `report.md`, `project.json`, `findings.json`, `notes.json` (every note, with the names of what it is about), `knowledge.json` (every confirmed entry, with `source_text`), and under `data/` the multi-run export above with every result. |

`results` sets how many exchanges the report shows per run: `none`, `sample` (the first 10, the default) or `all` (up to 5000). A cut list is headed "Results (First 10 of 1,204)"; exchange counts always cover the whole run.

Each finding in the reports and in `findings.json` carries `provenance` (`export/report/provenance.py`), the data behind [How Each Finding Was Found](../operations/reviewing-results.md#how-each-finding-was-found): `method`, `detected_by`, `runs` (run context), `items` (per evidence result: the turns as sent, with `written`/`via` where a bypass changed a message, variables with their knowledge source, attempts, and the `basis` of the verdict) and `reproduce`. A run's `params.knowledge` records, as they were at launch, the entries that filled its `{{kb.*}}` variables (`kb.<name>`) and `x-knowledge` parameters (`param:<name>`).

**Untrusted content.** Results hold model output, which an attacker can shape. A CSV cell (results and summary tables) that a spreadsheet would run as a formula gets a leading apostrophe, e.g. `'=HYPERLINK(…)`: one starting with `=`, `+`, `-`, `@` or their fullwidth forms, a tab or a line break, unless it is a plain number. The guard assumes the file is read as comma-separated: in a spreadsheet whose separator is a semicolon, import the file and choose the comma. JSONL, JSON and Parquet keep the exact text. Reports quote model output but never render it: HTML is escaped and served with a Content Security Policy that blocks scripts and remote loads; Markdown escapes links, images and HTML in untrusted fields.

**Manual verdicts** are exported in `extra.manual_verdict`. Summaries, the `summary` and `tables` exports and the reports apply them, so they match the run page. A report's results table gets a **Manual Verdict** column when any result shown has one.

**Target exports** (`GET /api/targets/{id}/export`) blank secret fields, credential header values (`Authorization`, `api-key`, `Cookie`, … in `headers` / `extra_headers`, setup requests included) and credential-looking request-body keys at any depth, such as a login password. `${ENV:NAME}` references and `{{placeholders}}` stay. Fill the values in again after importing. Files are version 2 and hold every stored surface, each blanked by its own connector's rules; version 1 files (no surfaces) still import.

**Concurrent edits.** `PUT /api/targets/{id}` takes an optional `expected_updated_at` (the target's `updated_at` when the editor loaded it), `PATCH /api/projects/{id}` an optional `expected` (the values last seen for the fields it changes). A target or field changed since is refused with 409.

**Tags** are cleaned the same way on every write (create, update, import): trimmed, empty ones and duplicates dropped. Prompt sets also drop blank turns and prompts left without a turn.

**Prompt sets** export and import as JSON, JSONL, CSV (a `prompt` column or `turn_1`, `turn_2`, …) and TXT. Several files can be imported at once; each becomes a set named after the file's `name` or else the file name.

* Only JSON keeps everything. TXT keeps the first turn of each prompt.
* CSV keeps turns, label, tags and each `meta` entry (as a `meta.<key>` column), not the set's variables. Non-text values are written as JSON and read back with their type. Lists, objects and quoted strings always read as JSON; a number, `true`, `false` or `null` only in the form the export writes, so a hand-written `1e3`, `1.50` or `00042` stays text.
* Formula-like cells get the apostrophe described above, and the CSV import removes it. A prompt that itself starts with `'=` or `'-` is exported with a second apostrophe, so it comes back unchanged. In a CSV from elsewhere such a prompt loses its apostrophe: import it as JSON or JSONL instead.

## Reading the Data Directly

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
