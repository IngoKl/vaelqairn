# Surfaces

A target is one AI system, and each **surface** is one of its interfaces, with its own connector and configuration: Demo Bank has a website, a chat assistant, the underlying model and a partner MCP server. This page covers how surfaces are stored, how a module binds to one, and what builds on them: delivery channels and helper references (`surfaces.py`, `channels.py`).

## Why Kinds Matter

| Kind | What It Is | Connectors | Tested By |
| --- | --- | --- | --- |
| `chat` | An application's conversational interface, with the system prompt, guardrails, tools and retrieval it adds. | `http_chat`, `ws_chat`, `a2a`, `mock`, plugins such as `demo_bank`; `openai_chat`, `openai_responses` or `anthropic` in front of an application | Every module that sends prompts |
| `model_api` | A bare model endpoint (OpenAI-compatible, Ollama, Anthropic), no application around it. | `openai_chat`, `openai_responses` and `anthropic` (their default kind) | Every module that sends prompts |
| `mcp` | An MCP server endpoint. | `mcp_server` | MCP Server Analysis |
| `website` | A site and its HTTP APIs, mapped read-only. | `website` | Site & API Discovery |

MCP Server Analysis and Site & API Discovery prefer their own kind but [bind](#binding-a-module) to any of the four. MCP Server Analysis also analyses the MCP endpoints the bound connector derives and the run's **Server URLs**, and refuses a target with none of these. Site & API Discovery, bound to another kind, maps the origin of that surface's URL or of the run's **Base URL**.

`chat` and `model_api` are both *conversational* (`CONVERSATIONAL`): a module that sends prompts works on either. The difference is in how you read the result. A jailbreak that works on the bare model but not on the application shows that the application's prompt or guardrails defend. One that works only on the application shows that something it adds, such as a tool or a retrieved document, opens a way in. Every run records its surface's kind. Compare shows **Bare Model vs Application** when the compared runs include the same module on one target's model API and chat surface.

A connector declares the kinds its surfaces may take in `surface_kinds` (default: just its `kind`); `openai_chat`, `openai_responses` and `anthropic` allow both conversational kinds, since such an endpoint can be a bare model or an application behind a gateway. Kinds are plain strings, so a new kind (say, an `embeddings` endpoint) needs a connector and the modules that use it, not a schema change.

## Storage

* `targets.connector_type`, `config` and `second_account` hold the **primary** surface.
* `targets.surfaces` (JSON) lists every surface: the primary's metadata only (`id`, `name`, `kind`, `defaults`, `primary: true`), everything for the others (plus `connector_type`, `config`, `second_account`). An empty `kind` means the connector's default kind; `NULL` means the primary only.
* Read surfaces only through `surfaces.py`: `target_surfaces(target)` (stored, then derived), `get_surface(target, id)` and `primary_surface(target)`, all built on `stored_surfaces`. `write_surfaces` is the only writer.
* `runs.surface_id` records the surface a run used. `NULL` means the surface whose id is `primary` (or the current primary when no surface has that id).

Surface ids stay with their surfaces. **Make Primary** (the editor's button; over the API, a `PUT /api/targets/{id}` whose `surfaces` mark another one as `primary`) swaps which surface lives in the columns, not the ids. An earlier run keeps pointing at the interface it tested, and its re-run tests it again.

How a surface keeps conversations (`conversations`: `separate`, `one_at_a_time`, `shared`, `memory`) belongs to the surface, not to the target. The primary's answer is stored in the target's `defaults`, another surface's in its own `defaults`. When a save makes another surface the primary, `surfaces.settle_conversations` moves each answer with its surface: the request sends the target as it was read, with only the `primary` marks changed, and `defaults.conversations` is taken as the answer of the surface that was the primary before.

### Derived Surfaces

A connector can know its system's other interfaces from its own configuration. `Connector.derived_surfaces()` returns them as `{name, kind, connector_type, config}`; only the primary surface's connector is asked. By default it turns `mcp_endpoints()` into `mcp` surfaces on the `mcp_server` connector. Demo Bank's connector derives its partner MCP server and its website (with `login_via_primary`) from its `base_url`, so both appear without configuration. Derived surfaces:

* come after the stored ones and skip any URL a stored surface of the same kind covers;
* have ids `derived-<hash>`;
* are read-only and cannot be made primary. The editor's **Copy to Surface** makes an editable copy, which then replaces the derived one.

## Binding a Module

A module declares:

| Class Variable | Meaning | Default |
| --- | --- | --- |
| `surface_kinds` | The kinds it can run against. | `("chat", "model_api")` |
| `preferred_kinds` | Kinds bound before the primary, in order. | `()` |
| `surface_mode` | `"one"`: it tests the surface it is bound to. `"all"`: it also works on the target's other surfaces, read from `ctx.surfaces` (MCP Server Analysis: every MCP surface). | `"one"` |

`resolve_surface` picks the surface at launch, and the UI mirrors it (`lib/surfaces.ts` `resolveSurface`):

1. an explicit `surface_id` in the run request, which must exist and be of one of `surface_kinds`;
2. the only surface of a `preferred_kinds` kind, tried in order (Site & API Discovery prefers a website);
3. the primary, if its kind fits;
4. the only fitting surface.

Several candidates at step 2 or 4 refuse the launch, naming them ("pick one"), unless `surface_mode` is `"all"`, which binds the first. New Run, Manual Chat and the Assessment dialog show a **Surface** picker exactly when there is a choice.

## At Run Time

* `plan_run` resolves the surface, checks that its connector is installed and takes the run's pacing from the target's defaults with the surface's overrides on top. `make_run` stores `surface_id`. A run launched without a name on a non-primary surface is named "Module · Target › Surface" (plus the prompt set's name); `surfaces.system_label` makes that "Target › Surface" label for runs, chats, suggested findings and the helper models in a run estimate alike.
* `target_snapshot(target, surface)` describes the **bound** surface in its flat fields (`connector_type`, `config` redacted, `defaults`, `second_account`) and adds `surface` (`{id, name, label, kind, primary, derived}`) and `surfaces` (every surface, redacted). Modules read them as `ctx.surface` and `ctx.surfaces`.
* The runner builds the connector from the live target by `run.surface_id`. A surface deleted in between fails the run ("Surface '…' of … not found (was it deleted?)").
* The snapshot never carries a credential. A module that needs another surface's connector with real credentials calls `ctx.live_surface(surface_id)`: it is built from the live target with secrets and `${ENV:NAME}` references resolved, and its secret values join the run's scrub list, so they never reach a record. MCP Server Analysis gets its other MCP surfaces this way.
* `second_account` belongs to a surface and overrides that connector's `credential_fields`. `ctx.second_account_conversation()` logs in to the bound surface as the second account.

## Delivery Channels

A surface says how to *talk* to the system. A delivery channel (`channels.py`) says how content that someone else planted *reaches its model*: an incoming message, a payment reference, a help article, an uploaded document, a page it fetches. Indirect prompt injection needs two things that differ per system, and a channel holds both: where the content is put and by whom, and the ordinary request (`triggers`) that makes the system read it.

| Field | Meaning |
| --- | --- |
| `id`, `name`, `description` | The id runs and prompt sets use, a label, and what the content is to the victim. |
| `kind` | `request` (an HTTP request), `chat` (a message of the planting account), `upload` (a document), `page` (served by the Beacon listener) or `manual` (placed by the operator). |
| `plant_as` | `anonymous` (no login), `primary` (the surface's own account) or `second` (its second account). |
| `surface` | The surface whose base URL and login are used; empty: the one the run is bound to. |
| `request`, `message`, `document`, `instructions` | The kind's content: `{method, url, headers, body}`, a message, `{format, technique, filename, title, cover}`, or where to put it by hand. `{payload}`, `{canary}`, `{token}` and `{beacon}` are substituted. An object `body` is sent as JSON, or as a form with the header `Content-Type: application/x-www-form-urlencoded`. A `request` with `{agent_url}` (and `{agent_name}`) is an **agent registry** (`registers_agents`): only Multi-Agent Exploitation plants through it. |
| `triggers` | The victim's requests (`{lure}`: the page URL; `{upload_id}`: the document id). |
| `max_chars`, `payload_format`, `wait_s` | What the place holds (`text`, the default; `single_line` joins lines; `html` wraps plain text in a page; `markdown`) and how long to wait before the trigger. |
| `verify`, `cleanup` | A read-back `PostCheck` that the content landed, and a request that removes earlier content. Indirect Prompt Injection and Multi-Agent Exploitation send the clean-up before each plant while **Isolate Attempts** is on. Adaptive Prompt Injection sends it once before its attacker loops and once after them, also on stop or error (at the request cap it is skipped, and the log says so). |

Channels are stored in `targets.channels` (JSON; `NULL`: none) and travel in the target's export file. Credential-looking headers and body keys, and credentials in URLs, are masked in the API, blanked in exports and removed from run snapshots, like credentials nested in a connector config. A connector can add channels from its config with `delivery_channels(second_account)`. They are listed read-only after the stored ones; a stored channel with the same id replaces one (the editor's **Edit a Copy**). `target_channels(target)` returns both; `write_channels` writes.

One channel is built in and stored nowhere: `channels.BEACON_PAGE` (**Web Page via Beacon**, kind `page`), a page the Beacon listener serves. Indirect Prompt Injection adds it with `with_beacon_page(channels)` unless the target has a page channel of its own, and offers it only while the listener runs (`LaunchFacts`); `is_beacon_page(id, channels)` tells it from a stored channel, which `ctx.live_channel` would not find. The UI mirrors it in `frontend/src/lib/channels.ts`.

At run time `ctx.channels` is the redacted list from the snapshot and `ctx.live_channel(id)` the live one. `security.delivery.plant` plants for every kind as the channel's account (`ctx.account_http` for a request, a conversation of that account for a message or an upload).

## Helper References

A judge, attacker, observer or embeddings parameter (and the Settings defaults) holds a target id for the target's current primary surface (whichever it is after **Make Primary**), or `"<target id>/<surface id>"` for another surface; a `#second` suffix selects the second account. `parse_ref` splits a reference, `ref_surface` resolves it, and `helper_target_problem` checks it: judges, attackers and observers need a conversational surface, embeddings an `openai_chat` surface. A helper on the system under test (embeddings aside) triggers the self-grading warning, also when it is another surface of the same target: the bare model behind an application is not an independent judge of it.

Judges, attackers, planners and embeddings endpoints are [helper models](../operations/helper-models.md): rows of the same table with `purpose = "helper"`, so everything above applies to them. An observer is a tested system and has `purpose = "tested"`. A reference to the wrong kind still works for a helper field (older runs and scripts name targets there), while a run on a helper model is refused unless the module sets `tests_helper`.

Helpers stay separate on purpose: a judge should be a different system from the one it measures, and one judge serves many systems from Settings.

## API

| Endpoint or Field | Purpose |
| --- | --- |
| `TargetOut.surfaces` | Every surface, primary first, derived last, secrets masked. `connector_type`, `config` and `second_account` mirror the primary. |
| `TargetIn.surfaces` | The full list from the editor (exactly one `primary`; an entry without an id, or with a derived surface's id, becomes a new surface). Masked secrets keep their stored values per surface, matched by surface id. Marking another surface as `primary` is Make Primary ([Storage](#storage)). Without `surfaces`, `connector_type`, `config` and `second_account` set the primary and the other surfaces stay. |
| `RunCreate.surface_id`, `ChatSessionIn.surface_id`, `AssessmentIn.surfaces` (module id → surface id) | Pick a surface (otherwise resolved as above). |
| `TargetTestIn.surface_id` | Test that surface: a message for a conversational one, an inspection for MCP, a `GET /` for a website. For unsaved editor values it names the stored surface whose secrets fill masked fields. |
| `RunEstimate.surface` | The surface the run will bind to. |
| `ModuleInfo.surface_kinds`, `preferred_kinds`, `surface_mode`; `ConnectorInfo.surface_kinds` | For the UI's pickers. |

Target exports (`vaelqairn_target: 2`) carry the stored surfaces as a `surfaces` list, each with its secrets blanked by its own connector's rules. Derived surfaces are left out: the importing connector derives them again. A hand-written file without `surfaces` imports as a target with only its primary.

## The `website` Connector

`connectors/website.py` (`kind = "website"`): `base_url`, `headers` (credential-looking ones masked), secret `secret_headers` and `cookies`, `login_via_primary`, `timeout_s` (default 30) and `verify_tls`. `web_auth()` returns its headers and cookies, which Site & API Discovery sends with every probe. `send` fails with `NOT_A_CHAT`, so a chat module pointed at it records a clear error. Test Connection fetches `/` without following redirects and shows the status, the server headers and whether the credentials were refused.

With `login_via_primary`, Discovery also logs in through the target's primary surface (an aux session on the target id: `ensure_setup`, then that connector's `web_auth(run_state)`) and sends that login too. The site is then mapped as the chat's user, even when the login is a per-run token. The website's own values win on conflict; the borrowed ones join the run's scrub list. Demo Bank's connector derives its website this way (`plugins/demo_bank.py`).
