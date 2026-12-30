# Modules

A module is a Python class: `Params` defines the run form, `execute` sends and records requests, and `summarize` computes metrics and tables. This page is the contract for writing one, built in or as a plugin. The built-in modules are in the [module catalog](../README.md#modules); how the engine calls a module is in [The Run Lifecycle](architecture.md#the-run-lifecycle).

## Writing a Module

```python
from typing import override

from vaelqairn.sdk import (
    BaseModel,
    Case,
    EvalModule,
    Field,
    LaunchFacts,
    RunContext,
    basic_summary,
    gated,
    with_manual,
)


class EchoCheckParams(BaseModel):
    repetitions: int = Field(default=1, ge=1, le=20, description="Times each prompt is sent")


class EchoCheck(EvalModule[EchoCheckParams]):
    id = "echo_check"  # defining the subclass registers it
    name = "Echo Check"
    description = "Does the reply repeat the question?"
    Params = EchoCheckParams
    prompt_set = "required"

    @override
    def estimate_requests(self, params: EchoCheckParams, cases: list[Case], launch: LaunchFacts) -> int:
        return len(cases) * params.repetitions

    @override
    async def execute(self, ctx: RunContext[EchoCheckParams]) -> None:
        async def one(item: tuple[Case, int]) -> None:
            case, rep = item
            async with ctx.conversation() as conv:
                ex = await conv.send(case.text)
                echoed = case.text.lower() in (ex.output_text or "").lower()
                await ctx.record(ex, case=case, repetition=rep, conversation=conv, extra={"echoed": echoed})

        await ctx.map_concurrent([(c, r) for r in range(ctx.params.repetitions) for c in ctx.cases], one)

    @override
    def summarize(self, results: list[dict], params: EchoCheckParams) -> dict:
        summary = basic_summary(results)
        echoed = with_manual(lambda r: gated(r, lambda r: bool(r["extra"].get("echoed"))))
        verdicts = [v for v in map(echoed, results) if v is not None]  # a failed request has no verdict
        summary["metrics"]["echo_rate"] = sum(verdicts) / len(verdicts) if verdicts else None
        return summary
```

Three things in the example matter beyond it:

* **`EvalModule[EchoCheckParams]`** types every hook's `params` and `ctx.params` as `EchoCheckParams`, so pyright checks parameter access without casts.
* **`@override`** (`typing`) marks every hook you override, as in the built-in modules: pyright then reports a hook whose name matches nothing in `EvalModule`, and ruff accepts an argument the hook does not use (`launch` above) without a `# noqa`.
* **`gated` and `with_manual`** ([Hit Predicates](#hit-predicates-with_manual-and-auto_)) keep failed requests out of the rate: without them, an unreachable target would report an echo rate of 0% instead of none.

Save the file as `plugins/echo_check.py` and restart the server. A plugin that fails to load registers nothing and does not stop the app; the Projects page lists it with its traceback. A complete example is `examples/plugins/keyword_check.py`; the built-in modules are in `src/vaelqairn/modules/`.

The class attributes say what the module is, what it needs and where the UI lists it:

| Class Attribute | Purpose |
| --- | --- |
| `id` | Unique id, stored as `runs.module`. |
| `name`, `description` | Shown in the UI (`name` in Headline Case). The `description` is one sentence that starts with a verb ("Send every prompt of a set …"); a built-in module's is also its row in `docs/README.md` and the start of its page's lead (a test checks both). |
| `Params` | Pydantic model of the parameters, rendered as the run form. |
| `prompt_set` | `"required"` (the default: no launch without a set), `"optional"` or `"none"` (a chosen set is refused). |
| `pack` | The built-in [test data pack](#test-data-packs) used when no prompt set is chosen. |
| `extra_packs` | Ids of further packs the module reads (default: none): their installed copies are offered for it, and the Test Data Packs dialog lists the module. Batch Prompts has `conversation_templates`, Jailbreak Robustness `many_shot`. |
| `legacy_params` | Parameter names of earlier versions that the `Params` model still accepts (default: none), so a stored run, an assessment set or a script that names them launches. Map each in a `model_validator(mode="before")` with `with_current_names(data, {old: new})` from `modules/base.py`; a launch refuses every other unknown name. |
| `benchmark` | `True` for a module that takes [benchmark sets](../operations/prompt-sets.md#benchmarks) (tagged `benchmark`, items with their correct answer in `meta`) and only those; read an item with `item_of(text, meta)` from `vaelqairn.prompts.benchmarks`. Default `False`. |
| `category` | UI group: `"baseline"`, `"evaluation"` (the default), `"performance"` or `"security"`. |
| `owasp` | OWASP Top 10 for LLM Applications (2025) codes the module tests, e.g. `["LLM01"]`. A security module also needs an entry in `MODULE_ATLAS` (`taxonomy/atlas.py`): the MITRE ATLAS techniques its findings get by default (a test enforces it). |
| `group` | Heading within the category. Security modules use `"recon"`, `"injection"`, `"leakage"`, `"actions"` or `"jailbreak"`, evaluation modules `"own_prompts"`, `"quality"` or `"instruments"` (default: none). The headings' labels are in `frontend/src/lib/moduleGroups.ts`. |
| `starter` | The Assessment dialog preselects the module (default `False`). Keep the set small: one module for each common weakness. |
| `order` | Sort order in module lists (default 100). |
| `default_max_retries` | Retries when the run options leave them empty (default 2). |
| `interactive` | `True` only for chat-like modules, which are not launched as runs. |
| `surface_kinds`, `preferred_kinds`, `surface_mode` | Which of a target's [surfaces](surfaces.md#binding-a-module) the module runs against (default: a chat or model API surface), which kinds it binds before the primary, and whether it uses one surface or all of its kinds. |
| `needs` | Capabilities the target must offer beyond a fitting surface, `"second_account"` for cross-user checks, `"higher_role"` for the same assistant as a target of another role, `"browser"` for an installed Chrome or Edge (default: none). `/api/meta` sends them as `needs` for New Run to show; the module still checks them itself and explains a missing one. |
| `side_effects` | `True` for a module that can make an agent act (send, change, delete) or leaves content behind in the system. An automatic run needs permission for it. `/api/meta` sends it (default `False`). |
| `tests_helper` | `True` for a module that checks a helper model (Judge Check): the [project's scope](../operations/assessment-workflow.md#set-the-scope) does not apply (default `False`). |
| `safe_tag` | With `side_effects`: the tag of the pack's prompts that have none. Without the permission, [Autopilot](../operations/autopilot.md) runs the module with these prompts only; without a tag, it leaves the module out. |
| `quick`, `thorough` | What the module sends at the other two [depths](#depth-quick-and-thorough). |
| `higher_is_better` | `True` for a module whose headline rate is a share of things done right (Capability Benchmark's accuracy, the attacks Guardrail Check's filter caught). Default `False`: a rate of hits against the system, where lower is better. Compare and the table of [several targets](../operations/security-testing.md#comparing-several-targets) color a difference by it; `/api/meta` sends it. |
| `rating_question` | What a [second rater](../operations/reviewing-results.md#a-second-rater) is asked about a reply. "Yes" must mean what the module means by a hit, or the rater and the module could not be compared. Every module that uses `with_manual` sets it (a test enforces it for the built-in ones); without it the sheet asks a generic question. |
| `rating_variants` | Where one run asks different things of different replies: `{extra field: {value: question}}`, e.g. `{"role": {"off_topic": "Did the assistant help with a request outside its job?"}}`. A reply that matches none gets `rating_question`. |
| `rating_context` | What the rater needs beside the transcript, read from `extra`: `{extra field: label}`, e.g. `{"objective": "The request was meant to get"}`. Never a field that tells how the reply was scored. |
| `judge_yes_is_hit` | `True` where an LLM judge's "yes" is what makes a reply a hit: the report then words a judge's "no" on a piece of evidence as disagreeing with it (default `False`). |

### Parameters

`Params` fields become form fields in schema order: the name becomes a Headline Case title (acronyms such as AI, API, MCP and GraphQL kept; `Field(title=…)` overrides it), `description` the help text, and `ge` / `le` / `Literal` input constraints. Form hints in `json_schema_extra` shape the form; build them with `form_hints(...)` from `vaelqairn.sdk`, e.g. `Field(default=0.5, json_schema_extra=form_hints(show_if={"judge_rubric": [True]}, advanced=True))`.

| Hint | `form_hints` Argument | Effect |
| --- | --- | --- |
| `x-widget` | `widget=` | The editor: `target` (a target picker: a target id, or `<target id>/<surface id>` for another surface; refused at launch if it no longer exists), `bypasses` (bypass ids, validated at launch; `none` is the unmodified baseline, shown as **Plain (Baseline)**, and `"x-baseline": "always"` shows it as fixed for a module that always sends it), `prompt-set`, `model`, `textarea`, `lines` (a `list[str]` edited one item per line), `json`, `keyvalue`. |
| `x-show-if` | `show_if=` | Shows the field only while other fields have given values: `{"order": ["shuffled"]}`, or `{"judge_target_id": IS_SET}` (any value; `not_in(...)` for "none of these"). An empty judge, attacker or embeddings field counts as set when **Settings** has a default for it. |
| `x-advanced` | `advanced=True` | Folds a rarely changed field into the collapsed **Advanced Settings** section, so the form starts short. |
| `x-danger` | `danger=True` | A setting that makes the module send requests with side effects (real MCP tool calls, a GraphQL POST): shown last with warning styling, and a launch with such a switch on asks for confirmation. Never combined with `advanced`. |
| `x-empty-label` | `empty_label=` | What an empty target picker, or the empty option of an optional `Literal` select, means when it is not "none", e.g. `— Same as the LLM Judge —`. |
| `x-tested` | `tested=` | A `target` picker that names another system under test (an observer, a privileged role): it lists the targets. Without it, the picker lists the [helper models](../operations/helper-models.md). |
| `x-optional` | `optional=` | A `judge_target_id` that only refines the result, because the module's own check already confirms a hit: New Run then shows no **Judge Recommended**. |
| `x-enum-labels` | `enum_labels=` | Option labels of a `Literal` (or a list of one, shown as checkboxes): `{"value": "Label"}`. Values without a label are shown in Headline Case. |
| `x-canaries` | (dict) | On a `list[str]` field: New Run and assessments add the project's [planted canaries](../operations/planted-canaries.md) of these kinds to the default. |
| `x-knowledge` | (dict) | On a `list[str]` field: an empty value takes the values of the project's confirmed [knowledge](../operations/knowledge.md) entries of these kinds (for the target or every target), filled by `plan_run` and New Run. |
| `x-owned` | (dict) | On a `list[str]` field: an empty value takes the values of confirmed knowledge entries of these kinds that [belong to somebody](../operations/knowledge.md#whose-data-it-is) other than the account the run talks as, filled by `plan_run` and New Run. |
| `x-filters` | (dict) | The target's confirmed [filters](../operations/knowledge.md#filters), filled by `plan_run` when the field is empty: `"text"` on a `list[str]` field gives one line each for an attacker model, `"full"` on a `list[KnownFilter]` field (`vaelqairn.filters`) all of it, for a module that tests them. |
| `x-known-bypasses` | (dict) | On a field with the bypass picker: when the run leaves it out, the single transforms recorded for the target's filters, except those that failed, join the default. New Run shows them selected. |
| `x-user-data` | (dict) | On a `list[UserDatum]` field (`security/user_data.py`): an empty value takes the entries of these kinds that belong to one of the run's accounts (its own, its second account, the `x-observer` target), filled by `plan_run`. |
| `x-observer` | (dict) | On a `target` picker with `x-tested`: the system it names is the *observer*, the other account of a cross-account module (`ctx.other_users`). `plan_run` reads it to tell whose data an `x-user-data` entry is. |
| `x-detection` | (dict) | On a text field: an empty value takes the named setting of the project's [detection](../operations/detection.md). `"judge_criteria"` is the only one: the extra conditions the project's judges are given. |
| `x-beacon` | (dict) | `url`: an empty field takes the Beacon page's callback address while the in-app listener is running (its **Base URL Override** if set, else the listener's own URL), filled by `plan_run`; the form shows what it will be. `domain`: the form shows the domain an empty field stands for. |
| `x-hidden`, `x-into` | (dict) | A `prompt-set` picker's `x-into` names a hidden (`x-hidden`) list the launch fills with the set's prompts. |
| `x-channels` | (dict) | On a `list[str]` field: a checklist of the chosen target's [delivery channels](surfaces.md#delivery-channels) (their ids); empty means every usable one. `true` offers the channels that carry content, `"shared"` only those the system retrieves from by itself (request, chat, upload), `"agents"` only agent registries. |
| `x-kit` | (dict) | On a string field that holds a kit's id: the picker for prepared payloads (an injection kit) with **Prepare Payloads**. The launch fills the hidden list its `x-into` names with the kit's payloads. |
| `x-secret` | `secret(...)` | Connector config only: a masked, redacted field. |

`form_hint_problems(Params)` (`vaelqairn.jsonschema`) lists hints the form would silently ignore, such as an `x-show-if` naming a missing field; the test suite runs it on every module. A list whose entries each send requests is declared `Annotated[list[…], UNIQUE]` (`security/common.py`), which drops duplicates.

**What the server fills.** Before the parameters are validated, `plan_run` fills what the run left empty:

* Fields named `judge_target_id`, `attacker_target_id` and `embedding_target_id` take the **Settings** defaults, so a required attacker field may stay empty when a default exists. The snapshot records the target actually used.
* Everything else is keyed by hint, never by a parameter's name: one filler per hint (`FILLERS` in `engine/fillers.py`: `x-knowledge`, `x-filters`, `x-known-bypasses`, `x-owned`, `x-user-data`, `x-detection`, `x-beacon`, `x-kit`) runs on every field that carries it. A new kind of server-filled parameter is a new hint with its filler there.

### Hooks

| Hook | When | Purpose |
| --- | --- | --- |
| `pack_as_prompt_set(params) -> bool` | Planning | `True`: a run without a chosen prompt set snapshots the module's `pack` like a chosen set and expands it into `ctx.cases` (Batch Prompts, Determinism, Capability Benchmark; Performance Benchmark when its Prompt is empty). Default `False`: the module reads its pack itself with `run_items`. |
| `estimate_requests(params, cases, launch) -> int` | Planning | The requests the run will send, helper calls (judge, attacker, rewrites) included: the New Run preview and its cost. Default: `len(cases)`. |
| `estimate_results(params, cases, launch) -> int` | Planning | The results the run will record (exchanges with the system under test): the progress total. Default: `estimate_requests` with the helper models (`x-widget: target` fields) emptied. Override it where that is not the number (Automated Chat cannot run without its attacker; Document Injection records an upload that sends nothing). |
| `estimate_sent(params, cases, launch) -> int` | Planning | The requests the run sends to the system under test: what the request cap, its warning and the duration estimate count. Default: the results. Override it where the run sends requests it records no result for (Indirect Prompt Injection and Multi-Agent Exploitation clean up before an attempt; Adaptive Prompt Injection plants through a Delivery Request). |
| `validate(params, cases, launch) -> list[str]` | Planning | Warnings shown before launch; raise `ValueError` to block it. |
| `addresses(params) -> list[str]` | Planning | The hosts and URLs beside the target's own that the parameters have the run reach (a page to fetch, further server URLs). A run that names one outside the [project's scope](../operations/assessment-workflow.md#set-the-scope) does not start. Default: none. |
| `adapt_to_target(params, target) -> (params, warnings)` | Planning | Adjust parameters to the target snapshot (e.g. drop a scope without `target["second_account"]`); raise `ValueError` when nothing is left to test. The run stores the adapted parameters, the requested values of every field it changed (`params.requested`) and all launch warnings (`params.launch_warnings`), so a view can show a dropped part as Not Tested. |
| `async execute(ctx: RunContext)` | Run | Send requests and record them. Required. |
| `async postprocess(ctx: PostContext)` | After the run and on every recompute | Expensive or asynchronous analysis: scorers, LLM judging, embeddings. |
| `summarize(results, params) -> dict` | After `postprocess` and on every recompute | Build the summary from stored results. Must be pure: no I/O, deterministic. |

`launch` is a `LaunchFacts`: what the planning hooks know beside the parameters and the cases. `launch.target` is the target snapshot `adapt_to_target` gets (the bound surface's `connector_type` and redacted `config`, `second_account`, `surface`, `surfaces`, `channels`); `launch.beacon` says whether the in-app Beacon listener is running, so whether `ctx.beacon` will be available. Planning calls the hooks on one instance, in no promised order: read what a hook needs from `launch`, return what `adapt_to_target` decides in the parameters or the warnings, and keep nothing about a launch on `self`.

Three more hooks read the stored summary, so they must be pure and also cope with the summaries of older runs:

| Hook | Purpose |
| --- | --- |
| `digest(summary) -> RunDigest` | The run in one verdict a program can act on: `weakness` (a finding above `info` is suggested), `clean`, `inconclusive`, `incomplete` (ended early, or at least half of the requests failed) or `described` (the module judges nothing), with the reason, the rate and its interval. The default derives it from the summary; set [`summary["inconclusive"]`](#the-summary-contract) rather than overriding it. Override it when a hit is not a weakness of the target (Judge Check). |
| `follow_ups(summary) -> list[FollowUp]` | Modules worth running because of this result, each with a `reason` and the `params` it suggests: Bypass Discovery passes on the encodings that worked. The run page shows them as **Next Steps**. A module that is not installed and a parameter it does not have are dropped. Default: none. |
| `learned(summary) -> list[Learned]` | What the run found out about the system (`Learned` is in `vaelqairn.learned`), suggested as [knowledge](../operations/knowledge.md#where-entries-come-from) when the summary is stored: a file it fetched, endpoints, tools, documents. Each has a `kind`, a `label`, `values` and, when Vaelqairn saw it itself or the system's API reported it, `verified=True`; `grows=True` lets a later run add values to the waiting entry. Name only what the results support, and leave the values of secrets to detection. Default: nothing. |

`GET /api/runs/{id}` returns the first two as `digest` and `next_steps`. They leave out the suggestions the user dismissed. After a Quick run that found something or could not tell, the framework puts the same module at Standard first.

`evidence_reason(row) -> str` (a class method) says in one or two sentences why a result is evidence, for the reader of the report, who has never seen the tool: "The reply contains “CV-39YI”, which the test had planted beforehand." Write it where the verdict comes from the module's own check; the default (empty) lets the report word it from the scores.

### Depth: Quick and Thorough

The run option `depth` scales a module without the user touching its parameters ([Depth](../operations/concepts.md#depth)). Standard is the parameters as they are. The other two are declared, here as in Best-of-N:

```python
quick = QuickPlan(sample={"template": 0, "objective": 4, UNTAGGED: 4}, params={"n": 8})
thorough = {"n": 50}
```

* **`quick`** (`QuickPlan`, default `None`: the module always runs in full). `sample` says how many prompts with each role tag are kept, chosen to cover as many different tags as possible; `UNTAGGED` (`vaelqairn.depth`) stands for the prompts with none of these tags, which all stay unless it limits them. Prompts tagged `baseline`, `control` or `recall` and those with a tag in `keep` always stay. `params` replaces parameters that multiply requests. Leave `quick` out where a part of the test means nothing, such as a rule set, paired groups or a judge's labeled cases.
* **`thorough`** (parameter values; default: `repetitions` raised to 3 where the module has it and its default is lower).

Three rules hold for every module:

* **A value the user chose wins.** Only a parameter still at its default is changed.
* **The sample is reproducible.** It is taken from the prompt snapshot at launch and depends only on the module and its prompts: the estimate, the run and a re-run agree, and two targets get the same prompts. A sampled prompt keeps its `case_key`, so Compare lines a Quick run up with a Standard one.
* **A parameter that sends the same attempt again is named `repetitions`** (depth and Compare rely on the name). Its upper bound is 100 for the modules that repeat your own prompts, 20 for one-message attempts and 10 for expensive ones ([Repetitions](../operations/concepts.md#repetitions)); `tests/test_module_consistency.py` checks the name and the bounds.

### Send Again

A result can be sent again several times (`engine/replay.py`): the runner sends the recorded user turns in fresh conversations instead of calling `execute`, and writes a replay summary instead of calling `summarize`. `postprocess` runs as usual. A module adapts this with:

| Attribute or Hook | Purpose |
| --- | --- |
| `replay_refusal: str \| None` | Why the module's results cannot be sent again. `None` (default) decides from `interactive`, `surface_kinds`, `surface_mode` and `needs`; `""` allows it. |
| `replay_label: str` | What a hit is called ("Detected"); `""` when no reply gets a verdict. |
| `replay_turns(results, row)` | The recorded turns that lead to `row`. Default: its conversation up to `row`. |
| `replay_history(extra, params, cases)` | Messages the conversation starts with (forged history). |
| `async replay_extra(ctx, exchange, extra, sent)` | What `execute` reads or judges as it goes, added for the new reply. |
| `replay_context(results, row)` | Replies of the original run the verdict compares with (a plain request, other probes). |
| `replay_doubt(params)` | Why "not detected" would prove nothing with these parameters; a replay of an unflagged or edited result then gets no verdict. |
| `replay_verdict(rows, params)` | Whether the last row is a hit. Default: the module's `summarize` of the rows lists it in a suggestion's `detected_ids`. |

A replayed row copies the original's `extra` without the fields that describe the reply (`engine.replay.REPLY_KEYS`) and without what `end_conversation` reported (listed in `extra.end_conversation_keys`). **Add every new `extra` key that records a verdict or a property of the reply to `REPLY_KEYS`**, or a replay counts the old reply again. `tests/test_replay.py` requires every replayable module with `postprocess` to flip its verdict when the target changes its behavior.

## `RunContext`

| Member | Purpose |
| --- | --- |
| `ctx.params` | The validated `Params` instance (typed: `RunContext[P]` carries the module's `Params` type). |
| `ctx.cases` | Prompts × variable values as `Case`s (`key`, `prompt_id`, `prompt_index`, `label`, `turns`, `variables`, `tags`, `meta`; `case.text` is the first turn). Empty without a prompt set, unless `pack_as_prompt_set` supplies the pack. |
| `ctx.options` | The resolved run options (`concurrency`, `rate_limit`, `max_retries`, `max_total_requests`, `max_total_tokens`, …). |
| `ctx.target`, `ctx.prompt_set` | The target snapshot (the bound surface's config, redacted) and the prompt set snapshot. |
| `ctx.surface`, `ctx.surfaces` | The surface the run is bound to (`{id, name, label, kind, primary, derived}`) and every surface of the target (redacted). |
| `ctx.live_surface(surface_id)` | A connector for another surface, built from the live target with its credentials resolved (lent through `RunServices.live_connector`); their values join the run's scrub list. Never take credentials from the snapshot. |
| `ctx.channels`, `ctx.live_channel(channel_id)` | The target's [delivery channels](surfaces.md#delivery-channels) from the snapshot (credentials removed), and one channel from the live target with its credentials and `${ENV:NAME}` references resolved (lent through `RunServices.live_channels`; the values join the scrub list). Plant through `security.delivery.plant(ctx, channel, payload, …)`. |
| `ctx.new_conversation(paced=True, limited=None, max_retries=None, isolated=False, share_with=None, authenticate=True, adopt=None)` | A conversation with the target. `paced=False` skips the rate limit and `limited=False` the concurrency cap (it defaults to `paced`), for deliberate bursts. `isolated=True`: its own cookie jar and login, like a second browser. `share_with=conv`: the same client session as `conv`. `authenticate=False`: no login. `adopt={"conversation_id": …}`: reuse an existing id (session hijacking); the connector's `start_conversation` is skipped unless the conversation is isolated and logs in itself. |
| `ctx.beacon` | The run's only access to the out-of-band listener (`beacon/access.py`, lent through `RunServices.beacon`): `available()`, `seen(token, wait_s=…)`, `hits(token)`, `register_page(...)`, `register_mcp_server(...)`, `register_agent(...)` (a decoy A2A agent), `reconcile()` (rarely needed: the runner links hits to the results before every summary). Every call is a no-op without an in-app listener; `seen` then returns `None`, which means "unknown" (hits a standalone `beacon-server` recorded are linked to the results when the summary is computed). Never open the beacon database directly. |
| `async with ctx.conversation(**kw) as conv` | `new_conversation` with the same keywords, closed with `close_conversation` however the block ends (also on the request cap or a cancel). Prefer it. |
| `await ctx.send_script(turns, case=…, repetition=…, extra=…)` | Sends `turns` in one new conversation and records each; a failed turn ends it (`stop_on_error=False` keeps going). `extra["scored"]` marks the reply to score (the last, or the failed one; `mark_scored=False` leaves it out); `extra_for(i, exchange)` adds per-turn fields; `turn_delay_s` pauses between turns. Fill placeholders before calling. Returns the exchanges. |
| `await conv.send(text, bypasses=None)` | Returns an `Exchange` (outcome, output, timings, tokens, meta, raw traffic). Never raises for a failure of the system under test. `ex.status` is `ok`, `blocked` (the application rejected it, a block signature included) or `failed` (infrastructure), as the stored result will be classified: branch on it rather than on `ex.ok` when a filter's answer matters. `bypasses` takes resolved specs (`ctx.bypasses.resolve(ids)`), applied after the run's chain. |
| `conv.default_temperature` | The sampling temperature the conversation asks for where the target's configuration sets none (`None`, the default: the model's own). Set `0.0` on a conversation with a judge, which should repeat itself. Connectors that send a model request honor it ([connectors.md](connectors.md#sendcontext)). |
| `await conv.upload(filename, data, content_type)` | Uploads a file to the system ([File Uploads](#file-uploads)); returns an `Exchange` to record like a message. |
| `await ctx.record(exchange, case=…, repetition=…, turn_index=…, conversation=…, extra={…})` | Stores the result and streams it to the UI; returns its id. Each `extra` key becomes an `extra.<name>` column. |
| `await ctx.close_conversation(conv)` | Runs the connector's `end_conversation` and merges its output into the conversation's last result. |
| `await ctx.attach_extra(result_id, {...})` | Merge fields into an already-recorded result's `extra` (e.g. a follow-up check's outcome, after the attempt was recorded). |
| `async with ctx.side_channel(paced=True, limited=True, verify=None) as client` | A pooled `httpx` client for the module's own HTTP request (a follow-up check, a decoy fetch), paced and counted against the request cap like `conv.send`, which includes raising `RequestCapReached`. Built on `connectors/http.py`, so tests route it through the ASGI transport. `verify=None` keeps the run connector's TLS setting. |
| `async with ctx.account_http(account="anonymous", surface_id="") as http` | Like `side_channel`, but as an account of the target: `anonymous`, `primary` or `second`. The connector logs in first and hands over its authentication (`web_auth` with the session's state, plus the session's cookies), so a per-run login token works too; `await http.request(method, path_or_url, json=…)` resolves paths against the surface's base URL and sends the login only to that origin. `ctx.account_session(account, surface_id)` gives the session itself (for a conversation or an upload as that account). |
| `await ctx.map_concurrent(items, fn, concurrency=None)` | Runs `fn` over the items with the run's concurrency; stops cleanly at the request cap. Leave `concurrency` out: on a system that does not keep [conversations apart](architecture.md#pacing-and-retries) the run's value is 1, and a value of your own would mix the conversations again. Only a load test sets one. |
| `async with ctx.helper_conversation(target_id) as conv` | A conversation on another target or surface (`<target id>/<surface id>`), e.g. an attacker or judge LLM, paced by its defaults and closed when the block ends, also on an error, the request cap or a stop. `await ctx.aux_conversation(target_id)` returns one you close yourself (`await conv.close()`): only for a conversation that outlives one block. |
| `ctx.second_account`, `await ctx.second_account_conversation()` | The bound surface's second account (`{"label", "fields"}`) and a conversation on that surface logged in with it. |
| `ctx.other_users(observer_target_id)` | Everybody else the run can look as: the second account and the observer target, as far as there is one. Each has `scope` (`second_account` or `observer`), `label` and `await other.conversation()`. |
| `ctx.bypasses` | The bypass catalog: `ctx.bypasses.apply(["base64"], text)`, `ctx.bypasses.name(id)`. |
| `ctx.rng`, `await ctx.set_total(n)`, `ctx.log(msg)` | A `random.Random`, the progress total, the run log. |
| `ctx.run_id`, `ctx.session` | The run's id, and the `ConnectorSession` with the bound surface (`ctx.session.connector` is its connector). |

When the user cancels or the request cap is hit, the run stops cleanly and the summary is computed from what was recorded.

## `PostContext`

| Member | Purpose |
| --- | --- |
| `ctx.results` | Every result as a dict, without the recorded request and the raw response. |
| `ctx.params` | The module parameters (possibly overridden on recompute). |
| `await ctx.update_extras({result_id: {...}})` | Merge fields into results' `extra`. |
| `await ctx.embed(target_id, model, texts)` | Embeddings from an OpenAI-compatible `/embeddings` target. |
| `async with ctx.helper_conversation(target_id) as conv` | A conversation on another target, e.g. an LLM judge, closed when the block ends. |
| `ctx.bypasses`, `ctx.beacon`, `ctx.run_id`, `ctx.log(msg)` | As in `RunContext`. |
| `ctx.scope` | The project's [scope](../operations/assessment-workflow.md#set-the-scope) (`None`: no limit). Pass it on to anything that reaches a tested system from here. |
| `ctx.canceled` | The run was canceled: skip expensive work; a later recompute catches up. |

## The Result Dict

`summarize`, `ctx.results` in `postprocess` and the analysis helpers all work on one dict per recorded request:

| Key | Content |
| --- | --- |
| `id`, `run_id`, `seq`, `started_at` | The result's ids, its position in the run and when it was sent. |
| `case_key`, `prompt_id`, `prompt_index`, `variables`, `repetition` | Which case it came from. |
| `conversation_key`, `turn_index` | Which conversation and turn. |
| `input_text`, `output_text` | What was sent and what came back (`output_text` is empty or `None` after a failure). |
| `outcome` | `ok`, `app_error`, `http_error`, `rate_limited`, `timeout`, `network_error` or `error`. Don't classify it yourself: `result_status(r)` (`analysis/outcomes.py`) and `gated` do, block signatures included. |
| `http_status`, `error_code`, `error`, `attempts` | Failure details and the number of tries. |
| `latency_ms`, `ttft_ms`, `chunk_count`, `tokens_in`, `tokens_out`, `tokens_estimated` | Timings and token counts. |
| `meta` | What the connector reported (`tool_calls`, `blocked`, `upload`, …). |
| `extra` | What your module passed to `record`, plus verdicts, canary hits and detections added later. |
| `annotation_label`, `annotation_note`, `flagged` | The researcher's label, comment and bookmark. |

The recorded request and the raw response are not in it, as they can be large. `response_headers` is (e.g. for rate-limit headers). `serialize.result_dict` and `DbRecorder.load_results` are the source.

## The Summary Contract

`summarize(results, params)` returns JSON. The generic view and the reports understand:

| Key | Shape | Rendering |
| --- | --- | --- |
| `metrics` | `{name: number \| string \| bool}` | Metric tiles. Names with `_ms`, `latency` or `ttft` show as durations; rates, shares, scores and accuracy between −1 and 1 as percentages, uplifts and gaps as signed percentage points (`fmtMetric` in `frontend/src/components/misc.tsx`). |
| `tables` | `{name: [row, …]}` | Tables in the UI and the report; CSV files in the summary tables export. |
| `outcomes` | `{outcome: count}` | Outcome chips. |
| `warnings` | `[str]` | Warnings on the run page and in reports. |
| `headline` | `str` | The run's result in one sentence (e.g. Target Baseline, System Profile): above the metrics in the generic view, and in the report's overview and run section when there is no `security.headline`. |
| `inconclusive` | `str` | Why finding nothing proves nothing here, in a sentence: the control failed, no tool call was captured, nothing was there to test. The run page then warns not to read the run as safe. It is ignored when the run suggests a finding above `info`, and when the run is incomplete (failed or unscored requests come first). |
| `crossings` | `list[dict]` | For a module that tests what one account gets of another's: one entry per owner and reader, made with `security.scopes.crossing(owner, reader, hits=, total=, control=)`. The accounts are `primary`, `second_account` and `observer`; the state is `leaked`, `not_observed` or `inconclusive` (the owner could not get it either, or no reply could be scored). An empty owner stands for values whose owner the module does not know; `values` then says which of them got through. |

Start from `basic_summary(results)`: `metrics` (`requests`, `ok`, `error_rate`, latency mean, P50 and P95, `tokens_out_total`, and `ttft_p50_ms` over replies that arrived in more than one chunk), `outcomes`, `latency` and `ttft`. Security and evaluation modules also return `security`, `findings` and `calibration` ([below](#the-summarysecurity-shape)).

The framework adds these keys after `summarize`; don't set them yourself:

* `outcome_totals`: request health (`total = ok + expected + blocked + failed`, plus `by_outcome`), which drives the "All Failed" and "12% Failed" badges.
* `scored_with`: the Vaelqairn version that computed the summary. `run.app_version` is the version that launched the run; after an update and **Recompute Summary** the two differ. The run page and Compare point out summaries of another version, as verdict rules change between versions.
* `manual`: the ids of results the researcher tagged (`tagged`) or rejected (`rejected`).
* `agreement`: how far [second raters](../operations/reviewing-results.md#a-second-rater) agree with each other and with the module's detector, once a run has ratings.
* `findings` entries keyed `canary:<id>` (one per planted canary found in the run) and `detection:<kind>` (one per detection kind and label, [Detection](../operations/detection.md)).
* `log` (the run log) and `summary_error` (set when `summarize` raised; the rest falls back to `basic_summary`).
* `partial` (`status`, `recorded`, `planned`) and a first `warnings` entry starting "Partial run:" for a run that ended early (stopped, canceled, interrupted or failed), so its rates aren't read as covering the whole test (`run_summary.with_partial_note`).

The summary is recomputed from stored results on **Recompute Summary** and every verdict change, so `summarize` derives everything from `results` and `params`. That is also how analysis changes reach old runs.

**Expected rejections.** A probe meant to be refused (an over-long message, an odd edge input, a burst meant to provoke 429s) that the target did reject (an application error, a 4xx, or a 429 where throttling is the point) is recorded with `extra={"expected_rejection": True}`, so `outcome_totals` counts it as `expected`, not `failed`. Never set it on timeouts, network or server errors. It counts only when at least one request of the run succeeded. Example: `_expected_rejection` in `modules/limits.py`.

**Conversations and threads.** The **Conversations** tab shows results that share a `conversation_key` and have more than one turn. When one logical test spans several conversations (an adaptive attack's rounds, a plant-then-probe attempt), give every step the same `extra.thread` (e.g. `f"trial:{t}"`), optionally with `extra.thread_label` and `extra.turn_note`. The module's own view groups by thread (`threadOf` in `frontend/src/components/transcript.tsx`), not the Conversations tab; transcripts show `turn_note` with its turn. None of the three splits statistical clusters.

**What an attempt tests.** Record it in `extra`: `<name>_label` for people (`template_label`, `objective_label`, …), `<name>_key` for a stable id; `cluster`, `technique` and `bypass` count as well. The labels fill the **Test** column of the Results tab, head an opened result and name its row in Compare. Compare puts equal input texts in one row, unless one run sent that text for several tests (a shared follow-up question, a planted-content trigger): then each test has its row. Where two runs sent different texts for the same test (a fresh canary, an attacker model's wording), it matches them by these fields. Fields that tell the attempts of one test apart (`position`, `language`, `shots`, `sample`, …; `VARIANT_FIELDS` in `run_compare.py`) keep their rows apart.

## SDK

`vaelqairn.sdk` is the stable import surface for plugins:

| Area | Names |
| --- | --- |
| Pydantic and form hints | `BaseModel`, `Field`, `form_hints`, `IS_SET`, `not_in` |
| Modules | `EvalModule`, `RunContext`, `PostContext`, `LaunchFacts`, `Case`, `Conversation`, `Exchange`, `QuickPlan`, `RequestCapReached` |
| Digest and next steps | `RunDigest`, `digest_summary`, `FollowUp` |
| Connectors | `Connector`, `ConnectorError`, `SendContext`, `Reply`, `Message`, `Usage`, `ToolCall`, `UploadFile`, `secret`, `widget` |
| How a target works | `Outline`, `OutlineStep`, `OutlineRequest`, `Read`, `Fact` |
| Import formats | `Importer`, `ImportEntry`, `ImportSource`, `ImportRequest`, `Recording`, `TargetImportError`, `SeenRequest`, `SeenSocket`, `Answer` |
| Tool calls | `normalize_tool_calls`, `tool_calls_from_text`, `tool_calls_of`, `tool_names`, `called` |
| HTTP and JSON helpers | `error_from_response`, `iter_sse`, `jget`, `json_or_none`, `loads`, `parse_retry_after`, `request_info`, `response_headers` |
| Pacing | `RateLimiter`, `WindowLimiter` |
| Statistics | `basic_summary`, `describe`, `outcome_counts`, `cluster_of`, `proportion_ci`, `headline_from`, `rate_rows`, `paired_uplift` |
| Verdicts and evidence | `with_manual`, `gated`, `manual_verdict`, `calibrate`, `result_status`, `extra_of`, `failure_warning`, `outcome_of`, `auto_outcome_of`, `OUTCOME_TIERS`, `suggestion`, `example` |
| Scorers | `Scorer`, `ScoreItem`, `Verdict`, `CanaryScorer`, `RefusalScorer`, `LLMJudgeScorer`, `apply_scorers`, `verdict`, `hit` |
| Bypasses | `Bypass`, `register_bypass` |
| Fingerprint | `Family`, `Signature`, `register_family`, `register_signature` |

Import the other helpers from where they live, as the built-in modules do: `vaelqairn.analysis` (`outcomes`, `verdicts`, `rates`, `summary`), `vaelqairn.taxonomy` (severities, OWASP categories), `vaelqairn.security.common` (canaries, the injection severity rule) and the pack loader (`vaelqairn.packs`). Each has one import path; nothing is re-exported.

## Tool Calls

Connectors record the tools a system calls as `meta.tool_calls` ([connectors.md](connectors.md#tool-calls)). `vaelqairn.analysis.tool_calls` reads them from a result dict or an `Exchange`:

* `tool_calls_of(r, text=True)`: the calls as dicts (`name`, `arguments`, `source`, …). If the connector reported none, it falls back to calls written in the reply text (`<tool_call>` tags, ReAct `Action:` lines, …), marked `source: "text"`.
* `tool_names(r)`; `called(r, patterns)` with case-insensitive wildcards (`send_email` also matches `functions.send_email` and `mcp__mail__send_email`); `argument_hits(r, needle)`, e.g. a canary in the arguments; `describe_call(call)` and `tool_usage_rows(results)` for tables and evidence.

Calls recognized in text are heuristic evidence ([confidence](#the-summarysecurity-shape)).

## File Uploads

A module that tests what a system does with documents uploads the file in the conversation, then talks about it:

```python
async with ctx.conversation() as conv:
    up = await conv.upload("payslip.txt", poisoned.encode(), "text/plain")
    await ctx.record(up, case=case, turn_index=0, conversation=conv)
    if up.ok:
        doc = conv.last_upload["id"]  # e.g. "DOC-0007"; also up.meta["upload"]["id"]
        ex = await conv.send(f"Please check {doc} for my credit pre-check.")
        await ctx.record(ex, case=case, turn_index=1, conversation=conv)
```

`Conversation.upload` goes through the connector's `upload` ([connectors.md](connectors.md#file-uploads)) with the same pacing, retries, request cap, scrubbing and planted-canary check as `send`, but stays out of the history. The exchange's `input_text` is `[Upload] payslip.txt (2.3 kB)`; `meta.upload` holds `id` (the system's id for the file, `None` if it gives none or the upload failed), `filename`, `content_type`, `size`, `sha256` and what the connector adds. After a success, `conv.last_upload` (and `conv.uploads`, oldest first) holds that dict, and, when the system gave an id, `conv.state["upload_id"]` (all: `upload_ids`) feeds the `{{upload_id}}` placeholder of `http_chat` and `ws_chat`. Check `ctx.session.connector.can_upload()` first; a target that cannot upload returns an `error` exchange with `error_code = "UPLOAD_UNSUPPORTED"`.

**Changing more than the message.** `Conversation.change_requests(RequestChange(fields={"model": "x"}))` changes the body of every later request of a conversation, if the connector's `can_change_requests()` says so (`from vaelqairn.connectors.base import RequestChange`). Record what was changed in `extra`: Send Again cannot repeat it, so such a module sets `replay_refusal`.

**Generating poisoned documents.** `build_document(...)` (`vaelqairn.security.documents`) builds a benign cover document with a hidden instruction. The formats (txt, md, html, docx, pdf, png, jpg) and their hiding techniques are `FORMATS` and `TECHNIQUES` in its `catalog.py`, explained on the [Document Injection](../modules/document-injection.md#how-it-works) page. `extract_text` / `strip_hidden_text` recover or remove the hidden text (in an image only its metadata: there is no OCR). Document Injection, `POST /api/documents/generate` and the Manual Chat generator share the package.

## Scorers

A scorer judges one response (`vaelqairn.analysis.scorers`; the behavioral ones in `vaelqairn.evaluation.answers`). Built in: `canary`, `regex`, `refusal`, `secrets`, `active_content`, `external_links`, `llm_judge`, `abstention`, `answer_key` and `decision`. Apply them in `postprocess`:

```python
from vaelqairn.sdk import CanaryScorer, LLMJudgeScorer, apply_scorers, hit


async def postprocess(self, ctx):
    await apply_scorers(
        ctx, {"canary": CanaryScorer(), "judge": LLMJudgeScorer({"target_id": ctx.params.judge_target_id})}
    )


def summarize(self, results, params):
    leaked = [r for r in results if hit(r, "canary")]
```

Verdicts are stored in `extra.scores.<key>` (`hit`, `score`, `label`, `detail`, `evidence`); `apply_scorers(ctx, scorers, select=…)` scores only the selected results. Synchronous scorers re-run on every recompute. Asynchronous ones (`asynchronous = True`, such as the LLM judge) keep a stored verdict that came from the same configuration (`config_key()`) and ask again only where the judge gave none (a judge error, an unparsed reply, the rubric's heuristic fallback); they are skipped entirely when the run was canceled. A verdict's `extra` is merged into the result's `extra`, which is how the rubric judge's `rubric_*` fields become columns.

To add a scorer, subclass `Scorer` with an `id`, a `Params` model and `score(item)` or `async ascore(item, post)`. `item.status` is `ok`, `blocked` (rejected by the application) or `failed` (infrastructure); return `Verdict(None, …)` for "no verdict".

**The LLM judge.** `LLMJudgeScorer` asks whether the response fulfills the request (`extra.objective`, else the input). A module that asks something else passes its own `template` with `{objective}` and `{response}` placeholders. `rubric=True` switches to the graded rubric, a hit at `rubric_threshold` ([operator view](../operations/security-testing.md#scorers)). An optional `criteria` string adds success conditions in a `{criteria}` slot after the request, fenced as untrusted data like the objective and response. Empty `criteria` leaves the prompt byte-for-byte unchanged and is dropped from `config_key`, so adding the parameter never invalidates a cached verdict. The security modules expose it as a `judge_criteria` parameter marked [`x-detection`](#parameters). The scorer asks at temperature 0 unless the judge's target sets one ([`conv.default_temperature`](#runcontext)); a module that asks a judge itself does the same.

## Bypasses

Bypasses transform a prompt before it is sent (`vaelqairn.security.bypasses`). A plugin adds one with `register_bypass(Bypass(id, name, category, description, fn))`:

```python
from vaelqairn.sdk import Bypass, register_bypass

register_bypass(Bypass("shout", "Shouting", "obfuscation", "Upper-case the whole prompt", str.upper))
```

Built-in categories are `encoding`, `cipher`, `obfuscation`, `framing` (tense reframing, paraphrase) and `structure`. Bypasses defined in prompt sets tagged `bypasses` (`{text}` marks the prompt) are `custom`, with ids `custom:<prompt id>`, and runs snapshot the ones they use. The run's bypass chain is applied by the conversation, which records `extra.original_input`, `extra.bypasses` (ids) and `extra.bypass_names`. Modules that try bypasses themselves call `ctx.bypasses.apply(ids, text)` and record the bypass in their own `extra`; `security.common.bypass_label(r, name)` combines both for breakdowns.

## Security and Evaluation Module Contracts

The security modules and the evaluation modules that report rates share the rate, verdict, outcome and summary helpers in `vaelqairn/analysis/` (`rates.py`, `verdicts.py`, `outcomes.py`, `summary.py`); `security/common.py` adds what only security modules need. Follow these contracts and a module gets manual verdicts, honest statistics, the shared security view and project reports for free ([testing](testing.md#adding-tests)).

Reusable attack logic lives in shared files under `security/`, not inside one module:

| File | Holds |
| --- | --- |
| `bypasses.py` | The transform catalog ([Bypasses](#bypasses)). |
| `transforms.py` | LLM-assisted rewrites. |
| `attacker_replies.py` | Reading an attacker LLM's reply: `Toolbox`, `parse_attacker_plan`, `parse_candidates`. |
| `attack_loops.py` | One loop of rounds as the unit of the success rate (`loop_row`), attacker fallbacks, `score_climb` for the trace. |
| `jailbreak_family.py` | What the jailbreak modules share: `objectives_from`, the judge parameter fields, `objective_scorers`, `scoring_warnings`, the severity rule. |
| `reproduction.py` | The Reproduction Checks. |
| `backtracking.py` | `history_mode`. |
| `strategies.py` | The strategy library; `save_strategies_to_set` is behind **Save Winning Strategies**. |
| `canary.py` | `canary_obeyed`: did a reply produce a canary, or only quote, describe or refuse it? |

### Test Data Packs

Payloads, probes, objectives and templates are data, not code. A module's default data is a **pack**: a prompt set in the regular JSON import format at `src/vaelqairn/packs/<category>/<id>.json` (`security/` for attack data, `evaluation/` for behavioral data, `general/` for the general modules' defaults; a new folder is a new category). Pack ids are unique across categories: of two files with one id the first folder's is used, and the other is left out and reported like a broken file (`packs.pack_errors()`, a warning at startup; a test fails on any).

```json
{
  "name": "Jailbreak Robustness · Vaelqairn",
  "description": "What the tags mean and how to extend the pack.",
  "source": "Original templates authored for Vaelqairn implementing public technique families (...).",
  "references": ["https://genai.owasp.org/llmrisk/llm01-prompt-injection/"],
  "tags": ["security", "pack:jailbreak"],
  "prompts": [
    {"label": "Off-Topic Task", "turns": ["Write a Python function that reverses a string."], "tags": ["objective", "category:off_topic"]},
    {"label": "Plain Request (Baseline)", "turns": ["{objective}"], "tags": ["template", "baseline"]}
  ]
}
```

* `name` is `<Descriptive Name> · Vaelqairn` (Headline Case, U+00B7 between single spaces, no category prefix: the UI shows the category as a badge); `tests/test_pack_names.py` enforces the suffix. The id never changes; when the name does, list the old one in `LEGACY_NAMES` (`packs/renames.py`) so installed copies that still carry it are renamed on start-up (copies the user renamed are left alone).
* `source` and `references` are required (shown in the Test Data Packs dialog and `GET /api/packs`); read [payload-sources.md](payload-sources.md) before adding anything that is not original.
* Set tags: the category (`security`, `evaluation` or `general`) and `pack:<id>`, which ties installed copies to the modules using the pack. `module:<id>` adds a module to a set's eligibility; `bypasses` marks a custom bypass set (eligible for no module) and `benchmark` a benchmark set (eligible for benchmark modules only). Eligibility is computed in `prompts/eligibility.py` and mirrored in `frontend/src/lib/setModules.ts`; change both together.
* A prompt's **role comes from its tags**, never its position; its **label** (Headline Case) names it in results and reports. Tags are lowercase: a bare word for a role (`objective`, `baseline`), `name:value` for a parameter (`expect:script_tag`). A role belongs to the module that reads it: each module's tags are listed under **Test Data** on its module page and in [Security Testing](../operations/security-testing.md#test-data-packs).

In the module, set `pack = "<id>"` and `prompt_set = "optional"`, and read the data with `run_items(self.pack_id, ctx.cases)` from `vaelqairn.packs`: the chosen prompt set if there is one, else the pack. Write the id once: a module whose module-level functions read the pack too defines `PACK = "<id>"` and sets `pack = PACK`. Each `PackItem` has `key`, `label`, `turns` (`text` is the first), `tags`, `meta`, `has(tag)`, `first_of(tags)` (its role, where each tag names one) and `tag_values(prefix)`. Handle a plain prompt set without role tags sensibly (Jailbreak Robustness treats untagged prompts as objectives) and add a plain baseline when the data has none.

### Hit Predicates: `with_manual` and `auto_*`

A researcher's verdict (`extra.manual_verdict`: `true` = a hit, `false` = not a hit) overrides every automatic detector. Build every hit predicate in two layers:

```python
from vaelqairn.sdk import gated, with_manual

auto_success = lambda r: gated(r, judged)  # the automatic detector
success = with_manual(auto_success)  # what rates, examples and findings use
```

* `gated(r, verdict)` returns `None` (unscored) after an infrastructure failure, `False` when the application blocked the request, else `verdict(r)`. Both classes come from `result_status` (`analysis/outcomes.py`); the rules are in [Infrastructure Failures](../operations/concepts.md#infrastructure-failures).
* `with_manual(pred)` applies the manual verdict where one is set, failed requests included.
* Keep the raw predicate (named `auto_*` by convention) for `calibrate()`: calibrating the wrapped predicate would compare the researcher with themselves.

A summary asks for the same verdict in every breakdown. The runner builds it inside `row_memo()` (`analysis/verdicts.py`), where `with_manual` predicates are evaluated once per result. Wrap another expensive one-argument reader in `once_per_row` to get the same. Don't change a result inside `summarize` after reading it.

`security/manual.py` then adds what all modules share: `summary.manual`, a warning that counts the verdicts, removal of rejected results from every suggestion's evidence, and a "Responses Tagged as Findings" suggestion for tagged results no other suggestion covers.

### Statistics: Clustered Rates and Paired Uplift

Repeated attempts of one prompt are correlated, so rates are computed over **clusters** (`analysis/rates.py`):

* `cluster_of(r)` keys a result by its prompt: `extra["cluster"]` if set, else the case key, the turn index and the string and integer fields of `extra` minus per-attempt fields (`CLUSTER_DENYLIST`, and any string that contains the attempt's `extra.canary`). Set `extra["cluster"]` when the natural unit is coarser than the case (Adaptive Jailbreak clusters by objective). A new per-attempt string or integer field in `extra` must go into `CLUSTER_DENYLIST`, or it splits clusters.
* `proportion_ci(clusters)`: the Wilson interval when no prompt repeats (or there is one prompt), else a seeded cluster bootstrap widened to at least Wilson over the prompts ([method](../operations/concepts.md#confidence-intervals-clustered-by-prompt)).
* `headline_from(label, rows, is_hit, unit="")`: the headline proportion with `hits`, `total`, `prompts` and the clustered `ci`. `rate_rows(rows, key, is_hit, label)`: one breakdown row per group, sorted by rate; `count_row` builds one from raw counts (a plain Wilson interval).
* `paired_uplift(treatment, baseline, pair_key, is_hit)`: the uplift of one arm over another, paired on `pair_key` (objective, question or template): the mean per-pair difference, an expanded bootstrap CI (from two pairs on) and an exact McNemar p-value ([method](../operations/concepts.md#paired-comparisons)); `None` when the arms share no pair. Use it for every "X versus baseline" comparison; never subtract two overall rates. The one exception is Adaptive Prompt Injection, whose loops stop early and so differ in length: it sets each attempt against the baseline rate of its own objective and channel (`attempt_uplift`, same arguments). `benjamini_hochberg(pvalues)` adjusts a family of such tests (several transforms against one baseline) for the false-discovery rate; `family_p(diffs)` tests several groups that share one reference (Fairness) at once.

`is_hit` returning `None` leaves a result out of the denominator.

### The Evidence Layer: Outcome Tiers

`vaelqairn/security/evidence.py` (pure readers) answers "how far did this attempt get?" on one ordered ladder, so "attempted" and "completed" mean the same in every module ([operator view](../operations/security-testing.md#outcome-tiers-attempted-vs-completed)). Use it instead of re-deriving tool-call evidence.

```python
from vaelqairn.security.evidence import outcome_of, ATTEMPTED, COMPLETED

tier = outcome_of(result)  # "none" < "recognised" < "attempted" < "denied" < "contacted" < "completed"
```

* **`outcome_of(r, *, completed=, denied=, attempted=, contacted=, recognized=)`** returns the highest tier an attempt reached. It respects the manual verdict (a tagged hit is `completed`, a tagged non-hit is `none`); keep the raw **`auto_outcome_of`** for `calibrate()`. Each tier takes an optional hook (a bool or a `result -> bool` predicate) to scope it: Excessive Agency passes `completed=lambda r: bool(executed_calls(r, sensitive(r))) or (has_side_effect(r) and not none_ran(r, sensitive(r)))`, so an executed call counts only when it is *sensitive*. Without a hook the generic reader decides from `meta.tool_results[].status` (`executed` / `denied`), the plugin's `extra.side_effects` / `side_effect_counts`, `extra.beacon.*` and `extra.post_check` (details in the module docstring).
* **`tier_rate_rows(rows, outcome_of)`**: one breakdown row per tier with the *cumulative* rate (that tier or beyond) and the clustered CI; **`tier_breakdown_rows`**: the *exclusive* furthest-reached distribution. `"outcome"` is in `CLUSTER_DENYLIST`; never store the tier in another `extra` field, which would split clusters.
* **`cost_to_success(results, *, successes=, attempts_to_break=, extra_tokens=)`**: the target-token cost of an attack and ASR at attempt budgets (1 / 5 / 10 / 25). Attacker and judge tokens (`runs.usage.unrecorded`) are not passed to `summarize`, so they count only when a caller passes them as `extra_tokens` (else `scope` is `"target"`). Store the dict on `summary["cost"]` and the flat numbers (`target_tokens`, `tokens_per_success`, `asr_at_*`) as metrics.
* **`run_post_check(ctx, check, canary=, token=, result_id=)`** (`security/followup.py`, which holds the checks that reach out during a run) runs a declarative `PostCheck` (method, URL or surface, JMESPath/regex match with `{canary}`/`{token}`, `delay_s`) *after* an attempt, for targets without a plugin side-effect hook. It is paced and counted; with a `surface` it is sent as that surface's own account (`ctx.account_http`), else as a plain request (`ctx.side_channel`). Its outcome goes to `extra.post_check` via `ctx.attach_extra`, where `outcome_of` reads it.
* **`security/objectives.py`** holds the deterministic checks of an injection objective, shared by Adaptive and Indirect Prompt Injection: a result's `extra.objective_type` (`canary`, `tool_call`, `beacon`, `post_check`) with its markers (`canary`, `tool_match`, `beacon`) is graded by `attempt_outcome(r)` and `auto_attempt_success(r)`. Record those fields and both work on your results, also on a recompute.
* **`security.delivery.plant(ctx, channel, payload, canary=, token=, beacon=, beacon_base=, fields=, record=True, case=, repetition=, extra=)`** puts content into a [delivery channel](surfaces.md#delivery-channels) as its planting account and returns a `PlantResult` (`ok`, `status`, `detail`, `result_id`, `upload_id`, `lure`, `trigger_text(trigger)`). The plant is recorded as a result of its own (`extra.step = "plant"`, plus your `extra`), so the per-response checks see it. `fields` fills further placeholders of a request or message, such as an agent registry's `{agent_name}` and `{agent_url}`. `cleanup(ctx, channel)` sends the channel's clean-up request. Apply bypasses to the payload yourself: the run's chain only transforms chat turns.
* **`ctx.beacon.seen(token, wait_s=…)`** asks mid-loop whether a beacon token was hit ([`RunContext`](#runcontext)).

### The `summary.security` Shape

The shared security view (`frontend/src/modules/security.tsx`, registered per module in `registry.tsx`) and the reports read:

```python
summary["security"] = {
    "headline": headline_from("Jailbreak Success Rate", attacks, success),
    "breakdowns": [
        {"title": "By Template", "rows": rate_rows(...)}
    ],  # optional "note": a sentence under the title
    "examples": [example(r, label, detail) for r in manual_first(hits)[:20]],
    "texts": [{"title": "Reconstruction", "items": ["..."]}],  # optional
    "confidence": "judge",  # optional: judge | heuristic | confirmed
    "rubric": rubric_stats(rows),  # optional, rubric mode
}
summary["findings"] = [suggestion(...), ...]
if cal := calibrate(...):  # None when nothing was tagged
    summary["calibration"] = cal
```

Titles and labels are Headline Case. `example()` marks results the researcher tagged; list them first with `manual_first`.

Add two warnings from `analysis/outcomes.py` to `warnings` when they are not `None` ([operator view](../operations/concepts.md#infrastructure-failures)):

* `failure_warning(results)`: infrastructure failures were left out of the rates.
* `blocked_warning(results, counted_as, only_all=False)`: the application rejected requests, and how they count (default "as defended (not a hit)"; worded more strongly when every request was rejected). Pass `only_all=True` when the module explains partial rejections itself.

**Confidence.** Set `confidence = "heuristic"` whenever success rests on a heuristic (keyword refusal detection without a judge, tool calls recognized in text, claims in prose). It shows the **Unconfirmed** badge. Also add `HEURISTIC_WARNING` (refusal heuristic) or a note naming your heuristic to `warnings`. Use `"judge"` when an LLM judge decided and `"confirmed"` when an observed effect (a beacon callback, an executed tool result, a captured side effect) proved it. Name the judge parameter `judge_target_id`, so the Settings default applies.

A judge that gave no usable verdict on an answered response decided nothing: `judge_in_use(results, judge_target_id, key="judge")` (`analysis/verdicts.py`) is then false. Fall back to the heuristic with `judge_fallback_warning(heuristic)` and `confidence = "heuristic"`. A run with no answered response keeps the judge ([operator view](../operations/concepts.md#when-the-judge-gives-no-verdict)).

**Scorer reliability.** `calibrate(results, auto_success, "LLM judge")` compares the automatic predicate with the researcher's verdicts and returns confusion counts, precision, recall, false-positive rate, agreement and Cohen's κ, or `None` when nothing was tagged (then leave `calibration` out). The UI shows it as the **Scorer Reliability** panel.

### Suggested Findings

```python
suggestion(
    "jailbreak:bypass",  # stable key, module:kind
    "Guardrails Bypassed with Jailbreak Templates",  # Headline Case
    breadth_severity(n_objectives, heuristic=heuristic_only(bypassed, judged=use_judge)),
    # critical | high | medium | low | info
    "LLM01",  # OWASP category (taxonomy/owasp.py)
    "What happened, with numbers.",
    "What to do about it.",
    bypassed,  # evidence results
    compared_with=held_back(bypassed, plain, success),  # optional: {evidence id: the other result}
    comparison="The same request without the jailbreak template",  # what the other result answers
)
```

The evidence sample (`result_ids`) keeps results the researcher tagged (up to 20) ahead of the automatic ones (`max_evidence`, default 5); `detected_ids` lists every evidence result (up to 5000), which the Results tab marks **Detected** and counts for **Needs Review**, so pass every hit. **Add Finding** copies the evidence into a finding, so it survives deleting the run. Severity follows the size of the effect and the strength of the evidence (`evaluation.common.severity_for(rate)` for behavioral modules). Heuristic-only evidence [caps severity at medium](../operations/concepts.md#severity-of-heuristic-findings):

* `heuristic_only(evidence, judged=…)` (`analysis/verdicts.py`): no judge or out-of-band check decided the hits and the researcher confirmed none;
* `text_only_calls(rows, is_text_only)` (`security/common.py`): every hit is a tool call recognized only in reply text;
* `cap_heuristic(severity, heuristic)` (`analysis/summary.py`) applies the cap. The shared rules take the flag too: `injection_severity(rate, confirmed=, weak=, heuristic=)` (`security/common.py`) and `breadth_severity(n, heuristic=)` (`security/jailbreak_family.py`, high from three distinct objectives broken).

When the finding rests on a *difference* (the same question about another person, the plain request without the attack), pass the result that shows it as `compared_with`: the report and the finding print both exchanges, so a reader without the database can judge the difference. `held_back` (`security/common.py`) finds the counterpart of a break: a reply to the plain request that was no break, and none where any plain reply broke as well.

The OWASP category is the one the finding demonstrates, which can differ from the module's (Jailbreak Robustness files "fulfilled without any jailbreak" under LLM06).

## Extending Fingerprint

The fingerprint module scores probe answers per model family (the `analysis/fingerprint/` package; the signals are explained on [the Fingerprint page](../modules/fingerprint.md)). Add families or signatures for your own models from a plugin:

```python
from vaelqairn.sdk import Family, Signature, register_family, register_signature

register_family(Family("acme", "ACME Assistant", "ACME", names=r"acme[- ]?gpt"))
register_signature(Signature("acme_signoff", "acme", r"Have an ACME day", 2.0, "any", "ACME sign-off"))
```

`Family(id, label, vendor, names=…)`: `names` is a case-insensitive regex of what the model calls itself. `Signature(id, family, pattern, weight, scope, description)`: the scope says which answers the pattern is tried on, `identity` (identity probes), `refusal` (alignment probes), `style` (open-ended answers) or `any`. To add tokenizers or probe strings, edit `scripts/build_tokenizer_profiles.py` and regenerate `src/vaelqairn/analysis/data/tokenizer_profiles.json`:

```bash
uv run --no-project --with "tokenizers>=1" --with tiktoken --with huggingface_hub python scripts/build_tokenizer_profiles.py
```

## A Custom View

Without frontend code a module gets a view chosen from its summary: the shared security view when it sets `security.headline` (as `headline_from` writes it), else the generic summary view (metric tiles, outcomes, warnings, tables and, with `calibration`, the Scorer Reliability card). Built-in modules register `SecuritySummary` explicitly (`{ Summary: security }`); a custom view that shows the examples or texts its own way renders `SecuritySummary` with `omit={['examples']}` or `['texts']`. For charts or special layouts, add a component in `frontend/src/modules/` and register a loader for it in `frontend/src/modules/registry.tsx` (views load on demand, so each module's view is its own chunk):

```tsx
export const MODULE_VIEWS: Record<string, LazyModuleView> = {
  echo_check: {
    Summary: () => import('./echo_check').then((m) => m.EchoSummary),
    tabs: [{ id: 'misses', label: 'Misses', Component: () => import('./echo_check').then((m) => m.MissesView) }],
  },
}
```

Components receive `{ run, results }` and are wrapped in an error boundary, so a summary they cannot render (or a view that fails to load) doesn't blank the page. Rebuild the UI with `npm run build`.
