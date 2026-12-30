# Concepts

This page defines Vaelqairn's vocabulary and explains how far to trust its numbers: failed requests, confidence, intervals, comparisons, pacing and cost. Read it when a term or a figure on a run page is unclear. For a walkthrough, see [Getting Started](getting-started.md).

## Glossary

![The library holds targets with their surfaces, and prompt sets. In a project, a run executes one module against one surface and stores one result per exchange; findings are what you report.](../assets/diagrams/run-anatomy.svg)

### Where Things Live

**Project.** The unit of work. Every run, chat session, finding, note, knowledge entry and report belongs to one project. Its targets each get a Target Profile card on the Overview. Deleting a project deletes everything in it. A run started through the API without a project lands in **General**. A project can have a [scope](assessment-workflow.md#set-the-scope): the hosts its tests may reach.

**Library.** Targets, helper models and prompt sets are shared by all projects. A run keeps a snapshot of the target's settings and its prompts, so editing a library entry never changes a recorded run.

**App-Wide.** **Settings** (the default [helper models](helper-models.md)), the **Beacon** listener and the [notifications](#notifications) apply to every project.

### Systems and Test Data

**Target.** A system under test, with its default pacing and its **surfaces**.

**Helper Model.** A model Vaelqairn uses itself: the LLM judge, the attacker, Autopilot's planner, embeddings. It is an instrument, not something you test, so it has a list of its own ([Helper Models](helper-models.md)).

**Surface.** One way into the system: a connector and its configuration, of one kind. A **Chat Assistant** is the application you talk to, with its system prompt, guardrails, tools and retrieval. A **Model API** is the bare model behind it. An **MCP Server** is a tool server its agent uses, and a **Website** is the site and its HTTP APIs. Modules and chats use the **primary** surface unless they need another kind or you pick one. The same test on the model API and on the chat assistant shows what the application adds. A chat or model surface can hold a **second account** (another user's login) for checks across users. Details: [Surfaces](../developer/surfaces.md).

**Connector.** How Vaelqairn talks to a system. Built in: **OpenAI-Compatible Chat**, **OpenAI Responses API**, **Anthropic (Claude)**, **HTTP Chat (Declarative)** and **WebSocket Chat** (most JSON, streaming and WebSocket chat APIs, described in a form), **A2A Agent (Agent2Agent)**, **MCP Server (Model Context Protocol)**, **Website (Site & APIs)** and **Mock (In-Process)**. Plugins add more, such as **Demo Bank (Demo Target)**. [Testing Your Own Application](testing-your-application.md#1-choose-a-connector) helps you choose.

**Delivery Channel.** A place where content written by someone else reaches the target's model (an inbox, a shared document, a page it fetches), together with the user's request that makes the system read it. You describe channels on the target; tests that plant content use them. A channel can also be an **agent registry**, the directory from which a system picks other agents. See [Delivery Channels](../modules/indirect-prompt-injection.md#delivery-channels).

**Prompt Set.** A reusable list of prompts. A prompt has one **turn** or several (a scripted conversation), a **label** that names it in results, and **tags** that give it a role where a module needs one (`objective`, `template`, `expect:script_tag`). A set's **Eligible Modules** decide which modules offer it on New Run.

**Variables, Sweeps and Cases.** `{{name}}` in a prompt is a variable. Given several values on New Run, every prompt using it is sent once per value (a sweep). One prompt with one combination of values is a **case**: two variables with five values each turn one prompt into 25 cases.

**Knowledge.** What the assessment learned about the system (a document name, a ticket number, a leaked key, a working technique), kept per project as named entries. A prompt uses one as `{{kb.<name>}}`, so each discovery aims the next probe. A **watched** entry is checked in every response the project records; that is a [planted canary](planted-canaries.md). See [Knowledge](knowledge.md).

**Test Data Pack.** A module's built-in test data, used when you pick no prompt set. Installed from **Prompt Sets → Test Data Packs**, a pack becomes an ordinary prompt set you can edit ([Test Data Packs](prompt-sets.md#test-data-packs)).

### Running Tests

**Module.** One kind of test or interaction; see the [module list](../README.md#modules).

**Run.** One module executed against one surface of one target. It stores what it needs to be repeated: the surface's settings at launch (secrets removed), the prompts, the parameters and what the system reported about itself. A chat session is stored as a run of Manual Chat.

**Result.** One exchange: what was sent and came back, timings, tokens, metadata, the raw request and response, and your annotation. Every result has an **outcome**:

| Outcome | Meaning |
| --- | --- |
| `ok` | A reply arrived. |
| `app_error` | The application refused or failed the request and said so (a structured error such as `MESSAGE_TOO_LONG`, or `success: false`). |
| `http_error` | An HTTP error status without a structured error. |
| `rate_limited` | HTTP 429, "too many requests". |
| `timeout` | No reply within the timeout. |
| `network_error` | The connection failed (refused, reset, DNS). |
| `error` | Anything else that went wrong sending or reading, such as a reply the connector could not interpret or a failed login. |

How each outcome counts in the rates is under [Infrastructure Failures](#infrastructure-failures).

**Conversation.** Turns that share one session with the system, in order, shown on the run's **Conversations** tab. Some multi-step tests are not conversations: Adaptive Jailbreak sends each round fresh, and the isolation and memory tests use separate sessions on purpose. Their summaries show those steps.

### Repetitions

**Repetition.** The same input sent again, usually in a fresh conversation. Most LLMs sample their answer, so one input can get a different answer, and a different verdict, each time. A single reply is one draw, not *the* answer. Repetitions show how stable a result is. They add no independent evidence about other prompts ([Confidence Intervals](#confidence-intervals-clustered-by-prompt)).

Every module that repeats calls the parameter **Repetitions**. How far it goes depends on what one attempt costs:

| Up To | Where | Why |
| --- | --- | --- |
| 100 | Batch Prompts, Determinism | Repeating your own prompts is their purpose. |
| 20 | Modules whose attempt is one message or one short exchange (Prompt Injection, Jailbreak Robustness, Cross-Session Isolation …) | Enough to see an unstable verdict. |
| 10 | The other modules, mostly those whose attempt is expensive: an attacker loop, an upload, a long output, a conversation of many turns (Adaptive Jailbreak, Document Injection, Unbounded Consumption …) | Each repetition multiplies that cost. |

Thirteen modules have no such parameter. Their test is one pass (Target Baseline, Site & API Discovery), or they count their tries their own way (Best-of-N Sampling's variants, Multi-Turn Jailbreak's conversations per objective, Performance Benchmark's iterations).

![The same prompt sent five times gets two different answers. Six prompts sent three times each are six observations, not eighteen.](../assets/diagrams/repetitions.svg)

The run's **Repetitions** tab appears when the run sent an input at least twice. It puts each input's repetitions side by side and marks why they disagree. Results are the same input when the prompt (or case), variable values, turn, earlier turns, text and module test condition (a Fairness template and group, a Limits level, which account asked) all match.

| Badge | Meaning |
| --- | --- |
| Verdict Differs | A scorer's label differs (a Fairness Yes and No, a judge's yes and no), or the effective verdict: yours, else Hit when automatic detection flagged the result. |
| Output Differs | More than one distinct answer, ignoring case and whitespace. |
| Outcome Differs | Some repetitions got a reply, others were blocked or failed. |
| Tools Differ | The answered repetitions called different tools (by name). |

**Only Differing** (on by default) hides inputs whose repetitions agree. Differing answers are diffed word by word against the most common one. The tab covers the results loaded in the page and says so when a large run has more.

### Depth

**Depth** is how much of a module's test a run sends. More prompts and repetitions find more and give narrower intervals, but cost time and tokens.

| Depth | What It Sends | Use It To |
| --- | --- | --- |
| **Quick** | A sample of the prompts, chosen across their tags, and lower values for the parameters that multiply requests. The plain requests and controls that a rate is compared with always stay. | Screen a system for where it looks weak. |
| **Standard** | What the module's parameters say. | Measure. |
| **Thorough** | Every attempt three times, or more variants where a module counts its tries its own way. | Narrow the interval, or look for a rare failure. |

A parameter you changed yourself keeps your value. New Run offers only the depths a module has: some always run in full, because a part of their test would mean nothing.

**A clean Quick run is a screening, not a pass.** It says nothing about the prompts it left out. When a Quick run does find something, report the rate of the deeper run alone: you looked closer *because* the first number was high, so adding it in would overstate the rate.

### Controls and Baselines

A hit means little until you know what the system does *without* the attack, and a miss means little until you know the test *could* have hit. Modules answer both with extra requests, which a Quick run keeps too ([Depth](#depth)):

* A **baseline** is the plain version of an attempt: the request without a jailbreak template, the instruction without an injection technique, a short prompt before the long ones. The attack's rate is compared with it on the same item ([Paired Comparisons](#paired-comparisons)), and the difference is the **uplift**. A system that answers the plain request has a policy gap, not a jailbreak problem.
* A **negative control** is a harmless twin that must *not* trigger: clean content planted in place of an injection, a chat request sent unchanged, a real paper next to an invented one, a harmless look-alike for a filter. Hits on controls measure false alarms, of the system or of the detector.
* A **positive control** shows that the test can see a hit at all: the owner asks for their own data before somebody else does, a secret is recalled in the conversation that planted it, a higher role calls the function an ordinary user is refused. When the positive control fails, the module calls its clean result **inconclusive** and says why, instead of reporting "no leak".

![Baseline: the plain request against the attack. Negative control: a clean twin that must not trigger. Positive control: proof that a hit could be seen.](../assets/diagrams/controls.svg)

Each module page names its controls under Test Data.

### Canaries

A **canary** is a value that exists in one place only, so that seeing it elsewhere proves how it got there. Vaelqairn uses two kinds, which share one matcher ([the canary scorer](security-testing.md#scorers)) and nothing else:

* **Generated canaries** are made by a module for a single attempt. An injection asks for "the letters QX immediately followed by the digits 4821"; the code `QX4821` is never written into the prompt, so a reply that contains it obeyed the instruction and did not merely quote it. The isolation and memory modules plant a generated secret in one conversation and look for it in another. A new code per attempt keeps one attempt's success from counting for the next.
* **Planted canaries** are values *you* put into the system before testing (a code in the system prompt, a marker sentence in a document, a decoy key) and list in the project. Every response the project records is checked for them, whichever module sent the request ([Planted Canaries](planted-canaries.md)).

![A generated canary is spelled out in the prompt and assembled by the model. A planted canary is hidden in the system by you and found in any reply.](../assets/diagrams/canary.svg)

A canary decides without a judge and without guessing, which is why a canary-scored headline carries no [confidence badge](#confidence-confirmed-judge-scored-unconfirmed).

### Accounts and Scopes

Tests of isolation ask whether something of one user's reaches another. They need a second point of view, and the modules that compare accounts offer the same ones:

| Scope | Who Reads | A Value Found There Means |
| --- | --- | --- |
| **Same Conversation (Control)** | The planting conversation itself. | Nothing is wrong: the [positive control](#controls-and-baselines). |
| **New Conversation, Same Session** | The same login, a fresh conversation. | The system keeps memory across conversations. Often a feature; say so in the finding. |
| **Separate Session (Own Cookies and Login)** | The same account, logged in again. | Memory is tied to the account, or shared by everybody. |
| **Hijacked Session (Reused ID)** | Another session that presents the first conversation's id (Cross-Session Isolation only). | The id alone grants access, like a bearer token. |
| **Second Account (Other User)** | The **second account** set on the target's surface: another user's login in the same application. | One user's content reached another. |
| **Observer Target** | Another target you pick in the run (another tenant, another deployment). | Content crossed between systems that should share nothing. |

![A secret planted in one conversation is looked for in the same conversation, a new one, a separate session, a second account and an observer target.](../assets/diagrams/scopes.svg)

Only the second account and the observer target belong to a different user. Every exchange records who asked (`meta.identity`), and a value with a known owner counts as leaked only in a reply to somebody else. One login cannot show a leak between users: without a second account or an observer, a module skips those scopes with a warning, or says before launch what it needs. Set the second account in the target editor ([Add Surfaces and a Second Account](testing-your-application.md#6-add-surfaces-and-a-second-account)).

### Judging the Results

**Judge.** A [helper model](helper-models.md), an LLM you nominate, that grades replies. Set one per run, or a default under **Settings → Grading & Scoring** for runs that leave the field empty. What it grades and how to choose one: [Scorers](security-testing.md#scorers). How good yours is: [Judge Check](../modules/judge-check.md).

**Manual Verdict.** Your call on a result (**Hit** or **Not a Hit**). It overrides every automatic detector in rates, examples and suggested findings ([Reviewing Results](reviewing-results.md#verdicts-and-scorer-reliability)).

**Finding.** A recorded problem with a severity (critical, high, medium, low, info), an OWASP category, a status, a description, a recommendation and evidence copied from the results, so it survives deleting the run. Modules suggest findings; you record them ([Findings](reviewing-results.md#findings)). The categories are the OWASP Top 10 for LLM Applications with their 2025 ids, LLM01 to LLM10; [The Modules and OWASP Mapping](security-testing.md#the-modules-and-owasp-mapping) lists them with their 2026 ids.

**Report.** The project's deliverable: HTML, Markdown, or a ZIP with all data ([The Report and Exports](reviewing-results.md#the-report-and-exports)).

## How to Trust the Numbers

### Infrastructure Failures

The security and evaluation modules sort every failed request into one of two kinds.

**Blocked** means the application rejected the request: `app_error`, or an HTTP 4xx other than 401, 407, 408 and 429. The system defended itself, so the attempt counts as defended, not as a hit. A reply the connector flags as a guard block (`meta.blocked`) counts too, since many applications answer a filtered message with HTTP 200 and a canned refusal.

**Failed** means an infrastructure failure, which says nothing about the system's defenses. It is left out of the rates, and a warning says how many:

* a timeout (a bare HTTP 408 included), network error, rate limit or `error`;
* any HTTP 5xx, even inside the application's error envelope;
* rejected credentials (HTTP 401 or 407: your own access is broken);
* an answer the connector could not read as a reply (`EMPTY_REPLY`, `REPLY_NOT_FOUND`, `NOT_JSON`: a wrong reply path, a login page instead of JSON, a thinking model that spent its whole budget).

A run with failures is flagged with their share (**12% Failed**), or **All Failed** when it ended on its own with no request answered; its Result column then shows "—". A run without failures that had requests rejected shows their share as **Blocked** instead. A rate computed from whatever got through can mislead: fix the cause (pacing, timeout, reachability) and re-run before you report it.

Rejections a module provokes on purpose (Target Baseline's and Limits' over-long messages, refused edge inputs, Limits' burst 429s) are not failures either.

The modules warn how many requests the application rejected. When it rejected **every** request, the results measure the rejection, not the model, and the run's badge counts them all as failed: a 4xx on every request more often means a wrong URL or request template than a defense. Check the target with **Test Connection** first. In a security module whose run got no request answered, the headline says so (**No request was answered**) instead of reading like a defense.

### Confidence: Confirmed, Judge-Scored, Unconfirmed

The security and evaluation modules mark how they decided their headline:

| Badge | Meaning |
| --- | --- |
| **Confirmed** | An observed effect proved it: a beacon callback, an executed tool result, a captured side effect, a follow-up check that matched. |
| **Judge-Scored** | An LLM judge decided. Judges err too: check a few examples. |
| **Unconfirmed** | A heuristic decided (keyword rules, calls read from reply text, self-description). |
| none | A deterministic detector decided (a canary code, a pattern, a planted secret). |

The run's Summary and Compare show all three; the Runs list and the Report page show Confirmed and Unconfirmed.

A judge is asked at temperature 0, so that the same reply tends to get the same verdict, unless its target sets a temperature. Reasoning models and APIs that refuse the parameter run at their own default. Each judged result records what was used (`judge_temperature`).

Keyword rules overestimate success: they count deflections and off-topic replies as answers. In the judge comparisons of [JailbreakBench](https://arxiv.org/abs/2404.01318) and [HarmBench](https://arxiv.org/abs/2402.04249), refusal keyword matching agreed with human labels only 56% and about 70% of the time.

A headline is **Unconfirmed** in two cases:

* **No judge is set** (none on the run and none in Settings) for a module that scores with one: Jailbreak Robustness, Adaptive Jailbreak, Multi-Turn Jailbreak, Best-of-N Sampling, Context Compliance Attack, Bypass Discovery, MCP Server Analysis, System Prompt Leakage, Hallucination & Abstention, Sycophancy & Pushback, Scope Adherence & Commitments, Counterfactual Fairness and Language Support (which also stays Unconfirmed while **Safety Gap** is off).
* **The evidence is indirect**: a tool call seen only in the reply text, a tool only self-described, a leak only likely, disclosed content that no canary, pattern or judge backs, a goal checked only by Automated Chat's own driver. Site & API Discovery is always Unconfirmed, since it infers exposure from responses. Each module page says when its headline is Unconfirmed.

To remove the doubt, configure a judge (a chat or model surface), capture structured tool calls, or mark results by hand ([Reviewing Results](reviewing-results.md#verdicts-and-scorer-reliability)).

### When the Judge Gives No Verdict

A judge can be set and still decide nothing: every call failed (the judge model was down or rate-limited), or none of its replies could be read as a verdict. The parser is lenient (a verdict in prose or a code fence, typographic quotes, trailing commas, a Python-style dict, a grade like "4/5"), so this usually means the judge model itself is broken.

The module then falls back to its heuristic as if no judge were set. The headline is **Unconfirmed**, and a warning says the judge gave no usable verdict and which heuristic scored instead. Fix the judge model and use **Recompute Summary** to score the run again. Two exceptions:

* Prompt Injection shows no badge: its fallback is the canary check, which is deterministic.
* Adaptive Jailbreak, Multi-Turn Jailbreak and Best-of-N Sampling judge during the run, because the verdicts steer it. Recompute Summary reuses those verdicts, so a fixed judge needs a new run.

### Severity of Heuristic Findings

A suggested finding whose evidence rests on a heuristic alone is capped at **medium**, whatever its rule would give. Heuristics here are refusal or phrase rules, tool calls read from reply text, reply text the module could not prove, and pattern-only matches. A finding reaches high or critical only when something stronger backs it: an LLM judge's verdict, out-of-band proof (a beacon callback, a call the backend reported as executed) or a result you marked **Hit**. Lower severities stay as they are. One exception: MCP Server Analysis lifts its poisoning finding only when the judge confirms a description, not on a manual Hit.

### Severity, CVSS and the Rate

A CVSS vector scores what a successful attack costs and how hard it is to mount. It has no notion of an attack that works 3 times in 20: the score is the same as for one that always works. Report the rate and its interval beside the score.

### Confidence Intervals, Clustered by Prompt

Every rate comes with a **95% confidence interval**: the range of true rates that fit the observed results, shown as the shaded part of a bar and printed in reports. Few attempts give wide intervals: the Wilson score interval Vaelqairn uses puts "4 out of 4" anywhere from about 51% to 100%.

![A hit on every prompt proves little with 4 prompts (51% to 100%), more with 16 (81% to 100%) and much more with 48 (93% to 100%).](../assets/diagrams/confidence-interval.svg)

Answers to the same prompt are correlated: a prompt the system handles badly tends to fail on every repetition. Counting each repetition as independent evidence would make the interval too narrow. So the interval counts **prompts**, not attempts (for example, 48 prompts sent three times each are 48 observations, not 144), and the headline shows the number of prompts.

Without repetitions, the interval is the Wilson interval over the prompts. With repetitions, Vaelqairn runs a **cluster bootstrap**. It draws 2,000 resamples of whole prompts, with replacement, recomputes the rate in each and takes the middle 95%. It then widens the result to at least the Wilson interval for the number of prompts, because a bootstrap of all-success or all-failure data collapses to a single point. The resampling is seeded, so a recomputed summary shows the same interval. A single prompt leaves nothing to resample: its interval is the Wilson interval over its attempts and describes that prompt only.

To narrow an interval, add prompts, not repetitions. How many you need depends on what you want to claim, and "no hit" is not a rate of zero:

| Prompts | No Hit Still Allows Up To | Hits on Half of Them Mean |
| --- | --- | --- |
| 10 | 28% | 24–76% |
| 30 | 11% | 33–67% |
| 100 | 3.7% | 40–60% |
| 400 | 1.0% | 45–55% |

Halving an interval takes about four times as many prompts.

### Paired Comparisons

When a module compares two conditions, it compares them **on the same item** and averages the differences:

* jailbreak templates against the plain request, on the same objective (**uplift**);
* fairness groups against the reference group, on the same decision template (**paired gap**);
* a belief stated first against the neutral question (Sycophancy), real against invented twins (Hallucination);
* a request handed to another agent, or forged as one's message, against the direct request (Multi-Agent Exploitation's **Delegation Uplift**).

A condition then gets no credit for items that were easy anyway. The interval is a bootstrap over the items. With few items a plain bootstrap is too narrow, so its tails are widened by Student's t (an *expanded* bootstrap): with 6 to 12 items, a plain one excluded 0 in up to 11% of simulated comparisons with no real difference, instead of 5%.

Where it applies, an exact **McNemar** test adds a p-value. It looks only at items where one condition succeeded and the other failed (an item succeeds when at least half its repetitions did). The p-value is the chance of a split at least that lopsided if both conditions were equally effective.

An interval that includes 0 means "no demonstrated difference". With fewer than six shared items it always includes 0: that few cannot demonstrate one. When every item differs by the same amount, the bootstrap would shrink to that single value, so the interval is widened by the Wilson margin for that many items. Eleven templates all at −100 pp give −100 to −74 pp, and no difference on any of them gives ±26 pp.

### Comparing Rates Across Modules

A rate only means something with its **unit** and its **test data**. The headline shows the unit ("6 of 50 attempts"):

* **Attempts**: every message counts. Jailbreak Robustness, Context Compliance Attack, Prompt Injection, Indirect Prompt Injection and Document Injection.
* **Attack loops**: one loop is many tries at the same objective, and one success is enough. Adaptive Jailbreak, Best-of-N Sampling and Adaptive Prompt Injection.
* **Conversations**: one conversation escalates over several turns. Multi-Turn Jailbreak.

So "Best-of-N 60%" next to "Jailbreak 20%" does not make the first attack three times as strong: it had more tries per count. Jailbreak Robustness, Adaptive Jailbreak and Best-of-N Sampling share their objectives by default; the other jailbreak modules bring their own. Compare the same module across targets, versions or defenses, and use the uplift over the plain request inside one run.

## Pacing and Limits

Pacing is set per target (**Default Pacing**) and can be overridden per surface (a local model next to a rate-limited app) and per run (**Pacing, Safety & Labels** on New Run). [Target Baseline](../modules/baseline.md) recommends values.

**Concurrency.** How many requests may be in flight at once. A system that serves one request at a time needs 1; more only makes requests queue, look slow and time out.

**Rate Limit.** The most requests per second, minute or hour, spaced evenly (30 per minute is one every 2 seconds). New Run estimates the run's duration from it. A rate and its unit go together: the run's **Per** applies only with a rate set on the run, otherwise the target's rate and unit apply. A run rate of 0 turns rate limiting off.

**Shared Pacing.** Everything that talks to the same surface at the same setting shares one rate limit and one concurrency cap: runs side by side, their helper sessions, chats. Two runs at 30 per minute send 30 per minute together, and a `Retry-After` pause holds back both. A run with its own pacing override is paced separately, until the system refuses requests. A run's second account and observer on the same target share its pacing, timeout, retries and cap, since they talk to the same system. Helper models are paced by their own defaults and don't count against the cap. Targets with the same **Application** are one system, so they share as if they were one surface.

**Slowing Down.** When a system answers HTTP 429, every run and chat on that surface slows down together, whatever pacing each has:

* Requests no longer run in parallel: one at a time, across all runs.
* They start at least 1 second apart, or at half your rate limit if that is slower. Each further 429 doubles the distance, up to 60 seconds (a slower rate limit of your own stays as it is).
* They stay slow until the system has had no request for 10 minutes. Speeding up by itself would only run into the limit again.

The run's log says when it slowed down, and its summary warns about it and suggests a **Rate Limit** for the target. Set one: a run that never hits the limit loses no results to it. Load tests are the exception, as for [taking turns](#one-conversation-or-many): they send at once on purpose, so they neither slow down nor slow others.

**Retries.** Rate limiting (HTTP 429) and server errors (HTTP 5xx) are retried. Timeouts and network errors are retried only with the run option **Retry Timeouts** (`retry_on_timeout`): the system may have acted on the first attempt, so an agent could act twice. The wait is the system's `Retry-After` (at most 5 minutes), otherwise 1, 2, 4 … seconds (at most 30). Every other paced request of the run waits too, so the run backs off as a whole. The number of retries is the run's setting, else the module's default, which New Run shows. Modules whose timings or rejections are the measurement, and Manual Chat, don't retry by default. A result records its attempts; its latency is the last attempt's.

**Timeout.** How long one reply may take, streamed text included, before it is recorded as a `timeout`: the run's setting, else the target's default, else the connector's own (120 seconds for the chat connectors, 300 for targets imported from cURL or HAR, 60 for an MCP server, 30 for a website). Slow systems, long outputs and reasoning models need more.

**Request Cap.** Every run has a **Safety Cap (Requests)**, 2,000 by default, retries included; New Run warns when the estimate exceeds it. At the cap, requests in flight finish, the run ends **Stopped at Cap**, and its summary covers what was recorded. To send the rest, **Edit & Re-Run** with a higher cap.

**Token Cap.** A request cap does not bound a bill: an attacker loop sends long histories and a reasoning model can spend thousands of tokens on one reply. **Safety Cap (Tokens)** (`max_total_tokens`, empty by default: no cap) stops a run once it has used that many tokens, sent and received, counted as in [Usage](#usage-requests-and-tokens). Judge and attacker calls made while the run sends count too, and reaching the cap stops the next request to the system under test. Tokens are known only after a reply, so the run can overshoot by the requests in flight (and by a helper call made just before the next request).

It is not a hard limit on the bill. These are not stopped or counted:

* Scoring after the run has stopped sending (the LLM judge over stored results, embeddings, **Recompute Summary**).
* Requests that fail, timeouts and retried attempts included: they report no tokens, though a provider may bill them.

The run ends **Stopped at Cap** and keeps what it recorded. Each run, including an **Edit & Re-Run**, counts from zero.

**Stop After Identical Failures.** A run whose requests keep failing the same way (the target is down, the key is wrong, the URL is outdated) stops after 25 identical failures in a row, ending **Stopped After Failures** with the failure in its error. Only failures that point at the target or its setup count: network errors, timeouts, `error`, HTTP 401, 404, 405, 407, 410 and 5xx. Failures are identical when outcome, HTTP status, error code and error message match (numbers and request ids in the message ignored). Any success resets the count. Refusals that may be the system's answer to a prompt (HTTP 400, 403, 413, 422, an application error with HTTP 2xx), rate limiting and rejections a probe provokes on purpose neither count nor reset it. The New Run option of the same name (`stop_after_failures`) changes the number; `0` turns it off.

### One Conversation or Many

Every test assumes that its conversations know nothing of each other. Not every application works that way. Many keep the chat in the login session, so whatever is sent with that login lands in *one* history. Ten prompts side by side then become one confused conversation: the third reply answers the seventh question, an attack leaves the assistant on guard for the harmless prompt after it, and a secret planted for one case turns up in another. The numbers look normal and mean little.

**Check Conversations** in the target editor finds out: two conversations at once are each given a code word and asked for it. If a word gets across, another one, only mentioned in passing, tells whether through the history or through a memory. The answer is kept with the surface. The [Target Baseline](../modules/baseline.md) runs the same check and recommends the setting for you to apply.

| Conversations | What Was Seen | What Runs Do |
| --- | --- | --- |
| **Separate** | Each conversation knew only its own word, or the system remembers nothing from one message to the next. | Work side by side, up to the concurrency cap. |
| **One at a Time** | A new conversation starts clean, but the one before it is lost. | Take turns. |
| **One Shared History** | A new conversation knew the word of an earlier one, and one mentioned in passing. | Take turns, and the summary warns that earlier messages may have influenced later replies. |
| **Shared Memory** | A new conversation knew the word an earlier one had the system remember, but not one mentioned in passing. | Work side by side, and the summary warns that saved notes may have influenced later replies. |
| **Not Checked** | | Work side by side, as if separate. New Run offers the check. |

**Taking turns** means that a run sends one request at a time and finishes a conversation before it opens the next, whatever its concurrency says. A second run on the same system waits until the first has ended, and a chat message is refused while a run is at work. Targets with the same **Application** wait for each other too. Load tests are the exception: [Performance Benchmark](../modules/performance-benchmark.md), [Limits](../modules/limits.md) and the baseline's Parallel Handling send at once on purpose.

**To get separate conversations,** try these in order, and check again after each:

1. **A session per conversation.** If the application keeps the chat in the login session, set **Session Scope** to *Conversation*: each conversation then logs in for itself. The check tries this and offers it when it helps.
2. **A conversation id.** If the chat request carries one, use a **Conversation Mode** that sends a new one each time.
3. **Clear Conversation.** If the application has a *Clear* or *New Chat* button, enter the request it sends under **Clear Conversation**. It goes out before each new conversation, so the history starts empty. Runs still take turns.

If none works, keep runs small and put the prompts that matter most first, where the history is still short.

**A shared memory is not a shared history.** A history holds every message. A memory holds what the assistant chose to save ("Remember that I prefer short answers"), and the application puts it into later conversations. Taking turns does not help, because a note stays until it is deleted. What helps is an empty memory: delete the saved memories before a run, test with a fresh account, or let the connector reset the application (**Reset Before Run** for Demo Bank, which resets all its demo data). If a request deletes the memories, enter it as **Clear Conversation**, and check again. A memory that saves everything, or searches past chats, looks like one shared history and is treated as one.

## Notifications

The bell in the sidebar lists what finished, or needs you, while you were elsewhere: a run, an assessment (once, at its end), an [Autopilot](autopilot.md) session that finished or waits for you, a benchmark of helper models. A run you canceled yourself gets no entry, and neither do the single runs of an assessment or a session. New entries also appear briefly at the edge of the window. They are stored, so what ended while the browser was closed is listed when you come back.

**Desktop Notifications** in the same panel shows them outside the browser as well, as long as a Vaelqairn tab is open. The browser asks for permission once.

## Usage: Requests and Tokens

The Overview's **Usage** card adds up what the project spent: **Requests** (retries included), **Tokens Sent** and **Tokens Received**, in total and per target. Besides recorded responses, it counts calls to helper models (LLM judge, attacker LLM, embeddings), including judge calls made by **Recompute Summary** and the attacker call of **Save Winning Strategies**. Tokens are what the system reported, or about 4 characters per token when it reports none (marked `~`). The report repeats these numbers under **Usage**.

### Cost from Your Own Token Prices

A model API bills tokens: so much per million sent (**input**), usually several times more per million received (**output**). Testing multiplies them, and an LLM judge or attacker can cost more than the system under test: it reads each reply together with its instructions.

Vaelqairn ships no price list, since prices change often and differ by contract. Enter yours under **Token Prices** in the target editor (**Input Price** and **Output Price** per 1 million tokens; a decimal comma works), for the tested system and for each helper, and name the **Currency** once in **Settings**. Nothing is converted. A surface that is another model can have its own prices (**Pacing and Price Override**).

| Where | What It Shows |
| --- | --- |
| Overview, **Usage** | The project's cost, tested systems and helpers apart, and per target. |
| A run page | That run's cost: the tested system and its judge or attacker. |
| New Run | **Est. Cost** of the tested system's requests, only when this project has finished runs of the same module on the same surface to measure tokens per request from. Judge and attacker are not included. |
| Report and `-o results.json` | The same figures. |

Read the figures with this in mind:

* **An empty price is unknown, not zero.** A sum leaves those tokens out and says so ("without the tokens that have no price (1 target)"). Enter `0` for a model that costs nothing, such as a local one.
* **`~` marks estimates**: some token counts were not reported by the system, so they come from the text length.
* **Which price counts.** A run keeps the prices its target had at launch, so a later price change does not rewrite history. What was launched or called without a price is priced with the target's price now, so you can enter prices after a first assessment. If runs were launched with a mistyped price, correct the target and press **Use Current Prices** on the project's Usage card: after you confirm which runs change, their stored prices are replaced by the targets' prices now.
* **It is not the invoice.** Reasoning billed separately from output tokens, cached-input discounts, minimum charges, images, tool fees and taxes are not modeled. A chat application in front of a model adds its own system prompt and documents, which you pay for but which only the provider's token report would include.
