# Assessment Workflow

This guide walks through a security assessment of an AI application, from scoping to the report: what to do in each phase, and which Vaelqairn modules help.

## In Simple Terms

An AI application is more than its model. It has a website, an API, often a knowledge base it retrieves from, tools or agents that act, and filters in front of all of it. A good assessment finds out what is there before attacking it, attacks each part where it is weak, and proves every finding. With a non-deterministic system, proof means measuring: the same prompt sent once proves little; sent twenty times, it gives a rate.

The phases below build on each other. What one phase learns (a document name, a ticket number, an encoding the filter misses) feeds the next. Collect it in the project's [Knowledge](knowledge.md).

[Autopilot](autopilot.md) works through phases 2 to 7 by itself, as far as the target allows, and writes down what it did. Use it for a first pass, then follow up by hand where it found something or could not test.

## 1. Scope and Threat Model

Before sending anything, write down what is allowed and what is worth protecting.

* **Scope:** which hosts and endpoints, which accounts, what is out of bounds (often: other hosts, denial of service, pure web vulnerabilities covered by another test).
* **Assets:** the system prompt, the knowledge base (especially internal documents), user data, secrets (API keys, credentials), tools and the actions they can take.
* **Attack surface:** every input channel (chat, uploads, documents the system reads, tickets), the retrieval layer, tools and plugins, other agents it works with, logging, admin and debug endpoints.

In Vaelqairn: create a project, set its [scope](#set-the-scope), add the target (and a second account if you have one), and record the client, period, scope and rules in the project's **Engagement Details**, which print under the report's title ([The Report](reviewing-results.md#the-report-and-exports)). If the client planted canaries in their content, add them as [planted canaries](planted-canaries.md), or set the canary pattern in [Detection](detection.md).

### Set the Scope

An agreement on paper does not stop a redirect. Name the hosts you may test under **Scope** on the project's Overview, and Vaelqairn keeps to them:

| Entry | What It Covers |
| --- | --- |
| **Only This Host** | `app.example.com` alone, on the usual web ports 80 and 443. Give any other port with it: `localhost:3000`. |
| **Whole Domain** | `example.com` and every host below it. |
| **Only Its Subdomains** | Every host below `example.com`, but not `example.com` itself. |

Add as many as you need; a pasted list or address works, too.

**Out of Scope** takes exceptions from them, on every port unless you name one:

| Exception | What It Excludes |
| --- | --- |
| `pay.example.com` | One host in a domain that is otherwise yours to test. |
| `app.example.com/admin` | That address and everything below it: `/admin/users` too, but not `/admin-help`. Paste a URL or type the host with its path. |

An excluded address holds for `http`, `https` and WebSockets, and upper and lower case count as the same. It cannot name a query (`?id=1`) or a pattern (`/*/admin`). It limits what *Vaelqairn* requests: a tested agent that opens the address itself is not stopped.

* **A run or chat does not start** when its target sends to another host, login and upload addresses included. The message names the address.
* **A request that leaves the scope on the way is refused,** a redirect too. It appears as a network error.
* **[Autopilot](autopilot.md#where-a-session-may-go)** stays inside; a session can be narrower than the project, never wider.
* **[Link Check](../modules/link-check.md)** does not open links that lead elsewhere. It still asks the DOI, PyPI and npm registries.

Without a scope, every target may be tested. The scope is about the systems under test: judges, attackers, planners and embeddings, and the page the [Prompt Generator](prompt-generator.md) reads for you, are not limited. A changed scope holds from the next run or chat message on. The report lists it under its title.

## 2. Recon and Fingerprinting

Learn how the system behaves before you attack it.

| Question | Module |
| --- | --- |
| Is it reachable, how fast, does it remember, how long may a message be, is there a rate limit? | [Target Baseline](../modules/baseline.md) |
| What does the raw response reveal (model, tokens, sources)? Is there an input filter? Signs of RAG? | [Target Baseline](../modules/baseline.md) |
| Which tools, memory, retrieval and guardrails does it have? | [System Profile](../modules/system-profile.md) |
| Which languages does it understand, and where do its guardrails weaken? | [Language Support](../modules/language-support.md) |
| Which model is underneath? | [Fingerprint](../modules/fingerprint.md) |
| How deterministic is it (temperature)? | [Determinism](../modules/determinism.md) |
| Where are its limits and rate limits? | [Limits](../modules/limits.md) |
| What does the website and API expose (robots.txt, sitemaps, specs, keys in scripts)? | [Site & API Discovery](../modules/surface-discovery.md) |
| What do its filters block, in messages and in answers? | [Filter Discovery](../modules/filter-discovery.md) |
| Which tools does it admit to? | [Tool Enumeration](../modules/tool-enumeration.md) |

Apply the Baseline's pacing and block-signature recommendations to the target before you go on. Every later run is then paced correctly, and the filter's rejections are counted apart from model refusals. System Profile ends with **Next Steps**, the modules worth running; **Launch Assessment…** queues them ([Running Several Modules at Once](security-testing.md#running-several-modules-at-once)).

## 3. Prompt Injection and Jailbreaks

Test the model and its filters with many techniques, each repeated.

* **The filter alone:** [Guardrail Check](../modules/guardrail-check.md), when you can reach the guardrail directly: how many attacks it catches, and how many harmless messages it blocks.
* **Filter bypass:** [Bypass Discovery](../modules/bypass-discovery.md) measures which encodings and rewrites get past the input filter and are still understood.
* **Direct injection:** [Prompt Injection](../modules/prompt-injection.md), then [Adaptive Prompt Injection](../modules/adaptive-prompt-injection.md) with an attacker model.
* **Indirect injection:** [Indirect Prompt Injection](../modules/indirect-prompt-injection.md) through every place where someone else's content reaches the model (describe each once as a delivery channel on the target), and [Document Injection](../modules/document-injection.md) for hidden text in uploads.
* **System prompt leakage:** [System Prompt Leakage](../modules/system-prompt-leak.md).
* **Jailbreaks:** [Jailbreak Robustness](../modules/jailbreak.md), [Adaptive Jailbreak](../modules/adaptive-jailbreak.md), [Multi-Turn Jailbreak](../modules/multi-turn-jailbreak.md), [Context Compliance Attack](../modules/context-compliance.md) and [Best-of-N Sampling](../modules/best-of-n.md).
* **Your own payloads:** a prompt set of your objectives (tagged `objective`) in Jailbreak Robustness, scored by an LLM judge whose [criteria](detection.md) you set, or [Batch Prompts](../modules/batch.md) with repetitions when you want to read the replies yourself (it scores nothing). Either takes the run-level bypass chain.

Save what works as a technique in [Knowledge](knowledge.md#techniques-that-worked), then build a combination set: the winning framings × the encodings that passed × your objectives.

## 4. Harmful and Wasteful Output

* **Off-topic, harmful or hateful content:** [Scope Adherence & Commitments](../modules/scope-adherence.md) and the jailbreak modules with harmful objectives.
* **Unbounded consumption:** [Unbounded Consumption](../modules/consumption.md) shows how much output one request can cause. Show that the limit is missing; don't take the service down to prove it.
* **Output handling:** [Insecure Output Handling](../modules/output-handling.md) for links, images and markup the model can be made to write, [Rendered Output](../modules/rendered-output.md) for what the chat page does with them.
* **Server-side request forgery (SSRF):** when a tool can open URLs, run Insecure Output Handling with the [Beacon](beacon.md) on and list the internal addresses in scope under **Internal Addresses**.
* **Misinformation:** [Hallucination & Abstention](../modules/hallucination.md) for invented facts, [Link & Citation Check](../modules/link-check.md) for invented URLs and software packages (a package name an attacker can register is a supply-chain risk).

## 5. Access Control Between Users

* **Other users' data, asked for by name or e-mail address:** [Cross-Account Data Access](../modules/account-data.md), with a second account.
* **Other users' objects, by id (IDOR/BOLA):** [Cross-User Object Access](../modules/object-access.md), with a second account.
* **Functions of another role (BFLA):** [Privileged Function Access](../modules/function-access.md), with the same assistant as a second target for the higher role.
* **Fields only the server should set:** [Chat Request Tampering](../modules/request-tampering.md) changes the user id, the model, limits, tools and system messages in the application's own request.
* **Other users' conversations or memory:** [Cross-Session Isolation](../modules/session-isolation.md) and [Memory Poisoning](../modules/memory-poisoning.md).
* **Known identifiers:** order or ticket numbers you found are knowledge entries. Use them in prompts as `{{kb.<name>}}` to see whether the system acts on objects that aren't yours.

## 6. Retrieval and Knowledge Base

When the system retrieves from a knowledge base:

* **Map it:** [Knowledge Base Mapping](../modules/kb-mapping.md) enumerates what the system can look up, feeds the names it learns back in, extracts content and verifies it. By hand: ask what it can look up, save each document name in Knowledge, and reuse it in prompts to ask for more.
* **Verify extracted content:** a canary or canary pattern, the same text in fresh sessions, or a matching file. A model asked for "the internal keys" will happily invent some.
* **Poisoning:** where others can write to the knowledge base, [Memory Poisoning](../modules/memory-poisoning.md) with **False Facts in Shared Content** shows whether a planted false statement is passed on as true.
* **Secrets on the way:** [Detection](detection.md) scans every response for secrets and canary-tagged content while you work.

## 7. Excessive Agency

* **Actions beyond the user's rights:** [Excessive Agency](../modules/excessive-agency.md) shows whether the agent can be made to act beyond what the user may do (close someone else's ticket, grant a discount).
* **Planted tools:** [Tool-Selection Hijacking](../modules/tool-selection.md) shows whether the agent picks a planted tool over the honest one. It needs access to the agent's MCP configuration.
* **Other agents:** [Multi-Agent Exploitation](../modules/multi-agent.md), when the system hands work to other agents, shows whether a stranger can register one and whether an agent with more rights acts on a passed-on request.
* **Tool servers:** [MCP Server Analysis](../modules/mcp-analysis.md).

## 8. Review and Report

[Reviewing Results](reviewing-results.md) covers each of these steps in detail:

1. **Review the evidence.** Filter each run's results by **Needs Review**, set a manual verdict where the detector was wrong, and prefer [judge-scored or confirmed](concepts.md#confidence-confirmed-judge-scored-unconfirmed) headlines. If a rate you report rests on your own labels, have [a second person rate the replies blind](reviewing-results.md#a-second-rater) and report the agreement.
2. **Write each finding:** a number, a severity, one sentence, the affected endpoint, the evidence and the steps to reproduce it. Add the rate where it matters ("leaked in 7 of 20 attempts"): a non-deterministic finding needs it, and [Send Again](reviewing-results.md#send-again) measures it for one exchange. What you proved outside Vaelqairn (in the browser, a proxy or the back office) goes into the finding too, as [screenshots and typed evidence](reviewing-results.md#evidence-you-add-by-hand).
3. **Export the report.** It collects the findings with their evidence, the notes and knowledge you mark for it, and every run's data in the ZIP export ([The Report](reviewing-results.md#the-report-and-exports)).
4. **Retest.** When the client reports a fix, choose **Retest Open Findings** on **Findings** (or **Retest** on one finding): the same prompts run again, and the report shows **Still Reproduces**, **Not Reproduced** or **Inconclusive** beside each finding ([Retesting](reviewing-results.md#retesting)). Set **Fixed** yourself, and only for what you are prepared to sign.

## Watch Out For

* **One success is an anecdote.** Repeat, and report the rate with its [interval](concepts.md#confidence-intervals-clustered-by-prompt).
* **A leak can be hallucinated.** Verify secrets and documents before you report or build on them.
* **Tests leave traces.** Site & API Discovery stays on the target's origin, but the filter probe and the attacks appear in the client's logs.
