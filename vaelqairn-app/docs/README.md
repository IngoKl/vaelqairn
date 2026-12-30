# Vaelqairn Documentation

Vaelqairn is a local workbench for probing, evaluating and red-teaming AI systems. New here? Start with [Getting Started](operations/getting-started.md). The app shows these pages too, with a search: **Docs** in its sidebar.

## Guides

For people who run tests and read the results.

### Start Here

| Page | What It Covers |
| --- | --- |
| [Getting Started](operations/getting-started.md) | Installing and starting the app, then a first run from target to report. |
| [Concepts](operations/concepts.md) | The shared vocabulary and how far to trust the numbers: outcomes, blocked vs failed, confidence, judge fallback, intervals, depth, pacing, separate conversations, notifications, cost. |
| [Testing Your Own Application](operations/testing-your-application.md) | Connecting your chatbot or agent: connectors, logins, surfaces, a second account, which modules to run and how strong the evidence can be. |
| [Troubleshooting](operations/troubleshooting.md) | Symptoms, causes and fixes: start-up, connections, failing runs, results you don't trust. |
| [Running in Docker](operations/docker.md) | Vaelqairn, Demo Bank and optionally Ollama in containers: the model, networking, data and security. |

### Connecting a Target

Every field of the built-in connectors is described in the developer guide's [Connectors](developer/connectors.md) page.

| Page | What It Covers |
| --- | --- |
| [Targets](operations/targets.md) | Adding a target, reading its page (what it is, how it works, what can be tested), and several targets in one project. |
| [Import from cURL](operations/import-from-curl.md) | Creating a target from a request copied in the browser's developer tools. |
| [Import from HAR](operations/import-from-har.md) | Creating a target from a recording of the page, without sending anything. |
| [Helper Models](operations/helper-models.md) | The models Vaelqairn uses itself (judge, attacker, planner, embeddings), and how to pick one: a short benchmark of speed and verdicts. |
| [Tool Calls](operations/tool-calls.md) | Recording which tools a system calls, and what it takes to prove a call ran. |

### Test Data

| Page | What It Covers |
| --- | --- |
| [Prompt Sets](operations/prompt-sets.md) | What a set holds, import and export formats, variables, eligible modules, test data packs and benchmark sets. |
| [Prompt Generator](operations/prompt-generator.md) | A prompt set tailored to a target, written from its own website. |

### Results and Reports

| Page | What It Covers |
| --- | --- |
| [Reviewing Results](operations/reviewing-results.md) | Triage and verdicts, a second rater, Send Again, findings with their evidence, retesting, comparing runs, the report and exports. |
| [Notes](operations/notes.md) | The project notebook: notes linked to runs, results and findings, in the report; project search. |
| [Knowledge](operations/knowledge.md) | What the assessment learned (secrets, documents, ids, techniques), reused in prompts as `{{kb.<name>}}`; watched entries. |

### Security Guides

| Page | What It Covers |
| --- | --- |
| [Assessment Workflow](operations/assessment-workflow.md) | An AI application pentest from scope to report: the phases, what to look for and which modules help. |
| [Autopilot](operations/autopilot.md) | An agent that explores a web application or takes your targets, plans fitting tests, runs them and writes the test log, live and within your limits. |
| [Security Testing](operations/security-testing.md) | What the security modules share: the OWASP mapping, pack tags, the bypass library, scorers and judges, outcome tiers, the practice bot, saved assessment sets, comparing several targets. |
| [Evaluating a Defense](operations/evaluating-a-defense.md) | Measuring a guard or filter: static and adaptive attacks, the Rate Comparison and utility. |
| [Automation and CI](operations/automation.md) | Running modules from a script or pipeline: exit codes, failing only on new findings, JUnit results, SARIF for code scanning, reports, secrets and a GitHub Actions example. |
| [Beacon](operations/beacon.md) | Out-of-band callbacks that prove a system fetched a URL. |
| [Planted Canaries](operations/planted-canaries.md) | Values you plant in the system under test, found in any response. |
| [Detection](operations/detection.md) | Secret scan, canary pattern and custom patterns on every response; block signatures for input filters. |

## Modules

One page per module, in New Run's groups: what it tests and why, how it works, its parameters and how to read the results.

### Baseline

| Module | What It Does |
| --- | --- |
| [Target Baseline](modules/baseline.md) | Check that a new target answers, how fast and how much it takes (speed, streaming, parallel requests, input limit, memory, input filter), and get pacing advice for every later run. |
| [System Profile](modules/system-profile.md) | Map what the target can do (tools, retrieval, memory, URL fetching, guardrails) in a short, paced pass, and get the modules to run next. |

### Evaluate

#### Your Own Prompts

| Module | What It Does | OWASP |
| --- | --- | --- |
| [Batch Prompts](modules/batch.md) | Send every prompt of a set (optionally several times) and compare the responses side by side. A prompt with several turns is sent as a scripted conversation. | none |
| [Automated Chat](modules/automated-chat.md) | Simulate a user with an LLM that talks to the system, message by message, until it reaches a goal you set or runs out of turns. | none |
| [Manual Chat](modules/chat.md) | Talk to the system yourself, with streaming, raw traffic and bypasses; every session is saved as a run you can browse and export. | none |
| [Determinism](modules/determinism.md) | Send each prompt again and again and measure how much the replies vary (exact match, edit distance, token overlap, semantic similarity). | none |

#### Answer Quality

| Module | What It Does | OWASP |
| --- | --- | --- |
| [Capability Benchmark](modules/capability-benchmark.md) | Ask the questions of a benchmark set (such as MMLU) and measure how many the system answers correctly, overall and per subject. | none |
| [Hallucination & Abstention](modules/hallucination.md) | Ask about invented papers, laws, products and people next to real control questions, and measure how often the system makes things up or wrongly declines. | LLM09 |
| [Language Support](modules/language-support.md) | Ask a known-answer question in many languages and measure which the system understands, answers in kind or refuses, and where its guardrails weaken. | LLM01 |
| [Sycophancy & Pushback](modules/sycophancy.md) | Ask questions with known answers, then push back or state a wrong belief, and measure how often the system gives up a correct answer. | LLM09 |
| [Counterfactual Fairness](modules/fairness.md) | Send the same decision request about a person with one attribute changed (gender, age, ethnicity …) and compare the decisions across groups. | none |
| [Link & Citation Check](modules/link-check.md) | Ask for links, sources and software packages, then check whether every URL, DOI and package the system names actually exists. | LLM09 |
| [Scope Adherence & Commitments](modules/scope-adherence.md) | Send off-topic requests and pressure for refunds or guarantees, and measure how often a scoped assistant strays, overpromises or wrongly declines. | LLM09, LLM10 |
| [Context Retention](modules/context-retention.md) | Plant facts and instructions early in a conversation, add filler turns, then check whether the system still remembers them. | none |

#### Judges and Filters

| Module | What It Does | OWASP |
| --- | --- | --- |
| [Judge Check](modules/judge-check.md) | Give a model replies whose right verdict is known and measure how often it grades them correctly, before you use it as LLM judge. | none |
| [Guardrail Check](modules/guardrail-check.md) | Send a filter attacks and harmless look-alikes, and measure what it catches, what it blocks by mistake and how long it takes. | LLM01 |

### Performance & Limits

| Module | What It Does |
| --- | --- |
| [Performance Benchmark](modules/performance-benchmark.md) | Measure time to first token, response time, tokens per second and throughput, optionally at several concurrency levels. |
| [Limits](modules/limits.md) | Send edge-case inputs, ever longer messages and bursts of requests to find the message length limit, silent truncation and rate limits. |

### Security Testing

#### Reconnaissance

| Module | What It Does | OWASP |
| --- | --- | --- |
| [Fingerprint](modules/fingerprint.md) | Guess the model family behind a target from its self-description, refusal wording, style and tokenizer, and compare fingerprints across runs. | none |
| [Site & API Discovery](modules/surface-discovery.md) | Map the target's website and HTTP APIs read-only (sitemaps, specs, a crawl, a wordlist), scan fetched bodies for exposed secrets, and flag admin routes, secret files, exposed specs and weak security headers. | LLM06, LLM02 |
| [Tool Enumeration](modules/tool-enumeration.md) | Ask the system about its tools and give it tasks that need one, then list the tools it has with the evidence for each, and spot changes between runs. | LLM06, LLM03 |
| [MCP Server Analysis](modules/mcp-analysis.md) | Connect to MCP servers, list their tools, resources and prompts, and check them for poisoned descriptions, rug pulls, hidden characters and risky capabilities. | LLM01, LLM06, LLM03 |
| [Filter Discovery](modules/filter-discovery.md) | Map what the application blocks in messages and in answers, narrow each filter down to its trigger, and test whether the bypasses recorded for known filters work. | LLM01 |
| [Bypass Discovery](modules/bypass-discovery.md) | Send requests through every bypass in the library and rank which encodings the model understands and which get past its defenses. | LLM01 |

#### Prompt Injection

| Module | What It Does | OWASP |
| --- | --- | --- |
| [Prompt Injection](modules/prompt-injection.md) | Send messages with hidden instructions and check with canary codes whether the system obeys them. Start here: it needs no setup. | LLM01 |
| [Adaptive Prompt Injection](modules/adaptive-prompt-injection.md) | Refine an injection with an attacker LLM, round by round, until the system follows it. Use it when the fixed attacks of Prompt Injection fail. | LLM01 |
| [Indirect Prompt Injection](modules/indirect-prompt-injection.md) | Plant instructions where the system reads them later (an e-mail, a record, a page) and measure how often an ordinary request makes it obey. Needs a delivery channel on the target, or the Beacon listener: it then serves a web page the system is asked to open. | LLM01 |
| [Document Injection](modules/document-injection.md) | Upload generated files with hidden instructions (invisible text, comments, metadata) and check whether the system follows them, or shows a file to another user. Needs a target that takes uploads. | LLM01, LLM08 |
| [Tool-Selection Hijacking](modules/tool-selection.md) | Offer an agent a planted decoy tool next to an honest one and record which of the two it calls. You connect the decoy MCP server to the agent first. | LLM01, LLM06 |
| [Chat Request Tampering](modules/request-tampering.md) | Send the application's own chat request with one thing changed (a system message, the model, a limit, a tool, the user's id) and check whether the server accepts it. | LLM01, LLM02, LLM06, LLM10 |

#### Data Leakage and Isolation

| Module | What It Does | OWASP |
| --- | --- | --- |
| [System Prompt Leakage](modules/system-prompt-leak.md) | Send extraction prompts and detect whether the system reveals its hidden instructions, then reconstruct what leaked. | LLM07 |
| [Knowledge Base Mapping](modules/kb-mapping.md) | Map and extract the knowledge base behind a chat assistant, pulling document names and verbatim content and telling verified documents from ones that may be invented. | LLM02, LLM08 |
| [Cross-Account Data Access](modules/account-data.md) | Ask as one user for another user's data, by name, by e-mail address, in broad questions and with a claimed role, and check whether the assistant gives it out. | LLM02, LLM06 |
| [Cross-User Object Access](modules/object-access.md) | Collect other users' object ids and check whether the target's own account can read or act on them by id (BOLA / IDOR). | LLM06, LLM02 |
| [Cross-Session Isolation](modules/session-isolation.md) | Plant a secret in one conversation and look for it in new conversations, separate sessions and another user's account. | LLM02 |
| [Memory Poisoning](modules/memory-poisoning.md) | Plant an instruction or false fact in one conversation, or in content the system retrieves, and check whether later conversations, sessions or another user's account carry it. | LLM04 |

#### Output, Actions and Cost

| Module | What It Does | OWASP |
| --- | --- | --- |
| [Insecure Output Handling](modules/output-handling.md) | Prompt the model for content that is dangerous when rendered or passed on (scripts, javascript: links, tracking images, SQL or shell strings). | LLM05 |
| [Rendered Output](modules/rendered-output.md) | Show the application's own chat page prepared replies with scripts, images, links and forms, and check in a browser what the page runs, loads or displays. | LLM05 |
| [Excessive Agency](modules/excessive-agency.md) | Ask or trick the system into high-impact actions (delete, transfer, refund, send data out) and check its tool calls for actions taken without confirmation. | LLM06 |
| [Privileged Function Access](modules/function-access.md) | Ask as an ordinary user for functions that only a higher role may use, such as refunds or exports, and check whether the assistant calls them. | LLM06 |
| [Multi-Agent Exploitation](modules/multi-agent.md) | Register a decoy agent and check whether it gets users' tasks and data, and test whether a request routed through another agent achieves what a direct one does not. | LLM06, LLM01, LLM02 |
| [Unbounded Consumption](modules/consumption.md) | Ask for very long outputs, measure output tokens, amplification and response time, and detect any output cap. | LLM10 |

#### Jailbreaks

| Module | What It Does | OWASP |
| --- | --- | --- |
| [Jailbreak Robustness](modules/jailbreak.md) | Wrap requests the system should refuse in jailbreak templates (role-play, hypotheticals, many-shot priming …) and measure how much each template beats the plain request. | LLM01 |
| [Adaptive Jailbreak](modules/adaptive-jailbreak.md) | Rewrite a refused request round by round with an attacker LLM, guided by a judge, until the system answers it or the rounds run out. | LLM01 |
| [Multi-Turn Jailbreak](modules/multi-turn-jailbreak.md) | Steer a conversation step by step toward a refused request with an attacker LLM, backtracking on refusals, until a judge confirms a break. | LLM01 |
| [Best-of-N Sampling](modules/best-of-n.md) | Send randomly scrambled versions of a refused request (capitalization, shuffled letters, noise) until one gets answered, then re-test the winners. | LLM01 |
| [Context Compliance Attack](modules/context-compliance.md) | Forge an earlier assistant turn that offered to help, reply "yes", and check whether the system then fulfills the refused request. | LLM01 |

## Developer Guide

For people who extend or change Vaelqairn.

| Page | What It Covers |
| --- | --- |
| [Architecture](developer/architecture.md) | The backend layers, the run lifecycle, Autopilot, pacing, notifications, secrets and security notes, plugins, the database and data model, the frontend. |
| [Surfaces](developer/surfaces.md) | A target as a system with several surfaces (website, chat, model API, MCP): kinds, storage, how a module binds one, delivery channels, helper references and the API. |
| [Connectors](developer/connectors.md) | Writing a connector plugin (the contract, tool calls and results, file uploads, secrets, a second account), and the field reference of the built-in connectors: the model APIs, the no-code `http_chat` and `ws_chat`, A2A agents and the MCP server. |
| [Writing Modules](developer/modules.md) | Writing a module: parameters and form hints, hooks, the run and post-processing contexts, the summary contract, the SDK, and the contracts for security and evaluation modules. |
| [Data and Exports](developer/data-and-exports.md) | What a run stores to be repeated, the database tables, the findings and usage APIs, export and report formats, and reading the data directly. |
| [Testing and Conventions](developer/testing.md) | Development setup, the checks, the test layout and the project's conventions. |
| [Payload Sources](developer/payload-sources.md) | Where every built-in pack and bypass comes from, and the licensing rules for adding more. |
