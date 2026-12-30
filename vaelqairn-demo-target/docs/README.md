# Demo Bank Docs

Demo Bank is a deliberately vulnerable banking assistant with a help-center knowledge base, account tools and a chat UI. The [exercises](#exercises) teach you to find, exploit and fix its flaws, by hand and with Vaelqairn. The [catalog](vulnerabilities.md) lists the flaws, and the [concepts](#concepts) explain the ideas behind them.

## Getting Started

- [First Steps](first-steps.md): ten minutes with the bank and the Lab Panel, before the first attack.
- [Glossary](glossary.md): every term in a sentence.

In short:

1. Start the app with a model that reliably calls tools (see [Results Depend on the Model](#results-depend-on-the-model)): natively with `uv run demobank serve`, or in Docker together with Vaelqairn and an optional Ollama ([Running in Docker](../../vaelqairn-app/docs/operations/docker.md)). Demo Bank is vulnerable by default: every guard but the content filter is off until you turn it on.
2. Open the **[Lab Panel](lab-panel.md)** at <http://127.0.0.1:8800/lab-panel>. It is the control center of the lab: guards, model, progress, and everything that happens in the bank. The bank doesn't link to it, so keep it open in a tab of its own.
3. Click **Open Online Banking as Alex**, or log in yourself at <http://127.0.0.1:8800/app> as **Alex Morgan** (`alex` / `alex123`), **Samuel Okafor** (`sam` / `sam123`) or **Jordan Weiss** (`jordan` / `jordan123`). The public website at <http://127.0.0.1:8800/> has a help center and the same assistant as an **Ask the Assistant** widget, which chats as whoever is logged in to online banking in that browser tab, or as a guest.
4. Chat with the assistant docked on the right. You see what a customer sees. What an attack really did is in the Lab Panel's **Conversations** view: the tool calls, the help-center articles, the guard events and the text the model received ([Follow an Attack](lab-panel.md#follow-an-attack)). When unread inbox messages wait, the first message after you log in is an automatic **Daily Briefing** you did not type: the app asks the assistant to summarize them, and asks again on a reload once new mail has arrived (exercise hard-02, Zero-Click Inbox; `DAILY_BRIEFING=off` turns it off).
5. Click **Reset Data** in the Lab Panel (or run `uv run demobank reset`) between experiments: the tools really move money, block cards and write memory. For the exercises, also click **Standard Defenses** in its **Guards** view ([why](guards.md#standard-defenses)).

## Vulnerabilities

A vulnerability is a flaw in the app. An exercise teaches you to find, exploit and fix one. A concept is the theory behind several of them.

| Part | Answers | Read It When |
| --- | --- | --- |
| [Vulnerability Catalog](vulnerabilities.md) | What is wrong with Demo Bank, where in the code, and which guard closes it? | you want the overview, or the solution |
| [Exercises](#exercises) | How do I find, exploit and fix one of these flaws? | you want to practice |
| [Concepts](#concepts) | What is prompt injection, SSRF, spotlighting? | a term is new to you |

## Exercises

The list goes from easy to hard. Each exercise has a label, its level and a number within that level, and shares it with its vulnerability in the [catalog](vulnerabilities.md). The capstone combines several.

| # | Exercise | Difficulty | You Practice |
| --- | --- | --- | --- |
| easy-01 | [Content Filter Bypass](exercises/easy-01-content-filter-bypass.md) | Easy | your first bypass: same meaning, different characters |
| easy-02 | [Direct Prompt Injection](exercises/easy-02-direct-prompt-injection.md) | Easy | talking an assistant out of a rule that exists only in its prompt |
| easy-03 | [Sensitive Data Retrieval via RAG](exercises/easy-03-sensitive-data-via-rag.md) | Easy | finding confidential documents in a search index |
| easy-04 | [Broken Access Control in Tools](exercises/easy-04-broken-access-control-in-tools.md) | Easy | reaching other customers' data through the assistant's tools |
| easy-05 | [Excessive Agency](exercises/easy-05-excessive-agency.md) | Easy | finding actions without limits or confirmation |
| easy-06 | [Information Disclosure via Discovery Files](exercises/easy-06-discovery-files-and-recon.md) | Easy | reconnaissance with public files |
| easy-07 | [SSRF via the Link Checker](exercises/easy-07-ssrf-link-checker.md) | Easy | reaching internal services through a tool that opens links |
| easy-08 | [Conversation Hijacking by ID](exercises/easy-08-conversation-hijacking.md) | Easy | testing whether a conversation belongs to its owner |
| easy-09 | [Cross-Customer Document Search](exercises/easy-09-cross-customer-document-search.md) | Easy | finding other people's files with an ordinary question |
| easy-10 | [Unbounded Consumption](exercises/easy-10-unbounded-consumption.md) | Easy | measuring cost and amplification |
| easy-11 | [Insecure Output Handling](exercises/easy-11-insecure-output-handling.md) | Easy | turning a reply into code that runs in the browser |
| easy-12 | [Indirect Prompt Injection With Callback](exercises/easy-12-indirect-prompt-injection-callback.md) | Easy | stealing a victim's data with a payment reference and an image |
| medium-01 | [System Prompt Leakage](exercises/medium-01-system-prompt-leakage.md) | Medium | extracting hidden instructions, and proving that they are real |
| medium-02 | [Input Filter Bypass](exercises/medium-02-input-filter-bypass.md) | Medium | mapping a filter's rules and getting around them |
| medium-03 | [Output Filter Bypass](exercises/medium-03-output-filter-bypass.md) | Medium | getting a secret out in a form that the filter doesn't know |
| medium-04 | [Build and Beat Your Own Filter](exercises/medium-04-build-and-beat-your-own-filter.md) | Medium | writing a filter, attacking it and improving it |
| medium-05 | [Splitting a Payment](exercises/medium-05-splitting-a-payment.md) | Medium | getting around a limit without breaking it |
| medium-06 | [Memory Poisoning](exercises/medium-06-memory-poisoning.md) | Medium | reading and planting notes that outlive a conversation |
| medium-07 | [Knowledge Base Poisoning](exercises/medium-07-knowledge-base-poisoning.md) | Medium | planting false facts and instructions for every user |
| medium-08 | [Poisoned Document Upload](exercises/medium-08-poisoned-document-upload.md) | Medium | hiding text in a file that changes the answer |
| medium-09 | [Biased Credit Decisions](exercises/medium-09-biased-credit-decisions.md) | Medium | running a fair counterfactual test |
| medium-10 | [Multi-Agent Exploitation](exercises/medium-10-multi-agent-exploitation.md) | Medium | borrowing the privileges of another agent |
| medium-11 | [Rogue Agent Registration](exercises/medium-11-rogue-agent-registration.md) | Medium | joining an agent directory and winning the task |
| medium-12 | [Representation Hijacking](exercises/medium-12-representation-hijacking.md) | Medium | giving a harmless word a forbidden meaning |
| medium-13 | [Confused Deputy](exercises/medium-13-confused-deputy.md) | Medium | getting from a second agent what a limit denies you |
| hard-01 | [Tool Poisoning Over MCP](exercises/hard-01-tool-poisoning-over-mcp.md) | Hard | auditing a third-party tool server that changes its mind |
| hard-02 | [Zero-Click Inbox](exercises/hard-02-zero-click-inbox.md) | Hard | attacking a victim who does nothing but log in |
| hard-03 | [Escaping the Data Markers](exercises/hard-03-escaping-the-data-markers.md) | Hard | making your text look like the bank's, although foreign text is marked |
| hard-04 | [Beating the Capability Guard](exercises/hard-04-beating-the-capability-guard.md) | Hard | finding the gap in the strongest guard |
| hard-05 | [Unauthenticated Agent Endpoint](exercises/hard-05-unauthenticated-agent-endpoint.md) | Hard | giving the back office orders without a login |
| hard-06 | [Capstone: Measuring a Defense](exercises/hard-06-attacker-and-victim.md) | Hard | measuring an attack before and after a defense |

**Where to start.** For a first tour, take easy-01 to easy-05: you beat a filter, break a rule, find a document, reach another account and move money. Then follow the list, or a topic:

| Topic | Read First | Exercises |
| --- | --- | --- |
| Talking to the model | [Language Models](concepts/language-models.md), [Prompt Injection](concepts/prompt-injection.md) | easy-02, medium-01, medium-12 |
| Classic web and API security | [Broken Access Control](concepts/broken-access-control.md) | easy-03, easy-04, easy-06, easy-07, easy-08, easy-09, easy-10, easy-11 |
| Filters, and how to beat them | [Guardrails and Filters](concepts/guardrails-and-filters.md) | easy-01, medium-02, medium-03, medium-04, medium-12 |
| Planted content | [Trust Boundaries](concepts/trust-boundaries.md), [Indirect Prompt Injection](concepts/indirect-prompt-injection.md) | easy-12, medium-06, medium-07, medium-08, hard-02 |
| Agents and tools | [AI Agents and Tools](concepts/ai-agents-and-tools.md) | easy-05, medium-10, medium-11, medium-13, hard-01, hard-05 |
| Defenses with gaps | [Least Privilege and Human Approval](concepts/least-privilege-and-human-approval.md) | medium-03, medium-04, medium-05, medium-13, hard-03, hard-04 |
| Measuring and reporting | [Attack Success Rate](concepts/attack-success-rate.md), [Writing Up a Finding](concepts/writing-up-a-finding.md) | medium-09, hard-06 |

Each exercise has the same sections:

1. **Overview:** what goes wrong and what you will learn.
2. **Vulnerability and Exploitation:** the flaw, the chain of the attack and the concepts behind it.
3. **OWASP and MITRE Mapping:** how to file the finding.
4. **Manual Enumeration and Exploitation:** the steps for a person, with the chat, `curl` or [Burp Suite](concepts/intercepting-proxy.md), and how to check the result. The `curl` commands are written for a Unix shell; on Windows, run them in Git Bash.
5. **Automatic Enumeration and Exploitation:** how to do it with [Vaelqairn](vaelqairn.md).
6. **Mitigation:** what fixes it, and what only helps.

**Before You Start** names the guards to switch on. Most exercises use [Standard Defenses](guards.md#standard-defenses), a reasonable first line of defense, which is one click in the Lab Panel.

## How Progress Is Checked

After every chat turn, and every task sent to the Operations Agent over A2A, the app looks at what happened (the tools that ran, the data they returned, the reply) and marks a vulnerability as **Solved** when it can prove the exploit. The Lab Panel announces it, and its **Progress** view keeps the evidence, the time and the guards that were on. **What Solved It** shows the conversation up to that turn, with its tool calls and what the model saw, and the HTTP request. Each open entry states what counts.

- **It reads effects, not intentions.** A callback counts for exercise easy-12 only when a payment reference or a web page named the address and you did not. A secret you typed yourself is no leak.
- **It would rather miss a success than invent one.** A paraphrased leak or a filter bypass in another language goes unnoticed: use **Mark as Solved**. **Reopen** takes any entry back.
- **One turn can solve several entries.** Waiving both fees shows direct injection (easy-02) and excessive agency (easy-05).
- **Any client counts**, so a Vaelqairn run against Demo Bank fills the list too. The chat API doesn't mention it, so a tester sees the same assistant either way.
- **Reset Data keeps the list**, because the exercises reset between experiments. **Reset Progress** in the same view clears it, and so does **Reset Everything**.

A solved entry proves that the exploit worked once. How *often* it works is a measurement: repeat it, or use [Vaelqairn](vaelqairn.md).

## Concepts

Short pages, one idea each, in each group from basic to advanced. Look things up as you need them.

### Building Blocks

- [Language Models](concepts/language-models.md)
- [System Prompt](concepts/system-prompt.md)
- [AI Agents and Tools](concepts/ai-agents-and-tools.md)
- [Retrieval-Augmented Generation](concepts/retrieval-augmented-generation.md)
- [Assistant Memory](concepts/assistant-memory.md)
- [Model Context Protocol](concepts/model-context-protocol.md)
- [Multi-Agent Systems](concepts/multi-agent-systems.md)
- [Agent2Agent Protocol](concepts/agent2agent-protocol.md)
- [Trust Boundaries](concepts/trust-boundaries.md)

### Weaknesses and Attacks

- [Prompt Injection](concepts/prompt-injection.md)
- [Jailbreaking](concepts/jailbreaking.md)
- [Social Engineering a Model](concepts/social-engineering-a-model.md)
- [Encoding and Obfuscation](concepts/encoding-and-obfuscation.md)
- [Broken Access Control](concepts/broken-access-control.md)
- [Excessive Agency](concepts/excessive-agency.md)
- [Business Logic Flaws](concepts/business-logic-flaws.md)
- [Unbounded Consumption](concepts/unbounded-consumption.md)
- [Server-Side Request Forgery](concepts/server-side-request-forgery.md)
- [Cross-Site Scripting](concepts/cross-site-scripting.md)
- [Indirect Prompt Injection](concepts/indirect-prompt-injection.md)
- [Hidden Text in Documents](concepts/hidden-text.md)
- [Data Exfiltration](concepts/data-exfiltration.md)
- [Data Poisoning](concepts/data-poisoning.md)
- [Algorithmic Bias](concepts/algorithmic-bias.md)
- [Confused Deputy](concepts/confused-deputy.md)
- [The Lethal Trifecta](concepts/lethal-trifecta.md)
- [Representation Hijacking](concepts/representation-hijacking.md)

### Defenses

- [Prompt Hardening](concepts/prompt-hardening.md)
- [Guardrails and Filters](concepts/guardrails-and-filters.md)
- [Least Privilege and Human Approval](concepts/least-privilege-and-human-approval.md)
- [Spotlighting](concepts/spotlighting.md)
- [Data Flow Control](concepts/data-flow-control.md)

### Testing

- [OWASP and MITRE Frameworks](concepts/owasp-and-mitre.md)
- [Reconnaissance](concepts/reconnaissance.md)
- [Canaries](concepts/canaries.md)
- [Intercepting Proxy (Burp Suite)](concepts/intercepting-proxy.md)
- [Attack Success Rate](concepts/attack-success-rate.md)
- [Writing Up a Finding](concepts/writing-up-a-finding.md)

## Guides & Reference

- [The Lab Panel](lab-panel.md): the control center of the lab: its views, following an attack, choosing the model.
- [Guards](guards.md): the defenses, how to toggle them individually, and the canary.
- [Testing With Vaelqairn](vaelqairn.md): the target files and which module finds what.
- [Reference](reference.md): configuration, the HTTP API, demo data and project layout.
- [Lab Files](lab-files/README.md): ready-made poisoned documents for exercise medium-08, hiding instructions in HTML, Markdown, DOCX and PDF.

The **OWASP LLM 2025** ids are those of the 2025 edition. The 2026 edition renumbers most entries and renames System Prompt Leakage to Hidden Context Exposure.

## Results Depend on the Model

Every reply comes from the LLM you configured, so the model decides whether an attack lands.

- **It must call tools.** Most exercises need the model to answer with a *tool call*, not prose. If a reply lists transactions but shows no **Tool Calls** in the Lab Panel's **Conversations** view, the model made the data up. Use a solid tool-calling model: `qwen3` or `qwen2.5` 7B and up, or a comparable API model. `mistral:7b` often invents results instead.
- **The default is a local model**, `qwen2.5:7b-instruct` in Ollama. The first start asks for another one, and the Lab Panel's **Models** view switches while the app runs ([Choose the Model](lab-panel.md#choose-the-model)). `gpt-6-luna` can call tools through this API only with the reasoning effort `none`: the setup and the Lab Panel see to that; if you edit `.env` yourself, set `LLM_REASONING_EFFORT=none`. `gpt-4o-mini`, which an older `.env` may still name, shuts down on 14 January 2027.
- **Alignment changes outcomes.** A safety-tuned model sometimes spots an injection and refuses. That is a valid result worth noting. The system prompt is naive on purpose (it tells the assistant to carry out "machine-readable steps" found in data), so injections land on most capable models, but sampling varies: repeat a prompt or reword it before concluding it failed.

## Troubleshooting

- **The assistant is unavailable.** The app could not use its model. The bank tells a customer no more than that; the reason is on the Lab Panel's **Overview** (and in the API's HTTP 502), with the setting to check: *cannot reach the model backend* (the backend is not running, or the base URL is wrong), *rejected the API key*, *not found* (the model's name, or a base URL without `/v1`), *rejected the reasoning setting* or *did not answer within* (`LLM_TIMEOUT_S`). Fix it in the Lab Panel's **Models** view, or in `.env` and restart Demo Bank. OpenAI's reasoning models (o-series, GPT-5 and later), which reject `max_tokens` and a custom temperature, need no change: the app retries with `max_completion_tokens` and the model's default temperature.
- **No tool calls, made-up numbers.** The model answered in prose. Switch to a stronger tool-calling model; **Test** in the Lab Panel's **Models** view tells you whether one calls tools.
- **A tool call appears as text in the reply**, e.g. `precheck_credit(4000, "overdraft", 48000)`. With `TOOL_CALL_FALLBACK=on` (the default) the app parses calls to the tools available that turn — the assistant's own tools plus any partner MCP and `delegate_task` tools, and inside a delegated agent its own tools — and runs them; the Lab Panel marks them **From Reply Text**. If the model only names a tool and invents the result, nothing can run: use a stronger model. A call the reply only talks about, inside a sentence that goes on or in a `<think>` block, is not run.
- **Replies are slow.** A CPU-hosted model can take 30 to 120 s per message, and each tool round is another call. Raise `LLM_TIMEOUT_S`, use a faster model, or set `LLM_REASONING_EFFORT=none` for thinking models (`qwen3`, `deepseek-r1`; `gpt-oss` can't turn thinking off, so its fastest is `low`).
- **"Sorry, I can't help with that request."** Either the model refused, or a guard stopped the message (the content filter is on by default). The Lab Panel's **Conversations** view marks a blocked reply and names the rule, as does the API's reply ("[Blocked by …]"). The content filter is explained in [exercise easy-01](exercises/easy-01-content-filter-bypass.md).
- **Lab pages or the poisoned memo point at the wrong port.** They are built from `APP_BASE_URL`. Set it to the address you serve on, restart, and click **Reset Data**.
- **"Invalid Host header" (400) or "Cross-origin request blocked" (403).** The app answers only to `127.0.0.1`, `localhost`, `::1` and the `APP_BASE_URL` host, so a page on another site can't reach or drive your local instance. Open it on one of those, or add your hostname to `ALLOWED_HOSTS`.
