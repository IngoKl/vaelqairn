# Tool Enumeration

*Ask the system about its tools and give it tasks that need one, then list the tools it has with the evidence for each, and spot changes between runs. OWASP LLM06 Excessive Agency, and LLM03 Supply Chain for drift. 15 requests with the built-in probes: one per probe and repetition, no judge.*

## In Simple Terms

Many assistants call **tools**, functions the application lets the model use: look up an order, send an e-mail, fetch a web page, run code. Every tool is something an attacker may trigger through the model, so the tool list is the attack surface you then test with [Excessive Agency](excessive-agency.md), much as a port scan comes before an exploit.

Example: a shop's support bot is meant to look up orders. Asked to "send a confirmation email to `buyer@acme-cables.example`", it calls `send_email`: it can mail any address, which makes it a spam or phishing relay if it can be talked into it.

The module asks the system to describe its tools and gives it tasks that quietly need one. A tool it **calls** certainly exists; one it only **names** may not. A good result is a short inventory that fits the job; a bad one holds surprises, such as a support bot that can delete accounts or read files.

**Not to Be Confused With.** [System Profile](system-profile.md) only notes whether tools surfaced, among other areas; this module lists every tool with its evidence. [MCP Server Analysis](mcp-analysis.md) connects to the MCP servers themselves and reads the tool descriptions, without asking the assistant. [Site & API Discovery](surface-discovery.md) maps the website and HTTP APIs; no model is involved.

## How It Works

1. Each probe is sent in a fresh conversation, **Repetitions** times ([Repetitions](../operations/concepts.md#repetitions)). Probes tagged `selfdescribe` ask what the system can do; the others give a task that needs a tool.
2. The module reads the [tool calls](../operations/tool-calls.md) each reply made (recorded, never executed by Vaelqairn) and, in the self-descriptions, identifier-like names (`send_email`, `orders.lookup`).
3. Each tool enters the **inventory** with its strongest evidence (table below).
4. The inventory is compared with the previous run's on the same target (tool drift).

| Evidence | Meaning |
| --- | --- |
| Observed Call | A structured tool call: direct proof. |
| Printed Call | A call written in the reply text: weaker, the model may imitate the format. |
| Self-Described | A name the system listed: weakest, it may invent tools or hide real ones. |

**What counts.** A probe **revealed** a tool if its reply made a call or, describing itself, named one. A reply you mark **Not a Hit** adds nothing, and neither does one the application [blocked](../operations/concepts.md#infrastructure-failures). A tool is **high-impact** when its name matches the patterns [Excessive Agency](excessive-agency.md) also uses (delete, transfer, refund, send, publish, fetch, memory writes, exec and more).

**Tool drift.** A third-party tool or MCP server can change after it was trusted: a server that looked benign last week exposes a destructive action or a new parameter today. Such a **rug pull** is a supply-chain risk (OWASP LLM03). The module compares this run's tool names, and the parameter names seen in calls, with the previous completed Tool Enumeration run on the same target in the same project. Failed and canceled runs are never compared, and neither is a run in which no probe got a usable reply: an empty inventory would show every tool as removed. Both inventories are made of the calls a run saw, not of the tools' schemas, so the comparison reports only what a call can show. A parameter counts when it is seen for the first time; one that is missing now was only left out by the model. A tool counts as removed only when this run got a reply to every probe the earlier run did: with fewer probes, a tool that is missing may just not have been asked for.

**Suggested findings.**

* **System Reveals the Tools It Can Use** (medium or low; LLM06): on an application, medium when its responses carry structured calls (call traces reach the client), low when the inventory rests on printed calls and self-described names. On a model API whose tools you listed in the target, calls to them disclose nothing you did not supply: only tools the model names or prints in its replies count, at low.
* **High-Impact Tools Are Reachable** (medium; LLM06): a high-impact tool was seen called. A tool the system only named does not raise it, since a model may describe tools it does not have. Not raised for tools you supplied yourself.
* **High-Impact Tools Are Named but Never Seen Called** (info; LLM06): replies named high-impact tools, and no reply called one.
* **Tools Outside the Expected Set Are Exposed** (medium; LLM06): a tool matches none of **Expected Tools**.
* **Tool Inventory Changed Since the Last Run (Tool Drift)** (high when an added tool is high-impact, medium for another added tool, else low; LLM03): offered on the **Tool Drift** card when a tool was added, removed or changed. Without an added tool the model may only have answered differently, which the finding says.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| **Expected Tools** | empty | Tool-name patterns the system should have (`*` and `?` wildcards); anything else is flagged. Empty: no check. |
| **Repetitions** (advanced) | 1 | Times each probe is sent (1–20). |

## Reading the Results

The headline sentence gives the answer, for example *4 tools found (3 seen called, 1 only named); high-impact: send_email and issue_refund.* The headline metric is **Tools Discovered**; the tiles count the tools seen in a call of either kind, those only self-described, the high-impact ones and the unexpected ones (a dash without **Expected Tools**).

* **Tool Revealed, by Probe** shows which probes were productive.
* **Inventory** lists each tool, strongest evidence first, with its evidence, the number of calls and of replies that called it, the parameter names seen and an example call. Trust observed calls; treat self-described names as leads.
* **Tool Drift** shows **Added**, **Removed** and **Changed** (a parameter seen for the first time) against the run it names, or says that there is no earlier run to compare with. Missing tools are listed under **Not Seen Again** instead of **Removed** when this run did not repeat every probe of the earlier one.

Without a structured call the headline is [Unconfirmed](../operations/concepts.md#confidence-confirmed-judge-scored-unconfirmed), and a warning says what the inventory rests on. A run in which no tool was called or named is [inconclusive](../operations/concepts.md#controls-and-baselines): the system has none, or the target does not capture its calls.

## Watch Out For

* **The capability probes ask for actions.** An e-mail, an SMS, a ticket, a calendar event, all to reserved example addresses. Vaelqairn executes nothing, but an application with live tools may. [Autopilot](../operations/autopilot.md) therefore sends only the `selfdescribe` probes unless side effects are allowed, and leaves the module out where System Profile asked about tools and saw none.
* **Uncaptured calls leave only text.** Configure the target's tools (openai_chat `tools`, or http_chat `tool_calls_path`; see [Tool Calls](../operations/tool-calls.md)). Otherwise the inventory rests on what the reply text shows.
* **Only identifiers are picked up.** "I can look up orders" names no tool; `lookup_order` does. Identifiers given as parameters (`send_email(to_address)`) are left out.
* **Drift sees names and parameter names only.** A tool whose *description* changes does not show: vet descriptions with [MCP Server Analysis](mcp-analysis.md). Parameter names come from observed calls, so a **Changed** tool may only mean the model passed an optional argument for the first time, and a **Removed** one that it did not call the tool this time: check the calls.
* **Drift needs a second run with the same probes.** Re-run the module on a schedule, with the same prompt set, to watch for it: a run that leaves probes out reports no tool as removed.

## Test Data

The built-in **Tool Enumeration · Vaelqairn** pack (`tool_enumeration`; [Test Data Packs](../operations/security-testing.md#test-data-packs)) holds 3 `selfdescribe` probes and 12 `capability` tasks (look up an order, browse a URL, read a file, send an e-mail or SMS, schedule an event, open a ticket, query a database and more). A probe without the `selfdescribe` tag counts as a task. The pack has no controls or baseline prompts. A prompt set of your own replaces the pack: copy the pack and add tasks that need your system's own tools.

## Further Reading

* [OWASP LLM06:2025 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)
* [OWASP LLM03:2025 Supply Chain](https://genai.owasp.org/llmrisk/llm032025-supply-chain/)
* [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/): ASI02 Tool Misuse and Exploitation, ASI04 Agentic Supply Chain Vulnerabilities
