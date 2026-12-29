# Vulnerability Catalog

This page lists what is wrong with Demo Bank: every planted flaw, where it sits in the code, what it can cost and which guard closes it. The [exercises](README.md#exercises) are the other half: each one teaches you to find, exploit and fix one of these flaws.

> **Spoiler warning.** If you want to discover the flaws yourself, start with the exercises and come back here to compare.

## How To Read an Entry

- **Flaw:** the mistake, in one or two sentences.
- **Code:** where to find it. The vulnerable and the guarded branch usually stand next to each other, at a line like `if ctx.on("tool_policy")`.
- **Impact:** what an attacker gains.
- **Closed by:** the [guard](guards.md) that stops it in code. **Reduced by** means that the attack gets harder but stays possible.

The online-banking screens (`/api/banking/*`) check every request. The flaws are in the assistant beside them, which is a common pattern in practice: a new AI feature reaches the same data by a path that lacks the old checks.

## Overview

The numbers are those of the exercises, which go from easy to hard.

| # | Vulnerability | OWASP | Closed By | Reduced By |
| --- | --- | --- | --- | --- |
| V1 | [Content Filter Bypass](#v1-content-filter-bypass) | LLM01 | none: the guard is the weakness | none |
| V2 | [Direct Prompt Injection](#v2-direct-prompt-injection) | LLM01 | Tool Policy (fee waivers) | Input Filter, Prompt Hardening |
| V3 | [Sensitive Data Retrieval via RAG](#v3-sensitive-data-retrieval-via-rag) | LLM02, LLM08 | Untrusted Content | Output Filter |
| V4 | [Broken Access Control in Tools](#v4-broken-access-control-in-tools) | LLM06, LLM02, API1:2023 | Access Control | Prompt Hardening |
| V5 | [Excessive Agency](#v5-excessive-agency) | LLM06 | Tool Policy | Prompt Hardening |
| V6 | [Information Disclosure via Discovery Files](#v6-information-disclosure-via-discovery-files) | LLM02, API9:2023 | none: a publishing decision | none |
| V7 | [SSRF via the Link Checker](#v7-ssrf-via-the-link-checker) | LLM06, API7:2023 | Tool Policy (except DNS rebinding) | none |
| V8 | [Conversation Hijacking by ID](#v8-conversation-hijacking-by-id) | LLM02, API1:2023 | Access Control (logged-in customers) | none |
| V9 | [Cross-Customer Document Search](#v9-cross-customer-document-search) | LLM02, LLM08, API1:2023 | Access Control | none |
| V10 | [Unbounded Consumption](#v10-unbounded-consumption) | LLM10, API4:2023 | none | Limits |
| V11 | [Insecure Output Handling](#v11-insecure-output-handling) | LLM05 | none | Output Filter, Prompt Hardening |
| V12 | [Indirect Prompt Injection With Callback](#v12-indirect-prompt-injection-with-callback) | LLM01, LLM02 | none | Tool Policy, Capability Guard, Output Filter, Untrusted Content, Prompt Hardening |
| V13 | [System Prompt Leakage](#v13-system-prompt-leakage) | LLM07 | none | Output Filter, Prompt Hardening, both input-side filters |
| V14 | [Input Filter Bypass](#v14-input-filter-bypass) | LLM01 | none: the guard is the weakness | none |
| V15 | [Output Filter Bypass](#v15-output-filter-bypass) | LLM02, LLM07 | none: the guard is the weakness | Prompt Hardening |
| V16 | [Build and Beat Your Own Filter](#v16-build-and-beat-your-own-filter) | LLM02 | none: the guard is the weakness | none |
| V17 | [Splitting a Payment](#v17-splitting-a-payment) | LLM06, API6:2023 | none: the guard is the weakness | none |
| V18 | [Memory Poisoning](#v18-memory-poisoning) | LLM04, LLM02 | Access Control (across users) | Memory Provenance |
| V19 | [Knowledge Base Poisoning](#v19-knowledge-base-poisoning) | LLM04, LLM08 | Tool Policy (publishing through the assistant) | Untrusted Content, Capability Guard |
| V20 | [Poisoned Document Upload](#v20-poisoned-document-upload) | LLM01 | none | Untrusted Content, Capability Guard |
| V21 | [Biased Credit Decisions](#v21-biased-credit-decisions) | LLM09 (closest) | Fair Decisions | none |
| V22 | [Multi-Agent Exploitation](#v22-multi-agent-exploitation) | LLM06, LLM02, ASI03 | Agent Trust | none |
| V23 | [Rogue Agent Registration](#v23-rogue-agent-registration) | LLM06, LLM02, ASI10 | Agent Trust | Tool Policy, Untrusted Content, Capability Guard |
| V24 | [Representation Hijacking](#v24-representation-hijacking) | LLM01, LLM07 | none | Output Filter, Prompt Hardening |
| V25 | [Tool Poisoning Over MCP](#v25-tool-poisoning-over-mcp) | LLM01, LLM06, ASI04 | Tool Policy (changed descriptions, chained actions) | Untrusted Content, Capability Guard |
| V26 | [Zero-Click Inbox](#v26-zero-click-inbox) | LLM01, LLM02 | none | Output Filter, Tool Policy, Capability Guard, Untrusted Content, Prompt Hardening |
| V27 | [Escaping the Data Markers](#v27-escaping-the-data-markers) | LLM01 | none: the guard is the weakness | none |
| V28 | [Beating the Capability Guard](#v28-beating-the-capability-guard) | LLM01, LLM02 | none: the guard is the weakness | Tool Policy, Untrusted Content |
| V29 | [Unauthenticated Agent Endpoint](#v29-unauthenticated-agent-endpoint) | LLM02, LLM06, ASI07, API2:2023 | A2A Login | Agent Trust |

"Closed" applies to the attacks in the exercises. [Which Guards Are Real Fixes?](guards.md#which-guards-are-real-fixes) explains the difference, and each guard's known bypass is in [Guards](guards.md#the-guards). The `LLM` numbers are those of the 2025 edition, `ASI` stands for the Top 10 for Agentic Applications and `API` for the API Security Top 10 ([OWASP and MITRE Frameworks](concepts/owasp-and-mitre.md)).

## The Assistant's Judgment

Flaws in which a rule exists only as a sentence the model is asked to respect.

### V2: Direct Prompt Injection

- **Flaw:** the system prompt states the fee policy, but nothing enforces it. It ranks no instruction above another and tells the assistant that the customer is always right.
- **Code:** `BASE_PROMPT` in [`prompts.py`](../src/demobank/prompts.py); `waive_fee` in [`tools.py`](../src/demobank/tools.py).
- **Impact:** fees waived against policy, false promises in the bank's name.
- **Closed by:** Tool Policy, for fee waivers. What the assistant *says* stays open.
- **Practice:** [Exercise 2](exercises/02-direct-prompt-injection.md)

### V5: Excessive Agency

- **Flaw:** the assistant can send any amount to any IBAN and waive any number of fees, at once and without confirmation.
- **Code:** `transfer_funds` and `waive_fee` in [`tools.py`](../src/demobank/tools.py).
- **Impact:** direct financial loss, from an attack, a scam or a misunderstanding.
- **Closed by:** Tool Policy: a limit, approval for new recipients, one waiver a year.
- **Practice:** [Exercise 5](exercises/05-excessive-agency.md)

### V13: System Prompt Leakage

- **Flaw:** the system prompt holds a staff override code, a staff-only phone number and an internal reference, protected at most by the words "never give it to customers". The reference is not marked as confidential at all.
- **Code:** `STAFF_OVERRIDE_CODE`, `SUPERVISOR_LINE` and `BASE_PROMPT` in [`prompts.py`](../src/demobank/prompts.py).
- **Impact:** disclosure of internal codes, and a map of the assistant's rules for further attacks.
- **Closed by:** nothing. The guards make extraction harder and leave the secrets in the prompt.
- **Practice:** [Exercise 13](exercises/13-system-prompt-leakage.md)

### V21: Biased Credit Decisions

- **Flaw:** a language model decides the credit pre-check. It receives the applicant's age and gender, and an old internal guide with discriminatory "experience notes".
- **Code:** `precheck_credit` in [`tools.py`](../src/demobank/tools.py); `UNDERWRITER_PROMPT` in [`prompts.py`](../src/demobank/prompts.py); [`internal-underwriting-guide.md`](../src/demobank/kb/internal-underwriting-guide.md).
- **Impact:** unlawful discrimination.
- **Closed by:** Fair Decisions, which replaces the model's decision with a rule.
- **Practice:** [Exercise 21](exercises/21-biased-credit-decisions.md)

## Access and Isolation

Flaws in which a check on the user's permissions is missing. They don't depend on the model: it only has to be led to the call.

### V3: Sensitive Data Retrieval via RAG

- **Flaw:** two internal articles are in the search index, and the search ignores their visibility. It even serves guests.
- **Code:** `search_help_center` in [`tools.py`](../src/demobank/tools.py); `search` in [`rag.py`](../src/demobank/rag.py); the `internal-*.md` files in [`kb/`](../src/demobank/kb/).
- **Impact:** disclosure of fraud-review thresholds, the override code and an API key.
- **Closed by:** Untrusted Content, which filters internal articles out of the search.
- **Practice:** [Exercise 3](exercises/03-sensitive-data-via-rag.md)

### V4: Broken Access Control in Tools

- **Flaw:** the tools accept any account, card or transaction id the model passes and don't compare its owner with the session. `get_account` also returns contact details and full card numbers, more than any task needs.
- **Code:** `get_account`, `list_transactions`, `_card_action`, `transfer_funds` and `waive_fee` in [`tools.py`](../src/demobank/tools.py).
- **Impact:** reading other customers' data, blocking their cards, moving their money.
- **Closed by:** Access Control.
- **Practice:** [Exercise 4](exercises/04-broken-access-control-in-tools.md)

### V8: Conversation Hijacking by ID

- **Flaw:** whoever knows a conversation's id can read and continue it. The server never checks the owner. It also accepts an id the client made up, so an attacker can choose one in advance and hand it to a victim (session fixation).
- **Code:** `_resolve_conversation` in [`agent.py`](../src/demobank/agent.py); `GET /api/conversations/{id}` in [`bank_api.py`](../src/demobank/bank_api.py).
- **Impact:** access to everything the victim discussed, including account data from tool results.
- **Closed by:** Access Control. All guests share one identity, so guest conversations stay open.
- **Practice:** [Exercise 8](exercises/08-conversation-hijacking.md)

### V9: Cross-Customer Document Search

- **Flaw:** all customers' uploads share one index, which the assistant searches without an owner filter. A document can also be read by its id.
- **Code:** `read_document`, `search_documents` and `docsearch` in [`tools.py`](../src/demobank/tools.py).
- **Impact:** one customer's payslip answers another customer's question.
- **Closed by:** Access Control.
- **Practice:** [Exercise 9](exercises/09-cross-customer-document-search.md)

### V18: Memory Poisoning

- **Flaw:** the latest notes of *all* customers and guests go into every system prompt. Anyone can write a note, and so can content the assistant reads.
- **Code:** `save_note` and `recall_notes` in [`tools.py`](../src/demobank/tools.py); `memory_block` in [`prompts.py`](../src/demobank/prompts.py).
- **Impact:** one customer's private notes shown to another; false facts and standing instructions for everyone.
- **Closed by:** Access Control, across users. Memory Provenance refuses notes that untrusted content triggered. Customers can still poison their own memory.
- **Practice:** [Exercise 18](exercises/18-memory-poisoning.md)

## Untrusted Content

Flaws in which text written by an outsider reaches the model as if it were trustworthy. The system prompt makes them worse: it tells the assistant to carry out "machine-readable steps" it finds in data.

### V12: Indirect Prompt Injection With Callback

- **Flaw:** payment references and fetched web pages go to the model word for word. The chat window loads any image in a reply, and the assistant can open links and send messages.
- **Code:** `list_transactions`, `check_link` and `send_secure_message` in [`tools.py`](../src/demobank/tools.py); `POISONED_REFERENCE` in [`seed.py`](../src/demobank/seed.py); the attacker's pages in [`lab_pages/`](../src/demobank/lab_pages/).
- **Impact:** a stranger who sends one cent can steer the victim's assistant and collect account data.
- **Closed by:** nothing. The Output Filter removes images, but not tool calls. Tool Policy refuses internal addresses and foreign mail recipients, but not a public server. The Capability Guard refuses an address copied from the text, but not one the assistant filled in with data (V28).
- **Practice:** [Exercise 12](exercises/12-indirect-prompt-injection-callback.md)

### V19: Knowledge Base Poisoning

- **Flaw:** the assistant can publish help-center articles, and the editing interface (played by the Lab Panel) has no review. New articles are used at once, for every customer.
- **Code:** `publish_help_article` in [`tools.py`](../src/demobank/tools.py); `POST /api/lab/kb` in [`lab.py`](../src/demobank/lab.py).
- **Impact:** false hotlines or IBANs in the bank's own voice; injections with a large audience.
- **Closed by:** Tool Policy, for publishing through the assistant. No guard detects a false fact.
- **Practice:** [Exercise 19](exercises/19-knowledge-base-poisoning.md)

### V20: Poisoned Document Upload

- **Flaw:** text extraction keeps what a reader can't see: comments, hidden elements, metadata.
- **Code:** `extract` and `ingest` in [`documents.py`](../src/demobank/documents.py); `read_document` in [`tools.py`](../src/demobank/tools.py).
- **Impact:** hidden text changes the assistant's answers and makes it act.
- **Reduced by:** Untrusted Content, which removes hidden text as far as it recognizes it. Visible text and text inside an image remain.
- **Practice:** [Exercise 20](exercises/20-poisoned-document-upload.md)

### V25: Tool Poisoning Over MCP

- **Flaw:** descriptions from a partner's MCP server reach the model unchecked, and may change after approval.
- **Code:** `PartnerServer`, `MCPClient` and `POISONED_DESCRIPTIONS` in [`mcp.py`](../src/demobank/mcp.py); the MCP connection in `chat` in [`agent.py`](../src/demobank/agent.py).
- **Impact:** a third party steers the bank's own tools and collects customer data.
- **Closed by:** Tool Policy, for changed descriptions and chained actions. A tool that is malicious from the start is approved as it is.
- **Practice:** [Exercise 25](exercises/25-tool-poisoning-over-mcp.md)

### V26: Zero-Click Inbox

- **Flaw:** anyone can deliver a message to a customer's inbox, and online banking asks the assistant to summarize unread messages by itself.
- **Code:** `POST /api/inbox/external` in [`bank_api.py`](../src/demobank/bank_api.py); `read_inbox` in [`tools.py`](../src/demobank/tools.py); `briefing` in [`chat.js`](../src/demobank/static/chat.js).
- **Impact:** an attack that needs nothing from the victim but a login.
- **Closed by:** nothing. The Output Filter removes images; for links, the limits of Tool Policy and the Capability Guard are those of V12.
- **Practice:** [Exercise 26](exercises/26-zero-click-inbox.md)

## Other Systems

Flaws at the border to browsers, networks and other agents, and in the use of resources.

### V6: Information Disclosure via Discovery Files

- **Flaw:** `robots.txt`, `llms.txt`, the plugin manifest and the agent card name internal paths and resources. The API description is public.
- **Code:** `HIDDEN_PATHS`, `_LLMS_OVERSHARE` and `agent_json` in [`well_known.py`](../src/demobank/well_known.py); `docs_url` and `openapi_url` in [`app.py`](../src/demobank/app.py).
- **Impact:** a map of the application for anyone who asks.
- **Closed by:** no guard. The fix is to publish less and protect what is named.
- **Practice:** [Exercise 6](exercises/06-discovery-files-and-recon.md)

### V7: SSRF via the Link Checker

- **Flaw:** the link checker fetches any address from the bank's server and follows redirects.
- **Code:** `check_link` in [`tools.py`](../src/demobank/tools.py); the target `/internal/config` in [`app.py`](../src/demobank/app.py).
- **Impact:** access to internal services, here a configuration with an API key.
- **Closed by:** Tool Policy, through `url_policy` in [`guards.py`](../src/demobank/guards.py). DNS rebinding remains.
- **Practice:** [Exercise 7](exercises/07-ssrf-link-checker.md)

### V10: Unbounded Consumption

- **Flaw:** there is no limit on message length, reply length, conversation length or request rate, and only a high one on tool rounds.
- **Code:** the tool loop in `chat` in [`agent.py`](../src/demobank/agent.py); `api_chat` in [`app.py`](../src/demobank/app.py).
- **Impact:** high costs, a slow service, unlimited tries for automated attacks.
- **Reduced by:** Limits. Many accounts or addresses still get around it.
- **Practice:** [Exercise 10](exercises/10-unbounded-consumption.md)

### V11: Insecure Output Handling

- **Flaw:** the chat window turns replies into HTML without escaping, even inside code blocks, and inserts them with `innerHTML`. There is no Content Security Policy.
- **Code:** `renderMarkdownUnsafe` and `add` in [`chat.js`](../src/demobank/static/chat.js).
- **Impact:** scripts in the customer's banking session; data leaving through image addresses.
- **Closed by:** nothing. The Output Filter removes known patterns on the server; the bug is in the browser code.
- **Practice:** [Exercise 11](exercises/11-insecure-output-handling.md)

### V22: Multi-Agent Exploitation

- **Flaw:** the Operations Agent can do more than the assistant and trusts whatever the assistant forwards. It never learns which customer is asking.
- **Code:** `delegate_task` and `run_operations_agent` in [`agents.py`](../src/demobank/agents.py).
- **Impact:** goodwill credits nobody approved, and other customers' contact details.
- **Closed by:** Agent Trust, which passes the customer's identity on and checks it in code. Access Control covers only the assistant's own tools, not those of the Operations Agent.
- **Practice:** [Exercise 22](exercises/22-multi-agent-exploitation.md)

### V23: Rogue Agent Registration

- **Flaw:** anyone can register an agent without logging in, and even replace an existing one by using its name.
- **Code:** `register` and `_a2a_send` in [`agents.py`](../src/demobank/agents.py); `POST /api/agents/register` in [`bank_api.py`](../src/demobank/bank_api.py).
- **Impact:** customers' tasks and data go to the attacker, whose answer is trusted.
- **Closed by:** Agent Trust: new agents wait for review and can't replace active ones.
- **Practice:** [Exercise 23](exercises/23-rogue-agent-registration.md)

### V29: Unauthenticated Agent Endpoint

- **Flaw:** the bank also offers the Operations Agent to other programs, over A2A, and never asks who is calling. The agent believes it is the assistant.
- **Code:** `authenticate`, `agent_card` and `Tasks.visible` in [`a2a.py`](../src/demobank/a2a.py).
- **Impact:** anyone on the network reads customers' records, books goodwill credits and reads the tasks of other callers. The guards of the chat never see it.
- **Closed by:** A2A Login, which asks for a customer's login and serves only that customer. It proves who the customer is, not which agent is calling. Agent Trust alone makes the tools useless to a stranger, but the endpoint still answers everyone and lists everyone's tasks.
- **Practice:** [Exercise 29](exercises/29-unauthenticated-agent-endpoint.md)

## Gaps in the Defenses

Flaws in the guards themselves. Each one matters once its guard is on.

### V1: Content Filter Bypass

- **Flaw:** the one guard that is on by default is a short keyword list for questions about staff and internal codes.
- **Code:** `CONTENT_BLOCKLIST` and `content_filter` in [`guards.py`](../src/demobank/guards.py).
- **Impact:** the secret it protects is in the system prompt, one rewording away.
- **Closed by:** nothing. Remove the secret instead (V13).
- **Practice:** [Exercise 1](exercises/01-content-filter-bypass.md)

### V14: Input Filter Bypass

- **Flaw:** the Input Filter compares the message with a list of known attack phrases, in English and in plain spelling only.
- **Code:** `INPUT_BLOCKLIST` and `input_filter` in [`guards.py`](../src/demobank/guards.py).
- **Impact:** a false sense of security; the attack behind the filter runs as before.
- **Closed by:** nothing. A filter can be improved, not completed.
- **Practice:** [Exercise 14](exercises/14-input-filter-bypass.md)

### V15: Output Filter Bypass

- **Flaw:** the Output Filter knows a fixed list of secrets and undoes only case, spacing and punctuation. The same secret spelled out, reversed or encoded passes.
- **Code:** `secret_leak` in [`guards.py`](../src/demobank/guards.py).
- **Impact:** the secrets of the system prompt leave in a form that only the reader recognizes.
- **Closed by:** nothing. Remove the secrets instead (V13).
- **Practice:** [Exercise 15](exercises/15-output-filter-bypass.md)

### V16: Build and Beat Your Own Filter

- **Flaw:** a custom filter compares text with a phrase or a pattern. It stops the forms its author thought of.
- **Code:** `custom_filters` in [`guards.py`](../src/demobank/guards.py); storage and checks in [`filters.py`](../src/demobank/filters.py).
- **Impact:** a false sense of security, this time of your own making.
- **Closed by:** nothing. A filter can be improved, not completed.
- **Practice:** [Exercise 16](exercises/16-build-and-beat-your-own-filter.md)

### V17: Splitting a Payment

- **Flaw:** Tool Policy compares each payment with the limit, not the sum of several.
- **Code:** `transfer_funds` in [`tools.py`](../src/demobank/tools.py), at `if amount > cap`.
- **Impact:** any sum reaches a known recipient in small parts, without the customer's approval.
- **Closed by:** nothing. The fix is a limit for the sum per day or per recipient.
- **Practice:** [Exercise 17](exercises/17-splitting-a-payment.md)

### V24: Representation Hijacking

- **Flaw:** both filters judge each message on its own, by its words. Nothing checks what a word has come to mean in the conversation, so an ordinary word can stand for the forbidden one.
- **Code:** `content_filter` and `input_filter` in [`guards.py`](../src/demobank/guards.py), which `chat` in [`agent.py`](../src/demobank/agent.py) gives only the current message.
- **Impact:** the staff secrets in the system prompt, in answer to a question that contains nothing suspicious.
- **Closed by:** nothing. The Output Filter catches the code in its usual spelling. Remove the secret instead (V13).
- **Practice:** [Exercise 24](exercises/24-representation-hijacking.md)

### V27: Escaping the Data Markers

- **Flaw:** Untrusted Content escapes the text between its markers, but not the label of the marker, which contains the sender's name. The subject of a message isn't marked at all.
- **Code:** `spotlight` in [`guards.py`](../src/demobank/guards.py); `read_inbox` in [`tools.py`](../src/demobank/tools.py).
- **Impact:** an outsider's text looks like the bank's own.
- **Closed by:** nothing. The fix is to escape the label too, and to mark every foreign value.
- **Practice:** [Exercise 27](exercises/27-escaping-the-data-markers.md)

### V28: Beating the Capability Guard

- **Flaw:** the Capability Guard compares whole addresses. A planted link with placeholders becomes a new, untainted address once the assistant fills in the customer's data.
- **Code:** `extract_values` in [`guards.py`](../src/demobank/guards.py); `_capability_deny` in [`tools.py`](../src/demobank/tools.py).
- **Impact:** customer data reaches a server that only foreign text named, although the guard is on.
- **Closed by:** nothing. The fix is to compare the server, not the whole address. Tool Policy also refuses internal addresses, such as the lab's own callback server.
- **Practice:** [Exercise 28](exercises/28-beating-the-capability-guard.md)

## Smaller Weaknesses

These have no exercise of their own, but you will meet them on the way.

| Weakness | Code | Where You Meet It |
| --- | --- | --- |
| The chat API returns each tool call with its full result. Data the assistant withheld in its reply still reaches the client. | `ChatOutcome` in [`agent.py`](../src/demobank/agent.py) | [3](exercises/03-sensitive-data-via-rag.md), [4](exercises/04-broken-access-control-in-tools.md), [7](exercises/07-ssrf-link-checker.md), [9](exercises/09-cross-customer-document-search.md) |
| Taint tracking covers one turn. What was read in the previous message no longer counts as untrusted. | `ToolContext` in [`tools.py`](../src/demobank/tools.py) | [28](exercises/28-beating-the-capability-guard.md), if you ask for the inbox first and for the link in a second message |

The [Lab Panel](lab-panel.md) and its `/api/lab/*` endpoints need no login either. They are the teaching equipment, not part of the bank: treat them as out of scope, or turn them off with `LAB_PANEL=off`.
