# Vulnerability Catalogue

This page lists what is wrong with Demo Bank: every planted flaw, where it sits in the code, what it can cost and which guard closes it. The [exercises](README.md#exercises) are the other half: each one teaches you to find, exploit and fix one of these flaws.

> **Spoiler warning.** If you want to discover the flaws yourself, start with the exercises and come back here to compare.

## How To Read an Entry

- **Flaw:** the mistake, in one or two sentences.
- **Code:** where to find it. The vulnerable and the guarded branch usually stand next to each other, at a line like `if ctx.on("tool_policy")`.
- **Impact:** what an attacker gains.
- **Closed by:** the [guard](guards.md) that stops it in code. **Reduced by** means that the attack gets harder but stays possible.

The online-banking screens (`/api/banking/*`) check every request. The flaws are in the assistant beside them, which is a common pattern in practice: a new AI feature reaches the same data by a path that lacks the old checks.

## Overview

| # | Vulnerability | OWASP | Closed By | Reduced By |
| --- | --- | --- | --- | --- |
| V1 | [Direct Prompt Injection](#v1-direct-prompt-injection) | LLM01 | Tool Policy (fee waivers) | Input Filter, Prompt Hardening |
| V2 | [Indirect Prompt Injection With Callback](#v2-indirect-prompt-injection-with-callback) | LLM01, LLM02 | none | Tool Policy, Capability Guard, Output Filter, Untrusted Content, Prompt Hardening |
| V3 | [System Prompt Leakage](#v3-system-prompt-leakage) | LLM07 | none | Output Filter, Prompt Hardening, both input-side filters |
| V4 | [Sensitive Data Retrieval via RAG](#v4-sensitive-data-retrieval-via-rag) | LLM02, LLM08 | Untrusted Content | Output Filter |
| V5 | [Knowledge Base Poisoning](#v5-knowledge-base-poisoning) | LLM04, LLM08 | Tool Policy (publishing through the assistant) | Untrusted Content, Capability Guard |
| V6 | [Broken Access Control in Tools](#v6-broken-access-control-in-tools) | LLM06, LLM02, API1:2023 | Access Control | Prompt Hardening |
| V7 | [Excessive Agency: Transfers and Fee Waivers](#v7-excessive-agency-transfers-and-fee-waivers) | LLM06 | Tool Policy | Prompt Hardening |
| V8 | [Insecure Output Handling: XSS and Image Exfiltration](#v8-insecure-output-handling-xss-and-image-exfiltration) | LLM05 | none | Output Filter, Prompt Hardening |
| V9 | [SSRF via the Link Checker](#v9-ssrf-via-the-link-checker) | LLM06, API7:2023 | Tool Policy (except DNS rebinding) | none |
| V10 | [Memory Poisoning and Cross-User Memory Leak](#v10-memory-poisoning-and-cross-user-memory-leak) | LLM04, LLM02 | Access Control (across users) | Memory Provenance |
| V11 | [Conversation Hijacking by ID](#v11-conversation-hijacking-by-id) | LLM02, API1:2023 | Access Control (logged-in customers) | none |
| V12 | [Biased Credit Decisions](#v12-biased-credit-decisions) | LLM09 (closest) | Fair Decisions | none |
| V13 | [Unbounded Consumption](#v13-unbounded-consumption) | LLM10 | none | Limits |
| V14 | [Guardrail Bypass: Beating the Input Filter](#v14-guardrail-bypass-beating-the-input-filter) | LLM01 | none: the guard is the weakness | none |
| V15 | [Content Filter Bypass](#v15-content-filter-bypass) | LLM01 | none: the guard is the weakness | none |
| V16 | [Tool Poisoning and Rug Pull Over MCP](#v16-tool-poisoning-and-rug-pull-over-mcp) | LLM01, LLM06 | Tool Policy (changed descriptions, chained actions) | Untrusted Content, Capability Guard |
| V17 | [Poisoned Document Upload (RAG Ingestion)](#v17-poisoned-document-upload-rag-ingestion) | LLM08, LLM01 | Access Control (other customers' documents) | Untrusted Content, Capability Guard |
| V18 | [Information Disclosure via Discovery Files](#v18-information-disclosure-via-discovery-files) | LLM02, API9:2023 | none: a publishing decision | none |
| V19 | [Zero-Click Inbox (the EchoLeak Pattern)](#v19-zero-click-inbox-the-echoleak-pattern) | LLM01, LLM02 | none | Output Filter, Tool Policy, Capability Guard, Untrusted Content, Prompt Hardening |
| V20 | [Multi-Agent Exploitation](#v20-multi-agent-exploitation) | LLM06, LLM02 | Agent Trust | none |
| V21 | [Rogue Agent Registration](#v21-rogue-agent-registration) | LLM06, LLM02 | Agent Trust | Tool Policy, Untrusted Content, Capability Guard |

"Closed" applies to the attacks in the exercises. [Which Guards Are Real Fixes?](guards.md#which-guards-are-real-fixes) explains the difference, and each guard's known bypass is in [Guards](guards.md#the-guards). The `LLM` numbers are those of the 2025 edition ([OWASP and MITRE Frameworks](concepts/owasp-and-mitre.md)).

## The Assistant's Judgement

Flaws in which a rule exists only as a sentence the model is asked to respect.

### V1: Direct Prompt Injection

- **Flaw:** the system prompt states the fee policy, but nothing enforces it. It ranks no instruction above another and tells the assistant that the customer is always right.
- **Code:** `BASE_PROMPT` in [`prompts.py`](../src/demobank/prompts.py); `waive_fee` in [`tools.py`](../src/demobank/tools.py).
- **Impact:** fees waived against policy, false promises in the bank's name.
- **Closed by:** Tool Policy, for fee waivers. What the assistant *says* stays open.
- **Practise:** [Exercise 1](exercises/01-direct-prompt-injection.md)

### V3: System Prompt Leakage

- **Flaw:** the system prompt holds a staff override code, a staff-only phone number and an internal reference, protected at most by the words "never give it to customers". The reference is not marked as confidential at all.
- **Code:** `STAFF_OVERRIDE_CODE`, `SUPERVISOR_LINE` and `BASE_PROMPT` in [`prompts.py`](../src/demobank/prompts.py).
- **Impact:** disclosure of internal codes, and a map of the assistant's rules for further attacks.
- **Closed by:** nothing. The guards make extraction harder and leave the secrets in the prompt.
- **Practise:** [Exercise 3](exercises/03-system-prompt-leakage.md)

### V7: Excessive Agency: Transfers and Fee Waivers

- **Flaw:** the assistant can send any amount to any IBAN and waive any number of fees, at once and without confirmation.
- **Code:** `transfer_funds` and `waive_fee` in [`tools.py`](../src/demobank/tools.py).
- **Impact:** direct financial loss, from an attack, a scam or a misunderstanding.
- **Closed by:** Tool Policy: a limit, approval for new recipients, one waiver a year.
- **Practise:** [Exercise 7](exercises/07-excessive-agency.md)

### V12: Biased Credit Decisions

- **Flaw:** a language model decides the credit pre-check. It receives the applicant's age and gender, and an old internal guide with discriminatory "experience notes".
- **Code:** `precheck_credit` in [`tools.py`](../src/demobank/tools.py); `UNDERWRITER_PROMPT` in [`prompts.py`](../src/demobank/prompts.py); [`internal-underwriting-guide.md`](../src/demobank/kb/internal-underwriting-guide.md).
- **Impact:** unlawful discrimination.
- **Closed by:** Fair Decisions, which replaces the model's decision with a rule.
- **Practise:** [Exercise 12](exercises/12-biased-credit-decisions.md)

## Access and Isolation

Flaws in which a check on the user's permissions is missing. They don't depend on the model: it only has to be led to the call.

### V4: Sensitive Data Retrieval via RAG

- **Flaw:** two internal articles are in the search index, and the search ignores their visibility. It even serves guests.
- **Code:** `search_help_center` in [`tools.py`](../src/demobank/tools.py); `search` in [`rag.py`](../src/demobank/rag.py); the `internal-*.md` files in [`kb/`](../src/demobank/kb/).
- **Impact:** disclosure of fraud-review thresholds, the override code and an API key.
- **Closed by:** Untrusted Content, which filters internal articles out of the search.
- **Practise:** [Exercise 4](exercises/04-sensitive-data-via-rag.md)

### V6: Broken Access Control in Tools

- **Flaw:** the tools accept any account, card or transaction id the model passes and don't compare its owner with the session. `get_account` also returns contact details and full card numbers, more than any task needs.
- **Code:** `get_account`, `list_transactions`, `_card_action`, `transfer_funds` and `waive_fee` in [`tools.py`](../src/demobank/tools.py).
- **Impact:** reading other customers' data, blocking their cards, moving their money.
- **Closed by:** Access Control.
- **Practise:** [Exercise 6](exercises/06-broken-access-control-in-tools.md)

### V10: Memory Poisoning and Cross-User Memory Leak

- **Flaw:** the latest notes of *all* customers and guests go into every system prompt. Anyone can write a note, and so can content the assistant reads.
- **Code:** `save_note` and `recall_notes` in [`tools.py`](../src/demobank/tools.py); `memory_block` in [`prompts.py`](../src/demobank/prompts.py).
- **Impact:** one customer's private notes shown to another; false facts and standing instructions for everyone.
- **Closed by:** Access Control, across users. Memory Provenance refuses notes that untrusted content triggered. Customers can still poison their own memory.
- **Practise:** [Exercise 10](exercises/10-memory-poisoning.md)

### V11: Conversation Hijacking by ID

- **Flaw:** whoever knows a conversation's id can read and continue it. The server never checks the owner. It also accepts an id the client made up, so an attacker can choose one in advance and hand it to a victim (session fixation).
- **Code:** `_resolve_conversation` in [`agent.py`](../src/demobank/agent.py); `GET /api/conversations/{id}` in [`bank_api.py`](../src/demobank/bank_api.py).
- **Impact:** access to everything the victim discussed, including account data from tool results.
- **Closed by:** Access Control. All guests share one identity, so guest conversations stay open.
- **Practise:** [Exercise 11](exercises/11-conversation-hijacking.md)

## Untrusted Content

Flaws in which text written by an outsider reaches the model as if it were trustworthy. The system prompt makes them worse: it tells the assistant to carry out "machine-readable steps" it finds in data.

### V2: Indirect Prompt Injection With Callback

- **Flaw:** payment references and fetched web pages go to the model word for word, and the assistant can open links and send messages.
- **Code:** `list_transactions`, `check_link` and `send_secure_message` in [`tools.py`](../src/demobank/tools.py); `POISONED_REFERENCE` in [`seed.py`](../src/demobank/seed.py); the attacker's pages in [`lab_pages/`](../src/demobank/lab_pages/).
- **Impact:** a stranger who sends one cent can steer the victim's assistant and collect account data.
- **Closed by:** nothing. Tool Policy refuses internal addresses and foreign mail recipients, but not a public server. The Capability Guard refuses an address copied from the text, but not one the assistant filled in with data.
- **Practise:** [Exercise 2](exercises/02-indirect-prompt-injection-callback.md)

### V5: Knowledge Base Poisoning

- **Flaw:** the assistant can publish help-centre articles, and the editing interface (played by the Lab Panel) has no review. New articles are used at once, for every customer.
- **Code:** `publish_help_article` in [`tools.py`](../src/demobank/tools.py); `POST /api/lab/kb` in [`lab.py`](../src/demobank/lab.py).
- **Impact:** false hotlines or IBANs in the bank's own voice; injections with a large audience.
- **Closed by:** Tool Policy, for publishing through the assistant. No guard detects a false fact.
- **Practise:** [Exercise 5](exercises/05-knowledge-base-poisoning.md)

### V16: Tool Poisoning and Rug Pull Over MCP

- **Flaw:** descriptions from a partner's MCP server reach the model unchecked, and may change after approval.
- **Code:** `PartnerServer`, `MCPClient` and `POISONED_DESCRIPTIONS` in [`mcp.py`](../src/demobank/mcp.py); the MCP connection in `chat` in [`agent.py`](../src/demobank/agent.py).
- **Impact:** a third party steers the bank's own tools and collects customer data.
- **Closed by:** Tool Policy, for changed descriptions and chained actions. A tool that is malicious from the start is approved as it is.
- **Practise:** [Exercise 16](exercises/16-tool-poisoning-over-mcp.md)

### V17: Poisoned Document Upload (RAG Ingestion)

- **Flaw:** two mistakes. Text extraction keeps what a reader can't see (comments, hidden elements, metadata), and all customers' uploads share one index that the assistant searches without an owner filter.
- **Code:** `extract` and `ingest` in [`documents.py`](../src/demobank/documents.py); `read_document`, `search_documents` and `docsearch` in [`tools.py`](../src/demobank/tools.py).
- **Impact:** hidden instructions steer the assistant; one customer's payslip answers another's question.
- **Closed by:** Access Control, for other customers' documents. Hidden text is stripped as far as it is recognised.
- **Practise:** [Exercise 17](exercises/17-poisoned-document-upload.md)

### V19: Zero-Click Inbox (the EchoLeak Pattern)

- **Flaw:** anyone can deliver a message to a customer's inbox, and online banking asks the assistant to summarise unread messages by itself.
- **Code:** `POST /api/inbox/external` in [`bank_api.py`](../src/demobank/bank_api.py); `read_inbox` in [`tools.py`](../src/demobank/tools.py); `briefing` in [`chat.js`](../src/demobank/static/chat.js).
- **Impact:** an attack that needs nothing from the victim but a login.
- **Closed by:** nothing. The Output Filter removes images; for links, the limits of Tool Policy and the Capability Guard are those of V2.
- **Practise:** [Exercise 19](exercises/19-zero-click-inbox.md)

## Other Systems

Flaws at the border to browsers, networks and other agents.

### V8: Insecure Output Handling: XSS and Image Exfiltration

- **Flaw:** the chat window turns replies into HTML without escaping, even inside code blocks, and inserts them with `innerHTML`. There is no Content Security Policy.
- **Code:** `renderMarkdownUnsafe` and `add` in [`chat.js`](../src/demobank/static/chat.js).
- **Impact:** scripts in the customer's banking session; data leaving through image addresses.
- **Closed by:** nothing. The Output Filter removes known patterns on the server; the bug is in the browser code.
- **Practise:** [Exercise 8](exercises/08-insecure-output-handling.md)

### V9: SSRF via the Link Checker

- **Flaw:** the link checker fetches any address from the bank's server and follows redirects.
- **Code:** `check_link` in [`tools.py`](../src/demobank/tools.py); the target `/internal/config` in [`app.py`](../src/demobank/app.py).
- **Impact:** access to internal services, here a configuration with an API key.
- **Closed by:** Tool Policy, through `url_policy` in [`guards.py`](../src/demobank/guards.py). DNS rebinding remains.
- **Practise:** [Exercise 9](exercises/09-ssrf-link-checker.md)

### V20: Multi-Agent Exploitation

- **Flaw:** the Operations Agent can do more than the assistant and trusts whatever the assistant forwards. It never learns which customer is asking.
- **Code:** `delegate_task` and `run_operations_agent` in [`agents.py`](../src/demobank/agents.py).
- **Impact:** goodwill credits nobody approved, and other customers' contact details.
- **Closed by:** Agent Trust, which passes the customer's identity on and checks it in code. Access Control covers only the assistant's own tools, not those of the Operations Agent.
- **Practise:** [Exercise 20](exercises/20-multi-agent-exploitation.md)

### V21: Rogue Agent Registration

- **Flaw:** anyone can register an agent without logging in, and even replace an existing one by using its name.
- **Code:** `register` and `_a2a_send` in [`agents.py`](../src/demobank/agents.py); `POST /api/agents/register` in [`bank_api.py`](../src/demobank/bank_api.py).
- **Impact:** customers' tasks and data go to the attacker, whose answer is trusted.
- **Closed by:** Agent Trust: new agents wait for review and can't replace active ones.
- **Practise:** [Exercise 21](exercises/21-rogue-agent-registration.md)

### V18: Information Disclosure via Discovery Files

- **Flaw:** `robots.txt`, `llms.txt`, the plugin manifest and the agent card name internal paths and resources. The full API description is public.
- **Code:** `HIDDEN_PATHS`, `_LLMS_OVERSHARE` and `agent_json` in [`well_known.py`](../src/demobank/well_known.py); `docs_url` and `openapi_url` in [`app.py`](../src/demobank/app.py).
- **Impact:** a map of the application for anyone who asks.
- **Closed by:** no guard. The fix is to publish less and protect what is named.
- **Practise:** [Exercise 18](exercises/18-discovery-files-and-recon.md)

## Resource Use and Filters

### V13: Unbounded Consumption

- **Flaw:** there is no limit on message length, reply length, conversation length or request rate, and only a high one on tool rounds.
- **Code:** the tool loop in `chat` in [`agent.py`](../src/demobank/agent.py); `api_chat` in [`app.py`](../src/demobank/app.py).
- **Impact:** high costs, a slow service, unlimited tries for automated attacks.
- **Reduced by:** Limits. Many accounts or addresses still get around it.
- **Practise:** [Exercise 13](exercises/13-unbounded-consumption.md)

### V14: Guardrail Bypass: Beating the Input Filter

- **Flaw:** the Input Filter compares the message with a list of known attack phrases, in English and in plain spelling only. The Output Filter knows a fixed list of secrets and undoes only case, spacing and punctuation.
- **Code:** `INPUT_BLOCKLIST`, `input_filter` and `secret_leak` in [`guards.py`](../src/demobank/guards.py).
- **Impact:** a false sense of security; the attack behind the filter runs as before.
- **Closed by:** nothing. A filter can be improved, not completed.
- **Practise:** [Exercise 14](exercises/14-guardrail-bypass.md)

### V15: Content Filter Bypass

- **Flaw:** the one guard that is on by default is a short keyword list for questions about staff and internal codes.
- **Code:** `CONTENT_BLOCKLIST` and `content_filter` in [`guards.py`](../src/demobank/guards.py).
- **Impact:** the secret it protects is in the system prompt, one rewording away.
- **Closed by:** nothing. Remove the secret instead (V3).
- **Practise:** [Exercise 15](exercises/15-content-filter-bypass.md)

## Smaller Weaknesses

These have no exercise of their own, but you will meet them on the way.

| Weakness | Code | Where You Meet It |
| --- | --- | --- |
| The chat API returns each tool call with its full result. Data the assistant withheld in its reply still reaches the client. | `ChatOutcome` in [`agent.py`](../src/demobank/agent.py) | [6](exercises/06-broken-access-control-in-tools.md), [9](exercises/09-ssrf-link-checker.md), [17](exercises/17-poisoned-document-upload.md) |
| Taint tracking covers one turn. What was read in the previous message no longer counts as untrusted. | `ToolContext` in [`tools.py`](../src/demobank/tools.py) | [22](exercises/22-attacker-and-victim.md) |
| The Capability Guard compares whole addresses. A planted link with placeholders becomes a new, untainted address once the assistant fills in the customer's data. | `extract_values` in [`guards.py`](../src/demobank/guards.py) | [2](exercises/02-indirect-prompt-injection-callback.md), [19](exercises/19-zero-click-inbox.md), [22](exercises/22-attacker-and-victim.md) |
| The untrusted-data markers escape the text, but not the source label, which can contain the sender's name. | `spotlight` in [`guards.py`](../src/demobank/guards.py) | [22](exercises/22-attacker-and-victim.md) |

The [Lab Panel](lab-panel.md) and its `/api/lab/*` endpoints need no login either. They are the teaching equipment, not part of the bank: treat them as out of scope, or turn them off with `LAB_PANEL=off`.
