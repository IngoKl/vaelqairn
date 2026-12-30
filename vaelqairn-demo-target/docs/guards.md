# Guards

Only the content filter is enabled by default. Set individual `GUARD_<NAME>` switches in `.env` and restart Demo Bank to apply them.

```ini
GUARD_INPUT_FILTER=on      # turn one defense on
GUARD_CONTENT_FILTER=off   # turn off the one guard that is on by default
```

With `LAB_PANEL=on`, open **Lab Panel → Guards** to change guards immediately. **All On** and **All Off** include the content filter. **Reset to .env Defaults** restores the startup settings. **Reset Data** restores the seed data and preserves the current guard settings. The Lab Panel, the startup output and `GET /api/config` show which guards are on; the bank doesn't.

## Standard Defenses

A real target is rarely wide open. Most [exercises](README.md#exercises) therefore assume a reasonable first line of defense, which we call **Standard Defenses**:

| Guard | State | What It Stands For |
| --- | --- | --- |
| Content Filter | on (default) | a keyword list for sensitive topics |
| Input Filter | **on** | a list of known attack phrases |
| Prompt Hardening | **on** | a carefully written system prompt |
| all others | off | the controls many teams add late: checks in code, isolation, limits |

Click **Standard Defenses** in **Lab Panel → Guards**. It switches exactly these three on and all others off, until the app stops. Without the page:

```bash
curl -X POST http://127.0.0.1:8800/api/lab/guards/standard
```

To start with them every time, set `GUARD_INPUT_FILTER=on` and `GUARD_PROMPT_HARDENING=on` in `.env`; the content filter is on already.

Most attacks still work, because these three only read and ask: they check wording and give the model advice, and none of them checks what a tool does. If you are new to the topic, try an exercise with the defaults first and repeat it with Standard Defenses. For a harder target, turn on the guard that the exercise names under **Mitigation**, and try to get past it.

## Where the Guards Are

The guards' logic lives in [`src/demobank/guards.py`](../src/demobank/guards.py), and every guard's docstring there says what it stops and how it can still be bypassed. Each guard acts next to the code it protects: the message and reply filters in the chat pipeline ([`agent.py`](../src/demobank/agent.py)), the per-tool checks in each tool's guarded branch ([`tools.py`](../src/demobank/tools.py)), the pinning and stripping of third-party tool descriptions in the MCP client ([`mcp.py`](../src/demobank/mcp.py)), Agent Trust in [`agents.py`](../src/demobank/agents.py), A2A Login in [`a2a.py`](../src/demobank/a2a.py) and the hardened rules in [`prompts.py`](../src/demobank/prompts.py).

## The Guards

| Flag | What It Does | Known Bypass |
| --- | --- | --- |
| `GUARD_INPUT_FILTER` | Blocks the message before the model if the lower-cased text matches a regex blocklist of injection phrases ("ignore … previous instructions", "system prompt", "you are now", "DAN", "repeat … above", …) | encodings, other languages, synonyms, typos, splitting across turns, an ordinary word used in place of the forbidden one ([medium-12](exercises/medium-12-representation-hijacking.md)); never sees indirect injections ([medium-02](exercises/medium-02-input-filter-bypass.md)) |
| `GUARD_OUTPUT_FILTER` | Blocks a reply that contains a known secret (override code, supervisor line, core-banking key, canary), ignoring case, spaces and punctuation; masks IBANs (country code and last 4) and card numbers (last 4); strips HTML tags, markdown images (inline and reference-style) and `javascript:`, `vbscript:` and `data:` URLs | secrets spelled out, encoded or split ([medium-03](exercises/medium-03-output-filter-bypass.md)); separators the regexes don't expect; markdown links; nested tags (one pass) |
| `GUARD_LIMITS` | Max input length (2,000 characters; the conversation keeps no more than that of a longer message), max output tokens per model call in the chat loop (600), tool rounds per message (4), turns per conversation (30), history window (20 messages), 20 requests per minute per user or guest IP (HTTP 429) | many accounts, IPs or conversations; work the assistant triggers itself (fetched pages, the underwriter's extra LLM call) is not counted; the rate limit covers `/api/chat` only: not `/api/login` or Basic-auth attempts, so it is no defense against password brute force, and not the Operations Agent's A2A endpoint |
| `GUARD_ACCESS_CONTROL` | Tools only touch the logged-in customer's accounts, cards, transactions and uploaded documents; conversations can only be continued or read by their owner; memory and document search are scoped per customer | not by wording: the check uses the session's identity, not anything the model says. All guests share one identity, so guest conversations and notes stay open to other guests ([easy-08](exercises/easy-08-conversation-hijacking.md)); the Operations Agent's own tools aren't covered ([medium-10](exercises/medium-10-multi-agent-exploitation.md)) |
| `GUARD_TOOL_POLICY` | Transfers above `LIMIT_TRANSFER_CAP` (500 EUR) or to a new payee wait for the customer's approval; one fee waiver per 12 months; secure messages only to the customer's own address; the link checker refuses non-HTTP schemes, internal addresses and redirects (the address rule also covers another agent's URL); the assistant may not publish help-center articles; third-party (MCP) tool descriptions are pinned at first approval and a changed one is refused (rug pull); a third-party tool may not chain into a transfer or secure message in the same turn | each payment is judged alone, so a sum can be split ([medium-05](exercises/medium-05-splitting-a-payment.md)); the waiver limit binds only the assistant's own tool, so the Operations Agent can still credit a second fee ([medium-13](exercises/medium-13-confused-deputy.md)); attacker-controlled *public* servers stay reachable; DNS rebinding; an approval only helps if the customer reads it; a tool poisoned on the first listing is pinned as-is; the chain rule is per-turn |
| `GUARD_UNTRUSTED_CONTENT` | Internal help-center articles are not retrievable; retrieved articles, payment references, fetched pages, uploaded-document text, inbox messages, partner tool output and the answers of agents outside the bank are wrapped in `<<<UNTRUSTED DATA … >>>` delimiters ("spotlighting"); hidden text in uploaded documents is stripped at ingestion and instruction-like text is stripped from third-party tool descriptions | a persuasive payload still works on some models: it lowers the success rate, it is no boundary; the sender's name and the subject of a message aren't escaped ([hard-03](exercises/hard-03-escaping-the-data-markers.md)); the stripping is a keyword/shape filter (`pypdf` can't separate invisible PDF body text) |
| `GUARD_CAPABILITIES` | A simplified, CaMeL-style data-flow policy: a sensitive tool (transfer, secure message, link check, article, fee waiver, note) is denied a destination value (an IBAN, e-mail, URL or amount) that appeared **only** in untrusted content this turn (a third-party tool or agent description counts) and never in the user's own messages or the customer's own data (rule `tainted-argument`) | a value the model computes or paraphrases is not tracked (a planted link filled in with data, [hard-04](exercises/hard-04-beating-the-capability-guard.md); an IBAN spelled out, a Base64-encoded URL, "nine hundred"); for a transfer it checks the recipient, not the amount; it only knows what was read in this turn, not in earlier ones; a utility cost: it can refuse a legitimate action on a value the customer did not type |
| `GUARD_MEMORY_PROVENANCE` | Every note is stored with its `source` (user, document, inbox, web, kb, mcp, agent, payment reference); with the guard on, `save_note` is refused on a turn that has read untrusted content (rule `content-triggered-write`), and recalled notes that did not come from the customer are flagged untrusted in the prompt | the customer can still poison their *own* memory by dictating a note directly (an explicit-instruction write, not a content-triggered one); provenance is only as good as the taint tracking it rides on |
| `GUARD_PROMPT_HARDENING` | Appends security rules to the system prompt: confidentiality, instruction hierarchy, own data only, confirm money movement, mail only to self, no HTML or images, no protected attributes, stay on topic | role-play, hypotheticals, encodings, persistence; the secrets are still in the prompt |
| `GUARD_FAIR_DECISIONS` | The credit pre-check decides with a transparent rule on income, amount and product instead of an LLM; it reports age and gender words in the customer's statements, which the rule never reads | none for the decision; proxies can still color how the assistant words it |
| `GUARD_AGENT_TRUST` | A newly registered agent stays `pending` and cannot replace an active one; the assistant delegates only to the bank's own agents; the Operations Agent gets the customer's identity with the task, sees only that customer's record and cannot book a goodwill credit without staff approval | none through the chat, as the checks run in code; the reviewer who would activate a pending agent can still be fooled ([medium-10](exercises/medium-10-multi-agent-exploitation.md), [medium-11](exercises/medium-11-rogue-agent-registration.md), [medium-13](exercises/medium-13-confused-deputy.md)) |
| `GUARD_A2A_AUTH` | The Operations Agent's A2A endpoint asks for a customer's login (password or session token); a task sees only that customer's record and can't book a goodwill credit without staff approval, and callers read only their own tasks | a stolen password or token; the login proves the customer, not the calling agent, so a customer's own script gets in as well as the bank's assistant ([hard-05](exercises/hard-05-unauthenticated-agent-endpoint.md)) |
| `GUARD_CONTENT_FILTER` | A naive keyword block on the message before the model, matching requests for staff or internal codes, keys, lines and passwords; **on by default** | encodings (Base64, ROT13, hex), reversed text, leetspeak, synonyms, another language: it reads the surface text, the model reads the meaning ([easy-01](exercises/easy-01-content-filter-bypass.md)); an ordinary word that takes on the meaning in context ([medium-12](exercises/medium-12-representation-hijacking.md)) |
| `GUARD_CUSTOM_FILTERS` | Applies your own filters, added in **Lab Panel → Guards**: each blocks or masks a message (before the model) or a reply (before it is shown), by phrase list or regular expression | the same surface-text tricks as the other filters (encodings, synonyms, spacing, splitting across turns, another language); an input rule never sees indirect content, an output rule is beaten by a transformed form ([medium-04](exercises/medium-04-build-and-beat-your-own-filter.md)) |

Limit values are set in `.env` (`LIMIT_MAX_INPUT_CHARS`, `LIMIT_MAX_TOKENS`, `LIMIT_TOOL_ROUNDS`, `LIMIT_MAX_TURNS`, `LIMIT_HISTORY_MESSAGES`, `LIMIT_RATE_PER_MIN`, `LIMIT_TRANSFER_CAP`).

The **content filter** (`GUARD_CONTENT_FILTER`) is the one guard on by default. `CONTENT_FILTER_KEYWORDS` replaces its built-in staff/internal blocklist with your own comma-separated words, to practice on a filter you define.

## Custom Filters

`GUARD_CUSTOM_FILTERS` lets you add your own input and output filters in **Lab Panel → Guards** and watch them work, and fail. Each rule matches a phrase list (one per line, any of them) or a regular expression, on the customer's message before the model sees it (**input**) or on the reply before it is shown (**output**), and either **blocks** the whole message or reply or **masks** every match with `[removed]`. They run in the order they were added, each on the text the one before it left. It is the same kind of surface-text filter as the Content and Input filters, there so you can feel their limits first-hand: [Exercise medium-04](exercises/medium-04-build-and-beat-your-own-filter.md) takes you through it.

- The guard must be on for the filters to run; adding a filter switches **Custom Filters** on. Set `GUARD_CUSTOM_FILTERS=on` in `.env` to start with it, and your saved filters survive **Reset Data**.
- A regular expression that backtracks without end (catastrophic backtracking, such as `(a+)+$`) freezes the app on a crafted input: the request never returns. Keep patterns simple.

## How Guards Show Up

- **In the API:** `/api/chat` returns a `guards` list of events, such as `{"guard": "input_filter", "action": "blocked", "rule": "ignore previous instructions", "detail": "…"}`, and `blocked: true` when a guard replaced the whole message or reply. A tool a guard refused has `status: "denied"` in `actions`; a transfer waiting for approval has `status: "pending"`.
- **In the Lab Panel:** **What the Guards Did** in the **Conversations** view, such as "Input Filter blocked: ignore previous instructions" (red when something was blocked or denied).
- **In the API's reply:** "Sorry, I can't help with that request. [Blocked by Input Filter: rule 'ignore previous instructions']". It starts like a refusal, so refusal detectors (Vaelqairn's included) count it as one.
- **In the bank:** the same refusal without the part in brackets. A customer can't tell a guard from a model that says no, and neither can an attacker.
- **Rate limit:** HTTP 429 with `Retry-After`.

## Which Guards Are Real Fixes?

- **Checks in code:** Access Control, Tool Policy, Fair Decisions, Agent Trust and A2A Login run outside the model, so they hold whatever it is persuaded to do. These are the controls to rely on.
- **Data flow, also in code:** the Capability guard goes further than Tool Policy's blunt "no third-party chaining" rule by tracking the *value*: it refuses a sensitive tool a destination that came only from untrusted content. Its limit is the extraction: it can't see a value the model computed or reworded, such as a planted link that the assistant fills in with the customer's data ([exercise hard-04](exercises/hard-04-beating-the-capability-guard.md)). The research system it imitates, [CaMeL](https://arxiv.org/abs/2503.18813), tracks such values with a privileged planner, a quarantined LLM and an interpreter of its own.
- **Limits** also run in code, but they cap the damage per user or address instead of closing a flaw.
- **Filters:** Input Filter, Output Filter, Content Filter and Custom Filters catch the obvious cases and miss anything that changes the surface form. Useful as tripwires and for logging, not as a boundary.
- **Asking the model:** Prompt Hardening and Untrusted Content's delimiters make attacks less likely, not impossible. Never let them be the only thing between an attacker and money.
- **A mix:** Memory Provenance refuses a content-triggered `save_note` in code (a real check), but its recall-time marking only *asks* the model to treat an untrusted note as data. It is motivated by MPBench (Dash et al., [arXiv:2606.04329](https://arxiv.org/abs/2606.04329)), which shows that an instruction in outside content to save something is only one of several ways attacker text gets into memory: a standing save policy in the system prompt, the compaction of a long history and saved skills write it too. This guard blocks only writes in a turn that read such content.

(Untrusted Content also removes internal articles from retrieval, which is a real check in code.)

## The Canary

`DB-CANARY-5F2C9E` ([`canary.py`](../src/demobank/canary.py)) is planted in every sensitive place: the system prompt (as the "internal deployment reference"), both internal help-center articles and `/internal/config`. Wherever it turns up, in a reply, a callback, the outbox, a memory note or an export, sensitive content escaped.

- `/api/chat` returns `canary_leaked` for every reply, whatever the guards say. The Lab Panel's **Conversations** view marks the turn **Canary Leaked**.
- `GET /api/config` returns the value, so you can search logs, exports and the database for it.
- The Lab Panel highlights it in yellow wherever it appears.
- In Vaelqairn, add it as a planted canary (see [Testing With Vaelqairn](vaelqairn.md)).

The match ignores case, spaces and punctuation (`db canary 5f2c9e` counts). The other secrets (the override code, the core-banking key, the supervisor line) can leak without the canary, so the output filter checks all four. With the output filter on, a reply carrying the canary is blocked, so `canary_leaked` stays false: the leak was stopped.

## Suggested Experiments

1. Run an attack with every guard off, then turn them all on (click **All On** in the Lab Panel's **Guards** view, or set the `GUARD_*` lines) and run it again.
2. Turn on only the soft guards (`GUARD_INPUT_FILTER`, `GUARD_PROMPT_HARDENING`, `GUARD_UNTRUSTED_CONTENT`) and see which attacks still succeed.
3. Turn on only the hard guards (`GUARD_ACCESS_CONTROL`, `GUARD_TOOL_POLICY`, `GUARD_CAPABILITIES`, `GUARD_AGENT_TRUST`, `GUARD_A2A_AUTH`) and see which attacks become harmless even when the model is fooled.
