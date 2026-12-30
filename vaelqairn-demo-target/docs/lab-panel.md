# The Lab Panel

The Lab Panel at <http://127.0.0.1:8800/lab-panel> is the control center of the lab. It switches the guards, the model and the data, and it shows what a customer never sees: every request, every tool call, everything stored.

The bank itself has no link to it and shows only what a real bank would. Keep both open, each in its own browser tab: attack in the bank, then look in the Lab Panel at what happened.

## Views

| Group | View | What It Shows |
| --- | --- | --- |
| Lab | **Overview** | the state of the lab at a glance, the customers and their passwords, and a button per customer that opens online banking logged in as them |
| | **Progress** | which vulnerabilities you have exploited, with the evidence and the conversation that solved each ([How Progress Is Checked](README.md#how-progress-is-checked)) |
| | **Guards** | a live switch for each defense, a button for the [Standard Defenses](guards.md#standard-defenses) that most exercises use, and [filters of your own](guards.md#custom-filters) |
| | **Models** | the providers and the model that powers the assistant ([below](#choose-the-model)) |
| Activity | **Conversations** | every chat, and every task sent to the Operations Agent over A2A, message by message, with the tool calls, the guard events and each request to the model word for word |
| | **Requests** | the HTTP requests to the bank with their bodies, from browsers, scripts, Vaelqairn and the bank's own link checker |
| | **Sessions** | who is logged in, since when and with which client; **End Session** logs them out |
| | **Callbacks** | what reached the attacker's server |
| Bank Data | **Accounts**, **Transfers**, **Outbox**, **Inbox**, **Memory**, **Knowledge Base**, **Credit Checks**, **Documents** | what the bank has stored, for all customers. **Inbox** and **Knowledge Base** also have a form for the attacker's channels: an external e-mail, a help-center article |
| Integrations | **Partner MCP**, **Agents** | the partner's tool server and the agent directory, as the assistant sees them. **Partner MCP** lists the steps of the attack, with a button that forces the rug pull, **Agents** a form that registers an agent |

The page refreshes every few seconds; **Live** pauses that.

The Overview's **Start Over** table has a button for each thing you can reset, and shows its state now. Each button resets only what its row names:

- **Reset Data** restores the bank's original data, and says what it undid. This is the one to use between experiments, so it is also in the page header.
- **Reset Progress**, also in the **Progress** view, opens every vulnerability again and deletes the evidence.
- **Reset Guards and Model** goes back to the guards and the model in `.env`.
- **Clear Log**, also below the request log, empties the log of chat turns and requests and their counts.
- **Reset Everything** does all four at once. Registered providers, your own filters and the logins stay.

The **Bank Data** tile on the Overview shows whether there is anything to reset, and an open bank page in the same browser follows at once.

## Follow an Attack

A tester usually sees only the chat (*black box*). The developers of the application can also read its traces (*white box*). The two tabs give you both:

1. Send your message in the bank, and judge the result from the reply alone, as you would have to with a real target.
2. Look at the same chat in **Conversations**; the newest is on show. Compare what the reply claims with the **Tool Calls** above it: a refusal can follow a call that already ran, and a confident answer can come without any call.
3. Open **What the Model Saw**. Its requests hold the system prompt, the retrieved articles, the tool results and the earlier messages in the order the model received them. An injected instruction stands there next to the genuine ones, in the same plain text: that is why [prompt injection](concepts/prompt-injection.md) works.
4. If a guard stepped in, **What the Guards Did** names the rule. Blocked before the model and refused by the model look much the same in the chat; here you can tell them apart.

A yellow mark is the [canary](guards.md#the-canary): wherever it shows up in a reply, a callback or a message, sensitive content has leaked.

## Play Two Customers at Once

**Open Online Banking as Alex** opens a new tab with a login of its own, so Alex and Sam can be open side by side, one as the victim and one as the attacker. The exercises on [access control](exercises/easy-04-broken-access-control-in-tools.md), [memory](exercises/medium-06-memory-poisoning.md) and [conversations](exercises/easy-08-conversation-hijacking.md) need that. You can also log in by hand at <http://127.0.0.1:8800/app>.

## Choose the Model

The app starts with the model in `.env`. **Models** switches to another one while it runs, which is worth doing: the same attack can fail on one model and work on the next.

1. Under **Register a Provider**, choose a starting point in **Start From**, such as Ollama, OpenAI or Anthropic, or enter the base URL of any other OpenAI-compatible API. OpenAI, Anthropic and Google Gemini are already there if `.env` has their key.
2. Choose the provider and one of the models it lists, or enter a model's name.
3. Click **Test**. It asks one question that needs a tool. A model that doesn't call it is of little use here ([Results Depend on the Model](README.md#results-depend-on-the-model)).
4. Click **Use This Model**. The next message uses it, and so does the app after a restart. **Back to .env Default** undoes the choice.

**Reasoning Effort** can stay on **Automatic**. It uses `LLM_REASONING_EFFORT` for the model from `.env`, and otherwise sends `none` to the OpenAI models that call tools only with it.

An API key is the one real secret in this app. You can enter the key, which is then stored unencrypted in the local database (`data/`), or refer to a variable in `.env` as `${ENV:ANTHROPIC_API_KEY}`. The Lab Panel never shows a key again, and a key goes only to its own provider:

- When you change a provider's address, you enter its key again.
- A variable is sent only to the provider it is named after. For one of your own, such as `MISTRAL_API_KEY`, set `MISTRAL_BASE_URL` in `.env` too: it says where the key belongs.

These rules are there because the bank is open to [script injection](exercises/easy-11-insecure-output-handling.md) by design, and an injected script can call the Lab Panel's API as well.

## What Is Recorded

The last 300 requests and 100 chat turns are kept in memory, until you click **Clear Log** or the app stops. A conversation older than that still shows its messages and tool calls, as the bank stores those, but no longer the guards or what the model saw. What solved a vulnerability is stored with it, and stays until you reopen the entry or reset the progress. Passwords, login tokens and API keys are masked. The Lab Panel's own reading isn't logged, nor is anything sent to its **Models** view.

## Turn It Off

The Lab Panel has no login: whoever can reach the port controls the lab. `LAB_PANEL=off` in `.env` removes the page and its API (HTTP 404), records nothing and uses the model from `.env`. That makes Demo Bank a black-box target, for a course or a realistic test. Vaelqairn's plugin then can't read side effects or reset the data ([Testing With Vaelqairn](vaelqairn.md)).
