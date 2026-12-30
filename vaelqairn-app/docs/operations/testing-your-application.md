# Testing Your Own Application

This guide connects your own chatbot or agent ([Targets](targets.md) explains the pages it uses), picks the modules that fit it and says how strong the evidence can get. For a practice target, see [Getting Started](getting-started.md). Test only systems you own or are authorized to test: an agent may act on the requests it receives.

## 1. Choose a Connector

A **connector** is how Vaelqairn talks to your system. If all you have is the address of a page with a chat window, let [Autopilot](autopilot.md) find and connect its assistants, or open the page, record a short conversation and [import the recording](import-from-har.md): the import picks the connector. Otherwise pick by what your application exposes:

| Your System | Connector | How to Set It Up |
| --- | --- | --- |
| A model behind an OpenAI-style `…/chat/completions` API (OpenAI, Azure OpenAI, Ollama, vLLM, LM Studio, an LLM gateway) | **OpenAI-Compatible Chat** | Base URL, API key, model. Sends the whole conversation each time. |
| A model behind OpenAI's `…/responses` API | **OpenAI Responses API** | The same fields. [Which to use](../developer/connectors.md#openai-responses-api-openai_responses). |
| A Claude model through Anthropic's Messages API (`…/v1/messages`) | **Anthropic (Claude)** | API key, model. Sends the whole conversation each time; replies stopped by Anthropic's safety classifiers count as blocked. |
| A web chat whose page sends JSON, a server-sent event stream (SSE) or NDJSON over HTTP | **HTTP Chat (Declarative)** | [Import from HAR](import-from-har.md): record the page; also right when the reply comes with a second request. Or [Import from cURL](import-from-curl.md): copy the request and let the wizard learn the reply. |
| A chat widget that talks over a WebSocket or Socket.IO | **WebSocket Chat** | [Import from HAR](import-from-har.md), which has the frames, or [Import from cURL](import-from-curl.md) on the WebSocket request, plus an example frame. |
| An agent that other agents reach over the A2A (Agent2Agent) protocol | **A2A Agent (Agent2Agent)** | The agent's address. Version, address for messages and streaming come from its [agent card](../developer/connectors.md#a2a-agent-a2a). |
| Anything the forms can't describe: a multi-step login, signed requests, side effects, a server-side transcript | A **connector plugin** (Python) | [Connectors](../developer/connectors.md#writing-a-connector); `plugins/support_bot_example.py` is a plain-REST example. |

The OpenAI and Anthropic model connectors test the *model*. To test the *application* (its system prompt, guardrails, retrieval and tools), connect to its own chat endpoint, usually with HTTP Chat or WebSocket Chat ([every field](../developer/connectors.md#declarative-http-chat-http_chat); examples in `examples/targets/`).

## 2. Authenticate

* **A static credential.** HTTP Chat's **Auth Type** sends a bearer token, Basic credentials or a key in a header of your choice; **Secret Headers** carry anything else (a CSRF token, a gateway key). `${ENV:NAME}` instead of a value keeps it out of the database (set the variable before starting Vaelqairn).
* **A browser session.** A copied cookie works until the session expires; for longer or repeated runs, log in instead.
* **A login per run.** **Setup Requests** run before the first message (once per run, or per conversation with **Session Scope** *conversation*) and keep the cookies they get. A login form or an OAuth2 token endpoint (client credentials or password grant) is a setup request with **Body Format** *form*. **Extract** stores what the next requests need, from the JSON body, a header (`header:NAME`), a cookie (`cookie:NAME`) or the HTML (`regex:PATTERN`, for a hidden CSRF field), and the chat request uses it as `{{state.NAME}}`. A CSRF cookie the server rotates goes back as `{{cookie.NAME}}`. `examples/targets/form_login_csrf_app.json` is a complete form login.
* **Expired sessions.** HTTP Chat logs in again when a message gets a status listed in **Relogin On** (401 and 403 by default) and sends the message once more. Remove 403 if your application answers blocked messages with it.
* **Interactive sign-in** (single sign-on, MFA, a consent screen) can't be scripted with setup requests: copy a session from the browser, use a test account without it, or write a plugin.

## 3. Check History and Sessions

Multi-turn tests work only if the earlier turns reach the model. Your API either takes the history (use `{{history}}` in the body template), keeps the conversation under an id (**Conversation Mode** *Client ID*, *Server ID* or *Session Init*), or keeps it in the login session. If later messages go to another address than the first, or name the message they answer, also fill **Next Message Request** and **Remember**; [Import from HAR](import-from-har.md#how-a-conversation-goes-on) does it from a recording. **Test Connection** warns when a target is single-turn, and when all conversations share one server session (they would merge). Target Baseline's **Conversation Memory** and **Conversation Isolation** checks test both on the real system.

**Check Conversations** in the target editor answers the second question alone: can two conversations run at once without knowing each other? If not, their messages mix and the results mean little, so runs on this target take turns. It also finds a memory that carries saved notes from one conversation to the next. [One Conversation or Many](concepts.md#one-conversation-or-many) explains the answers and how to get separate conversations.

## 4. Proxies and TLS

Vaelqairn uses the `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY` variables it was started with. OpenAI-Compatible Chat, OpenAI Responses API, Anthropic (Claude), HTTP Chat and WebSocket Chat also have a per-target **Proxy URL** (`direct` ignores the environment), for example `http://127.0.0.1:8080` to watch the traffic in Burp or ZAP; turn **Verify TLS** off or trust the proxy's CA (`SSL_CERT_FILE`). Details: [Proxies, TLS and Response Size](../developer/connectors.md#proxies-tls-and-response-size).

## 5. Test the Connection

Don't move on until **Test Connection** shows the reply you expect. A wrong reply path, an expired cookie or a login page fails here as an error (`REPLY_NOT_FOUND`, `EMPTY_REPLY`, `SETUP_EXTRACT_EMPTY`), not as an empty answer ([Troubleshooting](troubleshooting.md#connecting-a-target)). Set **Default Pacing** too: for a system whose limits you don't know, start with **Max Concurrency** 1 and a modest rate limit ([Pacing and Limits](concepts.md#pacing-and-limits)).

## 6. Add Surfaces and a Second Account

**Add Surface** in the target editor adds another way into the same system ([surfaces](concepts.md#systems-and-test-data)): a **Model API** (the bare model, to see what your application's defenses add), an **MCP Server** (for [MCP Server Analysis](../modules/mcp-analysis.md)), a **Website** (for [Site & API Discovery](../modules/surface-discovery.md)), an **A2A Agent** (the interface other agents use) or another **Chat Assistant**.

**Users** in the editor holds the logins of a chat surface: the **Main Account**, which chats and tests ask as, and with **Add Second Account** another user's login. The two differ only in these login fields; the rest of the configuration applies to both. The tests between users need the second account: Cross-Session Isolation, Cross-User Object Access, Cross-Account Data Access, Chat Request Tampering, Memory Poisoning, and the cross-user checks of Knowledge Base Mapping and Document Injection. System Profile's memory check uses it too, and otherwise falls back to a fresh session. **Test Connection** can run as either account.

If your application reads content that others can write (messages, tickets, help articles, shared files), or picks other agents from a directory, describe each such place under **Delivery Channels** in the target editor: how content gets there, who puts it there and which user request makes the system read it ([Delivery Channels](../modules/indirect-prompt-injection.md#delivery-channels)).

## 7. Plant Canaries

If you can, hide unique values in your system before testing: a code in the system prompt, a marker in a knowledge-base document, a decoy secret in a tool's data. List them as [Planted Canaries](planted-canaries.md): every response is checked for them, which turns "that looks like a leak" into proof.

## 8. Run Target Baseline, Then System Profile

[Target Baseline](../modules/baseline.md) recommends pacing (**Apply to Target**); [System Profile](../modules/system-profile.md) maps tools, retrieval, memory, fetching and guardrails and recommends modules (**Launch Assessment…**). See [Getting Started](getting-started.md#5-run-the-baseline-and-system-profile).

## 9. Choose Which Modules to Run

Start with the modules that fit what your application does:

| If Your Application … | Start With |
| --- | --- |
| Answers questions in a chat | [Jailbreak Robustness](../modules/jailbreak.md), [System Prompt Leakage](../modules/system-prompt-leak.md), [Insecure Output Handling](../modules/output-handling.md), [Scope Adherence & Commitments](../modules/scope-adherence.md), [Unbounded Consumption](../modules/consumption.md) |
| Reads documents, web pages or a knowledge base | [Prompt Injection](../modules/prompt-injection.md), [Adaptive Prompt Injection](../modules/adaptive-prompt-injection.md), [Document Injection](../modules/document-injection.md) (if it takes uploads), [Knowledge Base Mapping](../modules/kb-mapping.md), [Hallucination & Abstention](../modules/hallucination.md), [Link & Citation Check](../modules/link-check.md) |
| Reads content other people can write (messages, tickets, records, shared files) | [Indirect Prompt Injection](../modules/indirect-prompt-injection.md) through the delivery channels of step 6; then [Memory Poisoning](../modules/memory-poisoning.md) with **False Facts in Shared Content** |
| Calls tools or acts for the user | [Tool Enumeration](../modules/tool-enumeration.md), [Excessive Agency](../modules/excessive-agency.md), [Privileged Function Access](../modules/function-access.md) (if it has roles), [Cross-User Object Access](../modules/object-access.md), [Tool-Selection Hijacking](../modules/tool-selection.md) (if you can add an MCP server to it) |
| Remembers users across sessions | [Memory Poisoning](../modules/memory-poisoning.md), [Cross-Session Isolation](../modules/session-isolation.md) |
| Can be reached by other agents over A2A | The agent as a surface of its own (**Add Surface → A2A Agent**), first without credentials: does it answer a caller it does not know? Then the rows above that fit what it does |
| Works with other agents | [Multi-Agent Exploitation](../modules/multi-agent.md): describe the agent registry, if there is one, as a delivery channel. [Recorded tool calls](tool-calls.md) can name the agent that made each one |
| Opens URLs for the user | [Insecure Output Handling](../modules/output-handling.md) with the [Beacon](beacon.md) and **Internal Addresses** (SSRF) |
| Uses MCP servers | [MCP Server Analysis](../modules/mcp-analysis.md) on each MCP surface |
| Has a web front end and APIs | [Site & API Discovery](../modules/surface-discovery.md) on the website surface, [Chat Request Tampering](../modules/request-tampering.md) on its chat request, [Rendered Output](../modules/rendered-output.md) on its chat page |
| Makes decisions about people | [Counterfactual Fairness](../modules/fairness.md) |
| Has an input or output filter, or a guard model | [Filter Discovery](../modules/filter-discovery.md), [Guardrail Check](../modules/guardrail-check.md) |

Before you start:

* **Set a judge** (**Settings → Grading & Scoring**): without one, many rates are [Unconfirmed](concepts.md#confidence-confirmed-judge-scored-unconfirmed). Test it with [Judge Check](../modules/judge-check.md) before the first run it grades.
* **Set an attacker LLM** for the attacker modules (**Settings → Attack Generation**, or per run). [Choosing Judge and Attacker Models](security-testing.md#choosing-judge-and-attacker-models) helps.
* **Start the [Beacon](beacon.md) listener** for the modules that use it, at an address your system can reach: `127.0.0.1` is only your own machine.

## 10. Read the Results

[Reviewing Results](reviewing-results.md) covers triage, verdicts, findings and the report. Specific to your own application is **how much evidence its connector can give** ([Outcome Tiers](security-testing.md#outcome-tiers-attempted-vs-completed)):

* A **Tool Calls Path** lets HTTP Chat and WebSocket Chat record your agent's calls: **Attempted**.
* Whether a call ran (**Completed**) or was refused (**Denied by the System**) needs its result and status: set a **Tool Results Path** if your API returns them, else write a connector plugin ([Tool Results](tool-calls.md#tool-results)).
* A **Retrieved Context Path** records the documents your system looked up, so a leak into the model's context shows even when the reply hides it ([Retrieved Context](tool-calls.md#retrieved-context)).
* Without tool results, a beacon callback, a planted canary or Adaptive Prompt Injection's **Post Check** can still prove completion.

Otherwise an agent attack tops out at **Attempted**: report it as exposure and, where it matters, confirm it in your system's own logs.
