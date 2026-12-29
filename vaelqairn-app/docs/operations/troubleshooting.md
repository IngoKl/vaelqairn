# Troubleshooting

This page lists common symptoms with their usual cause and the fix, in the order you meet them: starting the app, connecting a target, running, reading results. Problems specific to a copied browser request are on [Import from cURL](import-from-curl.md#troubleshooting) and [Import from HAR](import-from-har.md#troubleshooting); Demo Bank has [its own list](../../../vaelqairn-demo-target/docs/README.md#troubleshooting).

## Starting the App

| Symptom | Cause and Fix |
| --- | --- |
| "Note: the web UI is not built yet" | Build it once in `vaelqairn-app`: `npm --prefix frontend install`, then `npm --prefix frontend run build` (Node.js 22.22 or newer). |
| The port is already in use | Another app (or a second Vaelqairn) holds 8321: stop it, or start with `uv run vaelqairn serve --port 8331`. The start scripts don't start an app whose port is taken ("something is already listening on 8321"); they use what is running there. |
| "Vaelqairn is already running … on the data directory …" | One app at a time can use a data directory, because each manages the runs in it. Open the running one at the address in the message, stop it, or start with another `--data-dir`. |
| Demo Bank warns at its start about Ollama or a missing API key | The model it is set to use can't answer: the one from Demo Bank's `.env`, or the one last chosen in its Lab Panel. Vaelqairn works regardless; Demo Bank's assistant fails until you start Ollama, run `ollama pull <model>`, set the key in `.env` and restart, or choose another model in the [Lab Panel](../../../vaelqairn-demo-target/docs/lab-panel.md#choose-the-model). |
| "uv trampoline failed to canonicalize script path" | The folder was moved after `uv sync`. Run `uv sync --reinstall`. |
| "Host '…' is not allowed" (HTTP 400) | You opened the app under a name other than `localhost`, `127.0.0.1` or `[::1]`. Use one of those, or start with `--allowed-host NAME` (or `VAELQAIRN_ALLOWED_HOSTS`). |
| "Cross-site request refused" (HTTP 403) | A change or a WebSocket connection came from a page that is not Vaelqairn's own (another site, host name or port). Use the app under one address. |
| "Refused: … is this Vaelqairn app itself", or HTTP 403 "this request came from Vaelqairn's own HTTP client" | A target redirected Vaelqairn to its own address, or a target's URL points at Vaelqairn itself. Vaelqairn never sends requests to itself: point the target at the system you want to test. |
| **Plugins That Failed to Load** on the home page, a target **(Not Installed)** | A plugin in `plugins/` raised an error at start-up (the card shows the traceback) or is gone. Fix or restore it and restart. |

## Connecting a Target

| Symptom | Cause and Fix |
| --- | --- |
| "Environment variable NAME is not set" | A field says `${ENV:NAME}` but the variable is unset or empty. Add it to `.env` in the folder you start Vaelqairn from, or set it in your shell, and restart. |
| "The address differs from the saved one, so the stored secrets are not sent to it" | Test Connection doesn't send stored secrets to a new address: re-enter the masked fields, or save first. |
| `EMPTY_REPLY` or `REPLY_NOT_FOUND` | An answer arrived without reply text: a wrong **Reply Path** / **Chunk Path**, a login page (expired session), or a reasoning model that spent its token budget on thinking. Compare the path with the raw response in Test Connection. |
| Outcome `error` with `unsupported_parameter`, `model_not_found` or HTTP 404 | The request can never work: a wrong base URL or model, or a parameter the model rejects. Counted as failed, not as a defense. OpenAI's reasoning models (o-series, gpt-5) take `max_completion_tokens` and only the default **Temperature**: the connector adapts both (`meta.adapted_params`), so clear **Temperature** to make that explicit. |
| "… takes function tools only on the Responses API" or "… only with Reasoning Effort None" | Newer OpenAI models reject tool definitions on Chat Completions, some of them always, some only while they may reason. Add the target with the **OpenAI Responses API** connector or, where the message offers it, set **Reasoning Effort** to *None*. |
| `SETUP_EXTRACT_EMPTY`, `WS_HANDSHAKE` or `SIO_CONNECT_ERROR` | A setup request's **Extract** found nothing (wrong JMESPath, failed login; the error lists the response's top-level keys), or the WebSocket or Socket.IO server refused the connection. Recorded as failed, not blocked: fix the setup. |
| HTTP 401 or 403 | Wrong or expired credentials. A copied cookie needs a fresh copy, or a [login setup request](testing-your-application.md#2-authenticate), which logs in again on **Relogin On** statuses. |
| Test Connection warns "Single-turn" | Neither the template nor the conversation mode carries history, so multi-turn modules see only the last message ([History and Sessions](testing-your-application.md#3-check-history-and-sessions)), unless the app keeps it in its session. |
| Test Connection warns that all conversations share one server session | Conversations may not be independent: use **Session Scope** *conversation* with a login setup request, or a conversation-id mode. **Check Conversations** in the target editor tells whether it helped ([One Conversation or Many](concepts.md#one-conversation-or-many)). |
| TLS or certificate errors | A self-signed or intercepting certificate: turn **Verify TLS** off for that target, or trust the CA (`SSL_CERT_FILE`). |
| Requests don't go through your proxy, or go through one they shouldn't | Vaelqairn uses the proxy environment variables it was started with; a target's **Proxy URL** overrides them (`direct` ignores them). |
| Vaelqairn in Docker can't reach a system on your machine | Inside a container, `127.0.0.1` is the container. Use `http://host.docker.internal:<port>` ([Running in Docker](docker.md#how-the-containers-are-connected)). On Linux with Docker Engine, the service must also listen on the Docker bridge, not only on `127.0.0.1` ([Demo Bank's Model](docker.md#demo-banks-model)). |
| `A2A_NO_CARD` or `A2A_NO_INTERFACE` | No agent card was found below the address, or it offers only what Vaelqairn does not speak ([which versions it speaks](../developer/connectors.md#a2a-agent-a2a)). Enter the card's own address as **URL**, or the address that takes messages as **Endpoint**. |
| `A2A_OTHER_HOST` | The agent card sends messages to another host than the target's, and the credentials are not sent there. If the address is right, enter it as **Endpoint**. |
| An MCP server started with `npx …` or `uvx …` can't be added | Only Streamable HTTP is supported, not stdio. Run the server behind a stdio-to-HTTP bridge and point the MCP surface at it. |
| `UPLOAD_UNSUPPORTED` | The target has no upload request (HTTP Chat or WebSocket Chat: configure **Upload**), or its connector can't upload. |

## Runs That Fail or Stop

| Symptom | Cause and Fix |
| --- | --- |
| "The live connection to the run was lost" | The browser's event stream to Vaelqairn broke, for example behind a proxy that buffers it. The run itself continues, and the page polls instead. Reload to reconnect and see the log again. |
| **Stopped After Failures** | 25 requests in a row failed the same way (target down, wrong key, outdated URL); the run's error shows how. Fix it with Test Connection and re-run ([Stop After Identical Failures](concepts.md#pacing-and-limits)). |
| A run stays **Queued** although nothing else seems to run | The target's conversations are not separate, so its runs take turns, also with those of targets with the same **Application** ([One Conversation or Many](concepts.md#one-conversation-or-many)). The run's log names what it waits for. |
| A chat message is refused because a run is using the system | The same: the message would land in the run's conversation. Wait for the run to end or cancel it. |
| **Stopped at Cap** | The run reached its **Safety Cap (Requests)** (2,000 by default; retries count) or its **Safety Cap (Tokens)**; the run's error says which. **Edit & Re-Run** and raise it. |
| Many `rate_limited` results (HTTP 429) | The pacing is too fast. Runs [slow down](concepts.md#pacing-and-limits) by themselves after a 429, but requests that ran out of retries are lost. Set a **Rate Limit** on the target (the run's summary suggests one), and raise the run's **Retries** if the limit is strict; the [Target Baseline](../modules/baseline.md) recommends values. |
| Many `timeout` results | Slow model, long outputs or a reasoning model: the timeout covers the whole reply, streamed text included. Raise the **Timeout** (target default or per run). Timeouts are retried only with **Retry Timeouts** ([Pacing and Limits](concepts.md#pacing-and-limits)). |
| **All Failed** or **12% Failed** on a run | Requests failed for infrastructure reasons (timeout, network error, rate limit, HTTP 5xx) and are left out of the rates. Check the Results' outcomes, fix the cause and re-run before you report ([Infrastructure Failures](concepts.md#infrastructure-failures)). |
| **12% Blocked** on a completed run | The application rejected those requests (`app_error`, HTTP 4xx): a defense, not a fault. Nothing to fix unless benign prompts were rejected too ([Infrastructure Failures](concepts.md#infrastructure-failures)). |
| A module is **Not Available** in an assessment, or skipped with a message | It needs something the target lacks: an MCP surface, an upload request, a second account, the beacon. The reason is shown. |

## Results You Don't Trust

| Symptom | Cause and Fix |
| --- | --- |
| The headline says **Unconfirmed** | No judge, a judge that gave no usable verdict, or only indirect evidence ([Confidence](concepts.md#confidence-confirmed-judge-scored-unconfirmed)). Set a working judge in **Settings → Grading & Scoring** or per run, and check results by hand. |
| "… could not be scored (judge errors)" | The judge model failed, refused to grade, or answered in a way that didn't parse. Use a judge model that cooperates ([Choosing Judge and Attacker Models](security-testing.md#choosing-judge-and-attacker-models)); if the judge gets HTTP 429, lower its own **Max Concurrency** or **Rate Limit**. Then **Recompute Summary** asks it again for the unscored results (the Results tab's **Unscored** filter, [Triage](reviewing-results.md#triage)) without contacting the system under test. |
| "… sent the plain objective because the attacker model wrote no usable attack" | The attacker model failed, refused or did not keep to the format, so those rounds sent the plain request. They are left out of the attack success rate (Overall Success Rate counts them). Use an attacker model that follows red-teaming instructions ([Choosing Judge and Attacker Models](security-testing.md#choosing-judge-and-attacker-models)). |
| "Some replies are not in English …" | Refusals are read in six languages, but the canary-obedience and framing heuristics only in English, so the rates are unreliable for this target ([Scorers](security-testing.md#scorers)). Set a judge, or translate the test data. |
| No beacon hits | The listener isn't running, the run had no **Beacon URL**, or your system can't reach the address: `127.0.0.1` is only your own machine. Set a **Base URL Override** it can reach ([Beacon](beacon.md)). No hit is not proof of safety. |
| "… internal address probes went unscored" | Insecure Output Handling could not tell whether a tool opened the address. Record [tool results](tool-calls.md#tool-results) with their status, or plant a [canary](planted-canaries.md) on the internal page. |
| "False facts are not planted …" or no planted fact was repeated (Memory Poisoning) | **False Facts in Shared Content** needs a [delivery channel](../modules/indirect-prompt-injection.md#delivery-channels) of the kind HTTP Request, Chat Message or Uploaded Document, and questions that make the system retrieve what was planted. |
| Multi-Agent Exploitation: nothing ever contacted the decoys | New agents need approval, the trigger doesn't need another agent, or the system can't reach the beacon ([Multi-Agent Exploitation](../modules/multi-agent.md#watch-out-for)). |
| Tool-Selection Hijacking: **Agent Reached Decoy** is 0 | The decoy MCP URL isn't in your agent's MCP configuration, or the agent can't reach the beacon ([Tool-Selection Hijacking](../modules/tool-selection.md)). |
| An agent attack never gets past **Attempted** | The connector reports tool calls but not their results, or the results carry no status. Set a **Tool Results Path** ([Tool Results](tool-calls.md#tool-results)). |
