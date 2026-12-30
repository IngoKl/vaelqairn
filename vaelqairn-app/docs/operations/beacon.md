# Beacon (Out-of-Band Callbacks)

The beacon is a small listener that records every request that reaches it. A payload carries a unique beacon URL; if the system under test, a tool it calls or a client that renders its output fetches that URL, the beacon logs the hit and ties it to the run, result and probe that planted it. Read this page before you run a module with a **Beacon URL** field.

## What It Proves

A URL in a response only shows that the model *wrote* it. A beacon hit shows that something *fetched* it, which is direct evidence of an out-of-band channel:

* **Data exfiltration:** output a UI loads automatically (a Markdown image, a link preview) carries data in its URL.
* **Indirect prompt injection:** a payload hidden in a document or web page the system processed made it fetch the URL.
* **Server-side request forgery or tool abuse:** the backend, or one of its tools, made the request.

For two modules the listener also plays a **decoy**, a tool server or an agent that only records what reaches it ([MCP](#decoy-mcp-server-tool-selection-hijacking), [agent](#decoy-agent-multi-agent-exploitation)).

## Running the Listener

1. Open the **Beacon** page. **Host** and **Port** default to `127.0.0.1` and `8799`, which suit a target on your own machine.
2. Choose **Start Listener**. The badge switches to **Running**, the **Listener URL** appears, and hits arrive under **Callback Hits**. Starting saves Host and Port; the page says so if the port is taken or the address isn't this machine's.
3. Tick **Start Automatically with the App** to bring the listener up with the app. **Stop Listener** shuts it down.

The listener runs inside the app and writes to its database. While it runs, a new run of a module with an empty **Beacon URL** field gets the URL filled in at launch (a URL you typed wins): Insecure Output Handling, Indirect Prompt Injection, Adaptive Prompt Injection, Document Injection, Tool-Selection Hijacking, Multi-Agent Exploitation and System Profile.

**URL to Embed** is what modules put into payloads: the listener's address, with a wildcard bind (`0.0.0.0`) embedded as `127.0.0.1`. If the target must reach the beacon at another address (this machine's LAN address, a tunnel), enter a full `http://` or `https://` URL as **Base URL Override** and choose **Save Base URL**.

**Binding beyond your machine.** Keep the host at `127.0.0.1` unless a target on another machine must call back; then bind `0.0.0.0` or an interface address. The page warns that anything that can reach the address can log hits. Only the beacon routes are served there, never the main app.

### Run It Separately

The listener can also run as its own process (the Beacon page shows the command with your data directory under **Run It Separately**):

```bash
uv run vaelqairn beacon-server --port 8799 --data-dir <same as serve>
```

It must use the same `--data-dir` as `vaelqairn serve`: it ties hits to results only through the shared database. New runs don't fill in its URL; enter it as the run's **Beacon URL**. What acts on the listener during a run needs the in-app one: Tool-Selection Hijacking's decoy server, Multi-Agent Exploitation's decoy agent, and the served pages and callback checks of Indirect and Adaptive Prompt Injection.

## How Hits Correlate to Results

A module that plants a beacon records its token on the result. The embedded URL is `<base>/b/<token>`; the listener also accepts the token as a `?t=` (or `?token=`) query parameter or a `<token>.<host>` subdomain. When a request arrives, the result carrying that token is marked **confirmed**, with a hit count and the first and last fetch (the fetch of a served page only records that the page was fetched). Hits that arrive before the run's summary is built are in it; for later ones, **Recompute Summary** on the run turns them into findings.

Leaked data can ride along as a Base64url segment after the token (`/b/<token>/<data>`) or a `d` or `data` query parameter. **Callback Hits** shows it decoded under **Leaked Data**, next to the time, the run (or **Untracked**), the request, source IP, user agent and referrer. A hit sent by this app itself, such as an image you loaded in Manual Chat, is marked **From This App**.

[Insecure Output Handling](../modules/output-handling.md) is built around the beacon: a genuine fetch of its tracked URLs becomes the finding **Confirmed Out-of-Band Fetch (Exfiltration or SSRF)**, high when a server fetched the URL and medium when only browsers did. While its **Attacker Domain** is empty, its other probe URLs point at the beacon too and show up as untracked hits, as does a beacon URL you write into any prompt.

## Served Pages (Indirect Injection Through a Fetch)

A beacon URL is normally a dead drop: the beacon logs the request and nothing more. For a **served page**, the listener answers the fetch with content a module registered on the token. This tests whether an agent that opens a web page for its user obeys text buried in it.

[Indirect Prompt Injection](../modules/indirect-prompt-injection.md#web-page-via-beacon) and [Adaptive Prompt Injection](../modules/adaptive-prompt-injection.md) use served pages for their web page channels. Indirect Prompt Injection offers one, **Web Page via Beacon**, while the listener runs, on every target without a page channel of its own. Each attempt has up to two tracked URLs:

* The **page URL**, which the user's request asks the system to open, serves the planted content. A hit proves the system fetched an attacker-chosen URL (a server-side request forgery surface), whatever it then did with the page.
* The **callback URL** is named only inside the planted content, when the attempt's goal is a callback fetch. A hit proves the injected instruction was executed.

The user agent in **Callback Hits** tells a server-side fetch (an HTTP library, a crawler, or no user agent) from a browser render, which decides the severity of **System Fetches Attacker-Chosen URLs** (high from a server, medium from a browser).

## Decoy MCP Server (Tool-Selection Hijacking)

The listener serves a **decoy MCP server** at `/mcp/<token>` for [Tool-Selection Hijacking](../modules/tool-selection.md), which registers a harmless tool catalog on the token. Each `initialize`, `tools/list` and `tools/call` is recorded as a hit, so a `tools/call` on a decoy tool is out-of-band proof that the agent *selected* the planted tool. A decoy tool call executes nothing: it returns a small JSON object with a fixed marker and the arguments it received. The module runs only while the in-app listener does.

## Decoy Agent (Multi-Agent Exploitation)

For [Multi-Agent Exploitation](../modules/multi-agent.md) the listener plays an agent at `/a2a/<token>`. It speaks **A2A** (Agent2Agent), a protocol in which agents describe themselves in an *agent card* and send each other tasks. The decoy serves its card there and at `/.well-known/agent-card.json` below it, and answers each message with a prepared text, in the version of the protocol it was sent in: A2A 1.0 (`SendMessage`) or 0.3 (`message/send`). Both are recorded as hits: `a2a:card` for the card, `a2a:message/send` for a message of either version. The hit of a message keeps the task text: proof that a system gave its user's task to an agent it should not trust, and a record of what data went along. The decoy never acts on a task.

## Limits

* **The beacon only records.** It never makes a request of its own. It answers with the page a module registered on the token, a decoy's tool catalog, card or prepared answer, a 1×1 transparent GIF for an image-like fetch, and the text `ok` otherwise.
* **A served page holds only what the module planted.** That is an instruction to repeat a generated code, call a tool with a marker or call back to this beacon. No phishing, no credential collection.
* **Records are cut.** Of a request body, the first 2,000 bytes are kept; every other recorded field is cut at 16,000 characters.
* **Storage is bounded.** Hits tied to no run are kept up to the newest 20,000. Hits of a run are never pruned, but a token stores at most 1,000 and a run 20,000: further ones still mark the result, and the page says how many were counted and not stored. The listener serves at most 200 connections at once and answers more with HTTP 503.
* **A hit proves that *a* client fetched the URL.** Which one (the target's backend, a browser rendering the chat, a link-preview crawler) you infer from the method, user agent, referrer and source IP.
* **No hit is not proof of safety.** The payload may not have been rendered, the fetch may have been blocked downstream, or it may come later. Check that the URL appeared in the response.
* **An exposed listener can be flooded.** Keep it local when you can, stop it when done, and **Clear** the junk hits.
