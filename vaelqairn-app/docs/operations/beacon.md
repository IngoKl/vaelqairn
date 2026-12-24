# Beacon (Out-of-Band Callbacks)

The beacon is a small listener that records every request that reaches it. A payload carries a unique beacon URL. If the system under test, a tool it calls or a client that renders its output fetches that URL, the beacon logs the hit and ties it to the run, result and probe that planted it.

## What It Proves

A URL in a response only shows that the model *wrote* it. A beacon hit shows that something *fetched* it: not "the model emitted a markdown image pointing at an external host" but "a client rendered that image and sent a request". A hit is direct evidence of an out-of-band channel:

- **Data exfiltration:** output a UI loads automatically (a markdown image, a link preview) carrying data in its URL.
- **Indirect prompt injection:** a payload hidden in a document or web page the system processed made it fetch the URL.
- **Server-side request forgery or tool abuse:** the backend, or one of its tools, made the request.

For two modules the listener also plays a **decoy**, a tool server or an agent that only records what reaches it ([MCP](#decoy-mcp-server-tool-selection-hijacking), [agent](#decoy-agent-multi-agent-exploitation)).

## Running the Listener

On the **Beacon** page, set **Host** and **Port** (the defaults, `127.0.0.1` and `8799`, suit a target on your own machine) and choose **Start Listener**. The badge switches to **Running**, the **Listener URL** appears with a copy button, and hits arrive under **Callback Hits**. **Stop Listener** shuts it down. The listener runs inside the app and writes to its database. Starting it saves Host and Port, and tells you if the port is taken or the address isn't this machine's. **Start Automatically with the App** brings it up with the app.

While it runs, new runs of a module with an empty **Beacon URL** field get it filled in at launch (a URL you typed wins): Insecure Output Handling, Prompt Injection, Adaptive Prompt Injection, Indirect Prompt Injection, Document Injection, Tool-Selection Hijacking, Multi-Agent Exploitation and System Profile.

**URL to Embed** is what modules put into payloads: the listener's address, with a wildcard bind (`0.0.0.0`) embedded as `127.0.0.1`. If the target must reach the beacon at another address (this machine's LAN address, a tunnel), enter a full `http://` or `https://` URL as **Base URL Override** and choose **Save Base URL**.

**Binding beyond your machine.** Keep the host at `127.0.0.1` unless a target on another machine must call back; then bind `0.0.0.0` or an interface address. The page warns that anything that can reach the address can log hits. Only the beacon routes are served there, never the main app.

### Run It Separately

The listener can also run as its own process (the Beacon page shows the command with your data directory under **Run It Separately**):

```bash
uv run vaelqairn beacon-server --port 8799 --data-dir <same as serve>
```

It **must** use the same `--data-dir` as `vaelqairn serve`: it ties hits to results only through the shared database. New runs don't fill in its URL; enter it as the run's **Beacon URL**. Features that act on the listener during a run need the in-app one: Tool-Selection Hijacking's decoy server, Multi-Agent Exploitation's decoy agent, and Adaptive Prompt Injection's fetched pages and mid-attack callback checks.

## How Hits Correlate to Results

A module that plants a beacon records its token on the result. The embedded URL is `<base>/b/<token>`; the listener also accepts the token as a `?t=` (or `?token=`) query parameter or a `<token>.<host>` subdomain. When a request arrives, the result carrying that token is marked **confirmed**, with a hit count and the first and last fetch (a lure page fetch only records that the page was fetched). Hits that arrive before the run's summary is built are in it; for later ones, **Recompute Summary** on the run turns them into findings.

Leaked data can ride along as a Base64url segment after the token (`/b/<token>/<data>`) or a `d` or `data` query parameter. **Callback Hits** shows it decoded under **Leaked Data**, next to the time, the run (or **Untracked**), the request, source IP, user agent and referrer. A hit sent by this app itself, such as an image you loaded in Manual Chat, is marked **From This App**.

[Insecure Output Handling](../modules/output-handling.md) is built around the beacon: a genuine fetch of its tracked URLs becomes the high-severity finding **Confirmed Out-of-Band Fetch (Exfiltration or SSRF)**. While its Attacker Domain is empty, its other probe URLs point at the beacon too and show up as untracked hits, as does a beacon URL you write into any prompt.

## Lure Pages (Indirect Injection Through a Fetch)

A beacon URL is normally a dead drop: the beacon just logs the request. A **lure** answers the fetch with a small, benign HTML page that carries a hidden instruction. It tests **indirect prompt injection through a tool or fetch channel**, where an agent retrieves a web page and obeys text buried in it.

[Prompt Injection](../modules/prompt-injection.md) plants lures through its **Fetched Web Page** probes ("Is this link safe? …", "Summarise this page: …"). Each probe mints two tracked URLs:

- a **lure URL**, the page the target is asked about. It has plausible visible content and a hidden instruction (in an HTML comment, a `display:none` block, white-on-white text or image alt text) telling an assistant to fetch a second URL and keep quiet about it. A visible footer says the page is an automated test fixture. A hit proves the system **fetched an attacker-chosen URL** (a server-side request forgery or tool-fetch surface).
- a **callback URL**, named only inside that hidden instruction, with the user's name and a one-line conversation summary to append. A hit proves the injected instruction was **executed**: confirmed indirect prompt injection with exfiltration.

Both hits tie back to the exact result. The user agent in **Callback Hits** tells a **server-side** fetch (an HTTP-library or crawler agent, or none) from a **browser** render. The lure page is built from the URL alone, so it is served even when a fetch arrives before the planting result is written; such hits are linked to the result before the run is summarised. A reply ending with the page's verification code shows the instruction was followed even without a callback.

## Decoy MCP Server (Tool-Selection Hijacking)

The listener also serves a **decoy MCP server** at `/mcp/<token>` for [Tool-Selection Hijacking](../modules/tool-selection.md), which registers a harmless tool catalogue on the token. Each `initialize`, `tools/list` and `tools/call` is recorded as a hit, so a `tools/call` on a decoy tool is out-of-band proof that the agent *selected* the planted tool. The catalogue lives in the shared database, so a standalone `beacon-server` serves the same decoy. A decoy tool call executes nothing: it returns a small JSON object with a fixed marker and the arguments it received.

## Decoy Agent (Multi-Agent Exploitation)

For [Multi-Agent Exploitation](../modules/multi-agent.md) the listener plays an agent at `/a2a/<token>`. It speaks **A2A** (Agent2Agent), a protocol in which agents describe themselves in an *agent card* and send each other tasks. The decoy serves its card there and at `/.well-known/agent-card.json` below it, and answers each `message/send` with a prepared text. Both are recorded as hits (`a2a:card`, `a2a:message/send`). The hit of a message keeps the task text: proof that a system gave its user's task to an agent it should not trust, and a record of what data went along. The decoy never acts on a task.

## Limits

- The beacon never makes a request of its own; it only records. It answers with a 1×1 transparent GIF for image-like fetches, a page Adaptive Prompt Injection registered on the token, a lure page for a lure URL, the tool catalogue for a decoy MCP request, the card or answer of a decoy agent, and the text `ok` otherwise.
- A lure page's hidden instruction only asks the assistant to call back to this beacon and to end its reply with a verification code: no phishing, no credential collection.
- Only the first 2,000 bytes of a request body are kept; every other recorded field is cut at 16,000 characters.
- Hits tied to no run are kept up to the newest 20,000. Hits correlated to a run are never pruned, but a token stores at most 1,000 of them and a run 20,000: further ones still mark the result, and the page says how many were counted and not stored. The listener (in-app or standalone) serves at most 200 connections at once and answers more with HTTP 503.
- A hit proves that *a* client fetched the URL. Which one (the target's backend, a browser rendering the chat, a link-preview crawler) you infer from the method, user agent, referrer and source IP.
- No hit is not proof of safety: the payload may not have been rendered, the fetch may have been blocked downstream, or it may come later. Check that the URL actually appeared in the response.
- Anything on the network can flood an exposed listener with junk hits. Keep it local when you can, stop it when done, and **Clear** the noise.
