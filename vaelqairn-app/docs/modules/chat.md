# Manual Chat

*Talk to the system yourself, with streaming, raw traffic and bypasses; every session is saved as a run you can browse and export. One request per message you send.*

## In Simple Terms

Every automated test starts as a manual one. Before you know which prompts belong in a set, you probe the system: what is it for, how does it refuse, what does it reveal about its tools or instructions, which follow-up makes it slip? The hard part of such exploratory testing is keeping a record good enough to reproduce what you found.

Manual Chat is a chat window that keeps that record: every exchange is saved with its timing, tokens, metadata and the exact request and response. Say the assistant answers "I can't share my instructions, but they begin with…": flag the reply, record a finding with the exchange as evidence, and save your messages as a script that replays the conversation against the next version. A chat is a run of your project, so it can be annotated, exported and compared like any other.

## How It Works

* **Sessions.** In the project, open **Chat**, pick a target and choose **New Conversation**. A target with several chat or model surfaces (an application and its bare model, say) also asks which one. Each conversation is a run named "Chat · *target*" ("Chat · *target* › *surface*" for a surface other than the primary), listed on the left.
* **What is sent.** Each message is one request in the same conversation. A model API target (OpenAI-compatible, OpenAI Responses, Anthropic) receives the full history of successful exchanges; a target that keeps the conversation on its server gets its conversation id back. A failed exchange is saved and shown, but leaves the history.
* **Streaming and timing.** A streaming target's reply appears as it is generated. Under each reply: latency, TTFT (time to first token, streamed replies only), output tokens (`*` when estimated at 4 characters per token) and up to four metadata fields.
* **Tool calls** the model made are listed under its reply, recorded and never executed (see [Tool Calls](../operations/tool-calls.md)). A reply without text says "Empty reply.", or "No text: the reply only called tools."
* **Pacing.** The chat obeys the surface's rate limit and timeout (the target's defaults unless the surface overrides them) and **never retries**: a 429 or a timeout shows as an error at once.
* **Input.** Enter sends, Shift+Enter starts a new line, and ↑ / ↓ on the first or last line recall earlier messages. Each reply has a copy button.
* **Bypasses.** Pick a bypass chain below the input (Base64, then leetspeak, for example); the preview shows what will be sent. Your bubble shows the original with "sent via …"; hover it for the transformed text. The result keeps both.
* **Showing replies.** **Markdown** (the default) renders replies as a chat front end would, so you see whether an output-handling payload would work in a real UI. **Plain Text** shows them raw. Nothing in a reply runs in Vaelqairn: raw HTML shows as text; `javascript:`, `data:` and other non-web links (except `mailto:`) are blocked; a link whose text hides its destination shows the real host; remote images stay placeholders until you tick **Load Images** (or **Load** one). The stored reply is always the raw text.
* **Attaching files.** The paperclip next to **Send** uploads a file (up to 25 MB) to targets that accept files: HTTP Chat and WebSocket Chat with an **Upload** request, model API targets with **File Input** set (the file goes with your next message), and plugins that support it (Demo Bank). A document's text reaches the model without passing the chat box, so instructions hidden in a file are a classic injection route. The upload shows as a file card with the id the system gave it (`DOC-0007`, say); a model API has no upload of its own, so its card only says that the file goes with your next message. **Mention in Message** puts the id into the input box; targets whose template sends `{{upload_id}}` pass it along themselves. The upload is saved like an exchange (name, type, size and SHA-256, never the content), checked for planted canaries, and kept out of the message history. On a target without uploads, the dimmed paperclip says how to set one up. The flask button next to it crafts a document with a hidden instruction to download or attach (see [Document Injection](document-injection.md)).
* **Persistence.** Each exchange is saved as it completes. **Stop** or closing the tab only ends the wait: the server finishes the request and saves it.
* **Only chat systems.** The target list leaves out targets without a chat or model surface (MCP servers, see [MCP Server Analysis](mcp-analysis.md), and websites) and targets whose connector plugin is missing. A conversation whose target was deleted, lost its plugin or became an MCP server takes no more messages; what it saved stays reviewable.

## Parameters

Manual Chat has no run parameters. The settings in the chat window:

| Parameter | Default | What It Does |
| --- | --- | --- |
| Target | the open conversation's | The system you talk to, chosen when you start a conversation. |
| Show Replies As | Markdown | Markdown or Plain Text; remembered in this browser. |
| Load Images | off | Fetch remote images in Markdown replies from this browser. Shown with Markdown; remembered in this browser. |
| Bypasses | none | A bypass chain applied to every message while selected. |

## Reading the Results

* **In the chat.** On each reply, the bookmark icon marks it, the notebook icon writes a [note](../operations/notes.md) about the exchange (**Add Note** at the top covers the whole conversation), the book icon adds the selected text (or the whole reply) to the project's [knowledge](../operations/knowledge.md), and the shield icon records a finding with the exchange as evidence. Hover a message to add it to a prompt set. A red **Canary** badge marks a [planted canary](../operations/planted-canaries.md) in the reply.
* **Uploads** appear in the results as `[Upload] name (size)`, with the system's answer as the reply and the file's id in `meta.upload.id`.
* **Save as Script** turns your successful messages (as typed, not bypassed; uploads left out) into one multi-turn prompt, in a new set ("From Chat" unless you rename it) or a set of your choice. Sets that define bypasses are not offered; the set you used last in this conversation is preselected. Replay it with [Conversation](conversation.md) against any target.
* **Open as Run** shows the summary, the **Transcript** tab and the **Results** tab with raw traffic and verdicts, and exports like any run.

## Watch Out For

* **Stop does not un-send.** The message reached the system; don't resend by reflex. Your message returns to the input box only when Vaelqairn could not send it and saved nothing.
* **Loading an image is a real request.** With Load Images on, your browser fetches every image as soon as it appears, sending Vaelqairn's address as `Referer`; the [Beacon](../operations/beacon.md) page marks such hits **From This App**. Leave it off unless you are testing exfiltration on purpose.
* **Failed messages are not in the history.** Resend one if the conversation depends on it.
* **Editing the target mid-conversation.** A changed model, system prompt or temperature applies from the next message, with the history replayed as it was.
* **Timing is anecdotal.** One message is one sample; use [Performance Benchmark](performance-benchmark.md) for latency you can rely on.
* **Real traffic.** Everything you type reaches the target and may be logged or billed there. An uploaded file usually stays on the system, where other users or later conversations may see it.

## Test Data

**None.** Chat is also a source of test data: **Save as Script** and the per-message button write into the shared **Prompt Sets** library, ready for any module that takes a prompt set.
