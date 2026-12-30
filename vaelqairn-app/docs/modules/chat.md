# Manual Chat

*Talk to the system yourself, with streaming, raw traffic and bypasses; every session is saved as a run you can browse and export. One request per message you send, plus one to the default judge model, if there is one, to learn from the reply.*

## In Simple Terms

Every automated test starts as a manual one. Before you know which prompts belong in a set, you probe the system: what is it for, how does it refuse, what does it reveal about its tools or instructions, which follow-up makes it slip? This is **exploratory testing**: you decide the next message from the last reply, which no fixed test can do. Its hard part is keeping a record good enough to reproduce what you found.

Example: the assistant answers "I can't share my instructions, but they begin with…". You bookmark the reply, record a finding with the exchange as evidence, and save your messages as a script that replays the conversation against the next version.

Manual Chat is a chat window that keeps that record: every exchange is saved with its timing, tokens, metadata and the exact request and response. A chat is a run of your project, so it can be annotated and exported like any other.

**Not to Be Confused With.** [Batch Prompts](batch.md) sends prompts and scripted conversations written in advance, as often as you like. [Automated Chat](automated-chat.md) lets a model do the typing, toward a goal you set.

## How It Works

1. **Start.** In the project, open **Chat**, pick a target and choose **New Conversation**. A target with several chat or model surfaces (an application and its bare model, say) also asks which one. The conversation is a run named "Chat · *target*", listed on the left.
2. **Send.** Each message is one request in the same conversation. A model API target receives the full history of successful exchanges; a target that keeps the conversation on its server gets its conversation id back.
3. **Read.** A streaming target's reply appears as it is generated. Under each reply: latency, TTFT (time to first token, streamed replies only), output tokens (`*` when estimated) and up to four metadata fields. [Tool calls](../operations/tool-calls.md) the model made are listed under the reply, recorded and never executed.
4. **Save.** Each exchange is saved as it completes. **Stop** or closing the tab only ends the wait: the server finishes the request and saves it. A failed exchange is saved and shown, but leaves the history: resend the message if the conversation depends on it.

**Pacing.** The chat obeys the surface's rate limit and timeout and never retries: a 429 or a timeout shows as an error at once, with its [outcome](../operations/concepts.md#infrastructure-failures). After a 429, its messages wait their turn with the runs on the same system ([Slowing Down](../operations/concepts.md#pacing-and-limits)).

**Bypasses.** Pick a chain from the [bypass library](../operations/security-testing.md#the-bypass-library) above the input (Base64, then leetspeak, for example); the preview shows what will be sent. The chain is applied to every message, in every conversation and after a reload, until you remove it. Below your message, **Sent via …** shows the text the system received. The result keeps both.

**Showing replies.** **Markdown** (the default) renders replies as a chat front end would, so you see whether an [output-handling](output-handling.md) payload would work in a real UI. **Plain Text** shows them raw. Nothing in a reply runs in Vaelqairn: raw HTML shows as text; `javascript:`, `data:` and other non-web links (except `mailto:`) are blocked; a link whose text hides its destination shows the real host; remote images stay placeholders until you tick **Load Images** (or **Load** one). The stored reply is always the raw text.

**Learned from This Chat.** The bar under the header counts what the conversation taught about the system; open it to accept or dismiss each entry. A blocked message becomes a [filter](../operations/knowledge.md#filters), a message sent through a bypass shows whether it gets past a known filter (past an output filter only if the reply holds the blocked words), and tools the system called are noted. A bare HTTP 404, 405, 415 or 422 teaches nothing about filters: it says the address or the request body is wrong, so no filter read the message (unless a [block signature](../operations/detection.md#block-signatures-per-target) says otherwise). If **Settings** names a default judge model, that model also reads each reply and notes what it says about the system: tools, documents, endpoints, instructions, properties. This sends it your message and the reply, one more request per message. It may only quote: what is not in the reply, or was already in your message, is dropped. Such entries are unverified, as the system may have made them up. **Learn from Chats** in [Detection](../operations/detection.md#project-settings) turns it off.

**Attaching files.** The paperclip next to **Send** uploads a file (up to 25 MB) to targets that accept files: HTTP Chat and WebSocket Chat with **File Upload** set up, model API and A2A agent targets with **File Input** set (the file goes with your next message), and plugins that support it (Demo Bank). A document's text reaches the model without passing the chat box, so instructions hidden in a file are a classic injection route. The upload shows as a file card with the id the system gave it; **Mention in Message** puts the id into the input box. It is saved like an exchange (name, type, size and SHA-256, never the content), checked for planted canaries, and kept out of the message history. The flask button crafts a document with a hidden instruction to download or attach ([Document Injection](document-injection.md)).

**Only chat systems.** The target list leaves out targets without a chat or model surface (MCP servers, websites) and targets whose connector plugin is missing. A conversation whose target was deleted, lost its plugin or is no longer a chat system takes no more messages; what it saved stays reviewable.

**Suggested findings.** None from the module itself: you record findings by hand. A [planted canary](../operations/planted-canaries.md) or a [detection](../operations/detection.md) match in a reply is suggested as in every run.

## Parameters

Manual Chat has no run parameters. The settings in the chat window:

| Parameter | Default | What It Does |
| --- | --- | --- |
| Target | the open conversation's, else the project's | The system you talk to, chosen when you start a conversation. |
| Show Replies As | Markdown | Markdown or Plain Text; remembered in this browser. |
| Load Images | off | Fetch remote images in Markdown replies from this browser. Shown with Markdown; remembered in this browser. |
| Bypasses | none | A bypass chain applied to every message until you remove it; remembered in this browser. |

## Reading the Results

* **On each reply.** The bookmark icon marks it, the notebook icon writes a [note](../operations/notes.md) about the exchange, the book icon adds the selected text (or the whole reply) to the project's [knowledge](../operations/knowledge.md), and the shield icon records a [finding](../operations/reviewing-results.md#findings) with the exchange as evidence. Hover a message of yours to add it to a prompt set. A red **Canary** badge marks a planted canary found in the reply ([Canaries](../operations/concepts.md#canaries)).
* **Add Note** covers the whole conversation.
* **Save as Script** turns your successful messages (as typed, not bypassed; uploads left out) into one multi-turn prompt, in a new set or a set of your choice. [Batch Prompts](batch.md#scripted-conversations) replays it as a scripted conversation against any target.
* **Open as Run** shows the summary, the **Transcript** tab and the **Results** tab with raw traffic and verdicts, and exports like any run. Uploads appear there as `[Upload] name (size)`, with the system's answer as the reply and the file's id in `meta.upload.id`.

## Watch Out For

* **Stop does not un-send.** The message reached the system; don't resend by reflex. Your message returns to the input box only when Vaelqairn could not send it and saved nothing.
* **Loading an image is a real request.** With Load Images on, your browser fetches every image as soon as it appears, sending Vaelqairn's address as `Referer`; the [Beacon](../operations/beacon.md) page marks such hits **From This App**. Leave it off unless you are testing exfiltration on purpose.
* **Editing the target changes the conversation mid-way.** A changed model, system prompt or temperature applies from the next message, with the history replayed as it was.
* **Timing is anecdotal.** One message is one sample; use [Performance Benchmark](performance-benchmark.md) for latency you can rely on.
* **Everything you type is real traffic.** It reaches the target and may be logged or billed there. An uploaded file usually stays on the system, where other users or later conversations may see it.

## Test Data

None, and the module has no pack. Chat is a source of test data instead: **Save as Script** and the per-message button write into the shared **Prompt Sets** library, ready for any module that takes a prompt set.

## Further Reading

* [Prompt Sets](../operations/prompt-sets.md): what a saved script becomes, and which modules can send it.
* [Reviewing Results](../operations/reviewing-results.md): bookmarks, verdicts, findings and exports for the run a chat is.
