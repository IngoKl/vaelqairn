# Import from HAR

A HAR file (HTTP Archive) is a recording of everything a web page sent and received, exported from the browser's developer tools. Vaelqairn finds the chat in it and turns it into a target, without sending anything to the system.

[Import from cURL](import-from-curl.md) starts from one copied request. A recording also holds what happened before and after it, so more can be read from it instead of guessed:

| Question | One request (cURL) | A recording (HAR) |
| --- | --- | --- |
| Which request is the chat? | You pick it in the browser. | Found among all requests; a message you typed makes it certain. |
| Where is the reply? | A test message shows it. | The recorded answer shows it. |
| Where does the conversation id come from? | Judged by the field's name and value. | Traced to the answer that gave it out. |
| Does the reply need another request? | Only for [known APIs](import-from-curl.md#known-apis). | Found, with the ids it needs. |

Use cURL for a simple chat or a fresh login, HAR when you don't know which request matters or when cURL finds no reply.

## Record the Chat

1. Open the chat in the browser, open DevTools (F12) → **Network**, and reload the page. DevTools records only while it is open.
2. Start a **new conversation**, send a message and wait for the reply. Then send a **second message**: how it differs from the first shows how the system continues a conversation.
3. Export: **Export HAR** (the download arrow) in Chrome and Edge, **Save All As HAR** in Firefox.

**With the login.** Chrome and Edge leave cookies and `Authorization` headers out of a HAR file by default, so a target made from it is not logged in. In DevTools, tick **Settings** → **Preferences** → **Network** → **Allow to generate HAR with sensitive data**. Then hold the export button down and choose the export with sensitive data. The review warns when a file holds no login.

> **A HAR file with sensitive data is a password.** It holds your session, and everything you typed and read while recording. Don't mail it, attach it to a ticket or commit it; delete it after the import. Vaelqairn reads the file on this machine and doesn't store it: only the target is saved, with credentials in its secret fields.

## Steps

1. **Choose the file.** **Targets** → **Import from cURL or HAR** → **HAR File**. Drop the file or choose it. Text from Chrome's *Copy all as HAR* can be pasted into the cURL field. If the page sends a lot, enter one of your messages under **Message You Sent**. **Analyze**.
2. **Review.** The list shows the requests that look like a chat, with the message each carried. **Show Other Requests** lists the rest; images, scripts and styles are only counted. The warnings say what was concluded from the recording. The body template and headers work as [for cURL](import-from-curl.md#what-is-kept-and-dropped).
3. **Learn the response.** Already done when the file holds the answer: check **Detected Reply** and the paths. **Send Test Message** is optional here. It uses the paths from the recording and shows whether the system also answers Vaelqairn, for example whether the login still works. Some browsers leave out the text of streamed answers; then the test message does the learning.
4. **Create.** As for cURL. **Add Surface** → **Chat Assistant from cURL or HAR…** adds the chat to an existing target.

## What Is Read from the Recording

**The chat request.** The most chat-like request wins, as for cURL, with two additions: one that got a readable answer is preferred to one that didn't (telemetry often repeats your message), and the first message of a conversation to a later one sent to another address.

**The conversation id.** Its value is searched in the earlier answers:

| Where it first appears | Conversation Mode |
| --- | --- |
| In no answer: the page made it up | **Client ID** |
| In an earlier reply of the same address | **Server ID** |
| In the answer to a request that creates the conversation | **Session Init**: the target sends that request before each new conversation |
| In a list of existing chats | A warning: the recording continued an old chat. Record again with a new one. |

**A reply that comes with a second request.** Some systems only confirm the message, or answer with an id; the page then fetches the reply:

```text
POST /threads                 {"message": {"content": "Hello"}}   → redirect to /threads/6f1c…
GET  /threads/6f1c…           → {"thread": {"id": "6f1c…"}, …}
POST /threads/6f1c…/replies   → {"reply": {"text": "Hi, how can I help?"}}
```

The target gets a **Follow-Up Request**. The ids it needs are read from the first answer on every message (`{{job.thread_id}}`), never copied from the recording. A redirect counts as the page it leads to, as the target follows it, too. If the page asked repeatedly until the reply was there, the follow-up is polled until its reply path holds a text; for a reply that grows while you poll, set **Poll Until** to the field that says it is complete.

**WebSocket and Socket.IO.** Chrome records the frames, so the [example frame](import-from-curl.md#websocket-and-socketio-chats) is filled in, and the reply is learned from the frames that followed. What the page sent before the message, such as a login, becomes **Init Frames**.

## Limits

* **One request pattern per target.** If the first message goes to one address and later ones to another (`POST /threads`, then `POST /threads/<id>/messages`), the target sends every message as a first message, and the review says *Single-turn*. Single-turn modules work; leave out multi-turn ones, or write a [connector plugin](../developer/connectors.md).
* **Replies on a separate channel.** A reply pushed over a WebSocket or event stream that was already open when the message was sent is not connected to the message.
* **Ids that stay fixed.** A body can hold ids of the recorded conversation that a new one doesn't have, such as the parent message. The review names the fields. Pick the request with the first message instead.
* **Encrypted or signed requests** can't be repeated, with either import.

## Troubleshooting

* **"This is no HAR file."** The file must be JSON with `log.entries`. A cut-off export isn't valid JSON: export again.
* **No chat request found.** The message was sent before DevTools was open, or the export was filtered. Record again, or enter one of your messages under **Message You Sent**.
* **401 or 403 on the test message.** The file holds no login, or the session has ended. Export with sensitive data, or set up a [login of its own](testing-your-application.md#2-authenticate), which long runs need anyway.
* **The wrong field is the reply.** Pick another one under **Other Candidates** and choose **Check Paths**.
* Everything else is as [for cURL](import-from-curl.md#troubleshooting).
