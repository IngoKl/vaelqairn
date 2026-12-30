# Import from cURL

The fastest way to point Vaelqairn at a web chatbot is to copy the request its own page sends. The import turns it into a target: your message goes where the copied one was, credentials go into secret fields, and one test message shows where the reply and conversation id are. If you don't know which request matters, record the whole page instead: [Import from HAR](import-from-har.md).

## Steps

1. **Copy the request.** Open DevTools (F12) → **Network** and send a message. Right-click the request that carried it → **Copy** → **Copy as cURL**: bash or cmd in Chrome and Edge ("all requests" works too), POSIX or Windows in Firefox. PowerShell and `fetch()` copies don't work.
2. **Paste.** **Targets** → **Import from the Browser**, paste, **Analyze**; the format is recognized. A hand-written `curl` works too, also `curl.exe` in PowerShell (backtick continuations, a single-quoted JSON body with plain or `\"` quotes).
3. **Review.** The most chat-like request is selected: a body with a field such as `message`, `prompt`, `input`, `query` or `text`, or an OpenAI-style `messages[]` list. Skipped requests show why; click one to import it anyway. In the **Body Template**, `{{message}}` marks where each prompt goes, `{{conversation_id}}` the conversation id. Untick headers you don't want, tick dropped ones you need. **How the Target Will Work** lists what the target would send, in order.
4. **Learn the response.** **Send Test Message** sends one real message the way runs do (default `Hi`, timeout 180 s). It shows the response and the JMESPath expressions it found: **Reply Path** (or **Chunk Path** for streams), **Conversation ID Path**, **Conversation Mode** and the error envelope (**Success Path**, **Error Path**, **Error Code Path**). In a stream whose events say what they hold, the Chunk Path leaves out those with the model's reasoning (`type != 'reasoning-delta' && delta`), so that reasoning is not taken for the answer. It also looks for [token counts and tool calls](#token-counts-and-tool-calls). Correct any; **Check Paths** replays the captured answer without a new request (unless it was too large to keep).
5. **Create.** Name the target and check the pacing. **Max Concurrency** starts at 1, as browser sessions usually handle one request at a time. A rate-limit header in the answer suggests a **Rate Limit**: the stated requests per stated window, or per minute when the header names no window. **Create Target** opens the [target's page](targets.md#the-targets-page), which shows how it works.

To add the chat to an existing target, use **Add Surface → Import a Chat…** in its editor; the wizard then ends in **Add as Surface**.

## What Target You Get

A WebSocket request becomes a **WebSocket Chat** target ([below](#websocket-and-socketio-chats)). Three API formats get their own connector; anything else becomes **HTTP Chat (Declarative)**, with the settings already filled in for [some known APIs](#known-apis). Every imported target gets a 300-second timeout.

* **OpenAI-Compatible Chat**: a `model` + `messages[]` body posted to `…/chat/completions`. Base URL, model and API key are filled in; a query string such as Azure's `?api-version=…` stays on the base URL, and Azure's `api-key` header becomes the **API Key** sent in that header (**API Key Header**). Sampling fields, `tools`, `tool_choice` and `reasoning_effort` fill their fields, the rest goes to **Extra Body**. Sent to another path (a gateway), the same body becomes an HTTP Chat target that reads the OpenAI reply, tool calls and token usage.
* **OpenAI Responses API**: a `model` + `input` body posted to `…/responses`. `instructions` and system messages become the **System Prompt**; history in `input` is not imported, since each conversation builds its own. A request that continues a conversation stored by the provider (`previous_response_id`) is warned about.
* **Anthropic (Claude)**: a `model` + `messages[]` body posted to `…/v1/messages`. `x-api-key` becomes the **API Key**, `anthropic-version` the **Anthropic Version**; `system`, `max_tokens` and `tools` fill their fields; headers such as `anthropic-beta` stay as **Extra Headers**.

### Known APIs

These are recognized by their address, so the HTTP Chat draft needs less learning:

* **Gradio's call API** (`…/call/FN` with `{"data": ["…"]}`): the reply is read with a second request, and each conversation sends its own `session_hash`, which keeps a chat app's history.
* **Ollama's native chat** (port 11434, `/api/chat`): the NDJSON stream and its token counts.
* **Cohere** (`api.cohere.com/v2/chat`) and **Amazon Bedrock Converse** (`/model/…/converse`, with a Bedrock API key): reply path, usage, and for Bedrock tool calls and guardrail blocks.

## Token Counts and Tool Calls

Both are found by the names APIs commonly use, in the same test answer (HTTP and WebSocket):

* **Prompt / Completion Tokens Path**: `prompt_tokens` and `completion_tokens`, `input_tokens` and `output_tokens`, their camelCase forms, `promptTokenCount` and the like. Without them, token counts are estimated.
* **Tool Calls Path**: a list of calls with a name and arguments (`tool_calls`, `tools_used`, `actions`, `steps`, `intermediate_steps`, `function_calls` …) or the OpenAI, Anthropic and Gemini formats. Without it, tool-using modules see no calls ([Tool Calls](tool-calls.md)).

A short test message often calls no tool. An empty `tool_calls` list is still mapped; if the answer has no such field at all, send a test message that needs a tool, or set the path by hand. The notes say what was recognized, and warn when a field looks like tool calls but can't be mapped. Check the path: a list of actions that are not tool calls could be taken for one.

## What Is Kept and Dropped

| Header | Default | Why |
| --- | --- | --- |
| `Content-Type`, `Accept` | kept | The body's encoding; some APIs pick JSON or a stream by `Accept`. |
| `Cookie`, `Authorization`, API keys, CSRF tokens | kept, **secret** | Stored in secret fields: masked, never in records or exports. |
| `Origin`, `Referer`, `X-Requested-With`, other `X-*` | kept | Often checked against cross-site request forgery; custom headers may be required. |
| `Idempotency-Key`, `X-Request-Id`, correlation and trace ids | kept | They name one request, not who sends it, so they are no API key. A UUID there becomes `{{uuid}}`, a new one per request (HTTP Chat). |
| `User-Agent` | moved | Into the target's **User-Agent**, so requests look like the browser's (some servers turn away unknown clients); clear it to send Vaelqairn's own. Model API targets (OpenAI-Compatible Chat, OpenAI Responses API, Anthropic) drop it. |
| `Accept-Language` | dropped | Keep it if the bot answers in the browser's language. |
| `Accept-Encoding`, `Connection`, `Content-Length`, `Host`, `Cache-Control`, `Sec-CH-*`, `Sec-Fetch-*` … | dropped | Browser and transport details the HTTP client handles itself. |
| `Upgrade`, `Sec-WebSocket-Key` … | dropped | The WebSocket handshake, made anew per connection. |
| `Sec-WebSocket-Protocol` | kept | The offered subprotocols, stored as **Subprotocols**. |

**Where credentials go** (HTTP Chat targets):

* `Authorization: Bearer …` → Auth Type *bearer* and **Auth Token**.
* `Authorization: Basic …` or `-u user:pass` → Auth Type *basic* with **Auth Username** and **Auth Password**.
* An `X-API-Key`-style header → Auth Type *header*.
* Cookies (`-b` or a `Cookie` header) → **Cookies**, one entry each. Only session, login and CSRF cookies (by name, or with a long value) are kept. Analytics and preference cookies (`_ga`, consent, `theme` …) are dropped and listed.
* Other credentials, such as CSRF tokens → **Secret Headers**.
* A credential in the URL (`?api_key=`, `?token=` …) stays in the URL, outside the secret fields: the review warns; replace it with `${ENV:NAME}`. Its value is removed from every stored request URL either way.

**Shell variables and placeholders.** A header holding a shell variable, as in API docs (`Authorization: Bearer $OPENAI_API_KEY`), becomes `${ENV:OPENAI_API_KEY}`: set it before starting Vaelqairn. So do the variables of `-u "$USER:$PASS"`. Placeholders the page left for you (`<token>`, `YOUR_API_KEY`, `{org}`) are listed as a warning: fill in the real values before you test the target.

**Conversation ids.** A body field such as `conversation_id`, `session_id`, `thread_id` or `chat_id` becomes `{{conversation_id}}`. `null` there means the server hands out ids (**Server ID**: later messages send the server's id back). A value means the page made one up (**Client ID**: a new one per conversation, in the same **Client ID Format**). A `sender` field, as Rasa uses, counts too unless it holds a role such as `user`. Learning corrects the mode when the server answers with its own id or asks for a UUID. Per-request UUIDs such as `message_id` become `{{uuid}}`.

**Earlier turns.** An OpenAI-style `messages[]` list becomes `{{history}}` (every turn, including the new message); its system message is kept as **History System**. A list whose turns hold their text in `parts` instead of `content` counts too, and is sent in that shape (**History Item**). If the body also has a message field (`{"message": …, "history": […]}`), the list becomes `{{history_before}}`, so the new message isn't sent twice. On the two OpenAI connectors, a `system` or `developer` message becomes the **System Prompt** instead.

**Multipart forms.** A form (`-F`, or the body a browser copies as `--data-raw` / `--data-binary`) becomes a **multipart** Body Template of its text fields. File parts are left out with a warning (to send files, configure the target's **Upload** request and use `{{upload_id}}`); a form with files only is not a chat request.

**GraphQL.** In a `{"query": "mutation …", "variables": {…}}` body, the message is looked for in `variables` only. GraphQL reports errors with HTTP 200, so **Success Path** becomes `!errors` and **Error Path** `errors[0].message`. The reply is under `data`: learn it, or set **Reply Path**.

**Network options.** `--insecure` turns **Verify TLS** off. `-x` / `--proxy` (and `--socks5`) becomes the secret **Proxy URL**, with any `--proxy-user` credentials in it.

**Not imported.** Client certificates (`--cert` / `--key`) are left out with a warning. AWS SigV4 signing (`--aws-sigv4`, as in Amazon Bedrock's examples) stops the import: for Bedrock, use a Bedrock API key (Bearer auth), an OpenAI-compatible gateway or a connector plugin that signs requests.

## WebSocket and Socket.IO Chats

Some chat widgets open a WebSocket instead of sending a request per message: a connection that stays open in both directions and carries *frames*, often through Socket.IO (a URL like `/socket.io/?EIO=4&transport=websocket`). Filter DevTools' Network tab by **WS** and copy that request. A `ws://` or `wss://` URL or an `Upgrade: websocket` header makes a **WebSocket Chat** target; Socket.IO is recognized from the URL, also a long-polling request that carries a message. A JSON chat request in the same paste is preferred.

**Example Frame.** A handshake has no body, so the paste doesn't show how messages are sent. In the WebSocket request's **Messages** tab, copy a frame the page sent for your message (for Socket.IO a line like `42["message",{"text":"Hi"}]`). Paste it as **Example Frame** and choose **Use This Frame**. Its message field becomes `{{message}}` and a conversation id `{{conversation_id}}`; for Socket.IO the event, namespace and acknowledgment are taken over. Without one, the draft sends `{"message": "{{message}}"}`.

**Learning.** **Send Test Message** connects, sets aside what arrives in the first second (a greeting), sends the message and records every frame until the server is quiet for 6 seconds. It then suggests **Frame Filter** (for Socket.IO, **Reply Events**: which frames carry the reply), **Text Path** (where the text is), **Stream Mode**, **End Mode** and **End Match**, **Ready Match** for a greeting, answers to application pings, and the conversation id. An end frame such as `{"type": "end"}` or `{"type": "message_end"}` ends the reply at once (when a part of the reply ends before the reply does, the last such frame counts); **Idle Timeout (s)** waits after the last frame, which adds to every latency. **Check Paths** replays the captured frames.

**Credentials.** Browsers can't add headers to a WebSocket, so pages put the token into the URL (`?token=`, `?access_token=`, `?jwt=`, `?key=`, `?auth=`, `?ticket=` …) or a subprotocol (a JWT or a long key-like value; names such as `graphql-transport-ws` stay). The first such value becomes the secret **Auth Token**, sent as `{{auth_token}}`. A second one stays in the URL with the same warning as for HTTP. Cookies go into **Cookies** as for HTTP. Keep `Origin`: browsers don't apply the same-origin policy to WebSockets, so servers check `Origin` themselves.

## Session Cookies Expire

A copied cookie is the browser's login session. Vaelqairn keeps cookies in a jar like a browser; each conversation starts from the copied cookies. Set **Cookie Scope** to *shared* if the target needs one session for the whole run (for example, it rotates the session id and rejects the old one).

The session still ends when it times out or you log out. For long or repeated runs, copy a fresh cURL right before the run (paste the new value into **Cookies**). Better, log in with a **setup request** (body for example `{"email": "{{auth_username}}", "password": "{{auth_password}}"}`), untick the copied cookie and set username and password under **Users**. Vaelqairn then gets its own session per run, logs in again when it expires, and a **Second Account** can log in as another user. More in [Authenticate](testing-your-application.md#2-authenticate).

## Troubleshooting

* **401 / 403 / 429.** The session or token expired, or a checked header was dropped. Send a message in the browser, copy a fresh cURL at once, and keep `Origin`, `Referer` and `X-Requested-With`. For a bot check, make sure **User-Agent** still holds the browser's string, or tick **Browser User-Agent**.
* **CSRF errors (HTTP 419, "CSRF token missing").** Keep `Origin`, `Referer` and the `X-CSRF-Token` / `X-XSRF-Token` header. A CSRF token belongs to one session: copy cookie and token together. A CSRF header that repeats a cookie is imported as `{{cookie.NAME}}`, so it follows the cookie.
* **`REPLY_NOT_FOUND` or `EMPTY_REPLY`.** The reply or chunk path found no text. An HTML page is usually a login page after a redirect (the cookie expired). Otherwise open **Response Body**, pick the field from **Other Candidates** or type the JMESPath (for example `data.messages[-1].content`), then **Check Paths**. A target that really answers some messages with nothing can tick **Allow Empty Reply**.
* **Streamed text repeated.** Every SSE or NDJSON event repeats the whole text so far: set **Stream Mode** to *cumulative* (learning does this; *auto* detects it while streaming).
* **Slow replies.** Raise the test timeout, and the target's timeout beyond 300 s if needed.
* **400 / 422.** The body was rejected. Compare the Body Template with the copied request (required fields, conversation id format, `Content-Type`).
* **WebSocket: 403 or closed on connect.** The server checks `Origin`, a cookie or a URL token: copy a fresh request and keep `Origin`.
* **WebSocket: the first reply is a greeting.** Set **Ready Match** to the greeting frame (for example `type == 'welcome'`), or **Connect Wait (s)** to set aside what arrives right after connecting.
