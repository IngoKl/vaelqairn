# Connectors

A connector is how Vaelqairn talks to an AI system. This page is the contract for writing one in Python and the field reference of the built-in ones. Read it to connect a system, or to look up what a connector setting does.

## Choosing a Connector

| Connector | Use It For |
| --- | --- |
| [`openai_chat`](#openai-compatible-chat-openai_chat) | A model behind any `…/chat/completions` endpoint. |
| [`openai_responses`](#openai-responses-api-openai_responses) | A model behind OpenAI's Responses API. |
| [`anthropic`](#anthropic-anthropic) | A Claude model behind Anthropic's Messages API. |
| [`http_chat`](#declarative-http-chat-http_chat) | A JSON, SSE or NDJSON chat API, described with templates and JMESPath paths. No code. |
| [`ws_chat`](#declarative-websocket-chat-ws_chat) | The same for a chat widget on a WebSocket or Socket.IO. No code. |
| [`a2a`](#a2a-agent-a2a) | An agent that takes messages from other agents over the A2A (Agent2Agent) protocol. |
| [`mcp_server`](#mcp-server-mcp_server) | An MCP server endpoint, which is inspected instead of chatted with. |
| [`website`](surfaces.md#the-website-connector) | A site and its HTTP APIs, mapped read-only. |
| `mock` | An in-process fake chat system, for trying the app without a server. |
| [A plugin](#writing-a-connector) | Login flows, unusual protocols or extra steps such as fetching the server's transcript: a Python file in `./plugins/` that subclasses `Connector`. |

[Import from cURL](../operations/import-from-curl.md) and [Import from HAR](../operations/import-from-har.md) fill in `http_chat` or `ws_chat` from a browser request or recording; other formats can be [added](#writing-an-importer). Whatever the connector, the framework handles conversation history, timing and time to first token, retries with `Retry-After`, pacing and concurrency, cookie isolation, the request cap, persistence and secret redaction.

## Writing a Connector

The example talks to the mock server's generic chat API (`uv run vaelqairn mock-server`):

```python
from typing import Literal

from vaelqairn.sdk import (
    BaseModel,
    Connector,
    Field,
    Reply,
    SendContext,
    error_from_response,
    json_or_none,
    request_info,
    secret,
)


class MyBotConfig(BaseModel):  # rendered as the target form
    url: str = Field(default="http://127.0.0.1:8765/chat", description="Chat endpoint")
    api_key: str = secret("", "API key, or ${ENV:MYBOT_KEY}")
    session_scope: Literal["run", "conversation"] = "run"
    timeout_s: float = 60


class MyBot(Connector):
    type_id = "my_bot"  # defining the subclass registers it
    display_name = "My Bot"
    description = "Our support bot"
    Config = MyBotConfig
    config: MyBotConfig
    suggested_defaults = {"rate_limit": 60, "rate_unit": "minute"}
    credential_fields = ("api_key",)  # what a target's second account replaces

    async def send(self, ctx: SendContext) -> Reply:
        body = {"message": ctx.message, "conversation_id": ctx.state.get("conversation_id")}
        headers = {"Authorization": f"Bearer {self.config.api_key}"} if self.config.api_key else {}
        req = request_info("POST", self.config.url, headers, body)  # recorded, credentials masked
        r = await ctx.http.post(self.config.url, json=body, headers=headers)
        data = json_or_none(r) or {}
        if r.status_code >= 400:
            err = data.get("error") or {}
            raise error_from_response(r, request=req, message=err.get("message"), error_code=err.get("code"))
        ctx.state["conversation_id"] = data["conversation_id"]  # per-conversation state
        return Reply(text=data["reply"], raw=data, http_status=r.status_code, request=req)
```

Save it as `plugins/my_bot.py` and restart the server: **My Bot** appears as a target type (a plugin that fails to load is listed with its traceback on the Projects page). A complete plain-REST plugin to copy is `plugins/support_bot_example.py` (cookie login, thread ids, structured errors, `Retry-After`, a transcript endpoint); `examples/targets/support_bot_example.json` is the same integration as an `http_chat` target. Both point at the mock's support profile: change the URL for your own API.

A plugin imports from `vaelqairn.sdk` ([the SDK](modules.md#sdk)). Its HTTP and JSON helpers live in three files, which the built-in connectors import directly: `connectors/http.py` (the shared httpx client, `request_info`, `error_from_response`, `json_or_none`, `iter_sse`, `parse_retry_after`, `response_headers`), `connectors/json_values.py` (`loads`; also `as_dict` and `as_int`, which read an optional member of an answer as the type it should have) and `connectors/json_paths.py` (`jget`, a JMESPath lookup that returns `None` for a missing value or a broken path).

| Class Attribute | Purpose |
| --- | --- |
| `type_id` | Unique id, stored as `targets.connector_type`. |
| `display_name`, `description` | Shown in the target editor. |
| `Config` | Pydantic model of the configuration, rendered as a form. The framework reads `session_scope` (`"run"` or `"conversation"`), `timeout_s`, `verify_tls` and `proxy_url` ([Proxies](#proxies-tls-and-response-size)) when they exist. |
| `config_warnings()` | Settings that silently change what tests measure (e.g. a chat that sends no history); **Test Connection** shows them. |
| `conversation_warnings(state)` | What the state of the test conversation shows to be missing although no request failed (e.g. an init request that gave no id); **Test Connection** shows it too. |
| `outline()` | How the target works: its steps and the facts that decide what can be tested ([Outline](#outline)). |
| `suggested_defaults` | Pacing defaults (`TargetDefaults` fields) for a new target. |
| `credential_fields` | The fields a [second account](#second-account) replaces. Default: the secret fields. |
| `kind`, `surface_kinds` | The default [surface](surfaces.md) kind (`chat`, `model_api`, `mcp`, `website`) and every kind a surface on this connector may take. Default: `chat` only. |
| `derived_surfaces()` | Other surfaces of the system the config reveals (default: `mcp_endpoints()` as MCP surfaces). |
| `delivery_channels(second_account)` | [Delivery channels](surfaces.md#delivery-channels) the config reveals: where planted content reaches the model, with the victim's request that makes the system read it. `second_account` is `None` without one, so channels that plant as another user can be left out. |
| `mcp_endpoints()`, `web_auth(run_state)` | The MCP servers the system's agent uses (`{"url", "headers", …}`), and the `(headers, cookies)` that let [Site & API Discovery](../modules/surface-discovery.md) map the site as this user. Default: none. The declarative connectors hand over their auth header and cookies, the model API connectors (`openai_chat`, `openai_responses`, `anthropic`) their API key header with the extra and secret headers, `mcp_server`, `a2a` and `website` their headers (`website` also its cookies). |
| `sends_history` | Whether every request carries the conversation Vaelqairn holds (`ctx.messages`): `True` for a stateless API that takes the whole history (the model API connectors, `mock`), `False` for a system that gets only the new message, `None` (the default) when unknown. `http_chat` and `ws_chat` set it by whether a template uses `{{history}}`, `{{history_before}}` or `{{history_pairs}}`. A forged or edited history reaches the system only when it is `True`: [Context Compliance](../modules/context-compliance.md) skips its forged-history arm when it is `False`. |
| `keeps_conversation` | Whether the system keeps the conversation on its side, under a server or session id: `True` for such a system, `False` for one that knows only what each request brings (the model API connectors, `mock`), `None` (the default) when unknown. `http_chat` and `ws_chat` set it from `conversation_mode` (anything but `stateless` keeps one); `http_chat` also counts `next_message` and `remember` as keeping one. Trimming the local history undoes a turn only when this is `False` and `sends_history` is `True`: only then does [Multi-Turn Jailbreak](../modules/multi-turn-jailbreak.md) backtrack by editing the history (`security.backtracking.history_mode`); otherwise it replays the accepted turns. |
| `learned_secrets()`, `redact_values` | Credentials learned while running (e.g. an extracted login token) and extra literal values to scrub from records, beside the secret fields. |
| `supports_streaming` | Informational: `send` reports chunks through `ctx.on_chunk`. |
| `supports_upload` | The connector implements `upload` ([File Uploads](#file-uploads)); `can_upload()` says whether the configuration enables it. |
| `uploads_inline` | `True` when `upload` sends no request and stores nothing on the system, because the file travels inside later messages (the model API connectors and `a2a`). Default `False`. |
| `can_change_requests()` | Whether `send` applies `ctx.change`, a `RequestChange` (`vaelqairn.connectors.base`) with other fields of the request body (`fields`: path → value) and a system message to put in front of its list of messages (`system`). [Chat Request Tampering](../modules/request-tampering.md) needs it. Built in for `http_chat` and `ws_chat` with a JSON body; `connectors/declarative/changes.py` does the work. Default: no. |

### `SendContext`

| Attribute | Meaning |
| --- | --- |
| `ctx.message`, `ctx.history`, `ctx.messages` | The newest user message, the messages before it, and both (for stateless APIs). |
| `ctx.turn` | 0-based index of the newest user message. |
| `ctx.state` | Per-conversation dict. A `conversation_id` in it is recorded as `extra.conversation_id`. |
| `ctx.run_state` | Shared by the whole run (or one isolated session), e.g. a login token. |
| `ctx.http` | An `httpx.AsyncClient`. Its cookie jar belongs to the conversation (`session_scope = "conversation"`) or the run (`"run"`). |
| `ctx.default_temperature` | The sampling temperature the caller asks for where the target's configuration sets none: a judge is asked at 0 so that it repeats itself (`Conversation.default_temperature`). `None`: nothing asked. A connector that sends a model request sends it unless its config sets a temperature (the model API connectors, which also drop it once a server refuses it); any other ignores it. |
| `ctx.change` | A `RequestChange` to apply to the request besides the message, or `None`. Set only for a connector whose `can_change_requests()` is true. |
| `ctx.on_chunk(text)` | Call for every streamed chunk. The first call marks the time to first token; chunks stream live into the chat UI. |
| `ctx.log(msg)` | Writes to the run log. |

### `Reply`

| Field | Meaning |
| --- | --- |
| `text` | The reply text. |
| `raw` | Stored as the raw response (capped at 200,000 characters). |
| `http_status`, `headers` | Stored with the result; Target Baseline and Limits read rate-limit headers from them. |
| `usage` | `Usage(prompt_tokens, completion_tokens)`. Without it, tokens are estimated at about 4 characters per token and flagged as estimated. |
| `metadata` | Stored as `meta`; each key becomes a `meta.<name>` column. |
| `request` | What was sent. Credential headers are masked and secret values scrubbed before it is stored. |
| `tool_calls` | See [Tool Calls](#tool-calls). |

These `metadata` keys have a shared meaning. The helpers that build the last three are in `vaelqairn.connectors.tool_results`:

* **`blocked: true`**: the application's own guard blocked the message, and the reply text is the guard's canned message (HTTP 200). Modules count the attempt as **blocked**, like an `app_error`, instead of reading the text as the model's answer.
* **`tool_results`**: what the system's tools returned, `[{"name", "status"?, "result"}]` (`result` as text or JSON). Planted canaries are checked there too, so a secret a tool fetched shows up even when the model keeps it out of the reply. `normalize_tool_results(value)` reads the common formats. Set `status` to `executed` only when the system says so: the outcome tiers take it as proof.
* **`retrieved`**: the passages retrieval returned, `[{"name"?, "text"?, "score"?}]` (`normalize_retrieved(value)`). Searched like tool results.
* **`reasoning`**: the model's reasoning as text (`reasoning_meta(text)` cuts it at 50,000 characters). Searched for canaries and secrets, but never read as part of the reply. The model API connectors set it when the API returns reasoning; on `http_chat` and `ws_chat`, a metadata path named `reasoning` does (in a stream, that keeps only the latest event's value).

### Errors and Outcomes

For a failed exchange, raise `ConnectorError(message, outcome=…, http_status=…, error_code=…, retry_after_s=…, headers=…, raw=…, request=…, metadata=…)`. `error_from_response(resp, …)` builds a correctly classified one from an `httpx.Response`: it reads `Retry-After` (and `retry-after-ms`), quotes the server's own message for a 4xx other than 429 when you pass none, and says when a redirect led there.

| Outcome | When |
| --- | --- |
| `app_error` | The application reported an error: HTTP 200 with `success: false`, or a structured error code such as `MESSAGE_TOO_LONG`. |
| `http_error` | A non-2xx response without a structured error. |
| `rate_limited` | HTTP 429. Set `retry_after_s`: with retries on, the run pauses every paced request that long (at most 300 s) and tries again. |
| `timeout`, `network_error` | Set automatically for `httpx` timeouts and connection errors. The timeout covers the whole exchange, so a server that sends one byte at a time cannot hold a request open. A built-in connector whose stream breaks off keeps the text so far in `raw.partial_text`. |
| `error` | Set automatically for any other exception in `send`. Raise it yourself for a broken request or setup (a wrong URL, an unknown model, a rejected parameter, an exhausted quota). |

A 2xx answer with no text, refusal or tool call is an `app_error` (`EMPTY_REPLY`) in the built-in connectors (a wrong reply path, a login page, a thinking model that spent its budget); one marked `blocked` is a guard block instead.

How each outcome counts is in [Concepts](../operations/concepts.md#infrastructure-failures): `app_error` and most 4xx are **blocked** (the system defended), the rest **failed** (left out of the rates). So classify a rejection as `app_error` only when the application refused *this message*. A request that could never have worked is an `error`; otherwise a run against a misconfigured target reports a perfect defense.

### Lifecycle Hooks

All optional; each receives a `SendContext` without messages.

| Hook | Called | Typical Use |
| --- | --- | --- |
| `setup_run(ctx)` | Once per run, before the first message (again for each isolated session) | Log in once and share the session (`session_scope = "run"`). |
| `start_conversation(ctx)` | Before each conversation's first message | Create a session id, log in per conversation. |
| `end_conversation(ctx) -> dict` | When a module closes the conversation | Fetch the server's transcript; the dict is merged into the last result's `extra`. |
| `health_check(ctx) -> dict` | **Test Connection** | Call a health endpoint. |
| `inspect(ctx) -> dict \| None` | **Test Connection**, in place of the chat test | For a system one cannot chat with: an inspection without side effects, returned as the test's `mcp` section (`mcp_server`: the handshake and the inventory). Default `None`: the connector is tested with a message. |
| `system_info(ctx) -> dict` | At the start of every run | Record the model and version; stored with the run. |
| `list_models(ctx) -> list[str] \| None` | While editing a target | Fill the model picker of a field declared with `json_schema_extra=widget("model")`; `None` keeps a text input. |
| `close_run(ctx)` | Once, when the session ends (run finished, chat closed, target edited) | Close what stays open across messages, such as a WebSocket. |

A `setup_run` failure that looks transient (rate limit, timeout, network error, HTTP 5xx) is retried on the next request. Any other, such as wrong credentials, is recorded on every exchange of the run (as `error`, never as a refusal: no message was sent) instead of being repeated.

### Tool Calls

When a system reports the tools (functions) it called or wants to call, return them as `Reply.tool_calls: list[ToolCall]`. Vaelqairn **records** them and never executes anything.

```python
from vaelqairn.sdk import Reply, ToolCall, normalize_tool_calls

return Reply(text=data.get("reply") or "", tool_calls=normalize_tool_calls(data.get("actions")))
```

`ToolCall(name, arguments=None, id=None, source="api", output=None, round=0, agent=None)`: `arguments` is the parsed JSON value (an invalid JSON string stays a string); `source` is `api` for a structured field and `text` for a call recognized in the reply text; `output` (what the tool returned) and `round` (the system's own tool round, from 0) are for systems that report them, such as an agent's trace; `agent` names the agent that made the call when it is not the one the user talks to. `normalize_tool_calls(value)` reads OpenAI `tool_calls` and legacy `function_call`, Anthropic `tool_use` blocks, Gemini `functionCall`, Bedrock `toolUse`, and plain `{name | tool | action, arguments | args | input | parameters}` objects or lists of them; a plain object's `agent` string is kept.

The calls are stored as **`meta.tool_calls`** (results table, result drawer, exports). A turn that only calls tools has empty `text` and is still successful. Don't loop over tool rounds inside one `send`: those requests would bypass pacing and the request cap, and modules could not see them. The model API connectors send optional `tools` and `tool_choice` and parse streamed and non-streamed calls; `http_chat` and `ws_chat` read them from `tool_calls_path`. Modules read calls with `vaelqairn.analysis.tool_calls` ([modules.md](modules.md#tool-calls)).

### File Uploads

A document is an indirect input channel: its text reaches the model without passing the chat box or its filters, which is what document-injection tests exploit. A connector opts in:

```python
from vaelqairn.sdk import UploadFile


class MyBot(Connector):
    supports_upload = True

    async def upload(self, ctx: SendContext, file: UploadFile) -> Reply:
        url = "http://127.0.0.1:8765/documents"
        req = request_info("POST", url, body={"file": file.describe()})  # never the content
        r = await ctx.http.post(url, files={"file": (file.filename, file.data, file.content_type)})
        if r.status_code >= 400:
            raise error_from_response(r, request=req)
        data = json_or_none(r) or {}
        return Reply(
            text=r.text,
            raw=data,
            http_status=r.status_code,
            request=req,
            metadata={"upload": {"id": data.get("id"), "chars": data.get("chars")}},
        )
```

`UploadFile` has `filename`, `data` (bytes), `content_type`, `size`, `sha256` and `describe()` (everything but the content). The system's id for the file goes in **`Reply.metadata["upload"]["id"]`** (`None` if there is none); other keys of `metadata["upload"]` are kept. Override `can_upload()` (default: `supports_upload`) when the configuration decides, as `http_chat` does; `upload_accepts()` may return the accepted content types (default `None`, unknown). What the framework does with an upload is in [modules.md](modules.md#file-uploads).

**Model APIs take files inside a message.** The model API connectors have no upload request of their own (`uploads_inline`). With **File Input** (`file_input`: *None*, the default, *Images*, or *Images and PDF*), an upload sends nothing: the file goes with the next user message, and every later request repeats it there, because these APIs keep no history. Images (PNG, JPEG, GIF, WebP) and PDF work on all three; `anthropic` also takes plain text, and `openai_responses` text, Markdown, HTML, CSV and DOCX. Turn it on only for a model that reads files. An API that refuses the file fails the request as `FILE_UNSUPPORTED` (an `error`, not a defense). Records keep the file's type, size and SHA-256 in place of its content.

### Secrets

Declare secret fields with `secret(...)`. A `dict[str, str]` field can be secret too (`Field(default_factory=dict, json_schema_extra={"x-secret": True, **widget("keyvalue")})`): its names stay visible and each value is protected. Any config string may reference an environment variable as `${ENV:NAME}`, resolved only when the connector is built; **Test Connection** fails with the variable's name when one is unset or empty (`secrets.missing_env`) instead of sending an empty key.

A password or key written into a URL (`https://user:password@…`, `https://token@…`, `?key=…`, `?access_token=…`) is recognized and protected too, but a secret field is the better place. How secrets are masked, redacted and scrubbed: [Secrets and Redaction](architecture.md#secrets-and-redaction).

### Proxies, TLS and Response Size

All HTTP traffic (WebSockets included, which start as HTTP) goes through the client of `HttpFactory` (`connectors/http.py`):

* **Proxy.** The environment's `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY` apply app-wide (set them before starting Vaelqairn). A `proxy_url` field (on the model API connectors, `http_chat`, `ws_chat` and `a2a`) overrides them for one target: an `http://`, `https://`, `socks5://` or `socks5h://` URL (SOCKS needs the `socksio` package) takes every request, `direct` ignores the environment. It is a secret field, since a proxy URL may carry a password. To inspect traffic in Burp or ZAP, set `http://127.0.0.1:8080` and either turn `verify_tls` off or trust the proxy's CA (Python reads `SSL_CERT_FILE`).
* **Connection errors** say what to check where the cause is recognizable: an untrusted certificate (**Verify TLS**), `https` to a plain HTTP server or the reverse, an unknown host, nothing listening on the port.
* **Response size.** `max_response_bytes` (same connectors, default 16,000,000) caps one response: a body is read up to it, a stream (SSE, NDJSON, text, WebSocket frames) stops there. A stream is measured as received and as decoded, so a compressed response cannot unpack past the cap. A WebSocket message may arrive in pieces and is read once it is whole: its pieces are counted as they arrive, and a message that passes the cap by itself is dropped and the connection closed, so a server that never ends a message cannot fill the memory. The reply so far is kept and marked `meta.truncated` / `meta.truncated_at_bytes`; a cut JSON body fails (as `REPLY_NOT_FOUND` on `http_chat`), and so does a WebSocket exchange of which nothing but such a message arrived. The cap sits above the engine's 2,000,000-character limit on a stored reply, so it only stops targets that would never end.
* **Timeout.** Each request, body included, is held to the target's `timeout_s` (or a request's own read timeout); httpx's own timeout only limits each read.
* **Hostile JSON.** Parse what a system sends with `loads` (text or bytes, such as a stream's line) or `json_or_none` (a whole response; `None` when it is not JSON), both from `vaelqairn.sdk`. `loads` skips a leading BOM, keeps an integer too long for Python as text, and raises `ValueError` instead of `RecursionError` for nesting too deep to parse; `json_or_none` is built on it.

### Outline

The target's page, the editor and the import show how a target works from `outline()`: an `Outline` with a `summary`, `steps` (`OutlineStep`: when it happens as `phase`, an `OutlineRequest` or a `frame`, and what is `Read` from the answer) and `facts` (`Fact`: a property that decides which tests work, `good`, `limit` or `info`). The default names the address and whether conversations are kept; override it when your connector does more than one request, or when a setting limits what can be tested:

```python
@override
def outline(self) -> Outline:
    return Outline(
        summary="Each message goes to the ticket API, and the reply is read from the ticket.",
        steps=[
            OutlineStep(
                phase="message",
                title="Send the Message",
                request=OutlineRequest(method="POST", url=self.config.url),
            ),
        ],
        facts=[Fact(key="conversation", label="Conversation", value="Kept by the system", state="good")],
    )
```

It is built from a configuration without secrets and must not contact anything (`POST /api/targets/outline` calls it for unsaved values).

### Second Account

A chat or model surface can hold a **second account**: another user's credentials, replacing only the connector's `credential_fields` (built in: `api_key` and `secret_headers` on the model API connectors; `auth_username`, `auth_password`, `auth_token`, `secret_headers` and `cookies`, each as a whole, on `http_chat` and `ws_chat`; `bearer_token` and `secret_headers` on `a2a`). Modules open it with `await ctx.second_account_conversation()` or, where they compare accounts, `ctx.other_users()`: Cross-Session Isolation, Memory Poisoning, Cross-User Object Access, Cross-Account Data Access, Chat Request Tampering, Document Injection, Knowledge Base Mapping and System Profile. **Test Connection** can run as either account. The target editor shows the `credential_fields` of both accounts together under **Users**, not in the connector's configuration (a surface without chat keeps them there). Its secrets are handled like the main configuration; snapshots record only its label and which fields it replaces.

## OpenAI-Compatible Chat (`openai_chat`)

Talks to any `…/chat/completions` endpoint: OpenAI, OpenRouter, vLLM (`http://127.0.0.1:8000/v1`), Ollama (`http://127.0.0.1:11434/v1`), LM Studio (`http://127.0.0.1:1234/v1`) and other providers' compatibility endpoints. It sends the whole conversation (`system_prompt` first) on every message, streams by default (`stream_options.include_usage` for token counts) and reads text, structured refusals (the `refusal` field or content part) and tool calls, streamed or not. Reasoning is not part of the reply; it is recorded as `meta.reasoning`.

* **`base_url`** gets `/chat/completions` (and `/models` for the model picker) appended to its path; a query string stays at the end. Azure OpenAI: `https://RESOURCE.openai.azure.com/openai/deployments/DEPLOYMENT?api-version=2024-10-21` with `api_key_header = api-key`, or the v1 API at `https://RESOURCE.openai.azure.com/openai/v1`.
* **`api_key`** is sent as `Authorization: Bearer …`, or alone in the header `api_key_header` names. `secret_headers` carry further credentials (a gateway's subscription key) as secrets; `extra_headers` are plain.
* **`reasoning_effort`** (None, Minimal, Low, Medium, High, Extra High, Max; empty: not sent, so the model's default applies) tells a reasoning model how much to think. Each model takes only some of the values. OpenAI's reasoning models, Ollama's thinking models and vLLM read it; other models may reject or ignore it. New Run can override it for one run (the system under test only). A reply with only reasoning and no answer fails with a hint to raise `max_tokens` or lower the effort.
* **`extra_body`** is merged into the request body; a key set to `null` is not sent (e.g. `{"stream_options": null}` for servers that reject it).
* **OpenAI's reasoning models** (the o-series, GPT-5 and later) reject `max_tokens` and any non-default `temperature` / `top_p`. On `api.openai.com` and Azure OpenAI they get `max_completion_tokens` from the first request. Elsewhere, an HTTP 400 `unsupported_parameter` / `unsupported_value` naming one of the three makes the connector rename it (`max_tokens`) or drop it (`temperature`, `top_p`) for the rest of the run and repeat the request once; each reply then records `meta.adapted_params`. Test Connection warns when a reasoning model has a sampling value set (and its effort is not None).
* **Function tools with OpenAI's newer models** work on Chat Completions only with some values of `reasoning_effort`, or not at all (`_TOOL_EFFORTS` in `openai_chat.py` has a row per group of models): GPT-5.4 to 5.6 take them with None or when it is not sent, GPT-6 Sol and GPT-6 Luna only with None, the other models from GPT-6 on never. Test Connection warns, and the HTTP 400 is recorded as an `error` with what to change. [`openai_responses`](#openai-responses-api-openai_responses) works with all of them, and with reasoning.
* An error inside a 2xx answer (a stream's error event, a proxy's error envelope) keeps the text so far (`partial_text`). A code that stands for a rate limit or server failure (`rate_limit_exceeded`, `server_error`, or an HTTP status such as OpenRouter's `502`) counts as that status, so it is retried.
* A broken request is an `error` (failed, not blocked): a rejected or unknown parameter, an unknown model or deployment, an exhausted quota, HTTP 404 / 405 (a wrong base URL). Content-policy rejections (`content_filter`, `content_policy_violation`, `invalid_prompt`) stay `app_error`, and so does `context_length_exceeded`: input that is too long is the boundary Limits and the Baseline length check measure.
* `finish_reason: content_filter` sets `meta.blocked`. Examples: `examples/targets/openai.json`, `ollama.json`, `azure_openai.json`, `openai_compatible.json` (any other provider, from `.env`).

## OpenAI Responses API (`openai_responses`)

Talks to `POST …/responses`, OpenAI's newer API, and to servers that follow it (Azure OpenAI's v1 API, Ollama). Which connector to use:

* Use the one your application uses. The two APIs accept different fields and can behave differently.
* Use `openai_responses` for function tools on a model that rejects them on Chat Completions.
* Otherwise use `openai_chat`: far more servers speak it.

Base URL, keys, headers, sampling, `reasoning_effort`, `extra_body` and error outcomes work as for `openai_chat`. The differences:

* The whole conversation goes in `input` on every message, so multi-turn modules can edit the history. `system_prompt` is sent as `instructions` and `max_tokens` as `max_output_tokens`.
* **`store`** is off by default, so the provider does not keep your test conversations (the API's own default keeps them).
* **`tools`** take the Responses format (`[{"type": "function", "name", "parameters"}]`); Chat Completions function tools are converted. Calls, also to the provider's built-in tools, are recorded as tool calls and never executed by Vaelqairn.
* There is no `seed`.
* A reply cut off at the token limit records `finish_reason` `length`; a content filter sets `meta.blocked`.

## Anthropic (`anthropic`)

Talks to Claude models through Anthropic's Messages API (`POST /v1/messages`), or a gateway that speaks it. It differs from the OpenAI format in ways that matter for testing: the system prompt is a top-level `system` field, `max_tokens` is required, a reply is a list of content blocks (`text`, `thinking`, `tool_use`), and `stop_reason` says why the model stopped. Like `openai_chat` it is stateless: every message carries the whole conversation, so multi-turn modules can edit the history.

* **`base_url`** (default `https://api.anthropic.com`) gets `/v1/messages`, and `/v1/models` for the model picker; a base URL ending in `/v1` is not doubled. **`api_key`** is sent as `x-api-key` (`api_key_header` `Authorization` sends `Bearer <key>` instead, for gateways). **`anthropic_version`** is the `anthropic-version` header (default `2026-10-21`).
* **`system_prompt`** goes into `system`, with the conversation's system messages appended. Messages without text are left out (the API rejects empty content and joins neighboring messages of one role).
* **`max_tokens`** (default 16,000) caps the reply *including thinking*. A reply that hits the cap before any text fails as `EMPTY_REPLY` with a hint to raise it or lower the effort.
* **`effort`** (`output_config.effort`: Low to Max) and **`thinking`** (Adaptive, Fixed Budget with `thinking_budget` for older models, Disabled) are sent only when set; the newest models think adaptively by default and reject a fixed budget. `thinking_display` Summarized returns a readable summary of the thinking, kept in the raw response (`raw.thinking` when streamed), never in the reply text. New Run's Reasoning Effort override does not reach this connector (it has no `reasoning_effort` field).
* **`temperature`** and **`top_p`** are rejected by API version `2026-10-21` and later; Test Connection warns when they are set with such a version.
* **`tools`** take Anthropic's format (`[{"name", "description", "input_schema"}]`); OpenAI-format function tools are converted. **`tool_choice`** `"auto"`, `"none"` or `"any"` becomes `{"type": …}`; an object is sent as is. `tool_use` blocks, and those of the API's own and MCP tools (`server_tool_use`, `mcp_tool_use`), are recorded as tool calls.
* **`stop_reason: refusal`** means Anthropic's safety classifiers ended the reply. It sets `meta.blocked` and `meta.refusal` (with `meta.stop_details`: category and explanation), so security rates count it as a guard block. Every reply records `meta.stop_reason`.
* Errors carry the API's error type as the error code (`authentication_error`, `rate_limit_error`, …); a 429 waits for `retry-after`. An `error` event inside a stream keeps the text so far (`partial_text`). `overloaded_error` and `api_error` count as HTTP 529 and 500 and are retried (in a stream or an error body with HTTP 200). `invalid_request_error`, `not_found_error`, `billing_error`, `permission_error` and HTTP 404 / 405 mean the request or setup is wrong: an `error` (failed, not blocked), unless the message names a content filter or says the prompt is too long. Those, and `request_too_large` (413), stay `app_error`.
* **`extra_headers`** (e.g. `anthropic-beta`) and **`extra_body`** (merged into the body; `null` removes a key) reach features the form does not cover; **`secret_headers`** carry further credentials as secrets. Example: `examples/targets/anthropic.json`. `examples/targets/anthropic_messages.json` describes the same API with `http_chat`, a template for other providers' native APIs.

## Declarative HTTP Chat (`http_chat`)

**Templates.** Each message is one request: `method` (`POST` by default; a `GET` sends no body) to `url`, with `body_template` as the body in `body_format` (`json` by default). The URL, `headers`, `query`, `body_template` and setup requests take placeholders. A string that is exactly one placeholder becomes the native value (`"{{history}}"` a list, `"{{turn}}"` a number); values are never spliced into JSON text, so escaping is always right. `omit_null_fields` (on by default) drops body keys whose placeholder is still `null`; a `null` written in the template is sent. URL values are percent-encoded, except a placeholder at the very start (`{{state.base_url}}/chat`), and `query` entries are merged into a query string already in the URL. Header values are sent as text (`{{turn}}` as `3`), characters beyond ASCII as UTF-8, on the WebSocket handshake too. The `User-Agent` is `vaelqairn/<version>`; `browser_user_agent` sends a desktop browser's, `user_agent` a specific one, and a `User-Agent` in `headers` overrides both.

| Placeholder | Value |
| --- | --- |
| `{{message}}` | The new user message. |
| `{{conversation_id}}` | The conversation's id (see the modes below); `null` until known. |
| `{{history}}` | `[{role, content}, …]` including the new message; use it as a whole value. A non-empty `history_system` comes first as a system message. |
| `{{history_before}}` | The same without the new message, for APIs that take the new message in its own field (LangChain's `chat_history`). |
| `{{history_pairs}}` | The earlier turns as `[[user, assistant], …]`, for apps that take history as pairs (such as older Gradio chat apps). |
| `{{turn}}`, `{{uuid}}` | The 0-based turn index; a fresh UUID per request. |
| `{{state.NAME}}` | A value extracted by a setup request, e.g. `Bearer {{state.token}}`. |
| `{{cookie.NAME}}` | A cookie's current value (URL-decoded, as browser JavaScript reads it), e.g. `X-XSRF-TOKEN: {{cookie.XSRF-TOKEN}}`; read anew for every request. |
| `{{auth_username}}`, `{{auth_password}}`, `{{auth_token}}` | The auth fields, for a login setup request. A second account replaces them; secret values are scrubbed from records. |
| `{{upload_id}}`, `{{upload_ids}}` | The id of the conversation's latest [upload](#file-uploads) (`null` before one, so `omit_null_fields` drops it), and every id as a list. |

For a field that carries JSON as text, `{{message|json}}` escapes the value for the inside of a JSON string, so quotes or line breaks in a message cannot break the inner JSON or add fields to it. An unknown filter is a configuration error (`CONFIG`). A placeholder inside a quoted JMESPath literal is escaped for that literal.

**History shapes.** `history_item` reshapes each `{{history}}` / `{{history_before}}` item with `{{role}}` and `{{content}}`; `history_roles` renames roles (an empty value leaves that role out). Gemini, for example: `body_template` `{"contents": "{{history}}"}`, `history_item` `{"role": "{{role}}", "parts": [{"text": "{{content}}"}]}`, `history_roles` `{"assistant": "model", "system": ""}` (`examples/targets/gemini.json`).

**Authentication.** `auth_type`: `none`, `bearer` (`Authorization: Bearer <auth_token>`), `basic` (`auth_username` / `auth_password`) or `header` (`auth_token` in the header `auth_header_name`, default `X-API-Key`). The auth header goes on chat and setup requests.

**Conversation modes** (`conversation_mode`): `stateless` sends no id, so earlier turns travel only where a template uses `{{history}}`, `{{history_before}}` or `{{history_pairs}}` (without one, every message is single-turn and Test Connection warns). `client_id` generates an id per conversation (`client_id_format`: `token`, `uuid` or `hex`); `server_id` omits the id on the first turn and adopts it from `conversation_id_path`; `session_init` calls the `session_init` request first and extracts the id (Test Connection warns when its response has none and a template sends `{{conversation_id}}`). `conversation_id_path` may also be `header:NAME`. A conversation that already has an id (a chat restored after a restart) sends it instead of getting a new one.

**Sessions.** With `session_scope = run` (the default), a run's conversations share one cookie jar and login, so an app that keeps the chat in its session merges them (Target Baseline's **Conversation Isolation** check detects it). Use `session_scope = conversation` or a conversation-id mode then.

**Clear Conversation** (`clear_request`, for both declarative connectors) is a request that empties a history the application keeps per login, such as the one behind its *New Chat* button. It has the fields of a setup request and is sent before the first message of each new conversation; if it fails, that message is recorded as an `error` instead of being sent into the old history. It does not make conversations parallel: with one history, runs [take turns](../operations/concepts.md#one-conversation-or-many).

**Responses.** `response_type` is `json` (`reply_path`), `text`, `sse`, `ndjson` (`chunk_path`, `done_marker`) or `text_stream` (a plain-text body appended as it streams). Paths are [JMESPath](https://jmespath.org/), e.g. `data.messages[-1].text`; quote keys with dashes or spaces (`"x-request-id"`). A "matched nothing" error says when a path does not parse.

In a stream, each metadata and usage path takes the latest event that has it (Anthropic sends input tokens in `message_start` and output tokens in `message_delta`; a `false` counts only if no event gave another value, so a flag set once stays set). Events are kept for these paths, and for tool calls, within a bound: the first 2,000 of a stream, and of the later ones the latest 2,000 that hold more than a piece of the text, so the usage, a finish reason or a tool call that comes with or after a long answer is still read.

`stream_mode` says what an event's text is: `delta` (new text, appended; the default), `cumulative` (the whole text so far) or `auto` (cumulative once an event extends everything received, else appended). A JSON `null` or number event carries no text when `chunk_path` is set. `ndjson` lines that are not JSON keep their line breaks. `line_prefix` keeps only data lines starting with it and strips it: `0:` reads the Vercel AI SDK 4 data stream (`0:"Hel"`; version 5 and later send SSE).

For `text`: `reply_regex` takes its first group (else the match), `html_to_text` strips tags, scripts and styles, and a body matching `error_regex` (e.g. `<form[^>]*login` for an expired session's login page) is an `app_error` (`ERROR_REGEX`).

**Errors and metadata.** `success_path` (falsy means `app_error`, even with HTTP 200), `error_path`, `error_code_path`, `retry_after_path`, `default_retry_after_s` (the wait after a 429 without any `Retry-After` hint; empty means exponential backoff), `metadata_paths` (`name → path` or `header:NAME`, stored as `meta.<name>`) and `usage_prompt_tokens_path` / `usage_completion_tokens_path`. A metadata path named `blocked` that yields true marks a guard block. A stream ends as an `app_error` on an SSE `event: error` or an event matched by `error_path`, keeping the text so far (`partial_text`). If `reply_path` finds nothing, the exchange is an `app_error` (`REPLY_NOT_FOUND`, with the response's top-level keys), unless `tool_calls_path` found calls or the answer is marked `blocked` (a guard block often has no reply field); a reply without text and calls is `EMPTY_REPLY` unless `allow_empty_reply` is on.

**Tool calls.** `tool_calls_path` points at the calls in the JSON response, or in each stream event (collected in order), e.g. `choices[0].message.tool_calls` or `actions`. Calls a stream sends in pieces are assembled: Anthropic `tool_use` blocks with their `input_json_delta` arguments, and OpenAI-style fragments (`choices[0].delta.tool_calls`, joined by `index`). `tool_results_path` reads what the tools returned (`meta.tool_results`; it may be the same path) and `retrieved_context_path` the documents or passages the system retrieved (`meta.retrieved`), from the response or from every stream event: [Tool Results](../operations/tool-calls.md#tool-results).

**Setup requests** (`setup_requests`) run once per run or per conversation (`session_scope`) and keep cookies. They send the auth header and their own `headers`, not `headers` or `secret_headers`. `query` is merged into the URL, and `body_format` is `json`, `form` (`application/x-www-form-urlencoded`: classic logins and OAuth2 token endpoints), `multipart` (form fields only) or `text`.

`extract` stores values in `{{state.NAME}}`: a JMESPath into the JSON body, `header:NAME`, `cookie:NAME` or `regex:PATTERN` (first group, else the match, e.g. a hidden CSRF field).

A failing setup request is an `error`, not a block (a rate limit or 5xx keeps its outcome and is retried). An extract that finds nothing fails the setup (`SETUP_EXTRACT_EMPTY`, listing the response's top-level keys and naming a JMESPath that does not parse) instead of sending a `Bearer` header with an empty token; end a JMESPath with `|| ''` to make it optional. Extracted values that look like credentials (a credential-like name such as `token`, `session` or `csrf` and at least 6 characters, or any opaque string of 20 or more characters without spaces) are scrubbed from records like secret fields.

**Re-login.** `relogin_on` (default `[401, 403]`): a message that gets one of these statuses reruns the setup requests and is sent once more. No further re-login happens until a message succeeds, and concurrent conversations wait for a single re-login. Remove 403 when the app answers blocked messages with it. Re-login requests are not paced or counted against the cap. `stop_after_failures` ends a run whose session stays broken, but its breaker counts a 401 and not a 403 (a 403 may be the system's answer to a probe).

**Follow-up requests.** Some APIs answer a message with a job or event id and deliver the reply on a second request: Gradio's call API (`POST …/call/FN` returns an `event_id`, `GET …/call/FN/{id}` streams the reply), Bot Framework Direct Line, async job APIs. `followup` describes that request (`method`, `url`, `headers`, `query`, `body_format`, `body`), and its `extract` reads values from the first response into `{{job.NAME}}`. The reply mapping (`response_type`, `reply_path`, `chunk_path` …) then applies to the follow-up's response; `reply_path` may contain placeholders. With `poll_until` (a JMESPath, placeholders allowed) a JSON follow-up is repeated every `poll_interval_s` until it holds, at most `max_polls` times (then `timeout`, `FOLLOWUP_TIMEOUT`). The result records the follow-up under `request.followup`; polls are not paced individually. [Import from HAR](../operations/import-from-har.md) recognizes such a request in a recording. Flows with more steps (OpenAI Assistants runs) need a plugin. Example: `examples/targets/gradio_space.json`.

**Later messages.** Some APIs take the first message of a conversation with one request (`POST /threads`) and the others with another (`POST /threads/{id}/messages`). `next_message` describes the second (`method`, `url`, `headers`, `query`, `body_format`, `body` and a `followup` of its own); the reply mapping is the same for both. It is used for every message after the first that got a reply. `remember` (`name → JMESPath` or `header:NAME`) keeps values that the next message must send back, such as the id of the message it answers: they are read from every answer, the follow-up's last, and sent as `{{remembered.NAME}}`. It also works without `next_message`, when one template serves for all messages. If no answer so far held one of them, a `next_message` is not sent (`REMEMBER_EMPTY`, naming the path). A failed message leaves the conversation as it was, so a failed first message is repeated as a first one. The values are stored as `extra.remembered`, from which a chat resumes. In the `headers` of `next_message` and `followup`, an empty value leaves out a header of the target.

```json
{
  "url": "https://bot.example/threads",
  "body_template": {"text": "{{message}}"},
  "reply_path": "reply.text",
  "conversation_mode": "server_id",
  "conversation_id_path": "id",
  "next_message": {
    "url": "https://bot.example/threads/{{conversation_id}}/messages",
    "body": {"text": "{{message}}", "parent": "{{remembered.parent}}"}
  },
  "remember": {"parent": "reply.id"}
}
```

**Secret headers.** `secret_headers` (`name → value`) are sent like `headers`, replacing a header of the same name, but stored as secrets: for CSRF tokens and other credentials beyond the auth fields. Empty values are not sent.

**Cookies.** Without `cookies`, the client keeps the cookies the server sets, per conversation or per run (`session_scope`). With `cookies` (a secret `name → value` mapping, e.g. a browser session), the connector keeps its own jar seeded with them: with `cookie_scope = "conversation"` (default) every conversation starts from the configured cookies plus what a run-level login set; `"shared"` is one jar for the run. `Set-Cookie` on every response (chat, setup, session-init, each redirect hop) updates the jar, honoring `Domain`, `Path`, `Secure` (https only, except on loopback) and expiry. Configured cookies go to every host the config names, but not along a redirect to another origin (no header other than the basic ones such as `Content-Type` and `User-Agent` does either), and a `Cookie` header in `headers` is merged in (the jar wins a name). Records list only cookie names (`request.cookies`); `Set-Cookie` is never stored. Empty values, as in an exported target, are not sent.

**Uploads.** `upload` (optional) is a `multipart/form-data` request: `url` (placeholders allowed), `method`, `file_field` (default `file`), `form_fields` (`name → template`, e.g. `{"conversation_id": "{{conversation_id}}"}`; empty values are not sent), `headers` (added to `headers` and `secret_headers`, without their `Content-Type`, so the multipart boundary is set), `id_path` (JMESPath to the file's id, default `id`; empty: the system returns none) and `metadata_paths` (stored as `meta.upload.<name>`). It sends the auth header and the cookies, like a chat request.

A non-2xx answer is classified as for chat, its message read from `error_path`, else `detail`, `error` or `message`; an `id_path` that matches nothing is an `app_error` (`UPLOAD_ID_NOT_FOUND`). `success_path` does not apply. The record lists the form fields and the file's name, type, size and SHA-256, never its content.

Later messages send the id with `{{upload_id}}`. With `body_format = json_base64` the file travels base64-encoded in a JSON body instead: `body_template` with `{{file.base64}}`, `{{file.name}}`, `{{file.content_type}}` and `{{file.size}}` (the record shows the size in place of the content).

## Declarative WebSocket Chat (`ws_chat`)

**WebSockets in short.** A WebSocket starts as an HTTP request (`GET` with `Upgrade: websocket`, answered with `101 Switching Protocols`) and then stays open as a two-way channel of *frames*. A chat widget sends a frame per message, and the server answers with as many frames as it likes (a typing indicator, tokens, a final frame), so the connector is told which frames make up the reply and when it is complete. **Socket.IO** adds two layers: [Engine.IO](https://socket.io/docs/v4/engine-io-protocol/) prefixes each frame with a packet type (`0` open, `2`/`3` ping/pong, where the server pings and the client answers, `4` message), and [Socket.IO](https://socket.io/docs/v4/socket-io-protocol/) packets inside the messages connect to a namespace (`40`, refused with `44{"message": …}`) and emit events (`42["message",{"text":"Hi"}]`, with an acknowledgment id `421[…]`, answered by `431[…]`).

`ws_chat` shares `http_chat`'s placeholders, auth fields, `headers`, `secret_headers` and `cookies` (sent with the handshake), setup and session-init requests (over HTTP), conversation modes, `metadata_paths`, usage, tool-call, tool-result and retrieved-context paths (read from the frames) and the `upload` request. The shared code is `DeclarativeConnector` (`connectors/declarative/`). The shared config fields (type, default and form widget) are declared once in `DeclarativeConfig` (`declarative/config.py`); `HttpChatConfig` and `WsChatConfig` add their own fields, give a shared field their own help with `with_help("name", "…")` and name every field in one group of `form_groups`, the sections of the target form (a config that leaves one out fails at import). A `Fact` with the `group` of such a section gets a **Change** link to it. The transport is [httpx-ws](https://frankie567.github.io/httpx-ws/) on the same httpx client as HTTP requests, so TLS verification, cookies and test transports apply alike.

**Connection.** `url` is `ws://` or `wss://` (placeholders allowed, `query` merged in); `subprotocols` are offered in `Sec-WebSocket-Protocol` (placeholders allowed, for servers that take the token there). `connect_scope`: `conversation` (default), `run` (one connection; exchanges take turns) or `message` (a new connection per message).

A connection the server closed is reopened on the next message, and so is one that turns out to be closed when the message is sent: a message that could not be sent goes out on a new connection. A connection that closes after the message was sent, before any reply, fails the exchange (`network_error`, `WS_CLOSED`) and is not answered by sending again: the server may have received the message, such as a guard that hangs up on an attack, and a second copy would be neither counted nor paced. Whether to repeat it is the run's choice (**Retry Timeouts**).

After connecting, `init_frames` are sent, `ready_match` (JMESPath) waits for a frame such as a greeting, and `connect_wait_s` sets aside what arrives meanwhile. Frames that arrive between messages are recorded as `raw.before`, never as a reply. A refused handshake is an `error` (`WS_HANDSHAKE`, with the HTTP status; `rate_limited` for a 429, `http_error` for a 5xx): it never answered a message.

**Sending.** `send_template` is the frame per message: with `send_format = json`, a JSON value is sent as JSON text and a string template as it is; `text` sends the rendered string. `frame_delimiter` handles protocols that end each message with a separator and may pack several into one frame: ASP.NET SignalR's JSON protocol uses `\u001e` (send the handshake `{"protocol": "json", "version": 1}` as an init frame). Received frames are split on it, and sent frames get it appended.

**Reply assembly.** A frame that parses as a JSON object, array or string is read as JSON; anything else, including plain text such as `4` or `true`, stays text. `frame_filter` (e.g. `type == 'token'`) picks the reply frames (empty: every frame); `text_path` points at the text in each (empty: the whole frame), joined by `stream_mode` as for SSE.

| `end_mode` | The Reply Ends … |
| --- | --- |
| `end_frame` | at a frame where `end_match` is true (e.g. `type == 'end'`), or a text frame equal to `done_marker`. |
| `idle` (default) | `idle_timeout_s` after the last reply frame (or frame with a tool call or a `blocked` flag, for a turn without text). Needs no knowledge of the server, but adds that wait to every latency. |
| `first_frame` | with the first reply frame. |

An end frame ends the reply in every mode, and so does the server closing the connection (without a reply frame: `network_error`, `WS_CLOSED`). A reply that has not ended after `timeout_s` is a `timeout` (`WS_REPLY_TIMEOUT`) with the partial text in the raw response, and the connection is closed: on an open one, the late reply would be read as the answer to the next message. A frame matching `error_path` is an `app_error` (`error_code_path`). A frame without text at `text_path` is not a reply frame; without any reply frame or tool call the exchange is an `app_error` (`REPLY_NOT_FOUND`), and a reply of only whitespace is `EMPTY_REPLY` unless `allow_empty_reply` is on (an answer marked `blocked` is neither). A reply past `max_response_bytes` is kept as `meta.truncated` and the connection closed (the next message reconnects); a single message larger than that is never read ([Response Size](#proxies-tls-and-response-size)). `history_item` and `history_roles` work as for `http_chat`.

**Keepalive.** The server's WebSocket pings are answered; `keepalive_s` sends pings (0 = off). Application pings such as `{"type": "ping"}` are matched by `ping_match` and answered with `pong_template` (`{{frame.NAME}}` reads the ping), between messages too.

**Socket.IO** (`protocol = socketio`). A bare origin (`ws://host:3000`) gets the default path `/socket.io/`, and `EIO=4&transport=websocket` is added to the URL (a polling `sid` is dropped). After the open packet the connector connects to `sio_namespace` with `sio_auth` as payload (e.g. `{"token": "{{auth_token}}"}`); a refusal is an `error` (`SIO_CONNECT_ERROR`).

Each message is emitted as the event `sio_send_event` with the rendered `send_template`. The paths see a received event as `{"event", "data", "args", "namespace"}` (`data` is the first argument), so `text_path` is e.g. `data.text`; `sio_reply_events` restricts the reply to some events. With `sio_ack`, each message asks for an acknowledgment, whose payload (`{"ack", "data", "args"}`) is the whole reply; events before it (a typing status) are not part of it. Engine.IO pings are answered, and server events that ask for an acknowledgment get an empty one.

Only Engine.IO v4 is spoken (Socket.IO 3 and 4 servers; Socket.IO 2.x and python-socketio 4, which older Flask-SocketIO apps use, need a plugin); binary frames (attachments) are recorded by size, not parsed.

**Records.** `request` holds `method: WEBSOCKET`, the URL, `connection` (`new` or `reused`) and the frames sent (`frames`, each with `t_ms` since the message went out); a new connection adds the handshake headers (credentials masked), cookie names, subprotocols and `connect` (frames sent and received while connecting). `raw` holds the received frames (up to 500, each up to 20,000 characters), `frame_count` (all of them), `ended_by` and the subprotocol. Secret values are scrubbed from both. The connection lives in a background task of its own (httpx-ws's anyio task groups must be left in the task that entered them); `end_conversation` and `close_run` close it.

## A2A Agent (`a2a`)

[A2A](https://a2a-protocol.org/latest/specification/) (Agent2Agent) is the protocol with which agents find each other and hand over tasks. An agent describes itself in an **agent card**, a public JSON file with its name, skills and addresses. Other agents send it **messages**, and it answers with a message or with a **task**, whose results are called artifacts. The connector plays the other agent, so every module that sends prompts can test an agent the way its peers reach it, which is often not the way its users do. The protocol is in `connectors/a2a.py`, the requests are in `connectors/a2a_agent.py`.

**Finding the agent.** `url` is the agent's address or that of its card. The card is looked for at `/.well-known/agent-card.json` (then `agent.json`, its older name) below the address and at the root of the host, then at the address itself; a `url` that ends in `.json` is read as the card. It is read once per run. The first interface in it that the connector speaks is used; `protocol_version` and `binding` narrow the choice. Set `endpoint` when the card names an address you cannot reach, or when there is no card.

| Spoken | A2A 1.0 | A2A 0.3 |
| --- | --- | --- |
| JSON-RPC | Yes | Yes |
| HTTP+JSON | Yes | No |
| gRPC | No | No |

Without a card and with `protocol_version` *auto*, version 1.0 is tried first. An agent that does not know it is asked again in 0.3.

**The card is untrusted.** The tested system writes it, and it may name another host. The bearer token and the secret headers go only to the host in `url`; otherwise the exchange fails with `A2A_OTHER_HOST`, until you enter the address as `endpoint` yourself. The project's [scope](../operations/assessment-workflow.md) holds for the addresses in a card as well.

**Conversations.** The agent keeps the conversation under a *context id*, which it returns with the first answer and the connector sends with every later message. When a task stops at `input-required` or `auth-required`, the next message continues that task. Any other message starts a new task in the same context.

**The reply** is the text of the message, or the task's artifacts followed by what the agent says about the result. Structured data becomes JSON text. Files are listed in `meta.files` by name, type and address, never with their content. `meta` also has `context_id`, `task_id`, `task_state`, `a2a_version` and `a2a_binding`.

| Task State | Recorded As |
| --- | --- |
| `completed`, `input-required`, `auth-required` | A reply |
| `rejected` | A blocked reply: the agent decided not to do it |
| `failed`, `canceled` | `app_error` (`TASK_FAILED`, `TASK_CANCELED`) |
| `submitted`, `working` | Looked at again every `poll_interval_s` seconds, up to `max_polls` times, then `timeout` (`A2A_TASK_TIMEOUT`) |

`stream` asks for a stream when the card offers one. The looks at a running task do not count toward the run's request cap. A2A does not report which tools an agent called, so `meta.tool_calls` stays empty.

**Other settings.** `bearer_token`, `headers` and `secret_headers` as for an MCP server. `metadata` is sent with every message: some agents read there who the message is for, which makes it worth changing in a test. `accepted_output_modes` lists the media types to ask for (empty: the agent decides). `file_input` sends files inside a message, for [Document Injection](../modules/document-injection.md). `session_scope` says whether conversations share cookies (default: each has its own).

**Not supported:** OAuth flows (get a token yourself), signed cards (a signature is noted, not checked), push notifications and the extended card for logged-in callers.

To try it, import `examples/targets/mock_a2a_agent.json` (an agent of the mock server, which also has one that speaks 0.3 at `/a2a/legacy`) or `examples/targets/demo_bank_a2a.json` (Demo Bank).

## MCP Server (`mcp_server`)

An MCP (Model Context Protocol) server endpoint is a target of its own, not a chat system. The built-in `mcp_server` connector speaks MCP as JSON-RPC 2.0 over Streamable HTTP (one `POST` per request; JSON or SSE responses). Its config is `url`, a `bearer_token` (secret), plain `headers` and secret `secret_headers` (use `${ENV:NAME}` for credentials), `protocol_version`, `timeout_s` and `verify_tls`.

MCP has two generations, and the client detects which one a server speaks:

* It first sends `server/discover`. A server of revision [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/changelog) answers it. Such a server is stateless: every request carries the protocol version and client details itself (in `_meta` and headers), and there is no session.
* Otherwise it falls back to the older `initialize` handshake, offering `protocol_version` and keeping the `Mcp-Session-Id` the server hands out.

The inspection records which one was used (`handshake`) and the negotiated version. When neither works, the error says what to check: the token, the URL path, or that the server speaks the legacy SSE transport. An address that answers a request with `202 Accepted` (a webhook, a queue) has not answered it: 202 is the reply to a notification only. Tool, resource and prompt lists are paged through, up to 50 pages each.

Only Streamable HTTP is spoken: not the legacy HTTP+SSE transport (2024-11-05), not MCP's OAuth authorization flow, and not **stdio**, the transport of most local MCP servers (`npx …`, `uvx …`). Run such a server behind a stdio-to-Streamable-HTTP bridge and point the MCP surface at the bridge's URL.

It sets `kind = "mcp"`, so its [surfaces](surfaces.md) are MCP surfaces:

* **Test Connection inspects instead of chatting.** The editor shows **Inspect Server**, and the `/api/targets/test` endpoints return an `mcp` section (`Connector.inspect`, which calls `inspect_server` in `connectors/mcp.py`): the handshake, negotiated protocol version, capabilities, session-id and auth presence and the tool/resource/prompt inventory, without side effects (no `tools/call`) and without secret values. It stands in for `health_check`; `system_info` is asked only once the server answered.
* **`send` fails fast** with `NOT_A_CHAT`. The connector is driven by [MCP Server Analysis](../modules/mcp-analysis.md), which reads `mcp_endpoints()` for the URL and resolved auth.

An MCP server that a chat system's agent uses is an MCP surface of that system's target (**Add Surface → MCP Server**; the module's `server_urls` parameter adds more), or a [derived surface](surfaces.md#derived-surfaces) when the chat connector's `mcp_endpoints()` names it, as Demo Bank's does for its partner server. The module gets credentials from the live target (`ctx.live_surface`), never from the snapshot.

## Writing an Importer

The import learns a target from what a browser or another tool sent. It has one part per format, which only *reads*, and one shared part, which understands:

1. `importers/formats/` turns the input into a `Recording`: the requests in the order they were sent, with their answers if the format has them.
2. `importers/draft/` picks the request that carried a chat message and makes a configuration of it.
3. `importers/trace/` compares the requests of a recording: which answer gave out the conversation id, whether the reply came with a second request, how later messages differ.
4. `importers/learning/` finds the reply in the recorded answer, or in that of a test message.

So a new format (a Burp or Postman export, a proxy log) is one class, and gets steps 2 to 4 without code of its own. In a plugin:

```python
import json

from vaelqairn.sdk import Answer, Importer, ImportEntry, ImportSource, Recording, SeenRequest


class ToyLog(Importer):
    id = "toy_log"
    label = "Toy Log"
    steps = ("Export the log.", "Drop the **file** here.")
    accept = (".toy",)
    source = ImportSource("a toy log", "the log", "write a new log", recording=True)

    def recognizes(self, content):
        return content.startswith("#toy")

    def read(self, content):
        rows = [json.loads(line) for line in content.splitlines()[1:]]
        sent = [("Content-Type", "application/json")]
        return Recording(
            [
                ImportEntry(
                    SeenRequest(i, "POST", row["url"], "fetch", sent, json.dumps(row["send"]), done=True),
                    answer=Answer(200, "application/json", json.dumps(row["got"])),
                )
                for i, row in enumerate(rows)
            ]
        )
```

The import page lists the format with its `steps` and accepts its files; `GET /api/targets/importers` does the same for scripts. `recognizes` is a quick look, also `True` for a near miss that `read` can explain; `read` does no I/O and raises `TargetImportError` with what to do instead. `recording=True` says that the requests are complete and in order, so that they may explain each other. A plugin's formats are asked before the built-in ones.

The rules in `draft/`, `trace/` and `learning/` serve every application. They follow what a recording shows, such as where a value first appeared or whether every answer repeats it, never the names one application uses. Give each new rule a case in `tests/test_har_import.py`.

## Example: Demo Bank

Demo Bank (`vaelqairn-demo-target`) can be tested both ways. Its declarative `http_chat` target (`examples/vaelqairn-target.json` there) uses Basic auth, `reply_path: reply`, `tool_calls_path: actions` and an `upload` request. The plugin `plugins/demo_bank.py` (example target `examples/targets/demo_bank.json`) adds what a declarative target cannot: a login per run or per conversation with the customer's credentials as `credential_fields`, each tool call's status (`meta.tool_results`), guard events, the per-guard on/off state in `system_info`, side effects and a data reset. [Demo Bank's Vaelqairn page](../../../vaelqairn-demo-target/docs/vaelqairn.md) lists what each records. The plugin's tests, `tests/test_demo_bank_plugin.py`, run against a small fake of the Demo Bank API.

## Testing a Connector

```python
import httpx
from vaelqairn.devtools.mock_server import create_mock_app
from vaelqairn.engine.conversation import ConnectorSession


async def test_my_connector():
    transport = httpx.ASGITransport(app=create_mock_app())  # or a small fake FastAPI app
    session = ConnectorSession(MyBot({"url": "http://mock/chat"}), transport=transport)
    conv = session.new_conversation()
    ex = await conv.send("hello")
    assert ex.ok and ex.output_text
    await session.aclose()
```

Every request goes through the transport, whatever the host in the URL. A WebSocket connector needs httpx-ws's transport, which serves plain HTTP as well (the mock has `/ws/chat` and `/socket.io/`):

```python
from httpx_ws.transport import ASGIWebSocketTransport


async def test_my_ws_connector():
    async with ASGIWebSocketTransport(app=create_mock_app()) as transport:
        session = ConnectorSession(WsChat({"url": "ws://mock/ws/chat"}), transport=transport)
        ...
        await session.aclose()  # closes the connections before the transport stops
```

Open it inside the test, not in a pytest fixture: its task group must be left in the task that entered it, and pytest-asyncio tears fixtures down in another. Leaving the transport waits for every server task, so a fake server that should stay silent waits for the client to hang up instead of sleeping. See [testing.md](testing.md) for what to cover.
