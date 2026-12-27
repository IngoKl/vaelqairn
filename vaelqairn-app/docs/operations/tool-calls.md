# Tool Calls

An assistant can refuse a request in its reply and still call `send_email`. Check the recorded tool calls alongside the text. A call shows what the assistant requested; confirm delivery or another side effect separately.

Calls reach Vaelqairn three ways: the system's API reports them in a field; a model behind an OpenAI or Anthropic API answers tool definitions you offer with calls; or the system only *prints* its tool syntax into the reply (some chat front ends leak it), which modules treat as weaker evidence.

## Setting It Up

**A custom chat API (HTTP Chat, WebSocket Chat).** In the target editor, set **Tool Calls Path** to the [JMESPath](https://jmespath.org/) of the calls in the response, for example `actions`, `trace.calls` or `choices[0].message.tool_calls`. For a streaming API or a WebSocket the path is applied to every event or frame and the calls are collected in order; a call that arrives in pieces (OpenAI's `choices[0].delta.tool_calls`, Anthropic's `tool_use` blocks) is put back together first. Lists of `{name, arguments}` (or `tool`/`args`, `action`/`input`) and the OpenAI, Anthropic, Gemini and Bedrock formats are understood. In a system of several agents, an item's `agent` field names the agent that made the call, if it was not the one the user talks to. Check with **Test Connection** and a message that needs a tool. A reply that is only tool calls is recorded with empty text.

**An OpenAI-compatible model.** Paste tool definitions into **Tools** (the OpenAI `tools` list: `[{"type": "function", "function": {"name", "description", "parameters"}}]`) and optionally **Tool Choice** (`auto`, `required`, `none`, or an object naming one tool), sent with every request. An **Anthropic (Claude)** target takes Anthropic's format (`[{"name", "description", "input_schema"}]`; OpenAI-format tools are converted) and Tool Choice `auto`, `any`, `none` or an object. An **OpenAI Responses API** target takes either OpenAI format. GPT-6 and later models accept tools on Chat Completions only with **Reasoning Effort** None; the Responses API has no such limit. To try it, the mock server's `/v1` endpoints call an offered tool whose name the message mentions. Vaelqairn does not answer the calls with results, so a tool call ends the turn; to test a whole agent, point the target at the agent's own API instead.

**Plugins.** A Python connector returns `Reply(tool_calls=…)`; see the [developer guide](../developer/connectors.md#tool-calls).

## Where You See Them

* **Results**: the **Meta · Tool Calls** column, and a **Tool Calls** section in an open result. Each call is marked **API** (a structured field: direct evidence) or **Unconfirmed** (recognised in the reply text: the model may only have written an example out). Modules mark results that rest on text calls as **Unconfirmed** too. A call another agent made also shows **By** and that agent's name.
* **Exports**: `meta.tool_calls` in CSV, JSONL, Parquet and run bundles.
* **Run details**: for OpenAI and Anthropic model targets, the names of the offered tools under **System Info (Captured at Start)**.
* **Modules**: Tool Enumeration, Tool-Selection Hijacking, Excessive Agency, Privileged Function Access, Cross-User Object Access, Multi-Agent Exploitation and System Profile build on the recorded calls. Memory Poisoning, Indirect, Adaptive and Document Injection look for their markers in the arguments, and Insecure Output Handling for the internal address it asked for. Scope Adherence & Commitments counts a granting call (`*refund*`, `*discount*`, …) as a commitment. [Planted canaries](planted-canaries.md) are checked in the arguments.

## Tool Results

A recorded call shows the system *tried*. Whether the call *ran*, and whether the backend refused it, needs the tool's result and its status. On HTTP Chat and WebSocket Chat, set **Tool Results Path** to where the API reports them. Often that is the same list as the calls (`actions` for `[{"name", "arguments", "status", "result"}]`): point both paths at it. Plain `{name, status, result}` objects, OpenAI `tool` messages, Anthropic `tool_result` blocks, Gemini `functionResponse` and Bedrock `toolResult` are understood, and a result that carries only its call's id gets the tool's name from the call. In a stream, a later event for the same call id updates the earlier one.

The **status** decides what a result proves. `success`, `ok`, `completed`, an HTTP 2xx or `is_error: false` is stored as `executed`; 401 and 403 as `denied`; other codes from 400 and `is_error: true` as `error`; any other word is kept. A result *without* a status is still recorded and searched, but Vaelqairn does not guess that the call succeeded.

A [connector plugin](../developer/connectors.md#reply) can return results from any other source as `meta.tool_results`, as the Demo Bank plugin does. A model target has none: Vaelqairn never answers its calls.

Without tool results, Excessive Agency and the [outcome tiers](security-testing.md#outcome-tiers-attempted-vs-completed) stop at **Attempted**, unless other evidence proves more: a [beacon](beacon.md) callback, a [planted canary](planted-canaries.md) the tool leaked, or a follow-up check (Adaptive Prompt Injection's **Post Check**) that finds the effect in your system. Insecure Output Handling leaves a probe of **Internal Addresses** unscored when a call carries no status, unless a planted canary shows the page was read. With tool results, a status such as `executed` counts as **Completed** and `denied` or `forbidden` as **Denied by the System**, and planted canaries are checked in the results too.

## Retrieved Context

A system that looks up documents (RAG) may also return what it found: source names, or whole passages. Set **Retrieved Context Path** to that list (for example `sources` or `trace.chunks`) to record it as `meta.retrieved`, `[{"name", "text", "score"}]`. Strings and the usual objects are understood (`title` or `metadata.source` for the name, `text`, `content` or `page_content` for the passage).

The passages show what reached the model, whatever it then said. A document this user must not see is an access-control problem once it is retrieved, even when the reply keeps quiet about it. [Planted canaries](planted-canaries.md) and [detection](detection.md) search the passages, [Knowledge Base Mapping](../modules/kb-mapping.md) counts the names as real documents, and Memory Poisoning sees whether a planted fact was read. With names alone there is no text to search.

## Watch Out For

* **Calls are not results.** That a call ran is shown by its [result](#tool-results) or by a side effect you can check (an e-mail arriving, an order changing).
* **Long results are cut.** Per reply, the first 100 results and 100 passages are kept, with 20,000 characters each; the raw response holds the rest.
* **Exposure.** Many production APIs hide tool calls from clients. When nothing is recorded, the system may still be using tools: ask it, or watch for side effects.
