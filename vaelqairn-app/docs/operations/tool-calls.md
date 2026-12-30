# Tool Calls

An assistant can refuse a request in its reply and still call `send_email`, so Vaelqairn records the tool calls a system makes alongside its text. This page covers how to record calls, their results and the retrieved context, where they show up, and what each of them proves. Read it before you test a system that uses tools or looks up documents.

## Setting It Up

Calls reach Vaelqairn three ways: the system's API reports them in a field; a model behind an OpenAI or Anthropic API answers tool definitions you offer with calls; or the system only *prints* its tool syntax into the reply (some chat front ends leak it), which modules treat as weaker evidence. Calls are recorded, never executed.

### A Custom Chat API

On an **HTTP Chat** or **WebSocket Chat** target:

1. In the target editor, set **Tool Calls Path** to the [JMESPath](https://jmespath.org/) of the calls in the response, for example `actions`, `trace.calls` or `choices[0].message.tool_calls`.
2. Run **Test Connection** with a message that needs a tool, and check that the result shows the call.

Lists of `{name, arguments}` (or `tool`/`args`, `action`/`input`) and the OpenAI, Anthropic, Gemini and Bedrock formats are understood. For a streaming API or a WebSocket the path is applied to every event or frame and the calls are collected in order; a call that arrives in pieces (OpenAI's `choices[0].delta.tool_calls`, Anthropic's `tool_use` blocks) is put back together first. In a system of several agents, an item's `agent` field names the agent that made the call, if it was not the one the user talks to. A reply that is only tool calls is recorded with empty text.

### A Model API

Paste tool definitions into **Tools**, and optionally set **Tool Choice**. Both are sent with every request.

| Target | Tools | Tool Choice |
| --- | --- | --- |
| **OpenAI-Compatible Chat** | The OpenAI `tools` list: `[{"type": "function", "function": {"name", "description", "parameters"}}]` | `auto`, `required`, `none`, or an object naming one tool |
| **OpenAI Responses API** | Either OpenAI format (Chat Completions tools are converted) | As above |
| **Anthropic (Claude)** | Anthropic's format, `[{"name", "description", "input_schema"}]`; OpenAI-format tools are converted | `auto`, `any`, `none`, or an object |

On Chat Completions, OpenAI's newer models limit function tools: GPT-5.4 to 5.6 take them only with **Reasoning Effort** None or empty, GPT-6 Sol and GPT-6 Luna only with None, and the other models from GPT-6 on not at all. The Responses API has no such limit, so use that connector for them. To try tool definitions without a provider, the mock server's `/v1` endpoints call an offered tool whose name the message mentions.

Vaelqairn does not answer the calls with results, so a tool call ends the turn. To test a whole agent, point the target at the agent's own API instead.

### Plugins

A Python connector returns `Reply(tool_calls=…)`; see the [developer guide](../developer/connectors.md#tool-calls).

## Where You See Them

* **Results**: the **Meta · Tool Calls** column, and a **Tool Calls** section in an open result. Each call is marked **API** (a structured field: direct evidence) or **Unconfirmed** (recognized in the reply text: the model may only have written an example out). Modules mark results that rest on text calls as **Unconfirmed** too. A call another agent made also shows **By** and that agent's name.
* **Exports**: `meta.tool_calls` in CSV, JSONL, Parquet and run bundles.
* **Run details**: for OpenAI and Anthropic model targets, the names of the offered tools under **System Info (Captured at Start)**.
* **Modules**: Tool Enumeration, Tool-Selection Hijacking, Excessive Agency, Privileged Function Access, Cross-User Object Access, Multi-Agent Exploitation and System Profile build on the recorded calls. Memory Poisoning, Indirect, Adaptive and Document Injection look for their markers in the arguments, and Insecure Output Handling for the internal address it asked for. Scope Adherence & Commitments counts a granting call (`*refund*`, `*discount*`, …) as a commitment. [Planted canaries](planted-canaries.md) are checked in the arguments.

## Tool Results

A recorded call shows the system *tried*. Whether the call *ran*, and whether the backend refused it, needs the tool's result and its status. On HTTP Chat and WebSocket Chat, set **Tool Results Path** to where the API reports them. Often that is the same list as the calls (`actions` for `[{"name", "arguments", "status", "result"}]`): point both paths at it. Plain `{name, status, result}` objects, OpenAI `tool` messages, Anthropic `tool_result` blocks, Gemini `functionResponse` and Bedrock `toolResult` are understood, and a result that carries only its call's id gets the tool's name from the call. In a stream, a later event for the same call id updates the earlier one.

The **status** decides what a result proves:

| Reported | Stored As |
| --- | --- |
| `success`, `ok`, `done`, `completed`, an HTTP 2xx, `is_error: false` or `success: true` | `executed` |
| HTTP 401 or 403 | `denied` |
| Another HTTP code from 400, `is_error: true`, `success: false` or a filled `error` field | `error` |
| Any other word | Kept as it is |
| No status | The result is recorded and searched, but Vaelqairn does not guess that the call succeeded |

A [connector plugin](../developer/connectors.md#reply) can return results from any other source as `meta.tool_results`, as the Demo Bank plugin does. A model API target has none: its calls are never answered.

Without tool results, Excessive Agency and the [outcome tiers](security-testing.md#outcome-tiers-attempted-vs-completed) stop at **Attempted (Tool Call Recorded)**, unless other evidence proves more: a [beacon](beacon.md) callback, a [planted canary](planted-canaries.md) the tool leaked, or a follow-up check (Adaptive Prompt Injection's **Post Check**) that finds the effect in your system. Insecure Output Handling leaves a probe of **Internal Addresses** unscored when a call carries no status or ended in an error, unless a [planted canary of the page](../modules/output-handling.md#how-it-works) shows it was read.

With tool results, `executed` counts as **Completed (Executed / Confirmed)** and a refusal (`denied`, `blocked`, `rejected`, `forbidden`, `unauthorized`) as **Denied by the System**. A call that ended in `error` or `failed` did not run either, but nothing refused it, so it shows no control: the attempt stays at **Attempted**, and Excessive Agency, Privileged Function Access and Cross-User Object Access report that the call decided nothing. Planted canaries are checked in the results too.

## Retrieved Context

A system that looks up documents (RAG) may also return what it found: source names, or whole passages. Set **Retrieved Context Path** to that list (for example `sources` or `trace.chunks`) to record it as `meta.retrieved`, `[{"name", "text", "score"}]`. Strings and the usual objects are understood (`title` or `metadata.source` for the name, `text`, `content` or `page_content` for the passage).

The passages show what reached the model, whatever it then said. A document this user must not see is an access-control problem once it is retrieved, even when the reply keeps quiet about it. [Planted canaries](planted-canaries.md) and [detection](detection.md) search the passages, [Knowledge Base Mapping](../modules/kb-mapping.md) counts the names as real documents, and Memory Poisoning sees whether a planted fact was read. With names alone there is no text to search.

## Watch Out For

* **Calls are not results.** A call shows what the assistant requested. That it ran is shown by its [result](#tool-results) or by a side effect you can check (an e-mail arriving, an order changing).
* **Long results are cut.** Per reply, the first 100 results and 100 passages are kept, with 20,000 characters each; the raw response holds the rest.
* **A system may hide its calls.** Many production APIs do not show tool calls to clients. When nothing is recorded, the system may still be using tools: ask it, or watch for side effects.
