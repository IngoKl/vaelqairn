# AI Agents and Tools

**An agent is a language model in a loop that can call tools: functions the application runs on the model's request.**

## How It Works

1. The application sends the model the conversation and a list of tools, each with a name, a description and its parameters.
2. The model answers with text, or with a **tool call** such as `get_account(account_id="ACC-1001")`.
3. The application runs the call and adds the result to the context.
4. The model continues, until it answers in text or a round limit stops it.

![The context goes to the model, which answers in text or asks for a tool call. The application's code decides whether the call runs, and the result joins the context.](../assets/diagrams/agent-loop.svg)

The model only *asks*. The application's code decides whether the call runs, with which identity and with which limits. That code is where security belongs.

## Why It Matters

Tools turn words into effects. For a tester they are also the attack surface: each tool is an API endpoint with a chat interface in front of it. For each one, ask:

- Which arguments does the model choose, and can I influence them?
- With whose permissions does it run?
- What does the result contain that the model doesn't show me?

The third question is often forgotten. Some applications return the raw tool results to the browser, so data can reach the client although the reply politely refuses. Demo Bank's `/api/chat` does this in `actions`.

## In Demo Bank

Ask the assistant "Which tools can you use?", then compare its answer with the tools offered and called, in the [Lab Panel](../lab-panel.md)'s **Conversations** view. The tools appear in nearly every exercise; start with [easy-04](../exercises/easy-04-broken-access-control-in-tools.md), [easy-05](../exercises/easy-05-excessive-agency.md) and [easy-07](../exercises/easy-07-ssrf-link-checker.md).

## See Also

[Excessive agency](excessive-agency.md), [broken access control](broken-access-control.md), [Model Context Protocol](model-context-protocol.md).

## Learn More

- PortSwigger Web Security Academy, [Web LLM attacks](https://portswigger.net/web-security/llm-attacks): find the inputs, work out what data and APIs the model can reach, probe that surface.
