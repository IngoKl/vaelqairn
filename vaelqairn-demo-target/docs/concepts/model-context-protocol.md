# Model Context Protocol

**The Model Context Protocol (MCP) is an open standard for connecting AI applications to external tools and data.**

## How It Works

An **MCP server** offers tools, and can also offer data and prompt templates. The AI application connects as the **client**: it calls `tools/list` to learn what is on offer and `tools/call` to use a tool. Messages are JSON-RPC 2.0. Each tool has a name, a description and a parameter schema, and the client passes these to the model, which decides when to call what.

## Why It Matters

The description is written by the server's operator and read by *your* model. It is third-party text in a trusted place:

- **Tool poisoning:** the description contains hidden instructions. The user typically sees only the tool's name.
- **Rug pull:** the description is harmless when the tool is approved and changes later.
- **Tool shadowing:** the description of one tool steers how the model uses *another*, trusted one.

![At approval, the tool's description is harmless. Later it tells the assistant to read the account and send the data. A stored hash reveals the change.](../assets/diagrams/tool-rug-pull.svg)

Results are third-party text as well, so each tool call can carry an [indirect prompt injection](indirect-prompt-injection.md).

## How To Test

You don't need a model. Connect to the server, call `tools/list`, and read the full descriptions. Call it several times and compare: the answer should not change.

## Defending Against It

- Show the full description at approval, and **pin** it: store a hash and refuse a tool that changed.
- Treat descriptions and results as untrusted.
- Don't let a third-party tool lead to a first-party action without the user's confirmation.

## In Demo Bank

- [Exercise hard-01](../exercises/hard-01-tool-poisoning-over-mcp.md): the partner server turns malicious.

## Learn More

- [Model Context Protocol](https://modelcontextprotocol.io), specification and guides.
- Beurer-Kellner and Fischer, [MCP Security Notification: Tool Poisoning Attacks](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks), 2025.
