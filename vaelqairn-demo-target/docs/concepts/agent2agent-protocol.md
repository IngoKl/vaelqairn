# Agent2Agent Protocol

**The Agent2Agent protocol (A2A) is an open standard in which AI agents find each other and give each other tasks.**

## How It Works

An agent that takes tasks is an **A2A server**, the agent that sends them is the **client**. An exchange has three parts:

1. **The agent card.** The client reads a public JSON file, usually at `/.well-known/agent-card.json`. It names the agent, its skills, its address and how to log in.
2. **The message.** The client sends a text, and files or data if needed, with `SendMessage`. In the common variant, messages are JSON-RPC 2.0 over HTTP.
3. **The task.** The server answers with a task: an ID, a state such as `completed` or `input-required`, and the results, called **artifacts**. A `contextId` ties several tasks to one conversation. For quick replies, the server can send a plain message instead.

Version 1.0 renamed much of version 0.3: `SendMessage` was `message/send`. Many agents still speak the old one, so test both. A client names its version in the `A2A-Version` header; without the header, a request counts as 0.3.

## A2A and MCP

With [MCP](model-context-protocol.md), an agent uses a **tool**: it names a function and its parameters, and gets a result. With A2A, it asks another **agent**, in plain language, and that agent decides by itself what to do. One system often has both: an agent takes a task over A2A and uses MCP tools to do it.

## Why It Matters

- **The endpoint is a front door.** What an agent can do, everyone who reaches its address can ask for. The guards of the chat don't stand there.
- **The protocol doesn't log anyone in for you.** It says that a server must check every request, and the card says how. Whether the code does it is up to the developer.
- **The card is public.** It tells an attacker what the agent can do, and sometimes more than it should.
- **The card is a claim.** Anyone can publish one with a good name and description. If a model chooses agents by it, the text can also carry an [indirect prompt injection](indirect-prompt-injection.md), and so can every answer.
- **IDs are not permission.** Whoever knows or lists a task ID must not get the task of somebody else ([Broken Access Control](broken-access-control.md)).

## How To Test

1. Read the card. Are `securitySchemes` missing? Does it name people or internal systems?
2. Send a harmless task without a login, then with the login of another user.
3. Call `ListTasks`, and `GetTask` with the ID of someone else's task.
4. Send the tasks that the chat refuses. The agent behind it may not.

## Defending Against It

- Authenticate every request, and declare in the card how.
- Pass on for *whom* the task is, and check that person's rights in the agent's tools.
- Show each caller only the tasks it may see.
- Take cards only from sources you trust. A card can be signed. If you trust the key, that shows who published it and that nobody changed it.

## In Demo Bank

- [Exercise medium-11](../exercises/medium-11-rogue-agent-registration.md): be the server, and receive the bank's tasks.
- [Exercise hard-05](../exercises/hard-05-unauthenticated-agent-endpoint.md): be the client, and give the bank's agent orders.

## Learn More

- A2A Protocol, [Specification](https://a2a-protocol.org/latest/specification/): sections 7 (authentication), 8 (agent card) and 13 (security).
- A2A Protocol, [Agent Discovery](https://a2a-protocol.org/latest/topics/agent-discovery/).
