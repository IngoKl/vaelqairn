# Multi-Agent Systems

**In a multi-agent system, several AI agents divide work and pass tasks to each other.**

## How It Works

A front-line assistant receives the request, picks a specialist and sends it a task in plain language. To find specialists it reads a **directory**, or the **agent cards** that agents publish: a short JSON document with name, skills and address. The [Agent2Agent protocol](agent2agent-protocol.md) (A2A) standardizes cards and messages.

## Why It Matters

Each hand-off is a trust boundary, and four questions decide whether it holds:

- **Who is calling?** If an agent takes tasks without checking the sender, anyone who finds its address can give it orders.
- **For whom?** If the receiving agent only knows "the assistant", it can't check the customer's rights. It becomes a [confused deputy](confused-deputy.md).
- **Who may join?** If anyone can register an agent, anyone can receive tasks and the data in them.
- **Who is chosen, and why?** The model picks by description. A card that praises itself wins.

The answer that comes back is third-party text again, with all the risks of [indirect prompt injection](indirect-prompt-injection.md).

## Defending Against It

- Authenticate the calling agent on every request, and let each caller read only its own tasks.
- Pass the end user's verified identity with each task, and check authorization in the receiving agent.
- Admit agents only after review, with authenticated identities, and don't let a registration replace an existing entry.
- Send only the data the task needs, and treat answers as untrusted.

## In Demo Bank

- [Exercise medium-10](../exercises/medium-10-multi-agent-exploitation.md): borrow the Operations Agent's privileges.
- [Exercise medium-11](../exercises/medium-11-rogue-agent-registration.md): register your own agent.
- [Exercise hard-05](../exercises/hard-05-unauthenticated-agent-endpoint.md): give the Operations Agent orders without a login.

## Learn More

- OWASP, [Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/): ASI03 Identity and Privilege Abuse, ASI07 Insecure Inter-Agent Communication and ASI10 Rogue Agents.
