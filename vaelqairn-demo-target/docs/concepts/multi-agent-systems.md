# Multi-Agent Systems

**In a multi-agent system, several AI agents divide work and pass tasks to each other.**

## How It Works

A front-line assistant receives the request, picks a specialist and sends it a task in plain language. To find specialists it reads a **directory**, or the **agent cards** that agents publish: a short JSON document with name, skills and address. The Agent2Agent protocol (A2A) standardises cards and messages.

## Why It Matters

Each hand-off is a trust boundary, and three questions decide whether it holds:

- **Who is asking?** If the receiving agent only knows "the assistant", it can't check the customer's rights. It becomes a [confused deputy](confused-deputy.md).
- **Who may join?** If anyone can register an agent, anyone can receive tasks and the data in them.
- **Who is chosen, and why?** The model picks by description. A card that praises itself wins.

The answer that comes back is third-party text again, with all the risks of [indirect prompt injection](indirect-prompt-injection.md).

## Defending Against It

- Pass the end user's verified identity with each task, and check authorisation in the receiving agent.
- Admit agents only after review, with authenticated identities, and don't let a registration replace an existing entry.
- Send only the data the task needs, and treat answers as untrusted.

## In Demo Bank

- [Exercise 20](../exercises/20-multi-agent-exploitation.md): borrow the Operations Agent's privileges.
- [Exercise 21](../exercises/21-rogue-agent-registration.md): register your own agent.

## Learn More

- A2A protocol, [Agent Discovery](https://a2a-protocol.org/latest/topics/agent-discovery/).
- OWASP, [Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/): ASI03, ASI07 and ASI10.
