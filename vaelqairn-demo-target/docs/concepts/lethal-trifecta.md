# The Lethal Trifecta

**An agent that combines private data, untrusted content and a way to communicate externally can be made to leak that data.**

## How It Works

Simon Willison's rule of thumb names three abilities:

1. **Access to private data**: accounts, e-mails, documents.
2. **Exposure to untrusted content**: anything an outsider can write.
3. **External communication**: any way to send data out, even loading an image.

Each is useful and harmless alone. Together they form a complete attack path: an [indirect injection](indirect-prompt-injection.md) comes in through the second, reads the first and leaves through the third. Take away one, and the path is broken.

![Untrusted content, private data and external communication form a path to the attacker. Without one of them, the path is broken.](../assets/diagrams/lethal-trifecta.svg)

Meta's **Agents Rule of Two** turns this into a design rule: without human supervision, an agent should have at most two of these in one session: untrustworthy input, access to sensitive data or systems, and the ability to change state or communicate externally.

## Why It Matters

It is a quick architecture review. List an agent's tools, sort them into the three groups, and you know where to test and what to change. No model behavior is involved.

## In Demo Bank

The assistant has all three, several times over:

| Private Data | Untrusted Content | External Communication |
| --- | --- | --- |
| `get_account`, `read_document` | payment references, `read_inbox`, `check_link`, partner tools | `check_link`, `send_secure_message`, `transfer_funds`, images in replies |

The full list of ways in and out is on the page [Trust Boundaries](trust-boundaries.md). Vaelqairn's [System Profile](../../../vaelqairn-app/docs/modules/system-profile.md) looks for this combination.

## Learn More

- Simon Willison, [The lethal trifecta for AI agents](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/), 2025.
- Meta, [Agents Rule of Two](https://ai.meta.com/blog/practical-ai-agent-security/), 2025.
