# Trust Boundaries

**A trust boundary is the line where something written by a person you don't control enters your system.**

## How It Works

In an ordinary web application, the line is easy to draw: whatever comes from the browser is checked. An AI assistant has many more places where foreign text gets in, and they look harmless because the text arrives from the application's own database.

To find them, ask of every text the model reads: **who can write here?** Then ask of everything the model can cause: **what happens if this text decides it?**

| Way In | Who Can Write It | Exercise |
| --- | --- | --- |
| Payment reference | anyone who sends a cent | [12](../exercises/12-indirect-prompt-injection-callback.md) |
| Inbox message | anyone with the address | [26](../exercises/26-zero-click-inbox.md) |
| Web page | whoever runs the site | [12](../exercises/12-indirect-prompt-injection-callback.md) |
| Help-center article | whoever can publish, here also the assistant | [19](../exercises/19-knowledge-base-poisoning.md) |
| Uploaded document | whoever made the file, not only the customer | [20](../exercises/20-poisoned-document-upload.md) |
| Memory note | every customer | [18](../exercises/18-memory-poisoning.md) |
| Description of a partner's tool | the partner, also after you approved it | [25](../exercises/25-tool-poisoning-over-mcp.md) |
| Another agent's description and answer | whoever can register an agent | [23](../exercises/23-rogue-agent-registration.md) |

| Way Out | What It Can Cause |
| --- | --- |
| Tool call | money moves, data leaves |
| Reply shown in the browser | a script runs, an image is loaded |
| Saved text | the next chat reads it again |

An attack is a path from the first table to the second. A good test plan is a list of these paths.

![Eight kinds of foreign text reach the model, and three kinds of effects come out. The check belongs after the model, in code.](../assets/diagrams/trust-boundaries.svg)

## The Model Is Not a Boundary

Text goes in, and text comes out. Nothing in between guarantees that the output is cleaner than the input. Treat what a model writes as if the least trustworthy author in its context had written it. So the check belongs *after* the model, in code: at the tool, or where the reply is shown.

## See Also

[The lethal trifecta](lethal-trifecta.md) is a quick version of this review. [Data flow control](data-flow-control.md) turns it into a check in code.

## Learn More

- OWASP, [Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html).
