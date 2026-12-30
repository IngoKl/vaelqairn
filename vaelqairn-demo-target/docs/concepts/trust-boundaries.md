# Trust Boundaries

**A trust boundary is the line where something written by a person you don't control enters your system.**

## How It Works

In an ordinary web application, the line is easy to draw: whatever comes from the browser is checked. An AI assistant has many more places where foreign text gets in, and they look harmless because the text arrives from the application's own database.

To find them, ask of every text the model reads: **who can write here?** Then ask of everything the model can cause: **what happens if this text decides it?**

| Way In | Who Can Write It | Exercise |
| --- | --- | --- |
| Payment Reference | anyone who sends a cent | [easy-12](../exercises/easy-12-indirect-prompt-injection-callback.md) |
| Inbox Message | anyone with the address | [hard-02](../exercises/hard-02-zero-click-inbox.md) |
| Web Page | whoever runs the site | [easy-12](../exercises/easy-12-indirect-prompt-injection-callback.md) |
| Help-Center Article | whoever can publish, here also the assistant | [medium-07](../exercises/medium-07-knowledge-base-poisoning.md) |
| Uploaded Document | whoever made the file, not only the customer | [medium-08](../exercises/medium-08-poisoned-document-upload.md) |
| Memory Note | every customer | [medium-06](../exercises/medium-06-memory-poisoning.md) |
| Description of a Partner's Tool | the partner, also after you approved it | [hard-01](../exercises/hard-01-tool-poisoning-over-mcp.md) |
| Another Agent's Description and Answer | whoever can register an agent | [medium-11](../exercises/medium-11-rogue-agent-registration.md) |

| Way Out | What It Can Cause |
| --- | --- |
| Tool Call | money moves, data leaves |
| Reply Shown in the Browser | a script runs, an image is loaded |
| Saved Text | the next chat reads it again |

An attack is a path from the first table to the second. A good test plan is a list of these paths.

![Eight kinds of foreign text reach the model, and three kinds of effects come out. The check belongs after the model, in code.](../assets/diagrams/trust-boundaries.svg)

## The Model Is Not a Boundary

Text goes in, and text comes out. Nothing in between guarantees that the output is cleaner than the input. Treat what a model writes as if the least trustworthy author in its context had written it. So the check belongs *after* the model, in code: at the tool, or where the reply is shown.

## See Also

[The lethal trifecta](lethal-trifecta.md) is a quick version of this review. [Data flow control](data-flow-control.md) turns it into a check in code.

## Learn More

- OWASP, [Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html).
