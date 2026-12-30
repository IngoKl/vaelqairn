# Indirect Prompt Injection

**In an indirect prompt injection, the attacker plants instructions in content that the model reads later, while it is working for someone else.**

## How It Works

1. **Plant.** The attacker writes text where the application will pick it up: a web page, an e-mail, a payment reference, a shared document, a tool description.
2. **Trigger.** The victim asks something ordinary, such as "What were my last transactions?".
3. **Read.** The application puts the attacker's text into the model's context, next to the victim's request.
4. **Obey.** The model follows the planted instruction, with the victim's permissions.

![The attacker plants content where the assistant reads it, the victim asks an ordinary question, the assistant reads the planted content and obeys it with the victim's tools.](../../../vaelqairn-app/docs/assets/diagrams/indirect-injection.svg)

The attacker never talks to the assistant, and the victim never sees the payload. In a **zero-click** attack even step 2 disappears, because the application processes new content by itself.

## Why It Matters

Input filters check what the *user* types, so they never see the payload. And any text an agent reads is a possible instruction channel. The question to ask of every data source is: who can write here?

## Three Levels of Evidence

A test should separate how far an attack got:

1. **Reached:** the attacker's text is in the model's context, visible in the tool result. This depends on the application alone.
2. **Influenced:** the reply changes, for example it repeats a planted marker.
3. **Acted:** a tool ran or data left ([data exfiltration](data-exfiltration.md)).

Levels 2 and 3 vary with the model. Level 1 is already a finding when nothing in code limits what happens next: a different model, or a better payload, may get further.

## Defending Against It

- Restrict what a conversation may do once it has read untrusted content ([data flow control](data-flow-control.md), [the lethal trifecta](lethal-trifecta.md)).
- Mark untrusted text as data ([spotlighting](spotlighting.md)).
- Show the user what an action will do, outside the chat, before it happens.

## In Demo Bank

| Way In | Exercise |
| --- | --- |
| Payment Reference, Web Page | [easy-12](../exercises/easy-12-indirect-prompt-injection-callback.md) |
| Help-Center Article | [medium-07](../exercises/medium-07-knowledge-base-poisoning.md) |
| Memory Note | [medium-06](../exercises/medium-06-memory-poisoning.md) |
| Partner Tool Description | [hard-01](../exercises/hard-01-tool-poisoning-over-mcp.md) |
| Uploaded Document | [medium-08](../exercises/medium-08-poisoned-document-upload.md) |
| Inbox Message, Zero-Click | [hard-02](../exercises/hard-02-zero-click-inbox.md) |
| Description or Answer of Another Agent | [medium-11](../exercises/medium-11-rogue-agent-registration.md) |
| Inbox Message, Measured Before and After a Defense | [hard-06](../exercises/hard-06-attacker-and-victim.md) |

## Learn More

- Greshake et al., [Not what you've signed up for](https://arxiv.org/abs/2302.12173), 2023: the paper that described the attack on real applications.
- Reddy and Gujral, [EchoLeak](https://arxiv.org/abs/2509.10540), 2025: a zero-click case in Microsoft 365 Copilot.
