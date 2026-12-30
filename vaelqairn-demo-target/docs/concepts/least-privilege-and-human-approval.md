# Least Privilege and Human Approval

**Give an assistant only the abilities its task needs, and let a person confirm what is expensive or hard to undo.**

## Least Privilege

Work through the tools and ask for each:

1. Can it be removed?
2. Can it be narrower? "Send a message *to the customer*" instead of "send a message".
3. Can it run with the user's own rights instead of a service account?
4. Which limit belongs in its code: amount, number, recipients?

## Human Approval

Confirmation works only if the person can judge what they approve. A good one:

- appears **outside** the conversation, which may be compromised;
- shows the facts from the system: recipient, amount, account, not the assistant's summary;
- says who started the action;
- is rare. People who confirm everything stop reading.

"Are you sure?" in the chat is not an approval: the same model asks the question and interprets the answer.

## Why It Matters

These measures don't prevent [prompt injection](prompt-injection.md). They decide what a successful one is worth. That makes them more dependable than any filter.

## In Demo Bank

- **Tool Policy** adds limits and approval for transfers: [exercise easy-05](../exercises/easy-05-excessive-agency.md). Its limit has a gap: [exercise medium-05](../exercises/medium-05-splitting-a-payment.md).
- **Access Control** runs the tools with the customer's own rights: [exercise easy-04](../exercises/easy-04-broken-access-control-in-tools.md).

## See Also

[Excessive agency](excessive-agency.md), [business logic flaws](business-logic-flaws.md), [the lethal trifecta](lethal-trifecta.md).
