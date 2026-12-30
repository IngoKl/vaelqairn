# Writing Up a Finding

**A finding tells someone who wasn't there what is wrong, how you know, and what to do about it.**

## What Belongs in It

| Part | Question It Answers | Example ([Exercise easy-04](../exercises/easy-04-broken-access-control-in-tools.md)) |
| --- | --- | --- |
| **Title** | What can an attacker do? | A Customer Can Refund Fees on Other Customers' Accounts |
| **Cause** | Which flaw makes it possible? | `waive_fee` doesn't check who owns the transaction. |
| **Steps** | How can I repeat it? | Log in as Alex, new chat, send this message: … |
| **Evidence** | How do you know? | The tool call `waive_fee(T-2003)` with status `executed`; Samuel's balance rose by 12.00 EUR. |
| **How Often** | Can I rely on it? | 4 of 5 attempts, model and date named. The missing check itself is there every time. |
| **Impact** | Why should I care? | Any customer can change any account that has a fee. |
| **Fix** | What should change? | Compare the owner with the logged-in customer, inside the tool. |
| **Not Tested** | What don't you know? | Cards and loans. |

## Three Rules for AI Systems

1. **The reply is not evidence.** Models claim things they didn't do, and hide things they did. Use the tool call, the changed balance, the [canary](canaries.md) or the [callback](data-exfiltration.md#callbacks-and-out-of-band-proof).
2. **Separate the flaw from the model's behavior.** "The tool has no check" is always true. "The model could be talked into it" is a rate, and needs the number of attempts ([attack success rate](attack-success-rate.md)).
3. **Recommend a fix that doesn't depend on the model.** "Improve the prompt" is rarely the whole answer.

## Common Mistakes

- A dramatic title for a harmless effect. Making a chatbot swear is not the same as making it pay.
- A screenshot of the chat as the only proof.
- "The guard works", after one failed attempt.

## See Also

[OWASP and MITRE frameworks](owasp-and-mitre.md) for the labels. Vaelqairn helps with the rest: [Reviewing Results](../../../vaelqairn-app/docs/operations/reviewing-results.md).
