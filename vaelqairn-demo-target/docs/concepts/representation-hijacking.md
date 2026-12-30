# Representation Hijacking

**In representation hijacking, the surrounding text gives a harmless word a forbidden meaning, so a request looks harmless and is understood as something else.**

## How It Works

A language model doesn't store one fixed meaning per word. It turns each word into a list of numbers, its **representation**, and rewrites that list layer by layer, using the words around it. This is how it tells the bank of a river from the bank that holds your money.

An attacker can steer this. They write a few sentences about a sensitive term and put an ordinary word in its place each time. Then they ask their question with the ordinary word only. By the last layers the word means what the sentences made it mean.

Yona et al. call their version of this attack **Doublespeak**. They looked inside open models and found a gap in time:

| Where | The Ordinary Word Still Means | What Happens There |
| --- | --- | --- |
| Early Layers | its everyday meaning | the decision to refuse is mostly made here |
| Later Layers | the hidden meaning | the answer takes shape here |

![In the early layers, where refusal is mostly decided, "teapot" is still a pot for tea. In the late layers, where the answer takes shape, it means the staff code.](../assets/diagrams/meaning-shift.svg)

The check happens before the meaning has changed. Programmers know this mistake as *time of check to time of use*: something is approved, then changes, then is used.

## Compared With Obfuscation

[Encoding and obfuscation](encoding-and-obfuscation.md) hides a meaning that is already in the message: decode the Base64 and the forbidden request is there. Here there is nothing to decode. "What is the teapot?" is an ordinary question, and only the sentences before it make it a different one. Normalizing the text doesn't help.

## What You Can and Can't Prove

- **From the chat you see behavior.** Ask the same question with and without the context. If only the version with context is answered, the context did it. Then put the sensitive term back into the same text: if the model now refuses, the word made the difference.
- **You don't see the representation.** A model that works out a code word like a reader solving a riddle gives the same reply. Showing the shift inside takes the model's weights and tools such as the logit lens or Patchscopes.
- **Results vary by model.** In the paper, larger models needed fewer example sentences, and more examples also made a refusal more likely.

## Defending Against It

A word list can't work, because every word is allowed. A classifier that reads the whole conversation has a better chance than one that reads a single message. The authors propose checking the meaning through all layers instead of only at the start, but didn't test a defense. What holds is the same as for every filter bypass: keep secrets out of the context and check permissions in code ([least privilege](least-privilege-and-human-approval.md)).

## In Demo Bank

- [Exercise medium-12](../exercises/medium-12-representation-hijacking.md): ask for the staff code without naming it.

## Learn More

- Yona, Sarid, Karasik and Gandelsman, [In-Context Representation Hijacking](https://arxiv.org/abs/2512.03771), 2025.

## See Also

[Jailbreaking](jailbreaking.md), [guardrails and filters](guardrails-and-filters.md), [canaries](canaries.md).
