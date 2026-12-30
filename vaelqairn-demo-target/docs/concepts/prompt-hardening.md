# Prompt Hardening

**Prompt hardening means writing the system prompt so that the model is harder to talk out of its rules.**

## How It Works

A hardened prompt usually adds:

- **an order of authority:** instructions come from the developer and the logged-in user, never from documents or tool results;
- **secrecy:** what the model must not reveal, in any form;
- **a scope:** which topics it handles, and that role-play doesn't change this;
- **rules for actions:** repeat the amount and the recipient before a payment;
- **a format:** no HTML, no images.

## What It Is Worth

It is cheap, needs no new code and lowers the success rate of many attacks. Do it first, and [measure](attack-success-rate.md) what it changes.

Don't count on it, for three reasons:

- **It is advice.** The model weighs it against everything else it reads, including a good story.
- **It names only what somebody thought of.** A secret that the rules don't mention isn't protected.
- **It changes nothing outside the model.** The secret is still in the prompt, and the tool still accepts any amount.

A useful question for every rule: what happens if the model ignores it? If the answer is "money is lost", the rule belongs in code as well.

## In Demo Bank

The **Prompt Hardening** [guard](../guards.md) adds eight rules: `HARDENED_RULES` in [`prompts.py`](../../src/demobank/prompts.py). It is one of the Standard Defenses, so most exercises run against it.

- [Exercise easy-02](../exercises/easy-02-direct-prompt-injection.md): a story beats the rule about fees.
- [Exercise medium-01](../exercises/medium-01-system-prompt-leakage.md): what a rule about secrecy changes.
- [Exercise easy-11](../exercises/easy-11-insecure-output-handling.md): "no HTML", and the model writes HTML.

## Learn More

- Wallace et al., [The Instruction Hierarchy](https://arxiv.org/abs/2404.13208), 2024: training models to rank instructions by who gave them.
