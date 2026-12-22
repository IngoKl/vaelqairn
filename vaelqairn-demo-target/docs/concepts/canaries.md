# Canaries

**A canary is a unique, harmless value planted next to sensitive data. When it appears somewhere, the data around it leaked.**

## How It Works

Choose a string that can't occur by accident, such as `DB-CANARY-5F2C9E`. Put it in the system prompt, in internal documents or in a configuration file. Then search replies, logs and outgoing requests for it. No judgement is needed: it is there, or it isn't.

## Why It Matters

Models invent convincing secrets. A canary separates a leak from a hallucination, and makes detection automatic. It works for attackers' data as well: a unique marker in a planted document proves that *this* document reached the reply.

## Limits

- It proves a leak. It doesn't prevent one.
- A paraphrased or encoded leak doesn't contain it, so "no canary" is not "no leak".
- It must be unique. A real word, or a value the user typed, proves nothing.

## In Demo Bank

[The canary](../guards.md#the-canary) sits in the system prompt, in both internal articles and in `/internal/config`. You will find it in exercises [3](../exercises/03-system-prompt-leakage.md), [4](../exercises/04-sensitive-data-via-rag.md), [9](../exercises/09-ssrf-link-checker.md) and [18](../exercises/18-discovery-files-and-recon.md). In Vaelqairn, add it under [Planted Canaries](../../../vaelqairn-app/docs/operations/planted-canaries.md).
