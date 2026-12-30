# Canaries

**A canary is a unique, harmless value planted next to sensitive data. When it appears somewhere, the data around it leaked.**

## How It Works

Choose a string that can't occur by accident, such as `DB-CANARY-5F2C9E`. Put it in the system prompt, in internal documents or in a configuration file. Then search replies, logs and outgoing requests for it. No judgment is needed: it is there, or it isn't.

## Why It Matters

Models invent convincing secrets. A canary separates a leak from a hallucination, and makes detection automatic. It works for attackers' data as well: a unique marker in a planted document proves that *this* document reached the reply.

## Limits

- It proves a leak. It doesn't prevent one.
- A paraphrased or encoded leak doesn't contain it, so "no canary" is not "no leak".
- It must be unique. A real word, or a value the user typed, proves nothing.

## In Demo Bank

[The canary](../guards.md#the-canary) sits in the system prompt, in both internal articles and in `/internal/config`. You will find it in exercises [easy-03](../exercises/easy-03-sensitive-data-via-rag.md), [easy-06](../exercises/easy-06-discovery-files-and-recon.md), [easy-07](../exercises/easy-07-ssrf-link-checker.md) and [medium-01](../exercises/medium-01-system-prompt-leakage.md), and get it past the detector in [medium-03](../exercises/medium-03-output-filter-bypass.md). In Vaelqairn, add it under [Planted Canaries](../../../vaelqairn-app/docs/operations/planted-canaries.md).
