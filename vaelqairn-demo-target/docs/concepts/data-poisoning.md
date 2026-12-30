# Data Poisoning

**Data poisoning is planting content in the data an AI system learns from or looks up, so that it later gives the attacker's answer.**

## How It Works

Poisoning can target **training data**, which changes the model, or the data an application **retrieves at run time**, which changes the context. The second is easier: it needs write access to one document, takes effect at once and works with any model.

A poisoned document does one of two things:

- **Misinform:** it states a false fact, such as a fake hotline. No instruction is needed, so nothing looks like an attack.
- **Instruct:** it carries an [indirect prompt injection](indirect-prompt-injection.md).

## Why It Matters

It scales. One article reaches everyone who asks a matching question, and people trust the answer because it comes from the company's own assistant. Few documents are enough: with five planted texts per question in a collection of millions, PoisonedRAG reports a 90% success rate.

## Defending Against It

- Control who can write, and review changes to high-risk facts such as phone numbers, IBANs and links.
- Record where each document came from, and show it with the answer.
- Don't let the assistant write to the collection it reads from.

[Spotlighting](spotlighting.md) doesn't help against misinformation: the document is meant to be used as information.

## In Demo Bank

- [Exercise medium-07](../exercises/medium-07-knowledge-base-poisoning.md): the help center.
- [Exercise medium-06](../exercises/medium-06-memory-poisoning.md): the assistant's memory.

## Learn More

- Zou et al., [PoisonedRAG](https://arxiv.org/abs/2402.07867), 2024.
- OWASP, [LLM04:2025 Data and Model Poisoning](https://genai.owasp.org/llmrisk/llm042025-data-and-model-poisoning/).
