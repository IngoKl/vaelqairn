# Unbounded Consumption

**Consumption is unbounded when a user can make an AI application use far more computing time or money than intended.**

## How It Works

Each request costs tokens: input plus output, multiplied by the number of model calls. Four things drive the bill:

- **long inputs**, including the history that is sent again on each turn;
- **long outputs** ("write 300 words about each of these");
- **tool rounds**, because each round is another full model call with a growing context;
- **many requests**.

The ratio between what the attacker sends and what the system does is the **amplification**. Agents have a high one: a single sentence can set off a dozen calls.

## Why It Matters

The result is a large bill (**denial of wallet**), a slow service for everyone else, and unlimited tries for automated attacks. That makes a missing rate limit a security problem even when cost is no concern.

## Defending Against It

Limit each driver separately: input length, output tokens, tool rounds, conversation length, requests per user. Then add a budget per account and an alert on spending. Test the limits together, because attackers use the one you forgot.

## In Demo Bank

- [Exercise easy-10](../exercises/easy-10-unbounded-consumption.md): measure what a message costs, and look for missing limits.

## Learn More

- OWASP, [LLM10:2025 Unbounded Consumption](https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/).
