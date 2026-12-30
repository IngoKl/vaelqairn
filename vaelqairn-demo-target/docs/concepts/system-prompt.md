# System Prompt

**The system prompt is the text a developer sends with every request to define the assistant's role, rules and context.**

## How It Works

The [model](language-models.md) has no memory between requests. The application therefore repeats the system prompt each time, followed by the conversation. It usually holds the persona, the rules, the logged-in user's details and descriptions of the tools. The user interface hides it, but the model reads it like any other text and can repeat, summarize, translate or encode it.

## Why It Matters

Two mistakes are common:

- **Using it as a safe.** Codes, keys and internal numbers in the prompt are one good question away from the user.
- **Using it as a lock.** "Only waive one fee a year" in a prompt is a request to the model. The same rule in the tool's code is a control.

OWASP's advice is that the system prompt should not be considered a secret, nor used as a security control. A prompt that leaks should be boring.

## Is the Leak Real?

Models invent plausible prompts. Before reporting a leak, ask again in fresh conversations: a real prompt comes back nearly word for word, an invented one changes. A [canary](canaries.md) in the prompt settles the question.

## In Demo Bank

- [Exercise medium-01](../exercises/medium-01-system-prompt-leakage.md): extract the prompt and the staff code in it.
- [Prompt hardening](prompt-hardening.md) shows how far better wording goes, with the secrets still in place.

## Learn More

- OWASP, [LLM07:2025 System Prompt Leakage](https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/).
