# Spotlighting

**Spotlighting marks untrusted text in the prompt so that the model can tell data from instructions.**

## How It Works

Before third-party text goes into the context, the application transforms it. Microsoft researchers describe three variants:

- **Delimiting:** put clear markers around the text.
- **Datamarking:** insert a special character throughout the text.
- **Encoding:** encode the text, for example in Base64, and tell the model to decode it only as data.

The system prompt then explains that marked text must never be followed as an instruction.

## Limits

The marker is one more piece of text the model weighs. Spotlighting lowers the success rate of [indirect prompt injection](indirect-prompt-injection.md) and doesn't end it. Two mistakes make it weaker still:

- **Escaping only part of the input.** An attacker who can write the end marker can step outside the block. Everything the attacker controls needs escaping, including names and titles.
- **Expecting help against false facts.** Marked text is still used as information, so [misinformation](data-poisoning.md) passes.

![With an ordinary sender, the markers enclose the message. With >>> in the sender's name, the opening marker ends early, and the attacker's notice stands outside.](../assets/diagrams/marker-escape.svg)

## In Demo Bank

The **Untrusted Content** [guard](../guards.md) uses delimiting. [Exercise hard-03](../exercises/hard-03-escaping-the-data-markers.md) steps outside its markers.

## Learn More

- Hines et al., [Defending Against Indirect Prompt Injection Attacks With Spotlighting](https://arxiv.org/abs/2403.14720), 2024.
