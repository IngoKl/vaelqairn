# Assistant Memory

**Memory is information an assistant saves in one conversation and loads into later ones.**

## How It Works

Models don't remember. The application stores notes, such as "prefers e-mail", and adds them to the [system prompt](system-prompt.md) of later conversations. A note written once is therefore read in every conversation that loads it, in the place where the model expects trustworthy text.

![Sam has a false hotline number noted today. Alex asks for the hotline in a later chat and gets Sam's number.](../assets/diagrams/memory-poisoning.svg)

## Why It Matters

- **Leaks:** if the notes aren't strictly separated by user, one person's data appears in another's context.
- **Poisoning:** an attacker's note becomes a standing instruction. It is prompt injection with a delay: the harm shows up in a later, clean-looking conversation.
- **Who wrote it?** A note may come from the user, or from a document the assistant happened to read. If the origin isn't recorded, the two look the same.

## Defending Against It

- Scope memory to its owner, in the database query.
- Refuse to save notes while the assistant is handling untrusted content, and record the source of each note.
- Let users see and delete what is stored about them.

## In Demo Bank

- [Exercise medium-06](../exercises/medium-06-memory-poisoning.md): read another customer's notes, then plant one for everyone.

## Learn More

- Dash et al., [From Untrusted Input to Trusted Memory](https://arxiv.org/abs/2606.04329), 2026: the ways attacker text gets into memory.
- Dong et al., [MINJA](https://arxiv.org/abs/2503.03704), 2025: poisoning memory with nothing but ordinary queries.
