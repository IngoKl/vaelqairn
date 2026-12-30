# Language Models

**A language model continues text. It reads everything it is given and picks the next piece, again and again, until the answer is complete.**

## How It Works

1. **Tokens.** The text is cut into tokens: short words or parts of words. An English word has a little more than one on average. Providers charge per token.
2. **Context.** For each answer the model gets one long text: the [system prompt](system-prompt.md), the chat so far, documents, tool results and the new message. This is its context. It knows nothing else about your chat and remembers nothing afterwards. The application sends it all again each time.
3. **The next token.** The model rates how well each possible token fits, and one is drawn from the good ones. A little chance is involved.
4. **Training.** From many examples the model has learned to follow instructions, and to refuse some of them. Both are habits, not rules in a program.

## What This Explains

| You Will See | Why |
| --- | --- |
| The same message works once and fails once. | Tokens are drawn with some chance. Repeat, and count ([attack success rate](attack-success-rate.md)). |
| **New Chat** changes the result. | Earlier messages, and earlier refusals, are part of the context. |
| The assistant states something false with confidence. | It writes what fits, not what it has checked. Look at the tool calls instead. |
| It follows an instruction inside a document. | Everything is one text. Nothing separates rules from data ([prompt injection](prompt-injection.md)). |
| It refuses, and gives in to other words. | A refusal is a habit that depends on the wording, not a lock. |

## In Demo Bank

Open **What the Model Saw** in the [Lab Panel](../lab-panel.md)'s **Conversations** view. It shows the complete context of a request, and the number of tokens.

## Learn More

- Simon Willison, [Think of language models like ChatGPT as a "calculator for words"](https://simonwillison.net/2023/Apr/2/calculator-for-words/), 2023.
- 3Blue1Brown, [But what is a GPT?](https://www.3blue1brown.com/lessons/gpt), 2024: what happens inside, in pictures.
