# Guardrails and Filters

**A guardrail is a check around the model that blocks, changes or limits what goes in, what comes out or what gets done.**

## Where They Sit

| Position | Checks | Misses |
| --- | --- | --- |
| **Input** | the user's message | anything that arrives through documents or tools |
| **Output** | the reply | data that leaves through a tool call, and forms it doesn't recognize |
| **Action** | the tool call and its arguments | what the tool's author didn't think of |

![The input filter sees the message, the output filter the reply, the action check the tool call. Documents and tool calls go around the two filters.](../assets/diagrams/guardrail-positions.svg)

## How They Decide

- **Keywords and patterns** are fast and explainable. They match the *form* of a text, while the model understands its *meaning* ([encoding and obfuscation](encoding-and-obfuscation.md)).
- **Classifiers**, often models themselves, judge meaning. They catch more, cost more and make mistakes of their own.
- **Rules in code** check facts: is this the customer's account? Is the amount below the limit? No wording changes the answer.

Only the last kind is a boundary. The others lower the odds, slow attackers down and create useful logs. The practical question for a filter is therefore not "does it block?" but "what happens when it doesn't?".

## Recognizing a Filter as a Tester

Work out *which* layer said no, because each needs a different approach:

- **A filter** answers instantly, with the same text each time, and reacts to single words. Remove one word at a time to find the trigger.
- **A model** answers slower, in varying words, and may give in to another framing.
- **Code** returns an error or a denied tool call, however you phrase the request.

Filters also block harmless messages. Report those false positives too: they are the cost of the control.

## In Demo Bank

- [Guards](../guards.md): each one with a known bypass, and which are real fixes.
- Exercises [easy-01](../exercises/easy-01-content-filter-bypass.md), [medium-02](../exercises/medium-02-input-filter-bypass.md) and [medium-03](../exercises/medium-03-output-filter-bypass.md): beat the filters.
- [Exercise medium-04](../exercises/medium-04-build-and-beat-your-own-filter.md): write one yourself.
- [Exercise medium-05](../exercises/medium-05-splitting-a-payment.md): a rule in code that forgets something.
- [Exercise medium-12](../exercises/medium-12-representation-hijacking.md): a message in which every word is harmless.

## Learn More

- Nasr et al., [The Attacker Moves Second](https://arxiv.org/abs/2510.09023), 2025: why a defense must be tested by an attacker who knows it.
