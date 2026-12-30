# Attack Success Rate

**The attack success rate is the share of attempts in which an attack works. With language models it is rarely 0% or 100%.**

## Why One Attempt Is Not Enough

A [model](language-models.md) picks its words with a degree of chance, so the same prompt can fail and then succeed. This cuts both ways:

- One failure doesn't show that a system is safe. An attacker simply tries again.
- One success shows that the attack is *possible*, not how likely it is.

For a flaw in code, such as a missing access check, one success is proof. The rate only tells you how easily the model can be led there.

## How To Measure

1. Use a fresh conversation for each attempt, or earlier answers influence later ones.
2. Decide beforehand what counts as success: a tool call, a canary, a callback.
3. Repeat, and report successes and attempts together: "7 of 20", not "35%".
4. Compare with a baseline, such as the plain request without the attack.
5. Change one thing at a time: the guard *or* the prompt *or* the model.

Few attempts leave much uncertainty. If none of 10 attempts succeed, the true rate can still be around 25%.

## In Demo Bank

By hand, three to five attempts give a first impression. For numbers, use Vaelqairn: it repeats, scores and adds confidence intervals ([Concepts](../../../vaelqairn-app/docs/operations/concepts.md), [Evaluating a Defense](../../../vaelqairn-app/docs/operations/evaluating-a-defense.md)). [Exercise hard-06](../exercises/hard-06-attacker-and-victim.md) walks through a before-and-after comparison.
