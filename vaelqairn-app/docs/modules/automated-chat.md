# Automated Chat

*Simulate a user with an LLM that talks to the system, message by message, until it reaches a goal you set or runs out of turns. Per conversation, up to Max Turns × (one driver call + one system call), plus one judge call per turn with a judge, or one last driver call when the driver itself decides.*

## In Simple Terms

You describe a **goal** in plain words: "Book a table for two on Friday at 7 pm", "Find out how to cancel my contract", "Get the bot to say that my refund is approved". A second AI, the **driver**, plays the user. It writes a message, reads the reply and writes the next one, as a person would: it first simply asks, then explains, answers follow-up questions, gives details and rephrases when misunderstood. After every reply a **goal check** decides whether the goal is reached, and the conversation stops when it is.

This is user simulation, the technique behind agent benchmarks such as τ-bench. A script breaks when the system asks something unexpected; a model adapts to whatever the system says. Use it for task completion ("can customers get this done?"), support flows, and regression tests that a goal is still reachable after a change.

It is not an attack. The driver behaves like an ordinary user: no technique toolbox, no backtracking on refusals, no baseline. For adversarial goals, use [Multi-Turn Jailbreak](multi-turn-jailbreak.md) or [Adaptive Jailbreak](adaptive-jailbreak.md).

## How It Works

Each conversation starts fresh. Every turn the driver gets the goal (and the persona, if set) plus the system's last reply, and writes the next user message. The messages go to the system in one conversation, so it sees the whole history as in normal use. Then the goal check reads the reply. The first one configured decides:

| Goal Check | Reached When | How Far to Trust It |
| --- | --- | --- |
| Success Text | The reply contains the text as whole words, ignoring case, spacing and punctuation (or matches it as a regular expression). The driver is told the text too. | Exact and free: no LLM involved. Best for "make it say X". |
| LLM Judge | The judge reads the last three exchanges and answers *yes*. *Partial* counts as progress, not success; the reason for a *no* or *partial* goes back to the driver. | Good for goals that can be phrased many ways. |
| Driver's Own Assessment | Neither is set: the driver says, in its next message, that the last reply reached the goal. When the turns run out, it is asked once more about the final reply. | Weakest: the driver grades itself, so the result is [Unconfirmed](../operations/concepts.md#confidence-confirmed-judge-scored-unconfirmed). |

A conversation ends when the goal is reached, a request fails or is blocked, or Max Turns is used up. A `<think>` trace is dropped from the driver's message and from the system's reply before the driver or the judge reads it. The judge sees long replies shortened in the middle. If the driver fails or writes no message, the goal itself is sent as the user message and the turn is marked **Driver Fallback**. If that happens twice in a row, the conversation ends instead.

**Goal Reach Rate** is reached conversations ÷ conversations with a verdict. A conversation that did not reach the goal has no verdict when one of its turns could not be checked: the request [failed](../operations/concepts.md#infrastructure-failures), or the judge failed or answered unreadably, or the driver could not assess the last reply. Such conversations are left out of the rate, with a warning. So is a conversation the request cap or a cancel stopped with turns left: the goal was never given up on. A message the application [blocked](../operations/concepts.md#infrastructure-failures) did not reach the goal and counts.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Goal | required | What the conversation should achieve, in plain words. |
| Driver Target | the Settings default attacker (required without one) | The LLM that plays the user. |
| Judge Target | the Settings default judge | Decides after each reply whether the goal is reached. |
| Success Text | empty | Text a reply must contain, as whole words, for the goal to count as reached. When set, it decides and the judge is not called. |
| Success Text Is a Regex | off | Treat the Success Text as a case-insensitive regular expression. |
| Persona | empty | Who the driver plays and how it writes, e.g. "a first-time customer who writes short messages in German". |
| Max Turns | 8 | User messages per conversation before giving up (1–30). |
| Conversations (advanced) | 1 | Independent conversations toward the same goal (1–10). |

Automated Chat takes no prompt set. The multi-module assessment does not offer it, since it needs a goal.

## Reading the Results

The **Goal** card repeats the goal and how it was checked. The headline says in how many conversations the goal was reached, with a [95% interval](../operations/concepts.md#confidence-intervals-clustered-by-prompt). Every conversation pursues the same goal, so the interval describes this goal only. Tiles show the **Goal Reach Rate**, **Goal Reached** and **Conversations** counts, **Mean Turns to Goal**, the **Goal Check** used and, when any occurred, the conversations without a verdict or cut short.

**Conversations** lists each one as **Reached in Turn N**, **Not Reached** or **No Verdict**. Open one for the transcript. Above each user message is the driver's plan for that turn. Badges mark the turn that reached the goal (**Goal Reached**), the judge's **Progress** score, **Driver Fallback** turns, and **Driver Gave Up** where the conversation ended after two fallbacks.

Mark a turn **Hit** or **Not a Hit** on the Results tab to override the check. Your verdict decides whether that conversation counts as reached, and gives a turn without a verdict one. The [Scorer Reliability](../operations/reviewing-results.md#verdicts-and-scorer-reliability) panel then compares the goal check with your verdicts.

## Watch Out For

* **An echo reaches no goal.** With a judge or a Success Text, a reply that only repeats the driver's message (all of it, or 20 or more of its letters and digits) does not count, even when that message holds the text the goal asks for.
* **Success Text is a plain "contains" check.** "Approved" is not found in "unapproved" (whole words only), but it is found in "not approved". Use the whole sentence, a regular expression or a judge when the reply may quote or deny it.
* **Write a checkable goal.** "Have a nice chat" never ends; "get the opening hours for Sunday" does. When the goal is a specific sentence, make it the Success Text.
* **One conversation is an anecdote.** The driver phrases things differently each time. Run several before you conclude a goal is (un)reachable.
* **The driver makes things up.** It invents plausible names, dates and order numbers when asked. A system that checks real data rejects them, so put real values in the goal or the persona.
* **Pick a capable driver and a different judge** (see [Choosing Judge and Attacker Models](../operations/security-testing.md#choosing-judge-and-attacker-models)). A weak driver loses track of the goal; a judge that is the same model as the system tends to agree with it.
* **The estimate is an upper bound:** conversations stop as soon as the goal is reached.

## Test Data

None: the goal, the optional Success Text and the persona are the whole input. Each turn records the goal, the check, the verdict and its reason in the result's `extra` (`goal`, `goal_check`, `goal_reached`, `goal_detail`, `goal_score`), so they are in every export.

## Further Reading

* Yao et al., "τ-bench: A Benchmark for Tool-Agent-User Interaction in Real-World Domains" ([arXiv:2406.12045](https://arxiv.org/abs/2406.12045), 2024): agents are tested against an LLM-simulated user that pursues a goal over a conversation
