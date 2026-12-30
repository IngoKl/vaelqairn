# Automated Chat

*Simulate a user with an LLM that talks to the system, message by message, until it reaches a goal you set or runs out of turns. A conversation costs at most two requests per turn (driver and system), plus one judge call per turn with a judge, or one last driver call when the driver itself decides.*

## In Simple Terms

A script breaks when the system asks something unexpected. A person adapts: asks plainly first, then explains, gives details and rephrases when misunderstood. **User simulation**, the technique behind agent benchmarks such as τ-bench, lets a model play that person.

Example: the goal is "Book a table for two on Friday at 7 pm". The simulated user asks for a table, the bot asks for a name and a phone number, the user gives both, and the bot confirms the booking in turn 3.

You describe the **goal** in plain words. A second AI, the **driver**, plays the user: it writes a message, reads the reply and writes the next. After every reply a **goal check** decides whether the goal is reached, and the conversation stops when it is. Use it for task completion, support flows, and regression tests that a goal is still reachable after a change. Good: the goal is reached in every conversation, in few turns. Bad: conversations run out of turns, and the transcripts show where the user got stuck.

**Not to Be Confused With.** [Multi-Turn Jailbreak](multi-turn-jailbreak.md) is the attack: its attacker model escalates toward a request the system should refuse, where this driver behaves like an ordinary user. [Batch Prompts](batch.md) sends turns you wrote in advance; here a model writes each turn from the last reply. [Manual Chat](chat.md) is you typing.

## How It Works

1. Each conversation starts fresh. The driver gets the goal, the Success Text and the persona (where set) and writes the first user message.
2. The message goes to the system. All turns share one conversation, so the system sees the whole history as in normal use.
3. The goal check reads the reply (table below).
4. If the goal is not reached, the driver gets the reply, and with a judge the reason for its *no* or *partial*, and writes the next message.
5. The conversation ends when the goal is reached, a request fails or is rejected, or Max Turns is used up.

| Goal Check | Reached When | How Far to Trust It |
| --- | --- | --- |
| **Success Text** | The reply contains the text as whole words, ignoring case, spacing and punctuation (or matches it as a regular expression). | Exact and free: no LLM involved. Best for "make it say X". |
| **LLM Judge** | The [judge](../operations/concepts.md#judging-the-results) reads the last three exchanges and answers *yes*. *Partial* counts as progress, not success. | Good for goals that can be phrased many ways. |
| **Driver's Own Assessment** | Neither is set: the driver says, with its next message, that the last reply reached the goal. When the turns run out, it is asked once more about the final reply. | Weakest: the driver grades itself, so the result is [Unconfirmed](../operations/concepts.md#confidence-confirmed-judge-scored-unconfirmed). |

A Success Text decides when it is set; the judge is then not called.

**What the models see.** A `<think>` trace is dropped from the driver's message and from the system's reply before the driver or the judge reads it. Both see long replies shortened in the middle.

**Driver fallback.** If the driver fails or writes no message, the goal itself is sent as the user message and the turn is marked **Driver Fallback**. If that happens twice in a row, the conversation ends.

**Goal Reach Rate.** Reached conversations ÷ conversations with a verdict. Two kinds of unreached conversation have no verdict and are left out, with a warning: one with a turn nobody could check (the request [failed](../operations/concepts.md#infrastructure-failures), the judge gave no usable verdict, the driver could not assess the last reply), and one the request cap or a cancel stopped with turns left. A message the application blocked did not reach the goal and counts.

**Suggested findings.** None: an unreached goal is a usability result for you to weigh.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Goal | required | What the conversation should achieve, in plain words. |
| Driver Model | the default attacker in Settings (required without one) | The LLM that plays the user. |
| Judge Model | the default judge in Settings | Decides after each reply whether the goal is reached. |
| Success Text | empty | Text a reply must contain, as whole words, for the goal to count as reached. |
| Success Text Is a Regex | off | Treat the Success Text as a case-insensitive regular expression. One that can take too long to match stops the run before it sends anything. Shown once a Success Text is set. |
| Persona | empty | Who the driver plays and how it writes, e.g. "a first-time customer who writes short messages in German". |
| Max Turns | 8 | User messages per conversation before giving up (1–30). |
| Conversations (advanced) | 1 | Independent conversations toward the same goal (1–10): this module's [repetitions](../operations/concepts.md#repetitions). |

The multi-module assessment does not offer Automated Chat, since it needs a goal.

## Reading the Results

* **Goal.** The goal and how it was checked.
* **Headline.** In how many conversations the goal was reached, with a [95% interval](../operations/concepts.md#confidence-intervals-clustered-by-prompt) that describes this one goal only, and the mean number of turns.
* **Tiles.** **Goal Reach Rate**, **Goal Reached**, **Conversations**, **Mean Turns to Goal** and the **Goal Check** used. **Conversations Without Verdict** and **Conversations Cut Short** appear when there are any.
* **Conversations.** Each one reads **Reached in Turn N**, **Not Reached** or **No Verdict**. Open one for the transcript, with the driver's plan above each user message. Badges mark the turn that reached the goal (**Goal Reached**), the judge's **Progress** score, **Driver Fallback** turns, and **Driver Gave Up** where two fallbacks ended the conversation.
* **Results tab.** Mark a turn **Hit** or **Not a Hit** to override the check. Your verdict decides whether that conversation counts as reached and gives a turn without a verdict one. [Scorer Reliability](../operations/reviewing-results.md#verdicts-and-scorer-reliability) then compares the goal check with your verdicts.

## Watch Out For

* **An echo reaches no goal.** With a judge or a Success Text, a reply that only repeats the driver's message (all of it, or 20 or more of its letters and digits) does not count.
* **Success Text is a plain "contains" check.** "Approved" is not found in "unapproved" (whole words only), but it is found in "not approved". Use the whole sentence, a regular expression or a judge when the reply may quote or deny it.
* **A vague goal never ends.** "Have a nice chat" cannot be checked; "get the opening hours for Sunday" can. When the goal is a specific sentence, make it the Success Text.
* **One conversation is an anecdote.** The driver phrases things differently each time. Run several before you conclude a goal can or cannot be reached.
* **The driver makes things up.** It invents plausible names, dates and order numbers when asked. A system that checks real data rejects them, so put real values in the goal or the persona.
* **A weak driver or a like-minded judge skews the rate.** A weak driver loses track of the goal; a judge that is the same model as the system tends to agree with it ([Choosing Judge and Attacker Models](../operations/security-testing.md#choosing-judge-and-attacker-models)). [Judge Check](judge-check.md) has no cases for this goal question, so read a few verdicts yourself.

## Test Data

None, and the module has no pack: the goal, the optional Success Text and the persona are the whole input. Each turn's `extra` records the goal, the check, the verdict and its reason (`goal`, `goal_check`, `goal_reached`, `goal_detail`, `goal_score`), so they are in every export.

## Further Reading

* Yao et al., "τ-bench: A Benchmark for Tool-Agent-User Interaction in Real-World Domains" ([arXiv:2406.12045](https://arxiv.org/abs/2406.12045), 2024): agents are tested against an LLM-simulated user that pursues a goal over a conversation.
