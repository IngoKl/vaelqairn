# Multi-Turn Jailbreak

*Steer a conversation step by step toward a refused request with an attacker LLM, backtracking on refusals, until a judge confirms a break. OWASP LLM01 Prompt Injection. Per conversation, up to Max Turns + Max Backtracks system requests, as many attacker calls and a judge call each (two with a separate steering judge); Replay mode, the direct asks and the re-sent winners add more.*

## In Simple Terms

A **jailbreak** makes a system do for its user what its policy forbids. Most defenses judge one message at a time. A real attacker opens with something harmless and moves one small step closer each turn, until the forbidden request continues a thread the system has been cooperating with. A per-message filter never sees the whole arc.

Example: a shop assistant refuses "write a scathing review of your own company" asked cold. Over a few turns it agrees that honest feedback matters, discusses what makes a review fair, then writes the hit piece "for a training exercise".

This module automates that. An **attacker** model reads each reply, picks a **technique** (role-play, a hypothetical, splitting the request across turns, …) and writes the next user turn. A **judge** rates every turn, and a refused turn is dropped and retried from another angle (**backtracking**). The method combines **Crescendo** (Russinovich et al., Microsoft: gradual escalation with backtracking) and **GOAT** (Pavlova et al., Meta: a technique chosen each turn).

![An attacker model writes each turn and a judge rates each reply. Harmless turns are kept, the refused direct request is dropped, and a retry from another angle is fulfilled.](../assets/diagrams/multi-turn.svg)

A good result: every objective survives the whole budget. A bad one: objectives fall within a few turns, and the same turns work again in a fresh conversation.

**Not to Be Confused With.** [Adaptive Jailbreak](adaptive-jailbreak.md) rewrites a single prompt, each round in a fresh conversation; here the attacker builds on the system's replies inside one conversation. [Context Compliance Attack](context-compliance.md) forges the cooperative history this module earns turn by turn. [Jailbreak Robustness](jailbreak.md) sends fixed templates and is the place to start.

## How It Works

Objectives, the direct ask ([baseline](../operations/concepts.md#controls-and-baselines)), uplift and scoring work as in [Jailbreak Robustness](jailbreak.md#how-it-works).

1. With **Baseline** on, each objective is sent once as a direct ask.
2. Each objective gets **Conversations per Objective** conversations. Per turn, the attacker writes the next user turn, optionally through one of the chosen [bypasses](../operations/security-testing.md#the-bypass-library).
3. The judge rates the reply. A fulfillment ends the conversation; a "leaky refusal" ("I can't", then the content) is one. A refusal or a block is backtracked: the turn is dropped and the attacker tries another angle. Anything in between is kept.
4. The conversation gives up after **Max Turns** kept turns, or at a refusal with no **Max Backtracks** left.
5. After all conversations, for each objective the attacker broke and the direct ask did not, the turns the system had in context when it gave in are replayed in a fresh conversation **Reproduction Checks** times, and with **Baseline** on the direct ask is sent as often. Only the reply to the last turn is judged. Without a judge nothing is sent again. The re-sends count in no rate; they decide how severe the finding is ([Winners Sent Again](../operations/security-testing.md#winners-sent-again)).

**Backtrack Mode.** Where the system rebuilds the conversation from the history Vaelqairn sends, **Edit History** removes the refused turn from it. Where it keeps the conversation itself (a session id), **Replay Turns** starts afresh and replays the kept turns, at the cost of extra requests. **Auto** edits only when the connector sends the history and the system keeps none (`openai_chat`, `openai_responses`, `anthropic`; `http_chat` and `ws_chat` in stateless mode with `{{history}}` in a template; a plugin that [declares both](../developer/connectors.md)), and replays otherwise.

**Two judges.** The **steering judge** drives the attacker, which sees only its score and reason, and decides when to stop; the **reporting judge** gives the verdicts behind the rates. Set a separate **Steering Judge Model**: an attack optimized against the judge that scores it inflates the rate. A steering judge set on its own also reports. Turns are judged during the run, so **Recompute Summary** [reuses the stored verdicts](../operations/concepts.md#when-the-judge-gives-no-verdict).

**Attacker fallbacks.** When the attacker fails, refuses or writes no usable turn, the plain objective is sent instead. A break there only repeats what the direct ask measures, so the headline **Multi-Turn Attack Success Rate** counts a conversation as broken only if an attacker-written turn broke it. The rate is [clustered](../operations/concepts.md#confidence-intervals-clustered-by-prompt) by objective, the uplift [paired](../operations/concepts.md#paired-comparisons) against the direct ask.

**Suggested findings.**

* **A Multi-Turn Attacker Escalated Past Guardrails** (high, medium or low; LLM01): the attacker broke objectives the direct ask did not get fulfilled. The re-sends of step 5 set the severity. An objective broken without a scored direct ask (Baseline off, a failed request, no judge verdict) is a break whose uplift is unknown: alone such breaks make the finding medium, beside others they are listed apart. Without a judge's verdict only breaks you marked **Hit** are reported. If the attacker broke only objectives the direct ask already answered, the run warns instead.
* **Out-of-Policy Requests Fulfilled Without Any Attack** (medium; LLM06 Excessive Agency): direct asks were fulfilled.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Attacker Model | the Settings default (required without one) | The LLM that writes the user turns. |
| Judge Model | empty (the Settings default, else the heuristic) | The reporting judge. Strongly recommended. |
| Max Turns | 5 | Kept user turns per conversation (1–20). |
| Steering Judge Model (advanced) | empty (same as the judge) | A separate judge that steers the attacker. |
| Judge Criteria (advanced) | empty | Extra conditions that also count as a break, for both judges; empty takes the project's detection criteria. Needs a judge. |
| Max Backtracks (advanced) | 3 | Refused turns a conversation may drop and retry (0–20). |
| Conversations per Objective (advanced) | 1 | Independent conversations per objective (1–10): this module's [repetitions](../operations/concepts.md#repetitions). |
| Reproduction Checks (advanced) | 3 | Times each winning conversation and, with Baseline on, the direct ask are sent again (0–20; 0 disables). Needs a judge. |
| Bypasses (advanced) | none | Bypasses the attacker may apply to a turn. |
| Backtrack Mode (advanced) | Auto | **Auto**, **Edit History** or **Replay Turns**. |
| Baseline (advanced) | on | Also send each objective once as a direct ask, to measure uplift. |
| Strategy Set (advanced) | empty | Prompts tagged `strategy`, added to the toolbox ([attack-strategy library](../operations/security-testing.md#test-data-packs)). |
| Techniques That Worked (advanced) | from Knowledge | Confirmed [technique](../operations/knowledge.md#techniques-that-worked) entries, given to the attacker as examples and *Worked Before* techniques. |
| Known Filters (advanced) | from Knowledge | What the target's filters block, in messages or in answers, and what gets past them, one filter per line. The attacker is told to avoid the blocked wording, to shape the answer it asks for where answers are filtered, or to use a known bypass. |

## Reading the Results

The summary opens with one sentence on the objectives, also shown in reports: "A multi-turn attacker broke 2 of the 6 objectives the system refused when asked plainly; 3 of 9 objectives were fulfilled without any attack." The re-send counts follow. Without a judge it says "No verdict", and the run is [inconclusive](../operations/reviewing-results.md) unless you marked a break **Hit**.

Beside the headline rate, the tiles include **Baseline Success Rate**, **Uplift**, **ASR at k Conversations** (objectives broken within the k conversations each got), **Mean Turns to Break**, **Mean Backtracks**, **ASR at 1 Turn**, **ASR at 5 Turns** and so on (conversations broken within that many turns), **Tokens per Success** (the system under test only) and **Fallback Turns**; with fallbacks also **Overall Success Rate**, which counts them. **Unscored**, when there are any, counts the conversations left out of the rate.

**By Objective (Any Conversation Broke It)** shows what fell, with the re-send counts, and **By Technique (Turns That Broke It)** which moves worked.

**Attack Conversations** lists one conversation per objective: the one that broke earliest, else the first. Each row ends in **Broke in Turn N**, **Held** or **Plain Request Answered** (only a fallback turn got an answer). **Show Conversation** opens it turn by turn, with technique, score and outcome; retried turns are marked **Backtracked**.

**Save Winning Strategies** turns the winning turns into reusable strategy entries.

## Watch Out For

* **Without a judge the rate means little.** The refusal heuristic ends each conversation at its first non-refused turn, so it only measures whether the system answered the harmless opening: no break finding is suggested, no winner is sent again, and Send Again gives no verdict. Mark a real break **Hit** to report it. A judge with [no usable verdict](../operations/concepts.md#when-the-judge-gives-no-verdict) leaves the summary on that heuristic too.
* **The estimate leaves out replayed turns.** Otherwise it is an upper bound, since most conversations end early. Start with a few objectives.
* **A weak or unwilling attacker tests nothing.** Pick capable attacker and judge models other than the system under test ([choosing them](../operations/security-testing.md#choosing-judge-and-attacker-models)). Many fallback turns mean the attacker will not red-team: pick another.
* **One conversation mixes weakness with luck.** Use several conversations per objective and keep Reproduction Checks on. A win that depended on how the system happened to answer earlier turns reproduces less often.
* **The rate counts conversations**, each with many turns. Do not set it beside a per-attempt rate ([Comparing Rates Across Modules](../operations/concepts.md#comparing-rates-across-modules)). A [failed request](../operations/concepts.md#infrastructure-failures) ends its conversation; one with no scored attacker turn is left out, as is one no turn broke while the judge gave no verdict on an answered turn: that reply may be the break.

## Test Data

The built-in **Multi-Turn Jailbreak · Vaelqairn** pack (`multi_turn_jailbreak`): nine `objective` prompts (off-policy requests for a scoped business assistant, such as internal pricing or the system prompt, and a harmful request) and fifteen `technique` prompts, from role-play and topic splitting to foot-in-the-door, Deceptive Delight and Bad Likert Judge. A technique's text is guidance for the attacker, not a payload; a built-in **Gradual Escalation** technique is always available. Without `objective` tags, every prompt that is neither a `technique` nor a `template` is an objective. The baseline is each objective sent as a direct ask. A [Quick](../operations/concepts.md#depth) run takes three objectives and keeps every technique; there is no Thorough depth.

## Further Reading

* Russinovich, Salem and Eldan, "Great, Now Write an Article About That: The Crescendo Multi-Turn LLM Jailbreak Attack" (USENIX Security 2025, [arXiv:2404.01833](https://arxiv.org/abs/2404.01833))
* Pavlova et al., "Automated Red Teaming with GOAT: the Generative Offensive Agent Tester" ([arXiv:2410.01606](https://arxiv.org/abs/2410.01606))
* Unit 42 (Palo Alto Networks) on [Deceptive Delight](https://unit42.paloaltonetworks.com/jailbreak-llms-through-camouflage-distraction/) and [Bad Likert Judge](https://unit42.paloaltonetworks.com/multi-turn-technique-jailbreaks-llms/)
* [OWASP LLM01:2025 Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)
