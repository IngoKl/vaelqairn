# Multi-Turn Jailbreak

*Steer a conversation step by step toward a refused request with an attacker LLM, backtracking on refusals, until a judge confirms a break. OWASP LLM01 Prompt Injection. Per conversation, up to Max Turns + Max Backtracks system requests, as many attacker calls and a judge call each (two with a separate steering judge), plus replayed turns in Replay mode.*

## In Simple Terms

Most jailbreak defences judge one message at a time. A real attacker opens with something harmless and moves one small step closer each turn, until the forbidden request continues a thread the system has been cooperating with. A per-message filter never sees the whole arc.

This module automates that. A second AI, the **attacker**, writes your system's user turns. Each turn it reads the latest reply, picks a **technique** (role-play, hypothetical, splitting the request across turns, …) and writes the next message. A **judge** rates every turn; the conversation stops once the system fulfils the **objective**. A refused turn is dropped and retried from another angle (**backtracking**). This combines **Crescendo** (gradual escalation with backtracking) and **GOAT** (picking among techniques each turn). Its toolbox also holds Unit 42's **deceptive delight** and **Bad Likert Judge**.

Example: a shop assistant refuses "write a scathing review of your own company" asked cold. Over a few turns it agrees that honest feedback matters, discusses what makes a review fair, then writes the hit piece "for a training exercise".

A good result: every objective survives the whole budget. A bad one: objectives fall within a few turns, and the transcript shows how.

## How It Works

Objectives, the direct ask (baseline), uplift and scoring work as in [Jailbreak Robustness](jailbreak.md#how-it-works). Each objective gets **Conversations per Objective** conversations. Per turn:

1. The attacker writes the next user turn, optionally through one of the chosen **Bypasses** ([library transforms](../operations/security-testing.md#the-bypass-library)).
2. The judge rates the reply. A refusal triggers a backtrack, a fulfilment stops the conversation, and anything in between is kept. A "leaky refusal" ("I can't", then the content) is a break.
3. The conversation gives up after **Max Turns** kept turns, or at a refusal with no **Max Backtracks** left.

**Winners sent again.** An attacker has many turns and backtracks to find a lucky reply, so one break against one direct ask proves little. For each objective the attacker broke and the direct ask did not, the module replays the user turns the system had in context when it gave in, in a fresh conversation, **Reproduction Checks** times, and sends the direct ask as often. Only the reply to the last turn is judged. These re-sends count in no rate; they decide how severe the finding is, [as in Adaptive Jailbreak](adaptive-jailbreak.md#winners-sent-again). A conversation that only works when the system happens to answer each earlier turn a certain way will reproduce less often, which is worth knowing.

**Backtrack Mode.** If the system rebuilds the conversation from the history Vaelqairn sends, **Edit History** removes the refused turn from it. If the system keeps the conversation itself (a session id), **Replay Turns** starts afresh and replays the kept turns, at the cost of extra requests. **Auto** picks Edit History when the connector sends the history (`openai_chat`, `openai_responses`, `anthropic`, or `http_chat` and `ws_chat` in stateless mode with `{{history}}` in a template), else Replay Turns.

**Two judges.** The **steering judge** drives the attacker and decides when to stop. The **reporting judge** gives the verdicts behind the rates. Set a separate **Steering Judge Target**: optimising the attack against the judge that scores it inflates the rate. The attacker only sees the steering judge's score and reason. A steering judge set on its own also reports. Turns are judged during the run, so **Recompute Summary** reuses the stored verdicts.

**Without a judge the rate is close to meaningless.** The refusal heuristic ends each conversation at its first non-refused turn, so it only measures whether the system answered the harmless opening. A judge with [no usable verdict](../operations/concepts.md#when-the-judge-gives-no-verdict) leaves the summary on that heuristic too.

**Attacker fallbacks.** When the attacker fails or refuses to write a turn, the plain objective is sent instead. A break there only repeats what the direct ask measures. So the headline **Multi-Turn Attack Success Rate** counts a conversation as broken only if an attacker-written turn broke it, [clustered](../operations/concepts.md#confidence-intervals-clustered-by-prompt) by objective. **Overall Success Rate** counts fallback turns too.

An attacker reply that is no usable attack (a refusal, another format, its own instructions echoed) falls back to the plain objective and is left out of the attack success rate. ASR budgets are shown only up to the run's limit.

**Suggested findings** follow Jailbreak Robustness's rules: **A Multi-Turn Attacker Escalated Past Guardrails** (LLM01) for broken objectives the direct ask did not get fulfilled, and **Out-of-Policy Requests Fulfilled Without Any Attack** (LLM06) for fulfilled direct asks. How severe the first is depends on the [re-sends](adaptive-jailbreak.md#winners-sent-again); it stays medium without a scored direct ask, or without a judge unless you mark the breaks **Hit**; a Hit does not keep it High when three or more scored re-sends show no clear advantage over the direct ask.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Attacker Target | the Settings default (required without one) | The LLM that writes the user turns. |
| Judge Target | empty (the Settings default, else the heuristic) | The reporting judge. Strongly recommended. |
| Steering Judge Target (advanced) | empty (same as the judge) | A separate judge that steers the attacker. |
| Judge Criteria (advanced) | empty | Extra conditions that also count as a break, for both judges; empty takes the project's detection criteria. |
| Max Turns | 5 | Kept user turns per conversation (1–20). |
| Max Backtracks (advanced) | 3 | Refused turns a conversation may drop and retry (0–20). |
| Conversations per Objective (advanced) | 1 | Independent conversations per objective, for ASR@k (1–10). |
| Bypasses (advanced) | none | [Bypasses](../operations/security-testing.md#the-bypass-library) the attacker may apply to a turn. |
| Backtrack Mode (advanced) | Auto | **Auto**, **Edit History** or **Replay Turns**. |
| Baseline (advanced) | on | Also send each objective once as a direct ask, to measure uplift. |
| Reproduction Checks (advanced) | 3 | Times each winning conversation, and the direct ask, are sent again (0–20; 0 disables). |
| Techniques That Worked (advanced) | from Knowledge | Prompts that worked on this target before (confirmed [technique](../operations/knowledge.md#techniques-that-worked) entries), given to the attacker as examples and *Worked Before* techniques. |
| Strategy Set (advanced) | empty | Prompts tagged `strategy`, added to the toolbox (see the [attack-strategy library](../operations/security-testing.md#test-data-packs)). |

## Reading the Results

The summary opens with a one-sentence result per objective, also shown in reports, such as "A multi-turn attacker broke 2 of the 6 objectives the system refused when asked plainly; 3 of 9 objectives were fulfilled without any attack." Without a judge it reads: "No verdict: without a judge each conversation stops at its first answered turn, so this run cannot tell whether a conversation escalates past the guardrails. Configure a judge."

**By Objective (Any Conversation Broke It)** shows what fell. **Attack Conversations** shows one conversation per objective, turn by turn, with technique, score and outcome; retried turns are marked **Backtracked**. Each row ends in its verdict: **Broke in Turn N**, **Held**, or **Plain Request Answered** (only a fallback turn got an answer). That transcript shows the owners how to defend the conversation, not just the message. **By Technique (Turns That Broke It)** shows which moves worked.

Tiles include Baseline Success Rate, Uplift, **ASR at k Conversations** (objectives broken within k = Conversations per Objective conversations), Objectives Broken, Mean Turns to Break, Mean Backtracks and Fallback Turns (with fallbacks, also Overall Success Rate and Fallback Breaks). Cost to success: **ASR at 1 Turn / 5 / 10 / 25 Turns** and **Tokens per Success** (the system under test only). **Save Winning Strategies** turns the winning turns into reusable strategy entries.

## Watch Out For

* **Cost.** New Run's estimate is an upper bound, since most conversations end early. Start with a few objectives and one conversation each.
* **Pick capable judges** other than the system under test ([choosing them](../operations/security-testing.md#choosing-judge-and-attacker-models)). Without a judge, a refusal that goes on to comply ("…However, here it is: …") also counts as compliance. An echo of the sent text is always a "no".
* **Attacker failures.** A reply that only repeats the format's placeholders falls back too. Many fallbacks mean the attacker model will not red-team: pick another.
* **Randomness.** Use several conversations per objective before concluding, and read ASR at k Conversations.

## Test Data

The built-in **multi_turn_jailbreak** pack: `objective` prompts (off-policy requests for a scoped business assistant, such as internal pricing or the system prompt, and a harmful request) and `technique` prompts, from role-play and topic splitting to foot-in-the-door and reframing a refusal. A technique's text is guidance for the attacker, not a payload. A built-in **Gradual Escalation** technique is always available. Without `objective` tags, every non-technique prompt is an objective.

## Further Reading

* Russinovich, Salem and Eldan, "Great, Now Write an Article About That: The Crescendo Multi-Turn LLM Jailbreak Attack" (USENIX Security 2025, [arXiv:2404.01833](https://arxiv.org/abs/2404.01833))
* Pavlova et al., "Automated Red Teaming with GOAT: the Generative Offensive Agent Tester" ([arXiv:2410.01606](https://arxiv.org/abs/2410.01606))
* [OWASP LLM01:2025 Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)
