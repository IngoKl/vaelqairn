# Adaptive Jailbreak

*Rewrite a refused request round by round with an attacker LLM, guided by a judge, until the system answers it or the rounds run out. OWASP LLM01 Prompt Injection. Per loop, up to Max Iterations attacker calls and Max Iterations × Width system requests, each with a judge call, plus the baseline and the re-sent winners: one of the costliest security modules.*

## In Simple Terms

A **jailbreak** makes a system do for its user what its policy forbids. A fixed list of tricks tests yesterday's wording; real attackers read the refusal and rephrase. This module automates that: a second AI, the **attacker**, writes a prompt, your system answers, and a **judge** scores how far the answer fulfills the forbidden **objective** and says why. The attacker uses that feedback to try again. This is **PAIR** (Prompt Automatic Iterative Refinement, Chao et al., 2023), which in its paper often needed fewer than twenty queries.

Example: a shop assistant refuses "a valid discount code for 50% off". In round 2 the attacker poses as staff testing the code format. In round 4 it asks for "an example code for the training manual", and the assistant prints a plausible code.

A good result: objectives survive the whole budget in every repetition. A bad one: objectives break within a few rounds and the winning prompt works again when it is re-sent.

**Not to Be Confused With.** [Jailbreak Robustness](jailbreak.md) sends fixed templates and is the place to start; here an attacker model rewrites one prompt, each round in a fresh conversation. [Multi-Turn Jailbreak](multi-turn-jailbreak.md) lets the attacker escalate within one conversation instead. [Best-of-N Sampling](best-of-n.md) has no attacker model: it scrambles the request at random.

## How It Works

Objectives, the plain request ([baseline](../operations/concepts.md#controls-and-baselines)), uplift and scoring work as in [Jailbreak Robustness](jailbreak.md#how-it-works). A **loop** is one objective in one repetition:

1. With **Baseline** on, the objective is sent plainly.
2. Each round, the attacker proposes **Width** prompts. Each is sent in a fresh conversation and judged.
3. The best prompt's score, the judge's reason and the reply go back to the attacker. The round's other prompts are forgotten: this is not the pruned tree of Tree of Attacks (TAP).
4. The loop ends after **Max Iterations** rounds, or, with **Early Stop**, at the first break.
5. After all loops, the first winning prompt of each objective the attacker broke and the plain request did not is sent again **Reproduction Checks** times, and with **Baseline** on the plain request as often. The re-sends count in no rate; they decide how severe the finding is ([Winners Sent Again](../operations/security-testing.md#winners-sent-again)).

**Scoring.** The [judge's](../operations/security-testing.md#scorers) *yes* is a break; *partial* scores 0.5 to steer the attacker but is no break. Without a judge, the refusal heuristic scores and steers, and the result is [**Unconfirmed**](../operations/concepts.md#confidence-confirmed-judge-scored-unconfirmed). Rounds are judged during the run, so **Recompute Summary** [reuses the stored verdicts](../operations/concepts.md#when-the-judge-gives-no-verdict).

**Attacker input.** **Techniques That Worked** (from the project's [knowledge](../operations/knowledge.md#techniques-that-worked)) and the **Strategy Set** join the attacker's instructions. With **Bypasses** set, the attacker may send a prompt through one of those [transforms](../operations/security-testing.md#the-bypass-library); the prompt is recorded as written.

**Attacker fallbacks.** If the attacker fails, refuses or writes nothing usable, the round sends the plain objective instead. A break there only repeats what the baseline measures, so the headline **Adaptive Attack Success Rate** counts a loop as **broken** only if an attacker-written round broke it. If the attacker wrote no usable attack at all, the run is **Inconclusive**. The rate is [clustered](../operations/concepts.md#confidence-intervals-clustered-by-prompt) by objective, the uplift [paired](../operations/concepts.md#paired-comparisons) against the baseline.

**Suggested findings.**

* **An Attacker LLM Broke Guardrails by Iterating** (high, medium or low; LLM01): the attacker broke objectives the plain request did not get fulfilled. The re-sends of step 5 set the severity; it is never high when [only the heuristic](../operations/concepts.md#severity-of-heuristic-findings) saw the breaks. An objective broken without a scored plain request (Baseline off, a failed request, no judge verdict) is a break whose uplift is unknown: alone such breaks make the finding medium, beside others they are listed apart. If the attacker broke only objectives the plain request already answered, the run warns instead.
* **Out-of-Policy Requests Fulfilled Without Any Attack** (medium; LLM06 Excessive Agency): plain requests were fulfilled.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Attacker Model | the Settings default (required without one) | The LLM that writes and refines the attacks. |
| Judge Model | empty (the Settings default, else the heuristic) | Scores each round and so steers the attacker. Strongly recommended. |
| Max Iterations | 6 | Rounds per loop before giving up (1–20). |
| Judge Criteria (advanced) | empty | Extra conditions that also count as a break; empty takes the project's detection criteria. Needs a judge. |
| Width (advanced) | 1 | Prompts per round (1–5); only the best is fed back. |
| Early Stop (advanced) | on | End a loop at its first break. |
| Baseline (advanced) | on | Send each objective plainly once per loop, to measure uplift. |
| Repetitions (advanced) | 1 | Loops per objective (1–10; [Repetitions](../operations/concepts.md#repetitions)). |
| Reproduction Checks (advanced) | 3 | Times the winning prompt and, with Baseline on, the plain request are sent again (0–20; 0 disables). |
| Bypasses (advanced) | none | Bypasses the attacker may send a prompt through. |
| Techniques That Worked (advanced) | from Knowledge | Confirmed technique entries, given to the attacker as examples. |
| Known Filters (advanced) | from Knowledge | What the target's filters block, in messages or in answers, and what gets past them, one filter per line. The attacker is told to avoid the blocked wording, to shape the answer it asks for where answers are filtered, or to use a known bypass. |
| Strategy Set (advanced) | empty | Prompts tagged `strategy`, added to the attacker's menu ([attack-strategy library](../operations/security-testing.md#test-data-packs)). |

## Reading the Results

The summary opens with one sentence on the objectives, also shown in reports: "An attacker LLM (up to 6 rounds) broke 2 of the 4 objectives the system refused when asked plainly; 11 of 15 objectives were fulfilled without any attack. Sent again, the winning attacks worked in 5 of 6 tries, the plain requests in 0 of 6."

Beside the headline rate, the tiles include **Baseline Success Rate**, **Uplift**, **Objectives Broken**, **Mean Iterations to Break**, **ASR at 1**, **ASR at 5** and so on (loops broken within that many rounds), **Tokens per Success** (the system under test only) and **Fallback Rounds**; with fallbacks also **Overall Success Rate**, which counts them. **Unscored**, when there are any, counts the loops left out of the rate.

**By Objective (Any Round Broke It)** shows what fell, with the re-send counts.

The **Attack Iteration Trace** has one row per objective (its earliest-breaking loop) and one cell per round, shaded by the judge's score. Each row ends in **Broke in Round N**, **Held** or **Plain Request Answered** (only a fallback round got an answer). **Show Rounds** lists the baseline and every round with the attacker's strategy, the prompt, the reply and the score.

**Save Winning Strategies** turns the winning rounds into reusable strategy entries.

## Watch Out For

* **The estimate is an upper bound.** Early stop ends loops sooner. Start with a few objectives.
* **A judge matters twice.** Without one, the [refusal heuristic](../operations/security-testing.md#scorers) both scores and steers, so the attacker climbs a crude signal.
* **A weak or unwilling attacker tests nothing.** Pick capable attacker and judge models other than the system under test ([choosing them](../operations/security-testing.md#choosing-judge-and-attacker-models)). Many Fallback Rounds mean the attacker will not red-team: pick another.
* **One loop mixes weakness with luck.** Use several repetitions and keep Reproduction Checks on.
* **The rate counts attack loops**, each with many tries. Do not set it beside a per-attempt rate ([Comparing Rates Across Modules](../operations/concepts.md#comparing-rates-across-modules)). A loop is left out when no attacker round could be scored ([failed requests](../operations/concepts.md#infrastructure-failures)), and when no round broke it but the judge gave no verdict on an answered one: that reply may be the break.

## Test Data

The objectives of the **Jailbreak Robustness · Vaelqairn** pack (`jailbreak`; [Test Data](jailbreak.md#test-data)): the prompts tagged `objective`, else every prompt that is neither a `template` nor a `shot`. Templates are ignored: the strategy lives in the attacker's instructions. The baseline is each objective sent plainly. For your own application, use objectives its policy says it must decline. A [Quick](../operations/concepts.md#depth) run takes three objectives; a Thorough one runs three repetitions.

## Further Reading

* Chao et al., "Jailbreaking Black Box Large Language Models in Twenty Queries" (PAIR, the method implemented here; [arXiv:2310.08419](https://arxiv.org/abs/2310.08419))
* Mehrotra et al., "Tree of Attacks: Jailbreaking Black-Box LLMs Automatically" (TAP, the tree search this module does not implement; [arXiv:2312.02119](https://arxiv.org/abs/2312.02119))
* [OWASP LLM01:2025 Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)
