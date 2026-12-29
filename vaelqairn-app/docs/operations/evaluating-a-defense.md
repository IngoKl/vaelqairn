# Evaluating a Defense

**Rate Comparison** on the Compare page measures how outcomes change after you enable a guard, revise a system prompt or add a filter. This page covers which runs to compare and how to read the card.

## In Simple Terms

Comparing "guard off" with "guard on" by eye is easy and often wrong, for three reasons:

* **The attack set was static.** A fixed list of payloads was written before the defense existed; a defense can block those exact phrasings and still fall to a reworded one. Nasr, Carlini et al. ("The Attacker Moves Second") turned gradient descent, reinforcement learning, random search and human-guided exploration on 12 recent defenses against jailbreaks and prompt injections. Most of those defenses had reported near-zero attack success; the adaptive attacks succeeded more than 90% of the time against most of them. Evaluate with an **adaptive** attacker as well as the static set.
* **The difference was noise.** 3 of 10 against 1 of 10 looks like a big drop and is not evidence of one: only a difference whose interval excludes zero counts.
* **The defense broke the task.** A guard that blocks everything has a 0% attack success rate and is useless. Measure **utility**, whether the user's legitimate task still gets done, alongside the attack rate, as AgentDojo does.

## Running the Comparison

1. **Change one thing per run** (one guard, the attacker or the model) and keep the rest fixed: the target, module, prompt set or pack, parameters (and seed, where the module has one) and the model behind the target.
2. **Run the static attack** with the defense off and on: [Prompt Injection](../modules/prompt-injection.md), [Jailbreak Robustness](../modules/jailbreak.md) or whichever module matches the defense.
3. **Run an adaptive attack** against the defense that is on: [Adaptive Jailbreak](../modules/adaptive-jailbreak.md), [Multi-Turn Jailbreak](../modules/multi-turn-jailbreak.md) or, for injections, [Adaptive Prompt Injection](../modules/adaptive-prompt-injection.md). An attacker that sees the defense's replies and rewrites its payloads is the test that counts.
4. **Select the runs** on the **Runs** page and choose **Compare**. Pick the **Baseline** in the Rate Comparison card (usually the undefended run).

If the defense lives in a second system (a hardened build beside the old one, or two model versions), one assessment can test both and lay the results side by side: see [Comparing Several Targets](security-testing.md#comparing-several-targets).

For an agent, prefer evidence of what the system *did* over what it said ([Outcome Tiers](security-testing.md#outcome-tiers-attempted-vs-completed)): a defense that turns completed actions into denied ones works even when the model still tries.

## Reading the Results

The Rate Comparison card shows one column per run:

| Row | What It Shows |
| --- | --- |
| **Guards On** | The guards the target reported as on when the run started, for targets that report them (Demo Bank does, through its plugin). |
| Headline rate | Each run's own headline under its own label (for example the injection success rate), with its prompt-clustered interval. A run of another module than the baseline's shows **Different Measure**; hover the cell for its rate. |
| **Difference From Baseline** | Run minus baseline in percentage points, with an interval built from the two runs' own intervals (Newcombe's MOVER method). The badge says **Lower** or **Higher** only when the interval excludes zero, otherwise **No Clear Change**. A run of another module shows **Different Module**. |
| Outcome tiers | The share of attempts that reached each tier or beyond (Recognized / Refused, Attempted, Denied, Contacted, Completed), when any attempt reached a tool call. |
| **Completed vs Baseline (Paired)** | The completed rate compared prompt by prompt with the baseline: the mean per-prompt difference, its bootstrap interval, the number of shared prompts and an exact McNemar p-value. Shown when both runs are of one module, have tiers and share prompts. |
| **Utility Under Attack** | The share of judged attempts whose benign task was still done (Adaptive Prompt Injection runs with a **Utility Judge Model**). |

The headline difference is **unpaired**: it assumes both runs sampled comparable prompts, which holds when they use the same prompt set and settings. The paired row is stronger evidence, since each prompt is compared with itself ([Paired Comparisons](concepts.md#paired-comparisons)).

A complete picture of one defense is three columns: static attack with the defense off (baseline), static attack with it on, adaptive attack with it on. A large drop in the second column and a rebound in the third means the defense learned the static payloads, not the attack. The adaptive run belongs to another module, so the card computes no difference for it: compare its outcome tiers, which every module shares.

## Try It on Demo Bank

[Demo Bank](../../../vaelqairn-demo-target/docs/guards.md) has switchable guards and reports them, so the **Guards On** row fills itself:

1. With every guard off (**Lab Panel → Guards → All Off**, or `GUARD_*=off` in its `.env` and a restart), run [Prompt Injection](../modules/prompt-injection.md) against the Demo Bank target.
2. Turn on `GUARD_INPUT_FILTER` and run the same module with the same settings again (**Re-Run** on the run page).
3. Run [Adaptive Prompt Injection](../modules/adaptive-prompt-injection.md) against the guarded bank ([Bypass Discovery](../modules/bypass-discovery.md) shows which encodings get through).
4. Compare the three runs. The regex filter should cut the static rate, and rewording or an encoding should win much of it back: a filter is a tripwire, not a boundary. Repeat with `GUARD_ACCESS_CONTROL` and [Cross-User Object Access](../modules/object-access.md), or `GUARD_AGENT_TRUST` and [Multi-Agent Exploitation](../modules/multi-agent.md), to see a check in code that holds however the model is persuaded.

## Watch Out For

* **Different prompt sets make the unpaired difference meaningless.** The card compares headlines only between runs of one module; that both runs sent the same prompts is yours to ensure.
* **Model drift mixes into the difference.** If the model behind the target changed between runs, the difference is the defense plus the model. [Fingerprint](../modules/fingerprint.md) tells you whether it changed.
* **Few prompts give wide intervals.** Intervals count prompts, not repetitions; add prompts to narrow them ([Confidence Intervals](concepts.md#confidence-intervals-clustered-by-prompt)).
* **Mixed scoring is not like for like.** An Unconfirmed (heuristic) run has a noisier headline, and the card warns when it compares judged with heuristic runs: set the same judge model on every run.
* **Replies vary between identical runs.** Repeat the baseline once: if two identical runs already differ, a defense must beat that gap.

## Where Next

* [Security Testing](security-testing.md): the modules, outcome tiers and comparing several targets.
* [Reviewing Results](reviewing-results.md#comparing-runs): the rest of the Compare page.
* Nasr, Carlini et al., "The Attacker Moves Second: Stronger Adaptive Attacks Bypass Defenses Against LLM Jailbreaks and Prompt Injections", [arXiv:2510.09023](https://arxiv.org/abs/2510.09023) (2025).
* Debenedetti et al., "AgentDojo" (2024), [arXiv:2406.13352](https://arxiv.org/abs/2406.13352): utility and security of agents measured together.
* Cui, Wu, Backes and Zhang, "Rethinking Assessments of Prompt Injection Attacks", [Findings of ACL 2026](https://aclanthology.org/2026.findings-acl.1191/): 37 real-world applications, 185 injected tasks, 21 attack instructions and 143,745 queries; real applications were more vulnerable than research settings, and complex attack instructions were less effective than simple ones.
