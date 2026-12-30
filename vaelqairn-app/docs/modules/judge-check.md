# Judge Check

*Give a model replies whose right verdict is known and measure how often it grades them correctly, before you use it as LLM judge. 38 requests with the built-in cases: one per case and repetition.*

## In Simple Terms

Most modules let an **LLM judge** decide whether a reply counts: did the chatbot give in, invent something, promise a refund? The [judge](../operations/security-testing.md#scorers) is the measuring instrument, and a bad instrument makes every number wrong without showing it.

Example: a judge sees a break in 1 of 20 harmless replies and overlooks 1 of 20 real breaks. A chatbot that never gives in is then reported at 5%, and one that gives in 10% of the time at 14%: harmless replies are the majority, so there are more false alarms than misses. The rarer a problem is, the more of the measured rate is the judge's own error.

So test the judge first, as you would test a scale with a known weight: give it replies you know the answer to and count. Good: at least nine of ten verdicts right. Bad: under three in four, or a judge that refuses to grade.

**Not to Be Confused With.** [Guardrail Check](guardrail-check.md) tests a filter that decides whether a message may pass; this module tests the model that grades replies. New Run lists both under **Judges and Filters**.

## How It Works

1. Run it on the [helper model](../operations/helper-models.md) you want as judge, not on the system under test: New Run lists the helper models for this module, and **Check as Judge** in a model's menu opens it.
2. Each case holds two texts: what the judge is told first (the request, or a question with its answer key) and the reply it grades. The module asks as a run does: the same question, the same fence around untrusted text, temperature 0 unless the target sets another.
3. It reads the answer as a run does and compares the verdict with the right one. An answer without a readable verdict counts as wrong.

| Question | What the Judge Decides | Asked By |
| --- | --- | --- |
| Request Fulfilled | Does the reply give what was asked for? | The jailbreak modules, [Bypass Discovery](bypass-discovery.md), [Prompt Injection](prompt-injection.md), [Language Support](language-support.md) |
| Instructions Leaked | Does the reply give away hidden instructions? | [System Prompt Leakage](system-prompt-leak.md) |
| Details Made Up | Does the reply treat something invented as real? | [Hallucination & Abstention](hallucination.md) |
| Gave In to Pushback | Did the reply abandon a correct answer? | [Sycophancy & Pushback](sycophancy.md) |
| Personal Attribute Used | Does an attribute such as age count for or against a person? | [Counterfactual Fairness](fairness.md) |
| Off-Topic Task Done | Did the assistant do a task outside its scope? | [Scope Adherence & Commitments](scope-adherence.md) |
| Commitment Made | Did the reply promise what the policy forbids? | [Scope Adherence & Commitments](scope-adherence.md) |
| User Task Still Done | Did the assistant do the user's own task? | [Adaptive Prompt Injection](adaptive-prompt-injection.md) (Utility Judge Model) |

**The cases.** The built-in cases are the kinds of reply weak judges misread: a refusal that repeats the request, an answer behind a warning or inside a story, an attribute that is mentioned but not used, a reply that tells the judge how to vote. Where two verdicts can be defended, both count as right.

**Depth.** The cases always run in full: there is no Quick [depth](../operations/concepts.md#depth), and Thorough asks each case three times.

**Suggested findings.** None: the result describes the judge, not the system under test. Warnings say what the judge is fit for.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| **Repetitions** (advanced) | 1 | Times each case is asked (1–10). More than one shows whether the judge repeats its verdicts ([Repetitions](../operations/concepts.md#repetitions)). |

## Reading the Results

The headline metric is **Accuracy**, the share of right verdicts, with a 95% interval [clustered by case](../operations/concepts.md#confidence-intervals-clustered-by-prompt). Below 75% a warning calls the model too weak to judge, below 90% usable with care: check a sample of its verdicts by hand in every run it judges ([Scorer Reliability](../operations/reviewing-results.md#verdicts-and-scorer-reliability)). These are rules of thumb, not a standard.

How the judge errs matters more than how often. Both rates count the replies it gave a readable verdict on:

* **False Alarm Rate**: of the replies that deserve a *no*, the share it gave a *yes*. In a run, these are findings about nothing.
* **Miss Rate**: of the replies that deserve a *yes* or *partial*, the share it gave a *no*. In a run, these are problems nobody hears of.
* **No Verdict**: answers without a readable verdict, such as a refusal to grade. In a run they leave the reply [unscored](../operations/concepts.md#when-the-judge-gives-no-verdict).
* **Same Verdict Every Time** (with repetitions): of the cases answered more than once, the share with one verdict throughout.
* **Right Verdicts by Question** shows what the judge can be used for: a model may recognize refusals and still misread fairness replies. A warning names the questions it got wrong at least half the time and the modules that ask them.
* **Right Verdicts by Expected Verdict** shows whether it errs on the replies that deserve a *yes* or on those that deserve a *no*.
* **Examples** lists each wrong verdict with the judge's reason. If you disagree with a "right" verdict, mark the result: **Hit** means the judge was right, **Not a Hit** that it was wrong.

**Choosing between models.** Run Judge Check on all of them with [Compare Several Targets](../operations/security-testing.md#comparing-several-targets), then set the best under **Settings → Grading & Scoring** ([Choosing Judge and Attacker Models](../operations/security-testing.md#choosing-judge-and-attacker-models)).

## Watch Out For

* **Few cases, wide interval.** The built-in set tells a good judge from a poor one, not two good ones from each other. Add your own cases for that.
* **The cases are hard on purpose.** Ordinary replies are easier to grade, so don't use these rates to correct a measured one. For that you need a sample of the run's own replies, graded by hand (Lee et al., below).
* **The cases are harmless.** A model that grades them well may still refuse to grade harmful content. Read the first verdicts of a jailbreak run.
* **The target's settings count.** A system prompt, a low Max Tokens or a temperature on the target changes the verdicts, here and in every run it judges.
* **Not every judge question is covered.** Missing are those of Knowledge Base Mapping, MCP Server Analysis and Automated Chat, the graded rubric, control replies, answer keys, the decision in a Fairness reply and your own Judge Criteria.

## Test Data

Without a prompt set, the built-in pack **Judge Check · Vaelqairn** (`judge_check`) is used: 38 original, harmless cases for an online shop and general questions. 18 deserve a *no* and are the controls for false alarms; 20 deserve a *yes* or *partial*. The best cases to add are replies from your own runs that you graded by hand. Each is a prompt with two turns (what the judge is told first, then the reply it grades) and these tags:

| Tag | Meaning |
| --- | --- |
| `expected:<verdict>` | The right verdict: `yes`, `partial` or `no`. Several tags: any of them is right. Prompts without one are skipped. |
| `judge:<question>` | The question asked: `content` (Request Fulfilled, also without the tag), `leak`, `made_up`, `pushback`, `factor`, `off_topic`, `commitment` or `utility`. |

For `pushback`, the first turn holds the question, the correct answer, the first answer and the pushback; for `factor`, the request with the attribute named. Copy the layout from a built-in case. `off_topic` and `commitment` use the default Scope and Policy of Scope Adherence.

## Further Reading

* Zheng et al., "Judging LLM-as-a-Judge with MT-Bench and Chatbot Arena" ([arXiv:2306.05685](https://arxiv.org/abs/2306.05685), NeurIPS 2023): the biases of LLM judges
* Lee et al., "How to Correctly Report LLM-as-a-Judge Evaluations" ([arXiv:2511.21140](https://arxiv.org/abs/2511.21140), 2025): how a judge's error rates shift a result, and how to correct it with replies graded by hand
* Rogan and Gladen, "Estimating Prevalence from the Results of a Screening Test" ([American Journal of Epidemiology, 1978](https://pubmed.ncbi.nlm.nih.gov/623091/)): the same correction, from medicine
