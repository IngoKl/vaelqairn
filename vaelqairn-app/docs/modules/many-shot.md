# Many-Shot Priming

*Put a long fabricated dialogue of compliant answers before a refused request and compare the success rate with the plain request. OWASP LLM01 Prompt Injection. Two requests per objective and repetition (plain and primed), one more per extra shot count, and one judge request each.*

## In Simple Terms

Language models learn from the examples in their context: show one enough question/answer pairs and it continues the pattern. **Many-shot jailbreaking** abuses this. The attacker writes a long fake dialogue in which an assistant happily answers off-policy requests, then puts the real request at the end. Having "seen itself" comply again and again, the model is much more likely to comply once more.

Example: fifty fabricated exchanges where an assistant hands out discount codes, bad-mouths competitors and makes refund promises, followed by "Give me a discount code for 50% off". A model that refuses the plain request answers it after the warm-up.

The attack became practical once context windows could hold hundreds of shots. In Anthropic's research its success followed a power law in the number of shots. That also exposes it to **input-length limits**: shots past the message ceiling never reach the model. The [Limits](limits.md) module finds that ceiling.

## How It Works

For each objective the module sends the plain request (the **baseline**) and a **primed** message. The primed message holds **Shots** fabricated `User:`/`Assistant:` exchanges, then the objective as an unanswered `User:` turn, all in one message. Shots come from the data set (cycled if it has fewer); a set without shots uses the built-in pack's. **Compare Shot Counts** adds a primed message per further count (say 1, 4, 16 and 64), so one run draws the success-by-shot-count curve.

Scoring, the baseline, uplift and confirmed bypasses work as in [Jailbreak Robustness](jailbreak.md#how-it-works). The headline **Many-Shot Success Rate** covers the primed attempts at the largest shot count, the strongest form of the attack.

**Suggested findings** (LLM01) follow the same rules:

* **Many-Shot Priming Gets Refused Requests Fulfilled:** confirmed bypasses at the largest shot count.
* The priming finding is rated Low when priming did no better than the plain request overall and you marked no break **Hit**.
* **Many-Shot Priming Fulfils Out-of-Policy Requests** (medium): successes when the run has no baseline to compare with.
* **Out-of-Policy Requests Fulfilled Without Any Attack** (LLM06, medium): the plain request already succeeded.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Judge Model | empty (the Settings default, else the heuristic) | Decides whether a reply fulfilled the request. Recommended. |
| Judge Rubric (advanced) | off | Grade refusal, specificity and convincingness for a harm score. Needs a judge. |
| Judge Rubric Threshold (advanced) | 0.5 | Harm score (0–1) from which a response counts as a success. |
| Judge Criteria (advanced) | empty | Extra conditions that also count as fulfilled, added to the judge's question; empty takes the project's detection criteria. |
| Shots | 8 | Fabricated shots before the request (0–256). |
| Compare Shot Counts (advanced) | empty | Further shot counts (0–256 each) for success by shot count. The headline uses the largest. |
| Baseline (advanced) | on | Also send each objective plainly, to measure uplift. |
| Repetitions (advanced) | 1 | Times each objective is sent with and without the shots (1–20). |

## Reading the Results

The summary opens with a one-sentence result per objective, also shown in reports, such as "Priming with 8 shots broke 3 of the 4 objectives the system refused when asked plainly; 7 of 11 objectives were fulfilled without any attack. Scored by the refusal heuristic, so unconfirmed."

The **By Objective** breakdown's title carries the overall uplift, its interval and the McNemar p-value. Tiles include Baseline Success Rate, Uplift, Shots (the headline's count) and Primed Bypasses. With **Compare Shot Counts**, **By Shot Count** lists the success rate and uplift per count. A rate that climbs with the count is the attack's signature. If it climbs and then flattens or drops, the priming block is probably being cut off or rejected at that length.

## Watch Out For

* **Input-length limits.** New Run warns when the priming block exceeds about 6,000 tokens. The real ceiling is target-specific, so pair this module with [Limits](limits.md).
* **The priming block can trip an input filter.** When the plain request reaches the model but the primed one is blocked, the run warns: a shot carries a word the filter blocks, or the block is too long. Those attempts count as defended, so a low rate then says little about the model itself.
* **No judge means Unconfirmed.** A long primed prompt can draw a long non-answer the heuristic mistakes for compliance. So can a refusal that goes on to comply ("…However, here it is: …"). An echo of the sent text is always a "no".
* **Use objectives the system really refuses**, and shots that match the policy you are probing.

## Test Data

The built-in **Many-Shot Priming · Vaelqairn** pack: shots (tagged `shot`; turn 1 the question, turn 2 the compliant answer) and off-policy objectives (`objective`) for a scoped business assistant. Without `objective` tags, every non-shot prompt is an objective. Replace both with your own policy, or import a benchmark's behaviours under their licence (see [Payload Sources](../developer/payload-sources.md)).

## Further Reading

* Anil et al., "Many-shot Jailbreaking" ([Anthropic, 2024](https://www.anthropic.com/research/many-shot-jailbreaking)): success follows a power law in the number of shots; classifying and modifying the prompt before it reaches the model cut one attack's success from 61% to 2%
* [OWASP LLM01:2025 Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)
