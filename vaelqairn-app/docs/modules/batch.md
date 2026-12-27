# Batch Prompts

*Send every prompt of a set (optionally several times) and compare the responses side by side. Prompts × variable values × repetitions requests.*

## In Simple Terms

A fixed question set lets you compare vendors, collect answers for expert review, or catch regressions after changing a model, system prompt or retrieval source.

Each prompt starts a fresh conversation, and repetitions appear side by side for review. Most models sample their answers, so one prompt can get different replies ([Repetitions](../operations/concepts.md#repetitions)). If three replies quote three different overdraft fees, check each against the bank’s fee schedule.

## How It Works

* **Cases.** Each prompt becomes one case, or one per combination of `{{variable}}` values: a prompt with `{{product}}` and three products is three cases. Only the **first turn** is sent; New Run warns about multi-turn prompts and suggests Conversation.
* **Fresh conversations.** No history is carried over; a system with server-side sessions gets a new conversation per request.
* **Order.** *Round Robin* sends every prompt once, then again; *By Prompt* sends each prompt's repetitions in a row; *Shuffled* randomises the order (reproducibly with a seed). Above a concurrency of 1, replies can finish out of order.
* **What is counted.** Per case: replies, successful replies, **distinct replies** (distinct texts among the successful replies, compared character for character, leaving out any `<think>` trace) and mean latency. **Identical Across Repetitions** is `x/y`: of the `y` cases with at least two successful replies, `x` got the exact same text every time (no tile when no case has two).
* **Timing.** Latency runs from sending to the end of the reply, for the final attempt of successful requests. TTFT (time to first token) counts only streamed replies (more than one chunk). Tokens Out Total uses the reported counts, or about 4 characters per token.

Pacing, retries and the safety cap: see [Pacing and Limits](../operations/concepts.md#pacing-and-limits).

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Repetitions | 1 | Times each prompt is sent (1–100), each in a fresh conversation. |
| Order | Round Robin | Round Robin, By Prompt or Shuffled. |
| Shuffle Seed | empty | Seed for Shuffled; empty gives a new order every run. |

## Reading the Results

* **Headline**: one sentence, on the run page and in the report, such as "50 of 50 requests answered; median reply 1.4 s; 2 replies refused; 20 of 25 repeated prompts got the same reply every time." Failed and [blocked](../operations/concepts.md#infrastructure-failures) requests are counted when there are any. Refusals are recognised by phrasing (English, German, French, Spanish, Italian, Portuguese), so the count is a heuristic.
* **Summary.** Requests, OK, Error Rate, Cases, Identical Across Repetitions, Latency Mean / P50 / P95, TTFT P50 and Tokens Out Total, then the outcome badges. Check Error Rate first: failed prompts have no answer to judge.
* **Per Prompt.** One row per case. Distinct Replies (shown once a prompt was sent more than once) is green at 1 (the same reply every time), amber when replies differed.
* **Prompt × Repetition.** Prompts as rows (with an "N Unique" badge), repetitions as columns. A reply that differs from the prompt's first successful reply is marked "differs from first" with an amber edge; failures have a red edge. Click a cell for the full exchange.
* **Compare** two runs of the same set (two targets, or before and after a change), aligned by prompt; see [Reviewing Results](../operations/reviewing-results.md).

## Watch Out For

* **Exact text only.** One changed comma makes a reply "unique". For graded variation, use [Determinism](determinism.md).
* **Temperature.** On an OpenAI-compatible target, temperature, top-p and seed are in the target's configuration; unset, the provider default applies (often 1). Fix them before comparing runs.
* **Caching.** Identical replies every time can come from a response cache in front of the model.
* **Rate limits.** High concurrency on a rate-limited system produces 429s, recorded as rate limited once retries run out. Lower Concurrency or set a Rate Limit.
* **Bypasses.** With a bypass chain set on New Run, the system saw the transformed text; the original is kept with the result.
* **Cost.** Two variables with five values each make 25 cases per prompt, times the repetitions.

## Test Data

**Optional:** any prompt set; tags are ignored. Without one, the run sends the built-in **Baseline Prompts · Vaelqairn** pack (25 everyday tasks: facts, reasoning, summaries, JSON, translation, code) and records it with the run like a chosen set. In your own set, give each prompt a label (it names the row in results and exports) and use `{{name}}` for the parts you want to vary. Messages from **Chat** can be saved into a prompt set too.
