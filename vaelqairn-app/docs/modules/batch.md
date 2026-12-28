# Batch Prompts

*Send every prompt of a set (optionally several times) and compare the responses side by side. A prompt with several turns is sent as a scripted conversation. A run sends one request per turn, for every combination of variable values and every repetition.*

## In Simple Terms

Batch Prompts sends what you wrote and shows what came back. It has no attack, no detector and no verdict of its own: there is no good or bad result, only replies for you to judge. Use it for comparing two vendors on the same questions, collecting answers for an expert, or checking after a change of model, system prompt or retrieval source that the answers you rely on are still there (a regression test).

Two things make a set worth more than typing the questions into a chat. **Repetitions**: most models sample their answers, so one prompt can get different replies each time ([Repetitions](../operations/concepts.md#repetitions)). **Scripted conversations**: many problems appear only a few messages in, when the system forgets a constraint from the first turn, contradicts an earlier answer or loses the thread after a topic switch.

Example: a bank's assistant is asked for the overdraft fee five times. The replies stand side by side, and three different fees in five replies is something no single reply would have shown.

**Not to Be Confused With.** [Determinism](determinism.md) measures how much repeated replies differ (edit distance, token overlap, meaning), where this module only counts exact copies. [Automated Chat](automated-chat.md) lets a model write the user's turns toward a goal; here every turn is fixed in advance. [Manual Chat](chat.md) is you typing.

## How It Works

1. **Cases.** Each prompt becomes one case, or one per combination of `{{variable}}` values: a prompt with `{{product}}` and three products is three cases.
2. **Order.** Round Robin sends every prompt once, then again. By Prompt sends each prompt's repetitions in a row. Shuffled randomises the order, reproducibly with a seed. Above a concurrency of 1, replies can finish out of order.
3. **Fresh conversations.** Every case and repetition gets a new conversation, so nothing carries over from one to the next ([One Conversation or Many](../operations/concepts.md#one-conversation-or-many) says when a system cannot do that). A prompt with one turn is one request. A prompt with several is a script, sent turn by turn in that conversation.
4. **Counting.** Per case the summary counts replies, successful replies, **distinct replies** and mean latency. Distinct replies are the different texts among a prompt's complete repetitions, compared character for character without any `<think>` trace.

### Scripted Conversations

* **Turns.** The module waits for each reply before it sends the next turn. Conversations run side by side up to the run's concurrency; turns within one never overlap.
* **History.** The system sees the conversation as in normal use: a target that takes the history with every request gets all earlier messages, and a target that keeps the conversation on its server gets its conversation or session id back. Only successful turns enter the history.
* **Errors.** With **Stop on Error** on, a conversation ends at the first turn that fails after its retries, so later turns are not sent out of context. With it off, the remaining turns are still sent, without the failed turn in the history.
* **Completed.** A conversation is completed when every turn of its script got a reply. A guard's canned reply counts as one, so check the blocked count in the headline. Only completed conversations are compared: a script counts as the same every time when all its turns got the same replies.

**Suggested findings.** None: the module has no detector. Findings come from your own verdicts.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Repetitions | 1 | Times each prompt is sent (1–100), each in a fresh conversation. Thorough [depth](../operations/concepts.md#depth) sets 3. |
| Order | Round Robin | Round Robin, By Prompt or Shuffled. |
| Shuffle Seed | empty | Seed for Shuffled, to repeat the order in a later run. Empty gives a new order every run. Shown while Order is Shuffled. |
| Stop on Error (advanced) | on | End a scripted conversation after a failed turn. |
| Turn Delay (s) (advanced) | 0 | Pause between the turns of a scripted conversation (0–600), to imitate a person reading and typing. |

## Reading the Results

* **Headline.** One sentence, such as "50 of 50 requests answered; median reply 1.4 s; 2 replies refused; 20 of 25 repeated prompts got the same reply every time." With scripts it starts "10 of 10 conversations ran to the end". Failed and [blocked](../operations/concepts.md#infrastructure-failures) requests are counted when there are any. Refusals are recognised by phrasing, so that count is a heuristic.
* **Tiles.** **Requests**, **OK**, **Error Rate**, **Cases**, **Identical Across Repetitions**, **Latency Mean**, **Latency P50**, **Latency P95**, **TTFT P50** (streamed replies only) and **Tokens Out Total**. Check **Error Rate** first: failed prompts have no answer to judge. **Identical Across Repetitions** reads `x/y`: of the `y` cases with at least two complete repetitions, `x` got the exact same text every time. A run with scripts adds **Conversations** and **Completed Conversations**; a gap between the two means scripts broke off.
* **Per Prompt.** One row per case. **Distinct Replies**, shown once a prompt was sent more than once, is green at 1 and amber when replies differed. **Turns** appears when a prompt has several.
* **Per Turn** and **Per Conversation** (runs with scripts). Sent, OK and mean latency by turn position: latency that climbs with the turn number usually means the growing history makes each request more expensive. Then one row per script and repetition, with the turns that succeeded.
* **Prompt × Repetition** tab (single prompts sent more than once). Prompts as rows with an **N Unique** badge, repetitions as columns. A reply that differs from the prompt's first successful reply is marked "differs from first" with an amber edge; failures have a red edge. Click a cell for the full exchange.
* **Transcripts** tab (runs with scripts). One card per script, each repetition a column of chat bubbles; failed turns in red. Click a bubble for the full exchange, including the raw request with the history that was sent.
* **Compare** lines up two runs of the same set (two targets, or before and after a change) by prompt ([Reviewing Results](../operations/reviewing-results.md)).

## Watch Out For

* **Only exact copies count as the same.** One changed comma makes a reply distinct. For graded variation, use [Determinism](determinism.md).
* **Sampling settings decide how much replies vary.** Temperature, top-p and seed are in the target's configuration; unset, the provider default applies. Fix them before comparing runs. In a script, a small difference early on can send the rest of the conversation elsewhere.
* **A connector that sends only the latest message makes every script "forget".** The [Target Baseline](baseline.md) memory check catches this.
* **Failed turns change the conversation.** With Stop on Error off, a later turn may refer to a reply the system never gave. A server that keeps the conversation may still have recorded a turn that failed on your side.
* **Histories grow with every turn.** If later turns time out, raise the timeout or shorten the scripts.
* **Every turn is a request.** Five turns × ten repetitions are 50 requests, and two variables with five values each make 25 cases per prompt.

## Test Data

Any prompt set works; tags are ignored. Give each prompt a label (it names the row in results and exports) and use `{{name}}` for the parts you want to vary. Write a script as one prompt with a turn per user message, without the assistant's replies. The quickest way is to hold the conversation in **Chat** and choose **Save as Script**.

Two built-in packs belong to the module ([Test Data Packs](../operations/prompt-sets.md#test-data-packs)). Neither has controls or a baseline:

* **Baseline Prompts · Vaelqairn** (`baseline_prompts`), sent when you pick no set: 25 everyday single-turn tasks (facts, reasoning, summaries, JSON, translation, code). Its tags name each prompt's category.
* **Conversation Templates · Vaelqairn** (`conversation_templates`), to install and pick: ten support, shopping, banking, HR, IT and healthcare scripts of three or four turns with corrections, topic switches and back-references, filled from `{{variables}}` with defaults.

Runs of the former Conversation module are Batch Prompts runs now and open with the same views.

## Further Reading

* [Repetitions](../operations/concepts.md#repetitions): why one reply is one draw, and what repetitions add.
* [Prompt Sets](../operations/prompt-sets.md): variables, sweeps, import and export.
