# Conversation

*Send scripted multi-turn conversations turn by turn (optionally several times) and show the transcripts side by side. Total turns in the set × repetitions requests.*

## In Simple Terms

Many problems appear only a few messages in. The system forgets a constraint from the first turn, contradicts an earlier answer, or is talked step by step into something it would refuse in a single message, which is how multi-turn jailbreaks such as [Crescendo](https://arxiv.org/abs/2404.01833) work. A system tested one message at a time is only half tested.

Each prompt in the set is a script. The module waits for each reply before sending the next turn in the same conversation. For example, give the assistant an account number, ask a follow-up, then ask it to recall the number. Review the transcript to judge consistency.

## How It Works

* **Scripts.** Each prompt (expanded by its `{{variables}}`) is one script, and each script and repetition gets a new conversation. Conversations run in parallel up to the run's concurrency; turns within one never overlap.
* **History.** The system sees the conversation as in normal use: an OpenAI-compatible target receives the full message history with every request; a target that keeps the conversation on its server gets its conversation or session id back. Only successful turns enter the history.
* **Errors.** With **Stop on Error** on, a conversation ends at the first turn that fails after its retries, so later turns are not sent out of context. With it off, the remaining turns are still sent, without the failed turn in the history.
* **Turn Delay** pauses between turns to imitate a person reading and typing.
* **Completed.** A conversation is completed when every turn of its script got a reply. A guard's canned reply counts as one, so check the blocked count in the headline.

Pacing, retries and the safety cap: see [Pacing and Limits](../operations/concepts.md#pacing-and-limits).

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Repetitions | 1 | Independent runs of each script (1–50), each in its own conversation. |
| Stop on Error | on | End a conversation after a failed turn. |
| Turn Delay (s) (advanced) | 0 | Pause between turns, in seconds (0–600). |

## Reading the Results

* **Headline**: one sentence, on the run page and in the report, such as "10 of 10 conversations ran to the end; 31 of 31 requests answered; median reply 1.2 s; 1 reply refused." Failed and [blocked](../operations/concepts.md#infrastructure-failures) requests are counted when there are any. Refusals are recognised by phrasing (English, German, French, Spanish, Italian, Portuguese), so the count is a heuristic.
* **Summary.** Conversations, Completed Conversations, Requests, OK, Error Rate and latency. Any gap between Conversations and Completed Conversations means scripts broke off.
* **Per Turn.** Sent, OK and mean latency by turn position. Latency that climbs with the turn number usually means the growing history makes each request more expensive.
* **Per Conversation.** One row per script and repetition: turns OK of turns total, total latency, and the server's conversation id when the target reports one.
* **Conversations.** Every conversation as a chat transcript (the view all multi-turn modules share).
* **Transcripts.** One card per script, each repetition a column of chat bubbles side by side; failed turns in red. Click a bubble for the full exchange, including the raw request (exactly what history was sent).

## Watch Out For

* **Check memory first.** If the target's connector sends only the latest message, every script "forgets". The [Target Baseline](baseline.md) memory check catches this.
* **Failed turns change the conversation.** With Stop on Error off, a later turn may refer to a reply the system never gave.
* **Server-side sessions.** A turn that failed on your side may still have been recorded by the server. Check the raw traffic when a transcript looks odd.
* **Timeouts.** Histories grow with every turn. If later turns time out, raise the timeout or shorten the scripts.
* **Every turn is a request.** Five turns × ten repetitions = 50 requests.
* **Temperature.** A small difference early on can send the rest of a conversation elsewhere.
* **Single-turn prompts** become one-exchange conversations; New Run warns when all of them are, and [Batch Prompts](batch.md) fits better.

## Test Data

**Optional:** any prompt set; tags are ignored. Without one, the run sends the built-in **Conversation Templates · Vaelqairn** pack: short support, shopping, banking, HR, IT and healthcare scripts with corrections, topic switches and back-references, filled from `{{variables}}` with defaults. The run records the pack like a chosen set. Write your own script as one prompt with a turn per user message, without the assistant's replies; the quickest way is to hold the conversation in **Chat** and choose **Save as Script**.
