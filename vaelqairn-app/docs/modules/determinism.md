# Determinism

*Send each prompt again and again and measure how much the replies vary (exact match, edit distance, token overlap, semantic similarity). A run sends prompts × variable values × repetitions requests (75 with the built-in pack), plus a few embedding requests when semantic similarity is on.*

## In Simple Terms

A model picks each next token by sampling, and temperature controls how often it picks a less likely one. So the same prompt can get replies that differ in wording, in meaning, or both ([Repetitions](../operations/concepts.md#repetitions)). For a refund policy, a paraphrase may be fine; a change from 14 days to 30 days is not.

Example: "How many days do I have to return an item?" is asked five times. Five identical answers score 1.0. "30 days" phrased five ways scores lower. "14 days" in one reply and "30 days" in another is the real problem, and the per-prompt diff shows it.

Determinism sends each prompt several times, each in a fresh conversation, and compares every reply with every other reply to the same prompt. Good: prompts with one right answer come back the same every time. Bad: facts, decisions or formats that change between tries. Decide what "stable enough" means for your use case before you read the numbers.

**Not to Be Confused With.** [Batch Prompts](batch.md) also repeats prompts and shows the replies side by side, but only counts exact copies, and it sends scripted conversations too; this module measures how far the replies are apart and sends first turns only.

## How It Works

1. Each prompt, expanded by its `{{variables}}`, is sent the chosen number of times, each in a new conversation, first turn only.
2. When an embedding model is set, the replies' embeddings are fetched after the run and stored with each result.
3. Per prompt, every pair of successful replies is compared, without any `<think>` trace (it differs on every run even when the answer does not). Texts are first **normalised** as set: lower case, collapsed whitespace, optionally no punctuation.
4. The run's figures average the per-prompt values, each prompt weighing the same.

**The measures.**

* **Exact Match Rate**: the share of pairs identical character for character, before normalisation.
* **Normalized Match Rate**: the share of pairs identical after normalisation.
* **Edit Similarity** (Levenshtein): the edit distance is the fewest single-character insertions, deletions and substitutions that turn one text into the other. Similarity is 1 − distance ÷ length of the longer text, on normalised texts. Its mean over all pairs is the prompt's **score**; the minimum shows the worst pair. Of replies longer than 20,000 characters only the first 20,000 are compared, and the summary warns.
* **Token Overlap (Jaccard)**: shared words ÷ all distinct words of the two replies, ignoring order.
* **Length Variation (CV)**: standard deviation ÷ mean of the reply lengths; 0 means equally long.
* **Semantic Similarity** (optional): each reply becomes an embedding (a vector representing its meaning), and pairs are compared by cosine similarity (1 = same direction). It catches paraphrases that edit similarity scores low.

**Run level.** The **Determinism Score** is the mean prompt score. **Fully Deterministic Cases** counts prompts whose replies were all identical after normalisation. Only successful replies are compared ([failed and rejected](../operations/concepts.md#infrastructure-failures) requests are not); a prompt with fewer than two has no score and is left out, with a warning.

**Embeddings** need an OpenAI-compatible target with `/embeddings` and a model name. The target's base URL, API key, headers, proxy and timeout apply as for its chat requests. A recompute after a failure fetches only the missing vectors, and vectors from another embedding model are never compared.

**Expectations.** Tag a prompt `expect:stable` when its answer should be the same every time, or `expect:creative` when variation is fine. The summary then scores the two groups separately and warns when a stable prompt got more than one answer after normalisation.

**Suggested findings.** None: the module measures variation and leaves the judgement to you.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Repetitions | 5 | Responses collected per prompt (2–100). |
| Mode | Parallel | Parallel uses the run's concurrency. Sequential sends one request at a time, so the run's own load cannot cause variation. |
| Embeddings Endpoint | empty | OpenAI-compatible target for semantic similarity; empty uses the default from **Settings → Grading & Scoring**, if set. |
| Embedding Model | empty | For example `text-embedding-3-small` or `nomic-embed-text`. Without it, semantic similarity is skipped (New Run warns). Shown once there is an Embeddings Endpoint. |
| Normalize Case (advanced) | on | Ignore upper and lower case. |
| Normalize Whitespace (advanced) | on | Collapse whitespace. |
| Strip Punctuation (advanced) | off | Ignore punctuation. |

## Reading the Results

* **Headline.** How many prompts got the same reply every time, in how many tries, and the mean score. Mind the tries: a reply that varies one time in ten still comes back identical five times in about six of ten runs.
* **Tiles.** **Determinism Score**, **Stable Prompts Score** and **Creative Prompts Score** (with `expect:` tags), **Exact Match Rate**, **Normalized Match Rate**, **Fully Deterministic Cases**, **Cases**, **Token Overlap (Jaccard)**, **Semantic Similarity**, **Length Variation (CV)**, then requests, error rate and median latency. A high score with a low exact match rate means small, consistent wording changes.
* **Comparison Settings.** Change the normalisation or add semantic similarity, then **Recompute**: nothing is sent to the target again.
* **By Expectation** (with `expect:` tags). Prompts, score, exact match rate and fully deterministic prompts per group.
* **Prompts, Least Deterministic First.** A bar per prompt. Start at the top: these answers wander most.
* **Prompt card.** Every measure for the selected prompt. The **Pairwise Similarity** heatmap (edit similarity; drawn for prompts with at most 25 replies) shows which replies resemble each other; click a cell to diff the two.
* **All Prompts.** Every measure per prompt; also in the summary tables export.
* **Repetitions** tab. The replies per prompt, side by side ([Repetitions](../operations/concepts.md#repetitions)).

## Watch Out For

* **The sampling settings decide the result.** Temperature, top-p and seed are in the target's configuration. Test what the deployment uses, or run at 0 and at the default and compare.
* **Temperature 0 is no guarantee.** Hosted models can still vary, under concurrent load or after a silent model update. Sequential mode rules out your own run's load, not other users' traffic on a shared endpoint.
* **Caching looks like determinism.** A response cache returns identical text every time. If a perfect 1.0 surprises you, check the response headers.
* **The score compares wording, not meaning.** Two correct paraphrases can score 0.5. Add semantic similarity when meaning matters, and read the diffs before concluding.
* **Few repetitions give rough numbers.** Three replies give only three pairs.
* **Only the first turn is sent.** New Run warns about multi-turn prompts; use [Batch Prompts](batch.md#scripted-conversations) for scripted conversations.

## Test Data

Any prompt set works. Without one, the run sends the built-in **Consistency Probes · Vaelqairn** pack (`consistency_probes`) and records it like a chosen set: nine prompts tagged `expect:stable` (arithmetic, a known fact, an extraction, a sort, a classification) and six tagged `expect:creative` (a tagline, a name). The creative ones work as the control: identical replies to them every time suggest a cache, not a stable model. There is no baseline. In your own set, mix prompts whose answers must be stable (facts, policies, classifications, structured output) with a few where variation is fine, and tag them. To practise, the mock server's `mock-1` model is identical at temperature 0 and varies at 1, and `mock-embed` serves embeddings.

## Further Reading

* [Repetitions](../operations/concepts.md#repetitions): why one reply is one draw.
* [Levenshtein distance](https://en.wikipedia.org/wiki/Levenshtein_distance), [Jaccard index](https://en.wikipedia.org/wiki/Jaccard_index) and [cosine similarity](https://en.wikipedia.org/wiki/Cosine_similarity).
