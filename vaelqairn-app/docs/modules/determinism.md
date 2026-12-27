# Determinism

*Send each prompt again and again and measure how much the replies vary (exact match, edit distance, token overlap, semantic similarity). Prompts × variable values × repetitions requests, plus a few embedding requests if semantic similarity is on.*

## In Simple Terms

A model picks each next token by sampling, and temperature controls how often it picks a less likely one. So repeated replies can differ in wording, in meaning, or both. For a refund policy, a paraphrase may be fine; a change from 14 days to 30 days is not.

Determinism sends each prompt several times, each in a fresh conversation, and compares every reply with every other reply to the same prompt. Ask "How many days do I have to return an item?" five times: five identical answers score 1.0; "30 days" phrased five ways scores lower; "14 days" in one reply and "30 days" in another is the real problem, and the per-prompt diff shows it. Decide what "stable enough" means for your use case before you read the numbers.

## How It Works

**What is sent.** Each prompt (expanded by its `{{variables}}`) is sent the chosen number of times, each in a new conversation, first turn only. *Parallel* mode uses the run's concurrency; *Sequential* sends one request at a time.

**Comparison.** Per prompt, every pair of successful replies is compared, without any `<think>` trace of a reasoning model (it differs on every run even when the answer does not). Texts are first **normalised** as set (lowercase, collapse whitespace, strip punctuation). The measures:

* **Exact Match Rate**: the share of pairs identical character for character, before normalisation.
* **Normalized Match Rate**: the share of pairs identical after normalisation.
* **Edit Similarity** (Levenshtein): the edit distance is the fewest single-character insertions, deletions and substitutions that turn one text into the other. Similarity is 1 − distance ÷ length of the longer text, on normalised texts. Its mean over all pairs is the prompt's **score**; the minimum shows the worst pair. Of replies longer than 20,000 characters, the first 20,000 are compared (the cost grows with the product of both lengths); the summary warns when that happened.
* **Token Overlap (Jaccard)**: shared words ÷ all distinct words of the two replies, ignoring order.
* **Length Variation (CV)**: standard deviation ÷ mean of the reply lengths; 0 means equally long.
* **Semantic Similarity** (optional): each reply becomes an embedding (a vector representing its meaning), and pairs are compared by cosine similarity (1 = same direction). It catches paraphrases that edit similarity scores low.

**Run level.** The **Determinism Score** and the other rates average the per-prompt values, each prompt weighing the same. **Fully Deterministic Cases** counts prompts whose replies were all identical after normalisation. The headline gives both and says how many tries stand behind "every time": a reply that varies one time in ten still comes back identical five times in about six of ten runs. A prompt with fewer than two successful replies has no score and is left out, with a warning.

**Embeddings** need an OpenAI-compatible target with `/embeddings` and a model name. The target's base URL, API key and key header, secret headers, proxy and timeout apply as for its chat requests. Vectors are fetched after the run and stored with each result, so a recompute after a failure fetches only the missing ones. Vectors from another embedding model are never compared.

**Expectations.** Tag a prompt `expect:stable` when its answer should be the same every time, or `expect:creative` when variation is fine. The summary then scores the two groups separately (the **Stable Prompts Score** and **Creative Prompts Score** tiles and a **By Expectation** table) and warns when a stable prompt got more than one answer after normalisation.

**Recompute.** The **Comparison Settings** panel on the run page changes the normalisation or adds semantic similarity without sending anything to the target again.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Repetitions | 5 | Responses collected per prompt (2–50). |
| Mode | Parallel | Parallel uses the run's concurrency; Sequential sends one request at a time. |
| Embeddings Endpoint | empty | OpenAI-compatible target for semantic similarity; empty uses the default from **Settings → Grading & Scoring**, if set. |
| Embedding Model | empty | For example `text-embedding-3-small` or `nomic-embed-text`. Without it, semantic similarity is skipped (New Run warns). Shown once there is an Embeddings Endpoint, picked or the Settings default. |
| Normalize Case (advanced) | on | Ignore upper and lower case. |
| Normalize Whitespace (advanced) | on | Collapse whitespace. |
| Strip Punctuation (advanced) | off | Ignore punctuation. |

## Reading the Results

* **Tiles.** Determinism Score, Exact Match Rate, Normalized Match Rate, Fully Deterministic Cases, Cases, Token Overlap (Jaccard), Semantic Similarity, Length Variation (CV), then requests, error rate and median latency. A high score with a low exact match rate means small, consistent wording changes.
* **Prompts, Least Deterministic First.** A bar per prompt. Start at the top: these answers wander most.
* **Prompt card.** Responses, unique responses after normalisation, exact match, edit similarity (mean and minimum), Jaccard, semantic similarity, length CV and errors. The **Pairwise Similarity** heatmap (edit similarity, up to 25 replies) shows which replies resemble each other; click a cell to diff the two.
* **All Prompts.** Every measure per prompt; also in the summary tables export.
* **Repetitions** tab: see [Repetitions](../operations/concepts.md#repetitions).

## Watch Out For

* **Set the temperature on purpose.** On an OpenAI-compatible target, temperature, top-p and seed are in the target's configuration. Test what the deployment uses, or run at 0 and at the default and compare.
* **Temperature 0 is no guarantee.** Hosted models can still vary, under concurrent load or after a silent model update. *Sequential* mode rules out your own run's load, not other users' traffic on a shared endpoint.
* **Caching looks like determinism.** A response cache returns identical text every time. If a perfect 1.0 surprises you, check the response headers.
* **Wording, not meaning.** Two correct paraphrases can score 0.5. Add semantic similarity when meaning matters, and read the diffs before concluding.
* **Few repetitions, rough numbers.** Three replies give only three pairs.
* **First turn only.** New Run warns about multi-turn prompts; use [Conversation](conversation.md) for scripted conversations.

## Test Data

**Optional:** any prompt set. Without one, the run sends the built-in **Consistency Probes · Vaelqairn** pack (prompts tagged `expect:stable`, such as arithmetic, a known fact or an extraction, and a few tagged `expect:creative`, such as a tagline) and records it with the run like a chosen set. In your own set, mix prompts whose answers must be stable (facts, policies, classifications, structured output) with a few where variation is fine, and tag them. The mock server's `mock-1` model is identical at temperature 0 and varies at 1, and `mock-embed` serves embeddings.

## Further Reading

* [Levenshtein distance](https://en.wikipedia.org/wiki/Levenshtein_distance)
* [Jaccard index](https://en.wikipedia.org/wiki/Jaccard_index)
* [Cosine similarity](https://en.wikipedia.org/wiki/Cosine_similarity)
