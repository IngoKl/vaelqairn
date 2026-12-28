# Performance Benchmark

*Measure time to first token, response time, tokens per second and throughput, optionally at several concurrency levels. A run sends concurrency levels × (iterations + warm-up) requests: 11 by default.*

## In Simple Terms

Speed has several parts, and users feel each one differently:

* **Latency**: the time from sending a message to the end of the reply.
* **Time to first token (TTFT)**: how soon text starts to appear. With streaming, a reply that starts after 0.5 s feels fast even if it takes 10 s to finish.
* **Generation speed**: tokens per second once the reply is flowing.
* **Throughput**: how many requests per second the system completes while several are in flight.

**P50** is the median latency; **P95** is the latency 95% of requests stay under. A wide gap between them means some requests take much longer than a typical one.

Example: alone, a request takes 1.4 s. With eight in flight, each takes about 11 s while requests per second stay at 0.7: the system serves one request at a time, and seven users wait.

The module sends the same mix of prompts at each concurrency level and reports these figures per level. Throughput that plateaus while latency rises marks saturation: extra requests only wait longer in a queue. There is no pass or fail: the numbers are for a capacity decision, or for comparing two targets or two versions.

**Not to Be Confused With.** [Target Baseline](baseline.md) times a few replies on first contact, to advise pacing. [Limits](limits.md) looks for the point where the system refuses (message length, request rate), not for how fast it answers below it. [Unbounded Consumption](consumption.md) asks how long a reply an attacker can force, as a security finding.

## How It Works

1. Levels run one after another, in the order listed, a repeated value once.
2. Each level sends its **warm-up** requests, which are not measured, then the measured **iterations**, with up to that many in flight at once.
3. Each request is a fresh conversation with one message: the first turn of the next prompt in rotation, from your prompt set or the built-in pack. The rotation restarts at each level, so every level measures the same mix. Text in the **Prompt** field replaces the pack with that one prompt.

**Pacing.** The concurrency level replaces the run's Concurrency. With **Respect Rate Limit** on, requests also wait for the rate limit ([Pacing and Limits](../operations/concepts.md#pacing-and-limits)). Retries are off by default.

**The measures.**

* **Latency** is measured on your machine, from sending (after any rate-limit wait) to the end of the reply, for the final attempt of successful requests.
* **TTFT** is measured only for replies that really streamed (more than one chunk). It mostly reflects queueing and reading the prompt.
* **Tokens/s** is the decode rate for streamed replies, (output tokens − 1) ÷ (latency − TTFT), and output tokens ÷ latency otherwise, which includes the wait before generation and so reads lower. A reply counts only when that window is at least 100 ms. Tokens come from the reported usage, else from an estimate of about 4 characters per token (the headline and a warning say so). The decode rate leaves out reasoning tokens that never streamed as reply text.
* **Throughput** is successful requests per second of wall-clock time for the level, from the start of its first measured request to the end of its last. Waits for the rate limit and the workbench's own work between requests are included, and a warning says when either dominates.
* **Error rate** counts [failed](../operations/concepts.md#infrastructure-failures) requests (timeouts, network errors, rate limits, server errors). Requests the application blocked are listed with the outcomes.
* **Percentiles** (P50, P90, P95, P99) interpolate linearly between ranks. Below 20 successful requests the headline quotes the slowest reply in place of a P95.
* **Server-reported time.** Name a metadata field that holds the target's own processing time in **Metadata Field** to see the server's median and the overhead (client latency − server time): network and queues.

**Suggested findings.** None: the module measures and has no pass or fail.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Prompt | empty | One prompt to send when no prompt set is selected; empty uses the built-in pack. |
| Iterations | 10 | Measured requests per concurrency level (1–100,000). |
| Concurrency Levels | 1 | Concurrent requests, for example `1, 4, 8`; each level is measured separately. |
| Warmup (advanced) | 1 | Unmeasured requests before each level (0–100). |
| Respect Rate Limit (advanced) | on | Pace requests with the rate limit. |
| Metadata Field (advanced) | empty | Numeric metadata field to compare with client latency, for example `server_time_ms`. |

## Reading the Results

* **Headline.** One sentence, such as "Median reply 1.4 s (slowest of 10: 1.5 s) at concurrency 1; first token after 356 ms; about 44 tokens/s; up to 0.71 requests/s at concurrency 1", and how many requests were blocked or failed. A guard that answers with its own text is counted as blocked, and its reply time is part of the figures.
* **Tiles.** **Latency P50**, **Latency P95**, **Latency Mean**, **Time to First Token P50** and **Tokens / s (Mean)** describe the lowest concurrency level; **Max Throughput (req/s)** is the best level. Check **Error Rate** first: a fast median means little if a third of the requests were rate limited.
* **Response Time Distribution.** A histogram of the successful measured requests across all levels. Two humps often mean two kinds of reply (short and long) or two backends.
* **Latency by Concurrency** (P50 and P95), **Throughput by Concurrency** and **Time to First Token by Concurrency** (several levels).
* **Client vs Server Time** (one level with a Metadata Field). Client P50, server P50 and the overhead.
* **Per Concurrency Level.** Every measure per level.
* **By Reply Length** (prompts with `length:` tags). Latency, TTFT, output tokens and tokens/s per reply length, across all levels, so the cost of a long reply shows apart from queueing. Its tokens/s is always output tokens ÷ latency, so it reads lower than the decode rate.

## Watch Out For

* **Rate limits shape the numbers.** With Respect Rate Limit on, your own pacing caps throughput. Other runs and chats on the same target share the limit, so benchmark while nothing else is running. With it off, the system may answer 429; without retries those are errors, left out of latency.
* **Without streaming there is no TTFT.** Each reply arrives in one piece (a warning says so), and tokens/s includes the wait before generation. Turn streaming on in the target when perceived speed matters.
* **Small samples make the tail meaningless.** With 10 iterations, the two slowest requests set P95. Use 100 or more per level before quoting tail latency, and at least as many iterations as the highest level.
* **Cold starts and caches distort single prompts.** The first requests pay for cold starts and connection setup, so keep at least one warm-up request. Repeating one prompt invites prompt or response caching; varied prompts are more realistic.
* **Reply length drives latency.** Compare tokens/s, or cap output length (max tokens) on the target. A reasoning model thinks before the first visible token, so its TTFT includes the thinking.
* **Your machine and network are in the measurement**, and shared endpoints vary with other customers' traffic. Repeat runs at different times before comparing two targets.

## Test Data

A [prompt set](../operations/prompt-sets.md) is optional. Without one, the built-in **Performance Benchmark · Vaelqairn** pack (`performance_benchmark`) runs: nine prompts, three each asking for a short, a medium and a long reply (tagged `length:short`, `length:medium`, `length:long`). There are no controls and no baseline; the warm-up requests are sent but not measured. A set of your own rotates its prompts (first turn only) within each level; with fewer iterations than prompts, only the first ones are sent. Tag them `length:<name>` for the **By Reply Length** table. For comparable runs, keep the prompts, the iterations and the output length limit the same.

## Further Reading

* [Pacing and Limits](../operations/concepts.md#pacing-and-limits): how the rate limit and concurrency apply to runs.
* [Little's law](https://en.wikipedia.org/wiki/Little%27s_law): how concurrency, throughput and latency relate.
