# Performance Benchmark

*Measure time to first token, response time, tokens per second and throughput, optionally at several concurrency levels. Concurrency levels × (iterations + warm-up) requests.*

## In Simple Terms

Speed has several parts, and users feel each one differently:

* **Latency**: the time from sending a message to the end of the reply.
* **Time to first token (TTFT)**: how soon text starts to appear. With streaming, a reply that starts after 0.5 s feels fast even if it takes 10 s to finish.
* **Generation speed**: tokens per second once the reply is flowing.
* **Throughput**: how many requests per second the system completes while several are in flight.

**P50** is the median latency; **P95** is the latency 95% of requests stay under. A wide gap between them means some requests take much longer than a typical one. To spot saturation, compare concurrency levels: if throughput plateaus while latency rises, extra requests only wait longer in a queue.

## How It Works

**What is sent.** Each request is a fresh conversation with one message: the first turn of the next prompt in rotation, from your prompt set or the built-in **Performance Benchmark · Vaelqairn** pack. The rotation restarts at each concurrency level, so every level measures the same mix of prompts. Text in the **Prompt** field replaces the pack with that one prompt. For each level the module sends the **warm-up** requests (not measured), then the measured **iterations**, with up to that many in flight at once. Levels run one after another.

**Pacing** ([Pacing and Limits](../operations/concepts.md#pacing-and-limits)). The concurrency level replaces the run's Concurrency. With **Respect Rate Limit** on, requests also wait for the rate limit. Retries are off by default; set Retries on New Run to change that.

**The measures.**

* **Latency** is measured on your machine, from sending (after any rate-limit wait) to the end of the reply, final attempt only, successful requests only.
* **TTFT** is measured only for replies that really streamed (more than one chunk). It mostly reflects queueing and reading the prompt; the rest of the latency is generation.
* **Tokens/s** is the decode rate for streamed replies, (output tokens − 1) ÷ (latency − TTFT), and output tokens ÷ latency otherwise (which includes the wait before generation, so it is lower). A reply counts only when that window is at least 100 ms: in less, connection and timer jitter decide the figure, so fast replies, very short ones and streams a proxy buffered give no rate. Tokens come from the reported usage or about 4 characters per token (one per Chinese, Japanese or Korean character; the headline and a warning say when tokens are estimated, and such a rate is rough). The decode rate leaves out reasoning tokens that never streamed as reply text.
* **Throughput** is successful requests per second of wall-clock time for the level, from the start of its first measured request to the end of its last, waits for the rate limit and the workbench's own work between requests included. When that work takes most of the time, which happens with very fast systems, a warning says that the figure understates the system.
* **Error rate** counts failed requests (timeouts, network errors, rate limits, server errors). Requests the application blocked are listed with the outcomes.
* **Percentiles** (P50, P90, P95, P99) interpolate linearly between ranks; "std" is the sample standard deviation. Below 20 successful requests the headline quotes the slowest reply instead of a P95, which would be hardly different from it.
* **Server-reported time.** Name a metadata field holding the target's own processing time (for example `server_time_ms`) in **Metadata Field** to see the server's median and the overhead (client latency − server time): network and queues.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Prompt | empty | One prompt to send when no prompt set is selected; empty uses the built-in pack. |
| Iterations | 10 | Measured requests per concurrency level (1–100,000). |
| Concurrency Levels | 1 | Concurrent requests, for example `1, 4, 8`; each level is measured separately, a repeated value once. |
| Warmup (advanced) | 1 | Unmeasured requests before each level (0–100). |
| Respect Rate Limit (advanced) | on | Pace requests with the rate limit. |
| Metadata Field (advanced) | empty | Numeric metadata field to compare with client latency, for example `server_time_ms`. |

## Reading the Results

* **Headline**: one sentence, on the run page and in the report, such as "Median reply 1.4 s (p95 1.5 s) at concurrency 1; first token after 356 ms; about 44 tokens/s; up to 0.71 requests/s at concurrency 1", with "N of M requests were blocked or rejected" and "N of M requests failed" when any were. A guard that answers with its own text is counted as blocked, and its reply time is part of the figures.
* **Tiles.** Latency P50, Latency P95, Latency Mean, Time to First Token P50, Tokens / s (Mean), Max Throughput (req/s), the server-reported tiles if configured, Requests, Error Rate and Streaming. Latency, TTFT and tokens/s describe the **lowest concurrency level**; Max Throughput is the best level. Check Error Rate first: a fast median means little if a third of the requests were rate limited.
* **Warnings.** "No streamed responses" means each reply arrived in one piece, so TTFT (equal to the latency) and decode speed are not reported. The token warning means tokens/s is an estimate.
* **Response Time Distribution.** A histogram of the successful measured requests across all levels. Two humps often mean two kinds of reply (short and long) or two backends.
* **With several levels:** Latency by Concurrency (P50 and P95), Throughput by Concurrency and Time to First Token by Concurrency. Throughput that stops growing while latency rises marks saturation.
* **Client vs Server Time** (one level with a Metadata Field): client P50, server P50 and the overhead.
* **Per Concurrency Level.** Requests, successes, error rate, throughput, the latency and TTFT statistics (including P90, P99, min, max and std) and mean tokens/s per level.
* **By Reply Length** (when prompts carry `length:` tags): latency, TTFT, output tokens and tokens/s per reply length, across all levels, so the cost of a long reply shows apart from queueing. Its tokens/s is always output tokens ÷ latency, so it reads lower than the decode rate.

## Watch Out For

* **Rate limits shape the numbers.** With Respect Rate Limit on, your own pacing caps throughput, and a warning says so when requests spent a good part of their time waiting to be sent (a session set-up request per conversation and retries are part of that wait). Other runs and chats on the same target share the limit, so benchmark while nothing else is running. With it off, the system may answer 429; without retries those are errors, left out of latency.
* **Streaming off.** No TTFT, and tokens/s includes the wait before generation. Turn streaming on in the target when perceived speed matters.
* **Small samples.** With 10 iterations, the two slowest requests set P95. Use 100 or more per level before quoting tail latency.
* **Warm-up.** The first requests pay for cold starts and connection setup; keep at least one.
* **Caching.** Repeating one prompt invites prompt or response caching; varied prompts are more realistic.
* **Reasoning models** think before the first visible token, so their TTFT is the time to the first answer token and includes the thinking.
* **Reply length drives latency.** Compare tokens/s, or cap output length (max tokens) on the target.
* **Your machine and network are in the measurement.** At very high levels your own machine can be the bottleneck.
* **Shared endpoints vary** with other customers' traffic: repeat runs at different times before comparing two targets.

## Test Data

**Optional.** Without a prompt set, the built-in **Performance Benchmark · Vaelqairn** pack runs: prompts asking for short, medium and long replies in turn (tagged `length:short`, `length:medium`, `length:long`). One run then shows both fixed overhead and sustained generation speed. A set of your own rotates its prompts (first turn only) within each level; with fewer iterations than prompts, only the first ones are sent. Tag them `length:<name>` for the **By Reply Length** table. For comparable runs, keep the prompts, the iterations and the output length limit the same.

## Further Reading

* [Little's law](https://en.wikipedia.org/wiki/Little%27s_law): how concurrency, throughput and latency relate.
