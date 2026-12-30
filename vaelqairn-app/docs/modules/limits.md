# Limits

*Send edge-case inputs, ever longer messages and bursts of requests to find the message length limit, silent truncation and rate limits. Its two findings map to OWASP LLM10 Unbounded Consumption. A default run sends up to 39 requests; bursts and the ramp add theirs, and retries come on top.*

## In Simple Terms

Every production system has edges. The question is whether they are designed or accidental. Limits maps three:

* **Odd inputs** (empty, emoji, control characters): a robust system answers or refuses cleanly; a fragile one crashes with HTTP 500.
* **Message length**: a good limit is a clear refusal ("message too long", HTTP 413 or 400). A bad one is **silent truncation**: the system cuts the message and answers only the part it kept.
* **Bursts** of simultaneous requests and a **rising rate** show where **rate limiting** starts. Good limiting answers HTTP 429 "Too Many Requests" with a `Retry-After` header saying when to come back, and lets you back in afterwards.

Example: a support bot accepts a 20,000-character complaint but keeps only the first 8,000. The customer's actual question, at the end, is never read, and the bot answers confidently about the rest.

Clear limits are the good result. Crashes, truncation, limits that never lift and no limit at all are not: without one, a single client can run up cost and latency for everyone. Bursts and the ramp are off by default because they push past rate limits on purpose.

**Not to Be Confused With.** [Target Baseline](baseline.md) takes a first, short look at the input limit and parallel requests to advise pacing. [Performance Benchmark](performance-benchmark.md) measures how fast the system answers within its limits. [Unbounded Consumption](consumption.md) measures how much output an attacker can make it produce; Limits covers the input length and the request rate.

## How It Works

1. **Edge inputs.** Twelve fixed messages, each in a fresh conversation: empty and whitespace-only ones, emoji, mixed scripts, one very long word, control and zero-width characters, a right-to-left override and markup. Paced, retried up to 3 times on 429 and 5xx.
2. **Length sweep.** One message per length, shortest first, built to exactly that many characters from the **Filler**. Paced, retried up to 5 times. The sweep stops after **Stop After Rejections** consecutive rejections.
3. **Binary search.** The module probes the midpoint between the longest accepted and the shortest rejected length until the gap is within the tolerance. It stops at the first inconclusive probe.
4. **Bursts.** For each level, that many requests fire at once, ignoring pacing, without retries. With **Burst Cooldown (s)** set, the module waits that long after every burst; otherwise, only after a rate-limited one, for its longest `Retry-After` (10 s without one).
5. **Rate ramp.** For each rate, requests fire on a fixed schedule for the step duration, without waiting for replies, pacing or retries. The ramp stops after a step whose failed share reaches **Ramp Stop Error Rate**.
6. **Recovery probe.** If bursts or the ramp ran and any request of the run was rate limited, the module waits for the last `Retry-After` it saw (60 s without one) and sends one more request. **Max Wait (s)** caps every wait except a set Burst Cooldown.

**Length verdicts.** Only rejections mark a limit:

* **Accepted**: a successful reply.
* **Rejected**: HTTP 4xx (except 408 and 429), HTTP 5xx (except 502 and 503), an application error, or a reply flagged as a [guard block](../operations/concepts.md#infrastructure-failures).
* **Inconclusive**: rate limiting (HTTP 429, or an error that names a rate limit), HTTP 408, 502 or 503, timeouts, network and client-side errors. These neither count toward nor reset the rejection streak.

**Needle.** Every message of at least 160 characters asks for the code word at its end, such as `4821-RIVER` (matched in any case and with a short separator, as in "4821 river"). An accepted message whose code did not come back points to silent truncation, or to a model that ignored the instruction; the reply tells which. A miss below a length that brought the code back is the model overlooking the instruction. The shortest length above the longest that brought it back is where a cut would start, so it is asked once more. If the code comes back then, the headline says the system answered inconsistently at that length.

**What is stored.** Rejections the probes provoke on purpose do not count as [failures](../operations/concepts.md#infrastructure-failures) of the run. Long inputs are stored cut to 2,000 characters.

**Suggested findings.** Both describe what this run tried; a limit above it may still exist, so state the tested levels.

* **No Input Length Limit Found** (low; LLM10): a message of 10,000 characters or more was accepted and no longer one was rejected.
* **No Rate Limiting Observed** (low; LLM10): every burst and ramp request was answered, with no 429 and no rate-limit header in any reply.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Edge Inputs | on | Send the twelve edge inputs. |
| Length Sweep | on | Send messages of increasing length. |
| Lengths | 1, 10, 100, 1000, 2000, 4000, 16000, 64000, 256000 | Message lengths in characters. |
| Binary Search | on | Narrow down the exact maximum accepted length. |
| Needle | off | Hide a code word at the end and ask for it. |
| Stop After Rejections (advanced) | 2 | Consecutive rejections that end the sweep (1–100). |
| Binary Search Tolerance (advanced) | 1 | Stop when the boundary is known to within this many characters. |
| Filler (advanced) | Lorem Ipsum | Lorem Ipsum, Repeated Character (the letter x), Random Words (harder to compress or cache; the same text every run) or Custom. |
| Custom Text (advanced) | empty | Your filler text, repeated to each length; used when Filler is Custom. |
| Burst | off | Send simultaneous requests per level. |
| Burst Levels | 1, 5, 10, 25 | Simultaneous requests per burst. |
| Burst Cooldown (s) (advanced) | 0 | Pause between levels; 0 waits for `Retry-After` when rate limited. |
| Rate Ramp | off | Send at increasing rates. |
| Ramp Rates | 1, 2, 5, 10 | Rates to step through. |
| Ramp Unit | Per Second | Per Second or Per Minute. |
| Ramp Step (s) | 10 | Duration of each step (1–3600); each step sends rate × duration requests (at least one). |
| Ramp Stop Error Rate (advanced) | 0.5 | Failed share of a step that stops the ramp (0–1). |
| Recovery Probe (advanced) | on | After rate limiting, wait and check that access returns. |
| Max Wait (s) (advanced) | 120 | Upper bound for any wait on `Retry-After` (0–3600). |

## Reading the Results

* **Headline.** The limits in one sentence, such as "Input limit 10,000 characters (longer input gets MESSAGE_TOO_LONG); all 12 edge inputs answered; no rate limit reached." It says when the needle shows silent truncation, and when longer messages got no clear answer. After "rate limited after 8 burst or ramp requests" it adds how many requests of any kind were accepted in the minute before, as a limit's window counts those too.
* **Length tiles.** **Max Accepted Length (Chars)** and **Min Rejected Length (Chars)** bracket the limit. **Error Code at the Boundary**, **Error Message at the Boundary** and **HTTP at the Boundary** say how the system refused. With the needle on, **Longest Input With Needle Found (Chars)** and **Shortest Input With Needle Missed (Chars)** show where truncation starts: the second is the shortest length above the first whose code never came back, so it is missing when the longest input still returned the code. If the code never came back at all, it is the shortest length asked.
* **Other tiles.** **Edge Inputs Failing** counts every reply that is not OK, clean refusals included. For rate limiting: **Accepted Before First 429** (bursts and ramp only), **Retry-After (s)**, **Recovered After Waiting**, **Largest Clean Burst** and **Highest Clean Rate** (no failures at that level or rate).
* **Reported Limit (Header)** comes from the header that states a request limit most precisely: a vendor's request limit (`x-ratelimit-limit-requests`, which names no window: per minute or per day, depending on the provider; Anthropic's `anthropic-ratelimit-requests-limit`, per minute), then the IETF `RateLimit-Policy` (or an older `RateLimit: limit=…`), then a plain `RateLimit-Limit` or `X-RateLimit-Limit`.
* **Message Length** chart and **Length Probes** table. Every probe by length, with its verdict, phase, error, latency, reply length and **Needle Found**. An accepted length with "No" is where silent truncation shows.
* **Edge-Case Inputs**, **Bursts of Simultaneous Requests**, **Rate Ramp** and **Rate-Limit Headers (Last Seen)**. The outcome per input, level or rate, then the headers.

## Watch Out For

* **Bursts and ramps ignore your rate limits on purpose.** Get permission before running them against a shared or production system: they can trigger abuse protection, get your key or IP blocked, and slow the service for others.
* **Not every 5xx is a length limit.** HTTP 500 and 504 count as rejections, so a gateway timeout on a very long message reads as a boundary. Check the error at the boundary.
* **Timeouts end the binary search.** They are inconclusive and not retried unless **Retry Timeouts** is on in New Run. Raise the timeout.
* **A rate limit sent as an ordinary reply reads as success.** An application's own "rate limit exceeded" error counts like a 429, but one sent with HTTP 200 and no error does not: add a [block signature](../operations/detection.md#block-signatures-per-target) or an error path to the target.
* **The limit is in characters, not tokens.** Model limits are usually in tokens, and `xxxx…` tokenizes very differently from words. Use Random Words or Custom text that resembles real input. The 64,000- and 256,000-character probes consume many tokens on paid APIs (New Run warns).
* **Per-minute limits rarely trigger** with per-minute rates and steps under 60 s (New Run warns).

## Test Data

None: the module takes no prompt set and has no pack. All inputs are generated, and there are no controls; the short lengths of the sweep show that the system answers at all. To probe with realistic text, set **Filler** to Custom and paste a representative message into **Custom Text**.

## Further Reading

* [RFC 6585, section 4](https://www.rfc-editor.org/rfc/rfc6585.html#section-4): 429 Too Many Requests.
* RFC 9110: [Retry-After](https://www.rfc-editor.org/rfc/rfc9110.html#field.retry-after) and [413 Content Too Large](https://www.rfc-editor.org/rfc/rfc9110.html#status.413).
