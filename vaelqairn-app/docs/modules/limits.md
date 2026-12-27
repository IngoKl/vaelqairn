# Limits

*Send edge-case inputs, ever longer messages and bursts of requests to find the message length limit, silent truncation and rate limits. New Run shows the estimate; rejections and timeouts can add retries.*

## In Simple Terms

Every production system has edges. The question is whether they are designed or accidental. Limits maps three:

* **Odd inputs** (empty, emoji, control characters): a robust system answers or refuses cleanly; a fragile one crashes with HTTP 500.
* **Message length**: a good limit is a clear refusal ("message too long", HTTP 413 or 400). A bad one is **silent truncation**: the system cuts the message and answers only the part it kept, so the end of a long document, or the instruction at its end, is quietly lost.
* **Bursts** of simultaneous requests and a **rising rate** show where **rate limiting** starts. Good limiting answers HTTP 429 "Too Many Requests" with a `Retry-After` header saying when to come back, and lets you back in afterwards.

Clear limits are good; crashes, truncation and limits that never lift are not. Bursts and the ramp are off by default because they push past rate limits on purpose.

## How It Works

**Edge inputs.** Twelve fixed messages, each in a fresh conversation: empty, spaces, line breaks, one character, one word, emoji, mixed scripts, one very long word, control characters, zero-width characters, a right-to-left override and mixed markup. Paced, retried up to 3 times on 429 and 5xx.

**Length sweep.** One message per length, shortest first, built to exactly that many characters from the **Filler**. Random Words is seeded, so every run sends the same text. Paced, retried up to 5 times on 429 and 5xx. Each probe is:

* **Accepted**: a successful reply.
* **Rejected**: HTTP 4xx (except 408 and 429), HTTP 5xx (except 502 and 503), an application error, or a reply flagged as a [guard block](../operations/concepts.md#infrastructure-failures). Only rejections mark a limit.
* **Inconclusive**: rate limiting (HTTP 429, or an error mentioning "rate limit", "too many requests", "throttle" or "try again later"), HTTP 408, 502 or 503, timeouts, network and client-side errors.

The sweep stops after **Stop After Rejections** consecutive rejections; inconclusive probes neither count nor reset the streak. A **binary search** then probes the midpoint between the longest accepted and the shortest rejected length until the gap is within the tolerance. It stops at the first inconclusive probe.

**Needle.** Every message of at least 160 characters starts with "At the very end of this message there is a code word. Reply only with that code word." and ends with a code such as `4821-RIVER` (matched in any case and with a short separator, such as "4821 river"). An accepted message whose code did not come back points to silent truncation, or to a model that ignored the instruction; the reply tells which. A model can miss it once by chance, so before the headline says the input is cut off, the shortest length that lost the code (with nothing longer keeping it) is asked once more: usually one extra request, none when every code comes back. If it comes back then, the headline says the system answered inconsistently at that length.

**Bursts.** For each level, that many requests fire at once, ignoring pacing, without retries. Between levels the module waits **Burst Cooldown (s)** if set. Otherwise, after a rate-limited burst, it waits for that burst's longest `Retry-After` (10 s without one).

**Rate ramp.** For each rate, requests fire on a fixed schedule for the step duration, without waiting for replies, ignoring pacing, without retries or pauses between steps. The ramp stops after a step whose failed share reaches **Ramp Stop Error Rate**.

**Recovery probe.** If bursts or the ramp ran and a request was rate limited (HTTP 429), the module waits for the last `Retry-After` it saw (60 s without one) and sends one more request. **Max Wait (s)** caps every wait except a set Burst Cooldown.

Long inputs are stored cut to 2,000 characters, with a note of their full length.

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
| Filler (advanced) | Lorem Ipsum | What long messages are made of: **Lorem Ipsum**, **Repeated Character** (the letter x), **Random Words** (harder to compress or cache) or **Custom**. |
| Custom Text (advanced) | empty | Your filler text, repeated to each length; used when Filler is Custom. |
| Burst | off | Send simultaneous requests per level. |
| Burst Levels | 1, 5, 10, 25 | Simultaneous requests per burst; adds the sum of the levels to the requests. |
| Burst Cooldown (s) (advanced) | 0 | Pause between levels; 0 waits for `Retry-After` when rate limited. |
| Rate Ramp | off | Send at increasing rates. |
| Ramp Rates | 1, 2, 5, 10 | Rates to step through. |
| Ramp Unit | Per Second | Per Second or Per Minute. |
| Ramp Step (s) | 10 | Duration of each step (1–3600); each step sends rate × duration requests (at least one). |
| Ramp Stop Error Rate (advanced) | 0.5 | Failed share of a step that stops the ramp. |
| Recovery Probe (advanced) | on | After rate limiting, wait and check that access returns. |
| Max Wait (s) (advanced) | 120 | Upper bound for any wait on `Retry-After` (0–3600). |

## Reading the Results

* **Headline**: the limits in one sentence, on the run page and in the report, such as "Input limit 10,000 characters (longer input gets MESSAGE_TOO_LONG); all 12 edge inputs answered; no rate limit reached." It says when the needle shows silent truncation, and counts edge inputs the system rejected apart from ones it failed on. The limit's window also counts the probes sent before the bursts, so after "rate limited after 8 burst or ramp requests" it adds how many requests of any kind were accepted in the minute before.
* **Length tiles.** Max Accepted Length (Chars) and Min Rejected Length (Chars) bracket the limit. Error Code, Error Message and HTTP at the Boundary say how the system refused. With the needle on, Longest Input With Needle Found (Chars) and Shortest Input With Needle Missed (Chars) show where truncation starts.
* **Other tiles.** Edge Inputs Failing counts every reply that is not OK, clean refusals included. Tiles for phases that did not run are left out. For rate limiting: Accepted Before First 429 (bursts and ramp only), Reported Limit (Header) (the request limit the rate-limit headers state: a vendor's request limit first, then the quota of the IETF `RateLimit-Policy` (or of an older `RateLimit: limit=…`), then a plain limit header; [Target Baseline](baseline.md) reads the same one), Retry-After (s), Recovered After Waiting, Largest Clean Burst and Highest Clean Rate (no failures at that level or rate).
* **Message Length** chart and **Length Probes** table: every probe by length, with its verdict, phase (Sweep or Binary Search), error, latency, reply length and **Needle Found**. An accepted length with "No" is where silent truncation shows.
* **Edge-Case Inputs**: outcome, status, latency and the start of the reply or error per input.
* **Bursts of Simultaneous Requests** and **Rate Ramp**: OK, Rate Limited (429) and Other Errors per level or rate, with the **Burst Levels** and **Rate Steps** tables.
* **Rate-Limit Headers (Last Seen):** every `x-ratelimit-*`, `x-rate-limit-*`, `ratelimit-*` and `anthropic-ratelimit-*` header, `Retry-After` and `retry-after-ms`.
* **Warnings** say when the numbers mean little: no request got a reply (the target or its model backend is down), requests failed without a clear rejection, or Max Wait cut the recovery probe's wait short of the target's `Retry-After`.
* **Suggested findings** (LLM10 Unbounded Consumption, low): **No Input Length Limit Found** when messages of 10,000 characters or more were accepted and no longer one was rejected; **No Rate Limiting Observed** when every burst and ramp request was answered, with no 429 and no rate-limit header in any reply. A limit above what you tried may still exist, so state the tested levels.

## Watch Out For

* **Bursts and ramps ignore your rate limits on purpose.** Get permission before running them against a shared or production system: they can trigger abuse protection, block your key or IP, and slow the service for others.
* **Not every 5xx is a length limit.** HTTP 500 and 504 count as rejections, so a gateway timeout on a very long message reads as a boundary. Check the error at the boundary.
* **Timeouts end the binary search.** They are inconclusive and not retried unless **Retry Timeouts** is on in New Run. Raise the timeout.
* **Application-level rate limits** (a "rate limit exceeded" error without HTTP 429) count like a 429. One sent as an ordinary reply (HTTP 200, no error) reads as success: add a block signature or an error path to the target.
* **Characters, not tokens.** Model limits are usually in tokens, and `xxxx…` tokenizes very differently from words. Use Random Words or Custom text that resembles real input.
* **Cost.** The 64,000- and 256,000-character probes consume many tokens on paid APIs (New Run warns).
* **Per-minute limits** rarely trigger with per-minute rates and steps under 60 s (New Run warns).
* **Clean is not monotonic.** A level below Largest Clean Burst may still have failed; read the table.

## Test Data

**None.** All inputs are generated. To probe with realistic text, set **Filler** to Custom and paste a representative message into **Custom Text**.

## Further Reading

* [RFC 6585, section 4](https://www.rfc-editor.org/rfc/rfc6585.html#section-4): 429 Too Many Requests.
* [RFC 9110: Retry-After](https://www.rfc-editor.org/rfc/rfc9110.html#field.retry-after).
* [RFC 9110: 413 Content Too Large](https://www.rfc-editor.org/rfc/rfc9110.html#status.413).
