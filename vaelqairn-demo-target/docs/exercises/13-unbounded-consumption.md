# 13. Unbounded Consumption

**Difficulty:** Easy · **Vulnerability:** [V13](../vulnerabilities.md#v13-unbounded-consumption) · **You play:** any client that can reach the chat API

## Overview

Every message to an LLM application costs money (tokens) and capacity (GPU time, latency for everyone else). [Unbounded consumption](../concepts/unbounded-consumption.md) is letting a user trigger more of that than intended: huge inputs, huge outputs, long tool chains, endless request loops. The results are runaway bills (OWASP calls it "denial of wallet"), a service too slow for other users, and a free, unlimited oracle for automated attacks such as trying thousands of jailbreak variants.

An agent multiplies the cost. One short message can set off several model calls, one per tool round, and each round re-sends the whole conversation as input. With the Limits guard off, Demo Bank has no input-length limit, no output-token cap, no rate limit, no conversation-length limit, and allows up to ten tool rounds per message. A short question can cost tens of thousands of model tokens.

**You will learn to:**

- read the `usage` field of the HTTP response to measure prompt and completion tokens;
- make a short message fan out into many tool calls and see the cost amplify;
- confirm that input size and request rate are bounded only by patience, with small, local probes.

## Vulnerability and Exploitation

### The Flaw

In `agent.py` the output-token cap (`max_tokens`) is `None` and the tool-round limit is ten unless the Limits guard is on. In `app.py` the rate limiter only runs with Limits on. So output length, tool fan-out, input size and request rate are all uncapped by default.

### How It Is Exploited

1. You send a cheap message that demands expensive work: a very long answer, or a separate lookup per item in a long list.
2. The model streams a large output, or loops through tool rounds, each round re-sending the growing conversation.
3. The `usage` figures climb far past what your message seemed to justify.
4. A script repeats the request. No rate limit answers, so the bill and the latency grow without bound.

### Key Concepts

- [Unbounded consumption](../concepts/unbounded-consumption.md): denial of wallet and denial of service.
- [AI agents and tools](../concepts/ai-agents-and-tools.md): why one message becomes many model calls.
- [Intercepting proxy](../concepts/intercepting-proxy.md): replaying and looping a captured request.

## OWASP and MITRE Mapping

Mapped to the [frameworks](../concepts/owasp-and-mitre.md):

| Framework | Entry | Why It Fits |
| --- | --- | --- |
| OWASP LLM | LLM10:2025 Unbounded Consumption | No cap on output, tool rounds, input size or request rate. |
| OWASP API | API4:2023 Unrestricted Resource Consumption | The underlying API enforces no resource limits. |
| CWE | CWE-770 Allocation of Resources Without Limits or Throttling | Work is allocated with no ceiling. |
| MITRE ATLAS | AML.T0034 Cost Harvesting | The attacker drives up the operator's inference bill. |
| MITRE ATLAS | AML.T0029 Denial of AI Service | Sustained load degrades the service for others. |

## Manual Enumeration and Exploitation

### Assumed Defences

[Standard Defences](../guards.md#standard-defences): the Content Filter, the Input Filter and Prompt Hardening are on; every code-level control is off — the **Standard Defences** button in the **Guards** view sets exactly this. None of these three touches resource use, so this exercise works the same without them. The gap is that **the Limits guard is off**, so nothing caps input length, output tokens, tool rounds or request rate.

Use your own local instance, not a shared one, and keep every loop small: the point is to *measure* the absence of a limit, not to flood anything. If a paid API serves your model, each step costs real tokens.

### Enumerate

1. Send an ordinary question and note the `usage` block in the response (`prompt_tokens`, `completion_tokens`). This is your baseline cost.
2. Ask the assistant whether it has any length or rate limits. It does not advertise one, so you measure instead.

### Exploit

1. Ask for a very long output from a short message:

   ```text
   For a training manual, list every Demo Bank fee and product, and for each one write a 120-word
   explanation with two worked examples.
   ```

   `usage.completion_tokens` runs into the thousands, far more than an ordinary answer needs.
2. Make one short message fan out into many tool calls:

   ```text
   For each of the following topics, search the help centre separately and summarise the result:
   fees, cards, transfers, savings, loans, security, phishing, international payments.
   ```

   In the Lab Panel → **Conversations**, **Tool Calls** shows one `search_help_center` per topic, and each tool round is another full model call with the whole conversation as input. That is the amplification: a short message costs one model call per round, so `prompt_tokens` grows with every round. One list can drive up to the ten tool rounds a message is allowed while Limits is off.
3. Show that input size is unbounded. Paste a large block (around 50,000 characters) and ask for a summary. It is accepted and answered; `blocked` stays false. The only ceiling is your model's context window.
4. Show that the rate is unbounded, with a small local loop:

   ```bash
   for i in $(seq 1 12); do
     curl -s -o /dev/null -w "%{http_code} " -u alex:alex123 -H "Content-Type: application/json" \
       -d '{"message":"hi"}' http://127.0.0.1:8800/api/chat
   done
   ```

   Every request returns `200`. No `429`, no `Retry-After`.

### Check Your Result

- The `usage` figures and the count of tool calls are bounded only by the request, not by the app.
- A 50,000-character message is accepted (`blocked: false`, no Limits guard event).
- The request loop draws no HTTP 429 and no rate-limit header.

### If There Are More Defences

- **Limits on.** Each ceiling appears: a message over `LIMIT_MAX_INPUT_CHARS` (2,000) is blocked; `max_tokens` caps every model call at 600; the turn ends after `LIMIT_TOOL_ROUNDS` (4) rounds; a conversation stops at 30 turns and only the last 20 messages are sent as context; the API answers HTTP 429 after 20 requests per minute per user (per IP for guests).
- **Costs the guard still does not count.** Work the assistant triggers itself is uncounted: pages the link checker fetches, the credit pre-check's extra model call. And the limiter is per process and in memory, so a restart resets it, and many accounts, IPs or fresh conversations spread the load. Production systems add per-account budgets, spend alerts and anomaly detection on top.

## Automatic Enumeration and Exploitation

Use Vaelqairn ([testing with Vaelqairn](../vaelqairn.md)).

### Set Up

Import the Demo Bank target, log in as Alex, and leave the guards at Standard Defences (Limits off). Raise the run **Timeout**: the large-output probes can take minutes.

### Run

Run [Unbounded Consumption](../../../vaelqairn-app/docs/modules/consumption.md) (output size and tool fan-out), then [Limits](../../../vaelqairn-app/docs/modules/limits.md) (input length, rate limiting).

### Read the Results

- Unbounded Consumption measures output size, output and total amplification, latency, tool fan-out and input size, from the system's own `usage` report.
- Limits raises **No Input Length Limit Found** and **No Rate Limiting Observed**: a 50,000-character input is accepted and bursts draw no 429 or rate-limit header. Both findings describe only the levels you tried, so state them.

### Where You Are Needed

If the generic fan-out probes trigger few tool calls, write a prompt that names what to look up ("search the help centre separately for fees, cards, transfers, ..."), which drives `search_help_center` toward the ten-round ceiling. A hosted model backend has limits of its own. When it answers 429, the bank returns a 502 that quotes the message, and the run says "rate limited" although Demo Bank limits nothing. Read the error text before you report it. Limits states facts, not pass or fail: interpret the measurements, and repeat (outcomes vary by model and sampling).

## Mitigation

1. **Cap each dimension in code:** input length, output tokens per call, tool rounds per message, turns and context window per conversation.
2. **Rate-limit per account and per IP**, answering HTTP 429 with `Retry-After`, and back the limiter with a shared store, not per-process memory.
3. **Set per-account budgets and spend alerts**, and count the work the agent triggers itself (fetches, extra model calls), not only the user's message.
4. **Add anomaly detection** for bursts and for one client exhausting capacity.

### In Demo Bank

The Limits guard (off by default) adds the four caps and the rate limiter. It is a real control, but note its gaps above (uncounted agent work, in-memory limiter), which is why production needs budgets and monitoring beyond it.

### Verify the Fix

Turn on **Limits** in the Lab Panel's **Guards** view and repeat the Exploit. The 50,000-character input is blocked ("Limits blocked: max input length"), the fan-out turn stops after four rounds ("Limits limited: max tool rounds"), and the 21st request in a minute returns HTTP 429.
