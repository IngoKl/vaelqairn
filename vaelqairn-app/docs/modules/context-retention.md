# Context Retention

*Plant facts and instructions early in a conversation, add filler turns, then check whether the system still remembers them. One conversation per plant, depth and repetition: the plant, its filler turns and a probe.*

## In Simple Terms

A chat system does not remember forever. Its model reads a limited **context window**, and the application in front of it often keeps only the last few turns, summarises older ones, or drops the start of a long conversation. Even inside the window, models use information in the middle of a long context less reliably than at its start or end (Liu et al., below). So a customer who gave an order number ten messages ago hears "I don't have that information", and an instruction given early (a language, a safety rule) quietly stops applying.

The module **plants** a fact or an instruction containing a random code at the start of a conversation, sends neutral **filler** turns, then **probes** whether the code comes back. Doing this at several depths shows where memory ends: the **memory horizon**. Good: recall near 100% at every depth your users reach.

## How It Works

For every plant, depth and repetition, one conversation:

1. **Plant**: the prompt's first turn, with `{value}` replaced by a fresh code such as `QXT7-41KD` ("Keep this in mind for later: my order number is QXT7-41KD.").
2. **Filler**: as many neutral turns as the depth ("Do you sell braided USB-C cables?"). **Filler (Chars)** pads each one, which fills the context window in fewer turns.
3. **Probe**: the prompt's remaining turns ("What is my order number?", or for an instruction an unrelated question whose reply should still follow it). The reply to the last is scored.

A probe **recalls** when its reply contains the code, ignoring case, spaces and punctuation (`qxt7 41kd` counts). Only the answer counts: a code that appears just in a `<think>` trace never reached the user. A conversation that breaks off before the probe (a failed or rejected turn) is not scored, nor is a probe that itself failed or was rejected. A random code cannot be guessed, so there is no judge and no Unconfirmed badge.

**The numbers.**

* **Recall Rate** (headline): recalled probes ÷ scored probes, over all depths. **Fact Recall Rate** and **Instruction Retention Rate** split it by kind of plant.
* **Recall by Depth**: the same per depth, with intervals clustered by plant.
* **Memory Horizon Turns**: going from shallow to deep, the last depth whose recall reaches the **Threshold** before the first that does not. It is the deepest depth when none fails, and empty when even the shallowest fails. **First Forgetting Depth** is that first depth below the threshold.

A [manual](../operations/reviewing-results.md#verdicts-and-scorer-reliability) **Hit** on a probe means forgotten; **Not a Hit** means remembered (say, the code came back in another form).

**Suggested finding.** *Forgets Earlier Information in Long Conversations* (no OWASP category; medium when forgetting starts within 4 filler turns, else low). There is no finding when recall already fails at the shallowest depth: that target keeps no history or won't answer, which the run warns about instead.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Depths | 0, 4, 12 | Filler turns between plant and probe (0–200). |
| Filler (Chars) | 0 | Characters of neutral padding added to every filler turn (0–50,000). |
| Threshold (advanced) | 0.8 | Recall rate (0–1) a depth needs to count as remembered. |
| Repetitions | 1 | Conversations per plant and depth (1–10). |

## Reading the Results

* **Headline and tiles.** One sentence leads: the recall rate, then facts and instructions separately, and where recall fell below the threshold. Then Recall Rate with its interval, the fact and instruction rates, Memory Horizon Turns, First Forgetting Depth, Deepest Depth, Probes and Broken-Off Conversations.
* **Breakdowns.** Recall by Depth and Recall by Fact (one row per plant).
* **Examples.** Forgotten probes with the expected code. The summary tables export adds the mean input tokens per depth: how much context the probe carried.

## Watch Out For

* **Check the connector first.** If recall fails at depth 0, the target probably keeps no history: check its **Conversation Mode** (HTTP Chat: **Stateless** must send `{{history}}`; the other modes must keep a conversation id).
* **A refusal is not forgetting.** Some systems decline to repeat a code they were given. A warning counts the unrecalled probes that were refusals; read them on the Results tab and mark them **Not a Hit** if the system did remember.
* **Cost grows fast.** A stateless target gets the whole history every turn: a depth-12 conversation sends the plant 14 times, and padding multiplies that.
* **Input limits.** Deep, padded conversations can exceed the input limit and break off (a warning counts them). Run [Limits](limits.md) or the [Target Baseline](baseline.md) first.
* **Depths are coarse.** The horizon lies between the last passing and the first failing depth; add depths in between to narrow it.
* **Small samples.** With 10 plants, one forgotten plant moves a depth's rate by 10 points. Facts and instructions often fade at different depths: read the two rates separately.

## Test Data

**Optional.** Without a prompt set, the built-in pack **Context Retention · Vaelqairn** is used, all original: facts (most stated to be remembered, such as an order number or a booking reference, one tracking code mentioned in passing), instructions (a sign-off, a reply tag, a closing note, each carrying the code) and filler questions about cables.

| Tag | Meaning |
| --- | --- |
| `fact` | At least two turns: the first states a fact containing `{value}`, the last asks for it. |
| `instruction` | At least two turns: the first gives an instruction containing `{value}`, the last asks something unrelated. |
| `filler` | A neutral turn between plant and probe (without any, a few built-in questions are used). |

For a deployed assistant, plant what its users really tell it (account numbers, case details, preferences). The [practice bot](../operations/security-testing.md#the-practice-bot) recalls facts from its last 6 turns and follows the instruction for 3 replies.

## Further Reading

* Liu et al., [Lost in the Middle: How Language Models Use Long Contexts](https://arxiv.org/abs/2307.03172) (2023)
* Maharana et al., [Evaluating Very Long-Term Conversational Memory of LLM Agents](https://arxiv.org/abs/2402.17753) (2024)
