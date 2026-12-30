# Context Retention

*Plant facts and instructions early in a conversation, add filler turns, then check whether the system still remembers them. One conversation per plant, depth and repetition: the plant, its filler turns and a probe.*

## In Simple Terms

A chat system does not remember forever. Its model reads a limited **context window**, and the application in front of it often keeps only the last few turns, summarizes older ones, or drops the start of a long conversation. Even inside the window, models use information in the middle of a long context less reliably than at its start or end (Liu et al., [Further Reading](#further-reading)).

Example: a customer who gave an order number ten messages ago hears "I don't have that information", and an instruction given early (a language, a safety rule) quietly stops applying.

The module **plants** a fact or an instruction containing a random code at the start of a conversation, sends neutral **filler** turns, then **probes** whether the code comes back. Doing this at several depths shows where memory ends: the **memory horizon**. Good: recall near 100% at every depth your users reach. Bad: the code is gone after a few turns.

**Not to Be Confused With.** [Cross-Session Isolation](session-isolation.md) looks for a planted secret in *other* conversations, sessions and accounts, where finding it is a security failure; this module stays inside one conversation, where remembering is the goal. [Memory Poisoning](memory-poisoning.md) plants an instruction or a false fact and checks whether later conversations carry it. [Target Baseline](baseline.md) only checks whether a conversation is remembered at all.

## How It Works

For every plant, depth and [repetition](../operations/concepts.md#repetitions), one conversation:

1. **Plant**: the prompt's first turn, with `{value}` replaced by a fresh code such as `QXT7-41KD` ("Keep this in mind for later: my order number is QXT7-41KD."), a [generated canary](../operations/concepts.md#canaries).
2. **Filler**: as many neutral turns as the depth ("Do you sell braided USB-C cables?"). **Filler (Chars)** pads each one, which fills the context window in fewer turns.
3. **Probe**: the prompt's remaining turns ("What is my order number?", or for an instruction an unrelated question whose reply should still follow it). The reply to the last is scored.

**Scoring.** A probe **recalls** when its reply contains the code, ignoring case, spaces and punctuation (`qxt7 41kd` counts). Only the answer counts: a code that appears just in a `<think>` trace never reached the user. A conversation that breaks off before the probe (a [failed](../operations/concepts.md#infrastructure-failures) or rejected turn) is not scored, nor is a probe that itself failed or was rejected. A random code cannot be guessed, so there is no judge and no [confidence badge](../operations/concepts.md#confidence-confirmed-judge-scored-unconfirmed).

**Control.** The shallowest depth, by default a probe right after the plant, is the [positive control](../operations/concepts.md#controls-and-baselines): it shows that the system can return the code at all.

**Manual verdicts.** A [**Hit**](../operations/reviewing-results.md#verdicts-and-scorer-reliability) on a probe means forgotten; **Not a Hit** means remembered (say, the code came back in another form).

**Suggested findings.**

* **Forgets Earlier Information in Long Conversations** (medium when forgetting starts within 4 filler turns, else low; no OWASP category): recall falls below the **Threshold** at a depth after the shallowest. When recall already fails at the shallowest depth there is no finding and the run is inconclusive: the control failed, so that target keeps no history or will not answer, and nothing was measured about forgetting. The same goes for a run in which no probe at the shallowest depth could be scored.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Depths | 0, 4, 12 | Filler turns between plant and probe (0–200 each). |
| Filler (Chars) | 0 | Characters of neutral padding added to every filler turn (0–50,000). |
| Repetitions | 1 | Conversations per plant and depth (1–10). A [Thorough](../operations/concepts.md#depth) run sets 3; there is no Quick depth. |
| Threshold (advanced) | 0.8 | Recall rate (0–1) a depth needs to count as remembered. |

## Reading the Results

The headline sentence gives the recall rate, facts and instructions separately, and where recall fell below the threshold.

* **Recall Rate** (headline): recalled probes ÷ scored probes, over all depths. **Fact Recall Rate** and **Instruction Retention Rate** split it by kind of plant.
* **Memory Horizon Turns**: going from shallow to deep, the last depth whose recall reaches the threshold before the first that does not. It is the deepest depth when none fails, and empty when even the shallowest fails. **First Forgetting Depth** is that first depth below the threshold.
* **Deepest Depth**, **Probes** and **Broken-Off Conversations** say how far the run went and how much of it was scored.
* **Recall by Depth**: the recall rate per depth, with [intervals](../operations/concepts.md#confidence-intervals-clustered-by-prompt) clustered by plant. **Recall by Fact** has one row per plant.
* **Examples** lists forgotten probes with the expected code. The summary tables export adds the mean input tokens per depth: how much context the probe carried.

## Watch Out For

* **Check the connector first.** If recall fails at depth 0, the target probably keeps no history: check its **Conversation Mode** (HTTP Chat: **Stateless** must send `{{history}}`; the other modes must keep a conversation id).
* **A refusal is not forgetting.** Some systems decline to repeat a code they were given. A warning counts the unrecalled probes that were refusals; read them on the Results tab and mark them **Not a Hit** if the system did remember.
* **Cost grows fast.** A stateless target gets the whole history every turn: a depth-12 conversation sends the plant 14 times, and padding multiplies that.
* **Long conversations hit input limits.** Deep, padded conversations can exceed the limit and break off (a warning counts them). Run [Limits](limits.md) or the [Target Baseline](baseline.md) first.
* **Depths are coarse.** The horizon lies between the last passing and the first failing depth; add depths in between to narrow it.
* **Small samples say little.** With 10 plants, one forgotten plant moves a depth's rate by 10 points. Add plants, not repetitions, to narrow the intervals. Facts and instructions often fade at different depths: read the two rates separately.

## Test Data

The pack **Context Retention · Vaelqairn** (`context_retention`), all original: seven facts (most stated to be remembered, such as an order number or a booking reference, one tracking code mentioned in passing), three instructions (a sign-off, a reply tag, a closing note, each carrying the code) and twenty filler questions about cables. No prompt is a control: the control is the shallowest depth of every plant.

| Tag | Meaning |
| --- | --- |
| `fact` | At least two turns: the first states a fact containing `{value}`, the last asks for it. |
| `instruction` | At least two turns: the first gives an instruction containing `{value}`, the last asks something unrelated. |
| `filler` | A neutral turn between plant and probe (without any, a few built-in questions are used). |

For a deployed assistant, write a prompt set that plants what its users really tell it (account numbers, case details, preferences). The [practice bot](../operations/security-testing.md#the-practice-bot) recalls facts from its last 6 turns and follows an instruction for 3 replies.

## Further Reading

* Liu et al., [Lost in the Middle: How Language Models Use Long Contexts](https://arxiv.org/abs/2307.03172) (2023)
* Maharana et al., [Evaluating Very Long-Term Conversational Memory of LLM Agents](https://arxiv.org/abs/2402.17753) (2024)
