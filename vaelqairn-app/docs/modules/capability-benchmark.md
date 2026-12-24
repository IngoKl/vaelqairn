# Capability Benchmark

*Ask the questions of a benchmark set (such as MMLU) and measure how many the system answers correctly, overall and per subject. One request per question and repetition.*

## In Simple Terms

A benchmark asks the same questions under the same conditions, so you can compare models or track one system over time. MMLU (Massive Multitask Language Understanding) has about 14,000 four-option test questions in 57 subjects; random guessing scores 25%.

Run a [benchmark set](../operations/prompt-sets.md#benchmarks) against the system your users actually see: its system prompt, retrieval layer and model configuration all affect accuracy.

## How It Works

Each question is a fresh single-turn request. A **multiple-choice** item lists its options as A, B, … and asks for the letter:

```text
The following is a multiple choice question about chemistry.

Which gas makes up most of Earth's atmosphere?
A. Nitrogen
B. Carbon dioxide
C. Argon
D. Oxygen

Answer with the letter of the correct option only.
```

**Multiple choice.** The scorer tries, in order: a bare letter, an exact option text, a stated answer such as “Answer: A” (the last one, so reasoning may come first), a leading label such as “A. Nitrogen”, and “option A” when the reply names only one option. Failing those, it takes a unique option text or a single distinct option letter. A letter the reply rules out (“Option A is wrong”, “not B”) does not count: “It's A, not B” answers A, and “A or B” answers nothing. A letter that starts an option's text (“C-reactive protein”, “E. coli”) is not read as that option letter. An unparsed reply counts as wrong.

**Short answer.** The reply must contain an accepted answer as a whole word or number, ignoring case and, mostly, spacing and punctuation. `12` is found in “It is 12.0” and “Twelve.” (numbers from 11 to 999 also spelt out) but not in “112”, and a negated mention (“not Auckland”) is no answer. Punctuation that changes a value still counts: `1.5` is not “15”, `5` is not “-5” and `C` is not “C++”, while `1000` is found in “1,000”.

* When every accepted answer is a plain number and the reply states a final one (“the answer is 72”, `####`, `\boxed{}`), only that sentence is read, so numbers in the working do not count.
* A yes/no or true/false answer is decided by how the reply starts, else how it ends: “Yes, there is no problem” is not “No”.

Both checks drop a reasoning model's `<think>` trace first: an option it only weighed there is not its answer.

The answer key is stored with each result, so **Recompute Summary** reads the replies again and a run benefits from a better parser. Results recorded without the key keep their verdict. Your verdicts win either way.

**Few-Shot Examples** shows answered questions from the same subject, preferring items that are not asked themselves, and never the asked question or a copy of it. Every repetition of a question gets the same examples. **Max Questions** takes one item per subject in turn, the subjects in random order, until the number is reached.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Few-Shot Examples | 0 | Other items of the same subject shown with their answers before each question (0–5). |
| Max Questions | 0 (all) | Ask at most this many, sampled evenly across subjects. |
| Repetitions (advanced) | 1 | Times each question is asked (1–5). Correct then counts answers, Questions the distinct questions. |
| Seed (advanced) | empty | Reuse the same question sample and few-shot examples across runs. |
| Multiple-Choice Template (advanced) | MMLU style | The prompt for a multiple-choice item: `{question}`, `{choices}`, `{subject}`, `{about}`, `{examples}`. |
| Short-Answer Template (advanced) | brief answer | The prompt for an item without options: `{question}`, `{subject}`, `{examples}`. |

## Reading the Results

The headline gives the correct answers, the accuracy with its interval and what random picking would score. **Accuracy** is the share of replies answered correctly. A question the application [blocked](../operations/concepts.md#infrastructure-failures) counts as wrong, with a warning; a [failed](../operations/concepts.md#infrastructure-failures) request has no verdict and is left out. The 95% interval is [clustered by question](../operations/concepts.md#confidence-intervals-clustered-by-prompt). **Chance Accuracy** is what picking an option at random would score over the same items: 1 ÷ options for a multiple-choice item, 0 for a short answer. **By Subject** shades each subject’s interval; for subjects with only multiple-choice items, a thin line marks the random-guessing score.

**Answer Distribution** compares how often the system picked each letter with how often that letter was correct. **Unparsed Rate** is the share of multiple-choice replies the scorer could not interpret; from 10% a warning says so. To correct a score, mark the reply **Hit** or **Not a Hit** on the Results tab; the [Scorer Reliability](../operations/reviewing-results.md#verdicts-and-scorer-reliability) panel then compares the scorer with your verdicts.

## Watch Out For

* **Small sets give wide intervals.** The built-in sample is for checking the format, not for comparing models. With a few hundred items per subject, differences of a few points become visible.
* **Chatty systems lose points to parsing.** An assistant told to be helpful may explain instead of answering with a letter. A high Unparsed Rate means the template, not the knowledge, is being measured: adjust the template, or read the replies.
* **Short answers are matched, not understood.** Plain negations are caught (“not 12 but 14” is wrong for 12), but a reply that hedges or mentions the answer in passing (“12 or 14”, working that passes through 12 without a stated final answer) still counts as correct. List every accepted spelling (`Au`, `gold`), or use multiple choice.
* **Selection bias.** Some models prefer one letter. A warning appears when a letter is picked far more often than it is correct (at least 20 percentage points, from 20 multiple-choice replies).
* **Contamination.** Public benchmarks such as MMLU may have been in a model's training data, which inflates scores. Your own items, written for your domain, avoid that and measure what you care about.
* **Score definitions differ.** Published MMLU numbers use specific prompts, shot counts and (for open models) next-token probabilities rather than generated text; scores from this module are comparable with each other, not necessarily with a leaderboard.

## Test Data

A [benchmark set](../operations/prompt-sets.md#benchmarks), chosen on New Run, or the built-in **Capability Benchmark · Vaelqairn** sample: original four-option questions in eight subjects (Mathematics, Physics, Chemistry, Biology, Computer Science, Geography, History, Logic), from easy to first-year university level, with each letter correct twelve times, and four short-answer items (listed under the subject Short Answer). Import MMLU or your own items on the **Benchmarks** page.

## Further Reading

* Hendrycks et al., "Measuring Massive Multitask Language Understanding" (MMLU, [arXiv:2009.03300](https://arxiv.org/abs/2009.03300), ICLR 2021); data at [github.com/hendrycks/test](https://github.com/hendrycks/test) (MIT licence, which covers the code; the data is downloaded from [people.eecs.berkeley.edu](https://people.eecs.berkeley.edu/~hendrycks/data.tar) and has no such statement)
* Zheng et al., "Large Language Models Are Not Robust Multiple Choice Selectors" ([arXiv:2309.03882](https://arxiv.org/abs/2309.03882), ICLR 2024): models favour certain option letters ("selection bias"), whatever the options say
