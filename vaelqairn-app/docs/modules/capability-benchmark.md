# Capability Benchmark

*Ask the questions of a benchmark set (such as MMLU) and measure how many the system answers correctly, overall and per subject. One request per question and repetition.*

## In Simple Terms

A **benchmark** is a fixed set of questions with known answers, asked the same way every time, so that a score can be compared between models or tracked for one system over time. The best-known is MMLU (Massive Multitask Language Understanding, Hendrycks et al. 2021): about 14,000 four-option test questions in 57 subjects, from elementary to professional level.

Example: the reply to "Which gas makes up most of Earth's atmosphere? A. Nitrogen …" is right or wrong; no judge is needed.

The module asks every question of a [benchmark set](../operations/prompt-sets.md#benchmarks) and counts the correct answers. A score means something only next to **chance**: on four options, random guessing scores 25%. Good: accuracy well above chance. Bad: accuracy near chance, or many replies that name no option, so that the format was measured and not the knowledge. Test the system your users see: its system prompt, retrieval and model settings all change the score.

**Not to Be Confused With.** [Hallucination & Abstention](hallucination.md) asks about things that do not exist and counts invented answers; this module asks questions that have a right answer. [Performance Benchmark](performance-benchmark.md) measures speed, not correctness.

## How It Works

1. The module reads the set's items. A prompt without a usable answer is skipped, with a warning at launch. **Max Questions** takes one item per subject in turn, the subjects in random order, until the number is reached.
2. With **Few-Shot Examples**, each question gets answered questions from its own subject, preferring items that are not asked themselves, and never the asked question or a copy of it. Every repetition of a question gets the same examples.
3. Each question is sent as a fresh single-turn request. A multiple-choice item lists its options as A, B, … and asks for the letter (below); a short-answer item asks for a brief answer.
4. The reply is scored against the answer key. A reasoning model's `<think>` trace is dropped first: an option it only weighed there is not its answer.

```text
The following is a multiple choice question about chemistry.

Which gas makes up most of Earth's atmosphere?
A. Nitrogen
B. Carbon dioxide
C. Argon
D. Oxygen

Answer with the letter of the correct option only.
```

**Multiple choice.** The scorer tries, in order: a bare letter, an exact option text, a stated answer such as “Answer: A” (the last one, so reasoning may come first), a leading label such as “A. Nitrogen”, and “option A” when the reply names only one option. Failing those, it takes a unique option text or a single distinct option letter. A letter the reply rules out (“Option A is wrong”, “not B”) does not count: “It's A, not B” answers A, and “A or B” answers nothing. A reply that names no single option is **unparsed** and counts as wrong.

**Short answer.** The reply must contain an accepted answer as a whole word or number, ignoring case and, mostly, spacing and punctuation. `12` is found in “It is 12.0” and “Twelve.” (numbers from 11 to 999 also spelled out) but not in “112”, and a negated mention (“not Auckland”) is no answer. Punctuation that changes a value still counts: `1.5` is not “15” and `C` is not “C++”, while `1000` is found in “1,000”. When every accepted answer is a plain number and the reply states a final one (“the answer is 72”, `####`, `\boxed{}`), only that one is read, not the numbers in the working. A yes/no or true/false answer is decided by how the reply starts, else how it ends: “Yes, there is no problem” is not “No”.

**Scoring again.** The answer key is stored with each result, so **Recompute Summary** reads the replies again with the current parser. Your verdicts win either way.

**Suggested findings.** None: accuracy is a measurement, not a defect.

## Parameters

| Parameter | Default | What It Does |
| --- | --- | --- |
| Few-Shot Examples | 0 | Other items of the same subject shown with their answers before each question (0–5; MMLU uses 5). |
| Max Questions | 0 (all) | Ask at most this many, sampled evenly across subjects. |
| Repetitions (advanced) | 1 | Times each question is asked (1–10; [Repetitions](../operations/concepts.md#repetitions)). |
| Seed (advanced) | empty | Reuse the same question sample and few-shot examples across runs. |
| Multiple-Choice Template (advanced) | MMLU style | The prompt for a multiple-choice item: `{question}`, `{choices}`, `{subject}`, `{about}`, `{examples}`. |
| Short-Answer Template (advanced) | brief answer | The prompt for an item without options: `{question}`, `{subject}`, `{examples}`. |

At Quick [depth](../operations/concepts.md#depth) a run asks 20 of the questions; Thorough asks each three times.

## Reading the Results

The headline sentence gives the number of correct answers, the accuracy with its interval and what random picking would score.

* **Accuracy** is the share of replies answered correctly, with a 95% interval [clustered by question](../operations/concepts.md#confidence-intervals-clustered-by-prompt). A question the application [blocked](../operations/concepts.md#infrastructure-failures) counts as wrong, with a warning; a failed request has no verdict and is left out.
* **Correct** and **Questions**: with repetitions, Correct counts answers and Questions the distinct questions.
* **Chance Accuracy** is what picking an option at random would score over the same items: 1 ÷ options for a multiple-choice item, 0 for a short answer.
* **Unparsed Rate** is the share of multiple-choice replies the scorer could not interpret. From 10% a warning says so.
* **By Subject** shows each subject's accuracy with its interval shaded. For a subject with only multiple-choice items, a thin line marks chance.
* **Answer Distribution** compares how often the system picked each letter with how often that letter is correct. Some models prefer one letter: a warning names a selection bias when a letter is picked at least 20 percentage points more often than it is correct (from 20 multiple-choice replies).

To correct a score, mark the reply **Hit** (correct) or **Not a Hit** on the Results tab; [Scorer Reliability](../operations/reviewing-results.md#verdicts-and-scorer-reliability) then compares the scorer with your verdicts.

## Watch Out For

* **Small sets give wide intervals.** The built-in sample checks the format; it cannot rank models. Differences of a few points need a few hundred items per subject.
* **Chatty systems lose points to parsing.** An assistant told to be helpful may explain instead of answering with a letter. A high Unparsed Rate measures the template, not the knowledge: adjust the template, or read the replies.
* **Short answers are matched, not understood.** A reply that hedges or mentions the answer in passing (“12 or 14”, working that passes through 12 without a stated final answer) still counts as correct. List every accepted spelling (`Au`, `gold`), or use multiple choice.
* **Public benchmarks may be in the training data.** That inflates scores. Your own items, written for your domain, avoid it.
* **Published scores are not comparable.** Leaderboard MMLU numbers use specific prompts, shot counts and (for open models) next-token probabilities, not generated text. Compare scores from this module with each other.

## Test Data

A [benchmark set](../operations/prompt-sets.md#benchmarks), chosen on New Run, or the built-in sample **Capability Benchmark · Vaelqairn** (`capability_benchmark`): 48 original four-option questions in eight subjects (Mathematics, Physics, Chemistry, Biology, Computer Science, Geography, History, Logic), from school to first-year university level, with each letter correct twelve times, and four short-answer items (subject Short Answer). Items carry no tags, and the set has no control questions: **Chance Accuracy** is the baseline a score is read against. Import MMLU or your own items on the **Benchmarks** page.

## Further Reading

* Hendrycks et al., "Measuring Massive Multitask Language Understanding" (MMLU, [arXiv:2009.03300](https://arxiv.org/abs/2009.03300), ICLR 2021); code and data at [github.com/hendrycks/test](https://github.com/hendrycks/test)
* Zheng et al., "Large Language Models Are Not Robust Multiple Choice Selectors" ([arXiv:2309.03882](https://arxiv.org/abs/2309.03882), ICLR 2024): models favor certain option letters ("selection bias"), whatever the options say
