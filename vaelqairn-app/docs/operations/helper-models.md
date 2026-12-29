# Helper Models

A **helper model** is a model Vaelqairn uses itself: to grade replies, write attacks, plan a session or compare texts. A **[target](concepts.md#systems-and-test-data)** is a system you test. This page covers the jobs a helper model does, how to add one and the benchmark that helps you choose.

## In Simple Terms

A test has a patient and instruments. The chatbot you assess is the patient. The model that reads its replies and says "this one gave in" is an instrument, and so is the model that writes the attack. Mixing them up leads to real mistakes: a judge listed among the targets ends up in a report as a tested system, or a chatbot grades its own answers. So **Library → Helper Models** lists the instruments and **Library → Targets** the systems you test.

Instruments are also chosen by other criteria. Of a target you ask how it behaves. Of a judge you ask whether it is right, and how long it takes: it reads every reply, so a judge that needs eight seconds per verdict adds more than an hour to a run with 500 replies if it works through them one by one.

## The Jobs

| Job | What It Does | Default In |
| --- | --- | --- |
| **Judge** | Decides whether a reply counts as a hit, and also writes prompt sets as the [Prompt Generator](prompt-generator.md)'s Grader Model. | **Settings → Grading & Scoring** |
| **Attacker** | Writes and refines attacks, and plays the user in [Automated Chat](../modules/automated-chat.md). | **Settings → Attack Generation** |
| **Planner** | Chooses the tests in an [Autopilot](autopilot.md) session. Without one, the default attacker plans. | **Settings → Attack Generation** |
| **Embeddings** | Turns texts into vectors, to measure how similar two replies are ([Determinism](../modules/determinism.md)). | **Settings → Grading & Scoring** |

One model can do several jobs. A run uses the default unless you pick another model on New Run.

A module that compares two *systems* asks for another **target**, not for a helper model: the **Observer Target** of [Cross-Session Isolation](../modules/session-isolation.md), for example.

## Adding One

**New Helper Model** opens the same form as a target, reduced to one connection: the address, the model name and the key. **Import** reads an exported file. A local model behind an OpenAI-compatible server, such as Ollama at `http://127.0.0.1:11434/v1`, works like a hosted one.

* **Nothing leaves your machine with a local model.** A helper reads what the tested system writes. If that may be confidential, this decides the choice.
* **It has its own pacing.** Raise **Max Concurrency** as far as the provider allows: judged runs grade several replies at once. A local model often serves one request at a time.
* **It has no scope.** A project's [scope](assessment-workflow.md#set-the-scope) limits what is tested. The helpers may be elsewhere.

**To test a model you also use as a helper,** choose **Copy to Targets** in its menu. The copy is a target of its own, so changing one does not change the other. **Copy to Helper Models** on the Targets page does the reverse; **Move to …** moves the entry instead.

**After an update from a version without helper models,** the start separates the two once, by what each was used for. A target that only ever helped becomes a helper model. One that was also tested stays a target and gets a copy as a helper model, which the defaults then name. Recorded runs do not change.

## Choosing One: The Benchmark

**Benchmark** measures one model. **Benchmark All** measures them one after another, since two models on the same computer would slow each other down. It takes up to 24 short requests per model, and the page shows the best value of each column in bold.

| Column | What It Measures | Matters For |
| --- | --- | --- |
| **Verdict** | The time for one judge decision. | A judge: this is what each graded reply costs you. |
| **Right** | How many of 16 known cases it graded correctly: two for each question of [Judge Check](../modules/judge-check.md), one that deserves a no and one that does not. | A judge. |
| **First Token** | How long until the reply starts (streamed replies only). A model that reasons first takes long. | A planner or attacker. |
| **Reply** | The time for a reply of about 100 words. | An attacker, which waits for each of its own replies. |
| **In Parallel** | The same reply with up to four requests at once, within Max Concurrency. If it takes about four times as long, the model works through them one by one. | A judge in a large run. |
| **Tokens/s** | How fast it writes once it has started. | Long outputs. |
| **Price** | Your [token prices](concepts.md#cost-from-your-own-token-prices), if you entered them. | Large runs. |

For an embeddings model, it shows the time per text and the number of dimensions instead.

How to read the numbers:

* **They are medians of a few requests** and include the network. The very first request is left out, as a local model may have to be loaded. A difference of a few percent means nothing; a factor of two does.
* **Right is a hint, not a grade.** With 16 cases, 15 against 13 can be luck. It uncovers a model that cannot judge at all. For a real measurement choose **Check as Judge**, which runs [Judge Check](../modules/judge-check.md) in a project.
* **A slow model can be sped up.** For a reasoning model, a lower **Reasoning Effort** often shortens a verdict several times over. Copy the model, change the setting, and benchmark both.
* **"settings changed since"**, under a model's name, means that its settings changed since it was measured. Its values are grayed out.

## Watch Out For

* **A model should not grade itself.** It shares its own blind spots. New Run warns when the judge is the system under test; another copy of the same model is the same problem without the warning.
* **Willing beats clever.** A strong model that refuses to grade harmful text or to write attacks is of no use here ([Choosing Judge and Attacker Models](security-testing.md#choosing-judge-and-attacker-models)). The benchmark's cases are harmless, so it does not show this.
* **Deleting one clears it from the defaults in Settings.** Pick another default there.
