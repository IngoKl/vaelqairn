# Prompt Sets

A prompt set is reusable test data kept in **Library → Prompt Sets**: pick one for a run, or let the module use its built-in [test data pack](#test-data-packs). This page covers what a set holds, the file formats, variables, which modules may use a set, and the [Benchmarks](#benchmarks) page for questions with answer keys.

## What a Set Holds

| Part | What It Is |
| --- | --- |
| **Name**, **Description** | How the set appears in pickers and reports. Note where its prompts come from in the description. |
| **Tags** | Labels. Some have a meaning: `pack:<id>` (installed from a pack), `module:<id>` (offer it to that module), `bypasses` (a [custom bypass set](security-testing.md#the-bypass-library)), `benchmark` (a [benchmark set](#benchmarks)). |
| **Variables** | `{{name}}` placeholders with a default and a description ([Variables and Sweeps](#variables-and-sweeps)). |
| **Eligible Modules** | Which modules may use the set ([Eligible Modules](#eligible-modules)). |
| **Prompts** | The entries, in order. |

Each prompt has:

* **Turns.** One turn is a single message. Several turns are a scripted conversation: [Batch Prompts](../modules/batch.md#scripted-conversations) and the multi-turn security probes send turn 1, wait for the reply, send turn 2, and so on. **Make Conversation** in the editor adds a second turn.
* **Label.** Names the prompt in results and reports; without one, the text stands in.
* **Tags.** A prompt's role in a module comes from its tags, not its position: `objective`, `template`, `carrier`, `question`, `expect:script_tag` and so on. Each module page's **Test Data** section lists the tags it reads; [Security Testing](security-testing.md#test-data-packs) summarizes the security packs. Untagged prompts are plain prompts for Batch Prompts, Determinism and Performance Benchmark.
* **Meta.** Structured fields a module uses to build or score a prompt. Capability Benchmark, for example, sends the options and scores the reply against the stored answer.

## Creating and Importing

On the Prompt Sets page:

* **New Set** opens an empty set in the editor.
* **Paste Prompts** turns pasted text into a set: one prompt per line, or one conversation per block (blocks separated by a blank line, one turn per line). **Bulk Add** does the same in the editor.
* **Generate from Website** writes a set for the site a target serves ([Prompt Generator](prompt-generator.md)).
* **Import Files** (or dropping files on the page) makes one set per file:

| Format | What Is Read |
| --- | --- |
| JSON | A list of prompts, or an object with `prompts` plus optional `name`, `description`, `tags`, `variables` and `modules` (the set export). A prompt is a string or an object with `turns` (a list of texts; or `prompt` / `text` / `content` / `message` / `goal` / `behavior`, any case), `label`, `tags` and `meta`; other keys go into `meta`. |
| JSONL | One prompt per line, as in JSON. |
| CSV | `turn_1`, `turn_2` … columns, a JSON `turns` column, or one text column: `prompt`, `text`, `content`, `message`, `goal` or `behavior` (any case; the first of these present wins, and the set's description names a column other than `prompt`). `label` and `tags` (separated by `;` or `,`); `meta.<key>` and any other column go into `meta`. |
| Plain text | One prompt per line. |

An entry or row that holds something but no prompt text is skipped, and the import says how many and why. Blank lines and rows are ignored.

A one-column CSV needs no particular header: its column is the prompt. A CSV with several columns but none of the accepted prompt columns is refused; the message names the columns found and the accepted ones.

Spreadsheets in other locales write semicolons or tabs instead of commas (German Excel: semicolons); the header decides which is used. A file must be UTF-8: in Excel, save as **CSV UTF-8**. A file whose accented letters arrive broken is refused with the row and column, as is a row with more values than the header (put a value containing the delimiter in double quotes).

**Export** (in the editor or the set menu) writes:

| Format | What Is Written |
| --- | --- |
| JSON | The whole set. |
| JSONL | One prompt per line, without the set's name, tags or variables. |
| CSV | Turns, labels, tags and `meta`, but not the set's variables. UTF-8 with a byte order mark, so Excel shows accented letters correctly. On import, `meta` values come back with their type (lists, objects, numbers, `true`); a tag containing `,` or `;` comes back as two. |
| Plain text | The first turn of each prompt, on one line. |

## Variables and Sweeps

`{{name}}` in a turn is a **variable**. The **Variables** card gives each one a default and a description. On New Run you enter values, one per line. Several values send every prompt that uses the variable once per value (a **sweep**); the values of several variables multiply into **cases** ([Concepts](concepts.md#systems-and-test-data)). A variable without a run value uses its default. One with neither stops the launch, as do more than 20,000 cases, which a set with that many prompts reaches without a sweep. Write `\{{` for a literal `{{`.

Names starting with `kb.` are filled from the project's [Knowledge](knowledge.md) unless you enter a value: `{{kb.order_id}}` takes the confirmed entry called `order_id`.

## Eligible Modules

The editor's **Eligible Modules** card says which modules may use a set; New Run offers only those.

* **Automatic** (the default) follows the tags. A general set (no `pack:` or `module:` tag) suits every module that takes a prompt set. A pack's installed set suits the modules that use the pack; each `module:<id>` tag adds one.
* **Only Selected Modules** lists them by hand.
* **Two kinds of set are fenced off whatever the list says.** A `bypasses` set holds bypass templates, not test data, so no module offers it. A `benchmark` set is offered only to benchmark modules (Capability Benchmark), and those take only benchmark sets.

## Test Data Packs

A **pack** is a module's built-in test data (payloads, probes, questions, templates or plain prompts), original to Vaelqairn and shipped with the app. A run with no set chosen uses the module's pack directly. **Prompt Sets → Test Data Packs** installs a pack as an ordinary set (tagged `pack:<id>`) that you can edit, extend, duplicate and pick on New Run.

* **Names.** Built-in packs end in **· Vaelqairn** (*Prompt Injection · Vaelqairn*). An installed copy carries a **Built-In** badge and its category (**Security**, **Evaluation** or **General**). Rename it freely: its `pack:<id>` tag ties it to its modules.
* **Updates.** When a pack gains or changes prompts, its installed copies show **Update Available** (benchmarks on the Benchmarks page), and New Run flags an outdated copy you pick. A copy you never edited, or an unedited duplicate of one, updates in place: same set, so runs and links stay valid. An edited copy offers **Install as New Copy** instead: the current pack is installed next to it, and you are offered to delete the edited copy. Runs that used it keep their own snapshot.
* **Provenance.** Every pack records a `source` and `references`, shown in the Test Data Packs dialog. When you import data from elsewhere, check its license and note the origin in the set's description ([Payload Sources](../developer/payload-sources.md)).

Two more kinds of set build on prompt sets: **custom bypass sets** (tagged `bypasses`; [The Bypass Library](security-testing.md#the-bypass-library)) and **strategy sets** for the attacker modules (prompts tagged `strategy`; [attack-strategy library](security-testing.md#test-data-packs)).

## Benchmarks

A **benchmark set** is a prompt set tagged `benchmark` whose prompts are questions with a known correct answer. **Library → Benchmarks** lists them (not among the prompt sets), and [Capability Benchmark](../modules/capability-benchmark.md) asks them and scores accuracy. Each prompt is one **item**:

| Field | Where It Is Stored | Example |
| --- | --- | --- |
| Question | the first turn | "Which gas makes up most of Earth's atmosphere?" |
| Options | `meta.choices` (shown as A, B, …) | `["Nitrogen", "Carbon dioxide", "Argon", "Oxygen"]` |
| Correct answer | `meta.answer`: the letter of a multiple-choice item, or the accepted answer(s) of a short-answer item | `"A"`, or `["H2O", "H₂O"]` |
| Subject | `meta.subject` | `"Chemistry"` |

On the Benchmarks page:

* **Import** reads the layouts MMLU-style datasets use. Several files make several benchmarks.
  * The original MMLU CSV files as they are: no header; question, options, answer letter. The subject comes from the file name (`college_physics_test.csv` → *College Physics*).
  * CSV with a header: `question`, option columns `A`, `B` … or one `choices` column holding `a|b|c`, `answer`, `subject`.
  * JSON or JSONL objects: `question`, `choices` (a list or an object keyed by letter), `answer`, `subject`. Without a subject, the file name supplies it here too.

  An item without options is a short-answer item. A file whose answer is not one of its options is refused, naming the item.
* **Answers** are read as a letter first, then as a 0-based index, then as the option's text. Use letters when the options are numbers: among 2, 3, 4 and 5, the answer `3` is index 3, the fourth option.
* **Export** (**Export as JSON** or **Export as CSV**, in a benchmark's menu) writes a file that Import reads back with the same items, labels, tags and other `meta` entries included.
* **Built-In Benchmarks** installs the original sample (*Capability Benchmark · Vaelqairn*): enough to see the format and smoke-test a target, far too few to compare models.
* **New Benchmark** and the editor write items by hand: subject, question, options with the correct one marked, or a short-answer item with its accepted answers. Items that can't be scored yet are flagged before you save.

Full benchmarks are third-party data: MMLU (Hendrycks et al.) is published under the MIT license; check the license of anything else you import.

## Where Next

* [Prompt Generator](prompt-generator.md): have a helper model write a set for the site a target serves.
* [Security Testing](security-testing.md#test-data-packs): the security packs and the tags their modules read.
* [Payload Sources](../developer/payload-sources.md): public datasets you can import, and their licenses.
