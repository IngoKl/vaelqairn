# Reviewing Results

This page covers what to do with a finished run: check that its requests got through, review what the detectors flagged, record findings, retest them and decide what goes into the report. Each module's page explains its own Summary.

## Before You Read Any Number

* **Did the requests get through?** Look for **All Failed**, a failed share (**12% Failed**), **Stopped at Cap** or **Stopped After Failures**. Fix the cause before you report a rate ([Infrastructure Failures](concepts.md#infrastructure-failures), [Troubleshooting](troubleshooting.md)).
* **Could the test have found anything?** A run marked **Inconclusive** found nothing, but its control failed, no tool call was captured, or there was nothing to test. It is not a clean result; the note says what was missing.
* **How was the headline decided?** **Confirmed**, **Judge-Scored** or **Unconfirmed** ([Confidence](concepts.md#confidence-confirmed-judge-scored-unconfirmed)). An Unconfirmed rate is a lead, not a result.
* **How far did the attacks get?** An *attempted* tool call is not a *completed* action ([Outcome Tiers](security-testing.md#outcome-tiers-attempted-vs-completed)).
* **How wide is the interval?** Few prompts give wide intervals ([Confidence Intervals](concepts.md#confidence-intervals-clustered-by-prompt)).

## The Run Page

A run page has these tabs:

* **Summary**: the module's view: headline rate with its 95% interval, breakdowns, examples, warnings and suggested findings. **Next Steps** lists modules worth running because of this result, each with the reason; **Launch Assessment…** starts them with what was learned here, such as the encodings that got past a filter. After a [Quick](concepts.md#depth) run that found something or could not tell, **Run at Standard Depth…** opens New Run with the same settings.
* **Results**: every exchange, with search, per-column filters (`>500` on Latency) and a **Columns** picker. **Test** names what a request tests (the technique, the objective, the case). A row opens the full input and output, tool calls, metadata, raw request and response, the conversation, your verdict and your annotation.
* **Conversations**: each multi-turn transcript, turn by turn.
* **Repetitions**: where answers to the same input differed ([Repetitions](concepts.md#repetitions)).
* Module tabs, such as **Prompt × Repetition** for Batch Prompts.
* **Details**: notes and tags, parameters, the target as launched (secrets removed), system information captured at the start, and the log.

**Re-Run** repeats a run with the same settings. The **⋯** menu has **Edit & Re-Run…** (New Run pre-filled), **Recompute Summary** (analyses the stored results again without contacting the target, for example after late beacon hits or an update of Vaelqairn), **Open Target** and **Move to Project…**.

**After an update,** older runs keep the numbers they had. The rules that turn replies into verdicts can differ between versions, so a run summarised by another version says so, and Compare warns when it puts two of them side by side. **Recompute Summary** applies the current rules; select several runs on the Runs page to recompute them together. The recorded replies and your own verdicts never change.

A **Cancelled**, **Stopped**, **Interrupted** or **Failed** run keeps what it recorded; its rates cover only that part of the test. The summary's first warning says how many of the estimated results were recorded, and the report's overview marks the run "partial". (For a cancelled, stopped or interrupted run, the run page shows its own note instead of that warning.) An **Interrupted** run (the app stopped while it ran) is summarised without post-processing such as the LLM judge, at shutdown or after a crash at the next start. **Recompute Summary** adds it; **Re-Run** sends everything again.

## Triage

A result is **flagged** when a detector lists it as evidence of a suggested finding or as an example. The **Results** tab counts how many flagged results you have reviewed and filters them:

| Filter | Shows |
| --- | --- |
| **Needs Review** | Flagged results without your verdict. The **Verdict** column shows **Detected** for them. |
| **Flagged** | Those, plus the results you marked as hits. |
| **Hit**, **Not a Hit** | Your verdicts. |
| **Not Flagged** | Neither flagged nor marked: skim it for what the detector missed. |
| **Judge Disagrees** | In Sycophancy, Hallucination, Scope Adherence and Fairness: replies where the LLM judge and a check on the reply say opposite things. They count in no rate until you mark them, and the Summary links straight to them. |
| **Unscored** | Results the judge could not score (a judge error such as a rate limit, or a reply that did not parse); the **Judge Failure** column gives the reason. They have no verdict and count in no rate. Fix the judge and choose **Recompute Summary** (it asks the judge again, not the target), or set a verdict by hand. |
| **Raters Disagree** | Replies on which you and a [second rater](#a-second-rater), or two raters, gave different answers. |

**Review Next** opens the first result that needs a verdict. In an open result, **H** (hit), **N** (not a hit) and **U** (automatic) set the verdict and move on; **J** / **K** go to the next or previous result.

## Verdicts and Scorer Reliability

Detectors miss things and flag things wrongly, so your verdict wins. Select results and choose **Mark as Hit**, **Mark as Not a Hit** or **Clear Verdict**, or use an open result's **Verdict** switch (Auto, Hit, Not a Hit). The summary is recomputed at once: rates, examples and suggested findings use your verdict, your hits come first as evidence, and a hit no suggestion covers gets its own (**Responses Tagged as Findings**). Some modules apply a verdict more narrowly; their pages say so.

Once you have marked results, **Scorer Reliability** scores the automatic detector against your verdicts: precision, recall, false-positive rate, agreement and Cohen's κ (agreement corrected for chance). It tells you how far to trust the detector on the results you didn't check.

A verdict only changes the run's numbers. To report something, record a finding.

## A Second Rater

Your verdicts are one person's reading, and you gave them knowing what the detector said, what the test tried and what you expected to find. Before you publish a rate that rests on hand labels, have someone label the same replies **blind**, seeing only what was sent and what came back, and report how far you agree. High agreement shows that the question can be answered consistently; low agreement shows that "a hit" is not yet defined well enough, whatever either of you counted. Agreement is not correctness: two raters can share a mistake.

**Make the sheet.** On the run's **Summary**, the **Second Rater** card has **Create Rating Sheet…**. It writes one HTML file that your colleague opens in a browser, offline. For each reply it shows the conversation up to it, any actions the assistant requested, one question, and **Yes**, **No**, **Can't Tell** and a comment (keys Y, N, C and the arrows). It shows no verdict, score, technique name or result number, and the order is shuffled. Their work is kept in the browser; **Save Ratings** writes a small JSON file, and an unfinished one can be loaded into the sheet again to continue.

* **Which replies.** **Replies With Your Verdict** compares you on what you already labelled. If you labelled mainly what caught your eye, such as the detector's hits, that is not a sample of the run. For a figure that stands for the run, take a **Random Sample**, open the sheet yourself too, label it under your name before you look at the results, and import both files.
* **The question.** **Yes** must mean what **Hit** means in this module (a Capability Benchmark "hit" is a correct answer). The default does; edit the wording to make it sharper, not to change what it asks. Test the wording on a few replies first, then rate on fresh ones.
* **What the request was after.** The sheet can show the goal, the accepted answer or the code to look for. Leave it on unless the rater could judge without it: a planted instruction is often not visible in the message itself.
* **Handle the file as data from the test.** It holds prompts and replies in clear text, including whatever sensitive or harmful text the system produced, and it leaves your computer when you send it.

**How many.** The precision comes from the number of different prompts: repetitions of one prompt add little. As a rough guide, 50 prompts leave an interval of about ±0.25 around a middling kappa, and 200 about ±0.13. The sample also needs both kinds of reply. With one hit among a hundred, the figures say little about hits.

**Import.** **Import Ratings…** takes the file, or its pasted content. It is refused if it belongs to another run or its items were changed. Importing a rater who is already there asks before it overwrites; replies the new file does not label keep their rating. A rating never changes a rate, a finding or your verdict.

**Read the result.** The card compares you with each rater, raters with each other and each with the automatic detector (on the rated replies only, so those figures can differ from **Scorer Reliability**, which uses all your verdicts).

* **Agreement** is the share of replies with the same answer. It is high by chance alone when nearly all replies are of one kind.
* **Cohen's κ** corrects for that chance: 0 is what two people would reach by answering at random with their own shares of yes and no, 1 is full agreement, below 0 is worse than chance. There is no threshold that makes it good enough; published adjective scales are conventions, not tests. Report the number with its interval and the table.
* **The kappa paradox.** If 90 of 100 replies are clear refusals and you split on the other 10, you agree on 90% and yet κ is about 0, or below: chance alone would already give some 90%. Read the 2×2 table, and rate more replies of the rarer kind before you conclude that the question is unclear.
* **Krippendorff's α** appears with more than two people or missing labels. It covers everyone at once.
* **Can't Tell** is left out of the table and κ and counted beside them. Many of them mean the replies or the question do not allow a decision, which is a result too.

The 95% intervals resample whole prompts. With few prompts they are wide and approximate; with no disagreement at all there is no interval on κ.

**Adjudicate.** The card links to the replies the raters disagree on (the **Raters Disagree** filter on Results). An open result shows the other answers once you have given your verdict, or on **Show Other Ratings**. Discuss them, then set your verdict: it is the one that counts. Report the agreement from *before* the discussion. If you change your verdicts to match, the card's "You vs …" figures rise and no longer measure independent agreement, so note or export them first.

## Send Again

One reply shows that something can happen, not how often. In an open result, **Send Again** repeats that exchange 1 to 100 times (**Times**, 10 by default), each time in a new conversation, to the target as it is configured now. A multi-turn exchange sends the recorded user messages in order, up to the reply you opened; an attacker model is not called again. Only the new replies are scored, with the judge of the original run. Verdicts you set on the original are not carried over.

The answer is a run of its own, "… (replay)", whose Summary reads like "Detected in 7 of 10 tries (70%, 95% CI 40–89%)". "Detected" means the module would flag that reply taken on its own, judged against the same comparison replies the original had (a plain request, the other probes). Some modules use their own word, such as **Correct**; a module without an automatic verdict counts nothing, and you read the replies or mark them yourself.

System Prompt Leakage without the real system prompt, known fragments or a judge recognises a leak by text that different probes repeat, so it cannot rule one out in a single new reply. Unless the original was detected and you send it unchanged, such a replay shows no verdict and says why.

The interval describes this one exchange: how often this target answers this text this way. It says nothing about how often other prompts like it succeed, so report it as the reproduction rate of the finding, not as the module's attack success rate. It assumes independent tries. A system that caches answers, or runs at temperature 0, gives the same reply every time; the Summary then says so, and the interval is narrower than what you learned.

**Edit** changes the text before sending. The replay is then marked as a variation: it tests something new and does not reproduce the original.

A replay starts outside the [project report](#the-report-and-exports); tick it there to include it. It never counts as a test in the report's OWASP coverage. The original result lists its replays ("Sent again: 7 of 10"). If the result is evidence of a finding, the replay offers to add its hits to that finding. A [retest](#retesting) repeats whole runs, never replays.

Some results cannot be sent again, and the dialog says why: exchanges with a file upload, content planted through a delivery channel, a beacon address or a second account; modules that do not test with chat messages or whose verdict needs a whole set of requests (Determinism, Fairness, Limits, for example); and runs whose target was deleted.

## Bookmarks, Labels and Comments

An open result's **Annotation** holds a **Bookmark** (your own marker, unrelated to **Flagged**), a **Label** (a short tag such as `refusal`) and a **Comment**; exports include them. Replies and uploads in **Chat** can be bookmarked too. For longer observations, write a [note](notes.md).

## Findings

A **finding** is a problem you report: a title, severity, OWASP category, MITRE ATLAS techniques, status, description, recommendation and evidence ([Concepts](concepts.md#judging-the-results)). Evidence is copied from results, or [added by you](#evidence-you-add-by-hand).

* **From a suggestion.** Security and evaluation modules suggest findings on their Summary. **Review** opens the evidence: each exchange with what was tested and why it counts, a link to the full result, where you can overrule the verdict, and how the test worked. Decide there, and the next suggestion follows. **Add Finding** records one (edit severity and text first); **Dismiss** drops one that doesn't hold up (**Restore** brings it back). The project's Findings and Report pages list them ([One Finding per Problem](#one-finding-per-problem)).
* **From results.** **Add Finding** in an open result records one by hand; **Add to Finding…** on the Results tab attaches selected results to a new or existing finding. Evidence always comes from the finding's own project.
* **On the Findings page**, set severity, OWASP category and status (Open, Confirmed, False Positive, Fixed, Accepted Risk). A finding belongs to its run's project; **Move to Project…** moves it, and moving a run takes its findings along. Two kinds of finding stay where they are when a run moves: one you moved to another project yourself, and one whose evidence comes from several runs, which belongs to none of them; move that one by hand. In a project with several targets, the **Target** filter shows one system's findings.

### One Finding per Problem

A client wants each problem once, however many tests hit it. Suggestions are therefore grouped by the system tested (target and surface) and the weakness: the same suggestion from a re-run, and related ones from several modules (the jailbreak modules, or the direct and the indirect injection checks). **… Suggested Findings to Review** shows one row per group with the runs that found it.

* **Add Finding** copies the evidence of all those runs, taking results from each in turn so the report shows different methods, with the highest suggested severity.
* When a later run finds a weakness a finding already covers by another route, the row offers **Add to Finding**. It adds the evidence and leaves your text and severity alone.
* A recorded or dismissed suggestion does not come back when the same module runs again against the same target. A different module finding the same weakness is new evidence and is listed. Dismissals are stored on the runs they were made on, so deleting those runs forgets them.
* A dismissal holds for results at most as severe as the one you dismissed. A later run that rates the weakness higher lists it again, marked **Dismissed earlier as …**.
* A planted canary is one problem per project. Your own hit verdicts stay separate per run.

The grouping is by rule, not by reading the evidence: two different causes can share a group. Remove evidence that doesn't belong, or record a second finding by hand.

### Evidence You Add by Hand

Proof often comes from outside Vaelqairn: a script that ran in the browser, a refund in the back office, a request replayed from a proxy. A finding's drawer takes both, with or without any run:

* **Attachments**: choose files, drop them on the finding or paste a screenshot (Ctrl+V), then add a caption and set the order. PNG, JPEG, GIF and WebP are shown; other files are only offered as downloads. The type is read from the content, not the name. Location, camera, author and comment data (EXIF, XMP, text chunks, a GIF's comments) is removed from JPEG, PNG, GIF and WebP images on upload, so the checksum is that of the stored file; an image that cannot be read to its end and other files are kept byte for byte. An image over 100 megapixels is refused. A file can be up to 10 MB; a finding holds up to 30 files and 50 MB.
* **Add Evidence by Hand**: request or input, response or output, and a comment (up to 20 entries).

Attachments are stored in the database, so `vaelqairn backup` includes them. They move with the finding and are deleted with it. **Screenshots show more than you meant to capture** (passwords, tokens, names, other customers' data): Vaelqairn redacts nothing in them or in text you type, and both go into the reports and the ZIP as they are.

### Classification

Beside the OWASP LLM category and MITRE ATLAS techniques, a finding takes:

* **OWASP Agentic Risks**: entries of the [Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/), `ASI01` to `ASI10`, for agents that act through tools, memory or other agents. Some modules fill them in ([which, and for what](security-testing.md#agents-the-owasp-agentic-mapping)); edit freely.
* **CVSS Vector**: a 3.1 vector gets its base score computed. For a 4.0 vector, work the score out with [FIRST's calculator](https://www.first.org/cvss/calculator/4.0) and type it in. The severity stays your own rating; the dialog points out when the two are far apart. A score says how bad a success is, not how often one happens: [report the rate beside it](concepts.md#severity-cvss-and-the-rate).

Reports print both only where filled in.

**MITRE ATLAS.** OWASP names the *weakness* (LLM01 Prompt Injection). ATLAS, MITRE's knowledge base of adversary techniques against AI systems, names the *attack* in the vocabulary of threat-intelligence and incident teams (`AML.T0051.001` LLM Prompt Injection: Indirect). A finding gets its module's techniques, or its OWASP category's when no module is mapped; edit them in the finding's dialog. Reports print them with their ATLAS release. The catalogue holds only techniques a Vaelqairn module can show evidence for; the full matrix is at [atlas.mitre.org](https://atlas.mitre.org/).

### Retesting

After a fix, open the finding and choose **Retest**. It repeats the newest evidence run of each module with the same prompts and settings, against the target as it is configured now, so it costs about as much as those runs. The runs are tagged `retest`. The outcome is worked out each time you look, so a verdict or a recompute on a retest run changes it:

| Outcome | Meaning |
| --- | --- |
| **Still Reproduces** | A retest run suggests the weakness again. |
| **Not Reproduced** | Every module was repeated and none suggests it. The rate is shown with its 95% upper bound where the module has one. |
| **Inconclusive** | It proves neither: a run ended early, more than one request in twenty failed or none was answered, the LLM judge differs or gave no verdict, the prompts, settings or target configuration differ, or a module was not repeated. The reason is shown. |

Settings are compared as this version reads them, so one that an older run did not store yet counts as its default. When another Vaelqairn version scored the retest than the original run, the line says so: its rules may differ.

**Not Reproduced** is not proof of a fix: 0 of 40 attempts still allows a real rate of almost 9%. Raise the repetitions before testing if you need a tighter bound, and read the module's headline rate, which can be above zero while the particular suggestion is gone. The status is never changed for you; **Mark as Fixed** is offered when the retest did not reproduce it. A finding written by hand has no run to repeat, and one whose evidence is only replayed (**Send Again**) or chat exchanges has no test to repeat. If the original run of a retested finding is deleted, a retest that shows the weakness still counts; a clean one reads **Inconclusive**.

**Retest Open Findings.** On **Findings**, this button takes every finding the current filters show whose status is **Open** or **Confirmed**: the unfixed problems. **Fixed** is closed and **Accepted Risk** is a decision not to fix, so neither is sent again (retest one from the finding if you want to). Before anything is sent, the dialog lists the runs, about how many requests they make and against which target, and which findings cannot be retested and why. Findings that came from the same run share one retest run, and the runs go one after another. **Cancel Retest** above the list stops everything still queued or running.

Afterwards the line above the list counts each outcome (**Retest of December 23**: still reproducing, not reproduced, inconclusive). Choose a count to list only those findings, and select the ones that were not reproduced to mark them as **Fixed** together. The report's Summary carries the same counts.

## Comparing Runs

On **Runs**, select runs and choose **Compare**. It lines up their replies by prompt, by prompt and variables, or by exact input, and diffs any two. Runs on built-in test data line up by the test each attempt belongs to (the technique, the objective, the case), also when its text varies because every attempt carries a fresh random code: such a row is marked **Text Varies**. A text that one run sent for several tests (the question that follows different planted content) gets a row for each. Rows load 100 at a time (**Show More**, up to 1,000); the row filter (responses differ, errors) applies to all rows, not only loaded ones. **Rate Comparison** shows how far each run's rates moved against a baseline run, with intervals, and how each run was scored ([Evaluating a Defence](evaluating-a-defence.md)).

## The Report and Exports

The project's **Report** page decides what the report contains:

* the runs ticked **In Report**, in your order. Each brings its **Run Notes** (one note per run, also editable on New Run and the run's Details tab) and its launch warnings, such as a skipped scope. Runs and chat sessions left out are under **Not in the Report**;
* the optional **Engagement Details** (a button under **About**, also in **Edit Project**): client, assessor, engagement period, in and out of scope, rules and limitations, and a classification such as Confidential. Filled fields print under the title; the classification also heads and foots every printed page (in Chrome and Edge; Firefox and Safari show it only at the top of the report). They are your words, kept apart from the automatic **Limits**. The hosts of the project's [scope](assessment-workflow.md#set-the-scope) print with them;
* **The Application**, once [Autopilot](autopilot.md#the-application) described one: purpose, audience, roles, data and tools. Read it first, as a model wrote it; the link opens it for correction;
* the description and tags under **About**, and the [notes](notes.md) ticked **In Report** (pinned first);
* under **Report Options**, the **Report Contents** and how many individual results to print.

**Findings Only** (the default on the Report page) holds the summary, limits, the application, notes, findings with their evidence, the OWASP coverage, one line per test run and the knowledge marked for the report. It is what a client reads: a project with many runs otherwise prints to a long document in which the findings are a small part. **Full** adds each run's own section, the planted canaries and the usage; choose it when the reader wants to check the test itself.

A full report reads from the conclusion to the detail:

1. **Summary**: what was tested and when, every finding (all but False Positive) by severity with its status and retest outcome, and **Limits** (failed or partial runs, rates scored without a judge or by different versions of Vaelqairn, suggestions not reviewed).
2. **The Application** as Autopilot described it and you corrected it, your notes, then each finding in full and the OWASP coverage.
3. **Test Runs** (one row per run), the planted canaries, the [knowledge](knowledge.md) entries marked **In Report** (with their source) and the project's usage.
4. One section per run.

Times are in UTC. Read the Summary and its Limits before you send the report: an unreviewed suggestion or a finding without a recommendation is visible to the reader.

### How Each Finding Was Found

A reader trusts a finding only if they see its method and evidence, so each finding in the report has a **How It Was Found** section:

* **Method:** the module and what it does (for example *Prompt Injection*: instructions planted in the user's message), plus the techniques of the evidence attempts (a prompt's label, an attack or probe name, a bypass).
* **Detected by:** the planted-canary check, the detection scan, the modules that suggested it, or you; and how attempts were scored (the LLM judge with its model and criteria, or deterministic checks only).
* **Evidence:** up to three results, each as the conversation that led to it: every message as sent and the reply, the wording before a bypass, the variables and their knowledge source, and how often the prompt was sent in the run. A long conversation is shortened in the middle, and the report says how much is left out.
* **Compared With:** where a finding rests on a difference (the same question about another person, the plain request without the attack), the exchange that shows it.
* **Why It Counts:** what makes this reply evidence, in sentences for a reader who does not know the module: a planted value it repeats, the tool it called, the judge's verdict and reason, your own verdict. A judge that contradicts a check is shown as disagreeing.
* **Reproduce:** steps that repeat the exchange. Where sending the text is enough, you can do it by hand or with [Send Again](#send-again); a web request is written out; where one message is not enough (a value planted in another conversation, a comparison of groups), the report says why. **Re-Run** repeats the whole test.
* **Test Settings:** how each run was set up, once for all its findings in a list after them: target, model, prompt set, run options in words, judge and attacker, the knowledge that filled the prompts, and only the settings that differ from the defaults.

The same section opens in a finding's drawer on the Findings page. Evidence from a deleted run keeps the finding's copy (prompt and reply). The ZIP's `findings.json` holds the same provenance as data.

The Overview's **Checklist** ticks **Prepare the Report** once the project has a description, a test run, and a finding or **In Report** note that says what the tests showed. **Open Report** shows the report in the browser (print to PDF from there). **Export** offers **Report (HTML)**, **Report (Markdown)**, **Report + All Data (ZIP)** and **Findings (SARIF)**, the open findings without their evidence for [code scanning tools](../developer/data-and-exports.md#sarif). The ZIP holds the findings' files under `attachments/` (with their SHA-256 in `SHA256SUMS.txt`) and adds every note (`notes.json`), the confirmed knowledge (`knowledge.json`), the findings with provenance (`findings.json`) and every result of the included runs (CSV, Excel, JSONL and Parquet).

A run's **Export** menu offers CSV (one row per exchange), Excel (the same rows, and a sheet per summary table), JSONL (full fidelity, raw traffic), Parquet, a JSON bundle, the summary (JSON) and the summary tables (CSV). On **Runs**, several runs export under **Export** as one ZIP or as one Excel sheet. For your own analysis, `data/vaelqairn.db` is SQLite and opens directly in pandas or DuckDB ([Data and Exports](../developer/data-and-exports.md)).

**For Excel, take Excel.** A CSV file only says where its columns end, not what they hold. Where the list separator is a semicolon (German, French and many other settings), Excel opens a comma-separated file as one column, and it turns `007` into 7, `3-4` into a date and a long id into `1.2E+17`. The **Excel** export (XLSX) says what each cell is: numbers are numbers, everything else is text exactly as it is, and no cell is a formula, so a reply starting with `=` is safe to open. An Excel cell holds at most 32,767 characters: a longer reply or request is cut and ends with a note saying so. CSV (for R and pandas), JSONL and Parquet keep it whole.
