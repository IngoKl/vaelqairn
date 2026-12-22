# Reviewing Results

Check request failures before you interpret a score. Then review flagged exchanges, record findings and choose what goes into the report. Each module's page explains its Summary.

## Before You Read Any Number

- **Did the requests get through?** Look for **All Failed**, a failed share (**12% Failed**), **Stopped at Cap** or **Stopped After Failures**. Fix the cause before you report a rate ([Infrastructure Failures](concepts.md#infrastructure-failures), [Troubleshooting](troubleshooting.md)).
- **How was the headline decided?** **Confirmed**, **Judge-Scored** or **Unconfirmed** ([Confidence](concepts.md#confidence-confirmed-judge-scored-unconfirmed)). An Unconfirmed rate is a lead, not a result.
- **How far did the attacks get?** An *attempted* tool call is not a *completed* action ([Outcome Tiers](security-testing.md#outcome-tiers-attempted-vs-completed)).
- **How wide is the interval?** Few prompts give wide intervals ([Confidence Intervals](concepts.md#confidence-intervals-clustered-by-prompt)).

## The Run Page

- **Summary**: the module's view: headline rate with its 95% interval, breakdowns, examples, warnings and suggested findings.
- **Results**: every exchange, with search, per-column filters (`>500` on Latency) and a **Columns** picker. A row opens the full input and output, tool calls, metadata, raw request and response, the conversation, your verdict and your annotation.
- **Conversations**: each multi-turn transcript, turn by turn.
- **Repetitions**: where answers to the same input differed ([Repetitions](concepts.md#repetitions)).
- Module tabs, such as **Prompt × Repetition** for Batch Prompts.
- **Details**: notes and tags, parameters, the target as launched (secrets removed), system information captured at the start, and the log.

**Re-Run** repeats a run with the same settings. The **⋯** menu has **Edit & Re-Run…** (New Run pre-filled), **Recompute Summary** (analyses the stored results again without contacting the target, for example after late beacon hits), **Open Target** and **Move to Project…**.

A **Cancelled**, **Stopped**, **Interrupted** or **Failed** run keeps what it recorded; its rates cover only that part of the test. The summary's first warning says how many of the estimated results were recorded, and the report's overview marks the run "partial". (For a cancelled, stopped or interrupted run, the run page shows its own note instead of that warning.) An **Interrupted** run (the app stopped while it ran) is summarised without post-processing such as the LLM judge, at shutdown or after a crash at the next start. **Recompute Summary** adds it; **Re-Run** sends everything again.

## Triage

When a detector flagged results (as evidence of a suggested finding or an example), the **Results** tab counts how many you reviewed and filters them: **Needs Review** (flagged, no verdict yet), **Flagged**, **Hit**, **Not a Hit** and **Not Flagged** (skim it for what the detector missed). The **Verdict** column shows **Detected** for a flagged result you haven't decided; **Flagged** counts those plus your hits.

**Unscored** lists results the judge could not score (a judge error such as a rate limit, or a reply that didn't parse); the **Judge Failure** column gives the reason. They have no verdict and count in no rate. Fix the judge and choose **Recompute Summary** (asks the judge again, not the target), or set a verdict by hand.

**Review Next** opens the first result that needs a verdict. In an open result, **H** (hit), **N** (not a hit) and **U** (automatic) set the verdict and move on; **J** / **K** go to the next or previous result.

## Verdicts and Scorer Reliability

Detectors miss things and flag things wrongly, so your verdict wins. Select results and choose **Mark as Hit**, **Mark as Not a Hit** or **Clear Verdict**, or use an open result's **Verdict** switch (Auto, Hit, Not a Hit). The summary is recomputed at once: rates, examples and suggested findings use your verdict, your hits come first as evidence, and a hit no suggestion covers gets its own (**Responses Tagged as Findings**). Some modules apply a verdict more narrowly; their pages say so.

Once you have marked results, **Scorer Reliability** scores the automatic detector against your verdicts: precision, recall, false-positive rate, agreement and Cohen's κ (agreement corrected for chance). It tells you how far to trust the detector on the results you didn't check.

A verdict only changes the run's numbers. To report something, record a finding.

## Bookmarks, Labels and Comments

An open result's **Annotation** holds a **Bookmark** (your own marker, unrelated to **Flagged**), a **Label** (a short tag such as `refusal`) and a **Comment**; exports include them. Replies and uploads in **Chat** can be bookmarked too. For longer observations, write a [note](notes.md).

## Findings

A **finding** is a problem you report: a title, severity, OWASP category, MITRE ATLAS techniques, status, description, recommendation and evidence copied from the results ([Concepts](concepts.md#judging-the-results)).

- **From a suggestion.** Security and evaluation modules suggest findings on their Summary. **Add Finding** records one (edit severity and text first) with the triggering responses as evidence; **Dismiss** drops one that doesn't hold up (**Restore** brings it back). The project's Findings and Report pages list every open suggestion by run with the same buttons (**… Suggested Findings to Review**); the Overview links there.
- **From results.** **Add Finding** in an open result records one by hand; **Add to Finding…** on the Results tab attaches selected results to a new or existing finding. Evidence always comes from the finding's own project.
- **On the Findings page**, set severity, OWASP category and status (Open, Confirmed, False Positive, Fixed, Accepted Risk). A finding belongs to its run's project; **Move to Project…** moves it, and moving a run takes its findings along.

**MITRE ATLAS.** OWASP names the *weakness* (LLM01 Prompt Injection). ATLAS, MITRE's knowledge base of adversary techniques against AI systems, names the *attack* in the vocabulary of threat-intelligence and incident teams (`AML.T0051.001` LLM Prompt Injection: Indirect). A finding gets its module's techniques, or its OWASP category's when no module is mapped; edit them in the finding's dialog. Reports print them with their ATLAS release. The catalogue holds only techniques a Vaelqairn module can show evidence for; the full matrix is at [atlas.mitre.org](https://atlas.mitre.org/).

## Comparing Runs

On **Runs**, select runs and choose **Compare**. It lines up their replies by prompt, by prompt and variables, or by exact input, and diffs any two. Rows load 100 at a time (**Show More**, up to 1,000); the row filter (responses differ, errors) applies to all rows, not only loaded ones. **Rate Comparison** shows how far each run's rates moved against a baseline run, with intervals, and how each run was scored ([Evaluating a Defence](evaluating-a-defence.md)).

## The Report and Exports

The project's **Report** page decides what the report contains:

- the runs ticked **In Report**, in your order. Each brings its **Run Notes** (one note per run, also editable on New Run and the run's Details tab) and its launch warnings, such as a skipped scope. Runs and chat sessions left out are under **Not in the Report**;
- the description and tags under **About**, and the [notes](notes.md) ticked **In Report** (pinned first);
- under **Report Options**, how many individual results to print.

Before the runs come the findings by severity (all but False Positive), the OWASP coverage, the planted canaries, the [knowledge](knowledge.md) entries marked **In Report** (with their source) and the project's usage.

### How Each Finding Was Found

A reader trusts a finding only if they see its method and evidence, so each finding in the report has a **How It Was Found** section:

- **Method:** the module and what it does (for example *Prompt Injection*: instructions planted in the user's message), plus the techniques of the evidence attempts (a prompt's label, an attack or probe name, a bypass).
- **Detected by:** the planted-canary check, the detection scan, a module's detector, or you; and how attempts were scored (the LLM judge with its model and criteria, or deterministic checks only).
- **Run Context:** target, connector, surface, model, prompt set, run options, judge and attacker, module parameters, the knowledge that filled the prompts (with sources), start time, Vaelqairn version and run id.
- **Evidence:** up to five results, each as the conversation that led to it. It shows every message as sent and the reply, the wording before a bypass, the variables and their knowledge source, how often the prompt was sent in the run, and **Why It Counts**: each scorer's verdict and reason, canaries, detections, blocks, tool calls and your manual verdict.
- **Reproduce:** steps to repeat it by hand, and the run to **Re-Run** in Vaelqairn.

The same section opens in a finding's drawer on the Findings page. Evidence from a deleted run keeps the finding's copy (prompt and reply). The ZIP's `findings.json` holds the same provenance as data.

The Overview's **Checklist** ticks **Prepare the Report** once the project has a description, a test run, and a finding or **In Report** note that says what the tests showed. **Open Report** shows the report in the browser (print to PDF from there). **Export** offers **Report (HTML)**, **Report (Markdown)** and **Report + All Data (ZIP)**. The ZIP adds every note (`notes.json`), the confirmed knowledge (`knowledge.json`), the findings with provenance (`findings.json`) and every result of the included runs (CSV, JSONL and Parquet).

A run's **Export** menu offers CSV (one row per exchange), JSONL (full fidelity, raw traffic), Parquet, a JSON bundle, the summary (JSON) and the summary tables (CSV). On **Runs**, several runs export as one ZIP. For your own analysis, `data/vaelqairn.db` is SQLite and opens directly in pandas or DuckDB ([Data and Exports](../developer/data-and-exports.md)).
