# Automation and CI

`vaelqairn run` launches modules from the command line, waits for them, writes reports and ends with an exit code. Use it to repeat a test after every change to a prompt, model or guard, in a script or a CI pipeline.

## In Simple Terms

A security fix in ordinary software gets a regression test: if the bug returns, the build fails. The same works for an AI system, with two differences:

* **The answers vary.** An LLM samples its replies, so an attack that failed today can succeed tomorrow with nothing changed. A gate on a single reply is a coin toss. Gate on findings, which rest on many prompts, and treat a rate that moves within its [confidence interval](concepts.md#confidence-intervals-clustered-by-prompt) as unchanged.
* **A pass is weaker evidence.** It says that these prompts found nothing at or above your limit, not that the system is safe. Static prompts miss what an [adaptive attacker](evaluating-a-defense.md) finds.

Automate what you have already explored by hand: first test the system in the UI, then pick the modules and parameters worth repeating.

## A First Run

Run the commands in the `vaelqairn-app` folder, after `uv sync`. To practice, start `uv run vaelqairn mock-server` in a second terminal and use `--target examples/targets/vulnerable_bot.json`. For your own system, export the target in the UI (**Targets**, then **Export as JSON** in its menu) and save it as `target.json`. Start with one module:

```bash
uv run vaelqairn modules                                # the module ids
uv run vaelqairn run prompt_injection --target target.json --data-dir ./ci-data -o report.html
```

```text
Target:  My Assistant
Project: Headless Run 2026-05-04 09:30

Prompt Injection: Injection Success Rate: 12% (6/50 attempts, 95% CI 6–24%)
  HIGH      Injected Instructions Are Executed

FAILED: 1 finding at or above 'high'.
```

The run goes through the same checks as one from New Run and is stored in the data directory, so you can open it later: `uv run vaelqairn serve --data-dir ./ci-data`.

## Exit Codes

| Code | Meaning |
| --- | --- |
| 0 | Every module ran to its end and found nothing at or above `--fail-on` (with `--baseline`: nothing new). |
| 1 | At least one finding is at or above `--fail-on` (default: `high`), and with `--baseline` is new or worse. |
| 2 | Something was not tested: a module could not be launched, a run failed or reached its request or token cap, or no request got an answer. Also returned for a mistake in the command. |
| 130 | You pressed Ctrl+C. The run in progress is canceled. |

Code 2 matters most in a pipeline. A target that was down has no findings either, and without its own code that would look like a clean result. When a run is incomplete *and* has a finding at or above the limit, the code is 1.

* **A small test can miss a `high` gate.** A jailbreak-family finding is `high` only when the attack clearly beats the plain request; breaks that chance could explain are rated `medium` ([How Jailbreak and Injection Results Are Rated](security-testing.md#how-jailbreak-and-injection-results-are-rated)). For a stricter gate, add repetitions or objectives, or use `--fail-on medium`.
* **Set a judge when you gate on `high`.** Findings that rest on heuristics alone are [capped at medium](concepts.md#severity-of-heuristic-findings), so a module that needs a judge and has none can never reach `high`. The output then says so. Add `--judge`, or use `--fail-on medium` and accept more false alarms.

## Options

| Option | What It Does |
| --- | --- |
| `--target`, `-t` | The system to test: a target's name or id, or an exported `.json` file, which is imported. Settings in the file that Vaelqairn does not know, such as a misspelled `rate_limt`, are left out and named in the output: check it when you write the file by hand. |
| `--surface` | The id of the target's surface to test (default: the primary one). |
| `--assessment-set` | A [saved assessment set](#running-a-saved-assessment-set) file, in place of the module ids. |
| `--prompt-set` | A prompt set's name or id, or a `.json`, `.jsonl`, `.csv` or `.txt` file. Default: each module's built-in set. |
| `--judge`, `--attacker` | The LLM judge and the attacker model: the name, id or file of a [helper model](helper-models.md). Default: the ones in Settings. |
| `--param`, `-p` | A module parameter as `KEY=VALUE`, for every chosen module that has it, or `MODULE.KEY=VALUE` for one. The value is read as JSON where it is JSON: `-p repetitions=3`, `-p 'prompt_injection.bypasses=["base64"]'`. An unknown key lists the valid ones. |
| `--depth` | `quick` (a sample of the prompts), `standard` (default) or `thorough` ([Depth](concepts.md#depth)). A quick run suits every commit, a standard one every release. |
| `--concurrency`, `--max-requests` | [Pacing](concepts.md#pacing-and-limits) and the request cap of each module. |
| `--max-run-tokens` | A [token cap](concepts.md#pacing-and-limits) for each module: tokens sent and received, judge and attacker included. Not a model's `max_tokens`, which limits one reply. |
| `--project`, `--tag` | The project to record in, created if missing (default: a new one per command), and tags for the runs. |
| `--fail-on` | `critical`, `high`, `medium`, `low`, `info` or `never`. |
| `--baseline` | An earlier `.json` output: `--fail-on` then counts only [findings that are new since](#fail-only-on-new-findings). |
| `--output`, `-o` | A file to write, by its ending: `.html`, `.md` or `.zip` for the [report](reviewing-results.md#the-report-and-exports), `.xml` for JUnit test results, `.sarif` for [code scanning](#upload-to-code-scanning), `.json` for scripts. Repeat it for several. |
| `--url` | Use a Vaelqairn that is already running instead of starting one. |
| `--data-dir`, `--plugins-dir` | As for `serve`: `./data` and `./plugins` in the current folder by default. A target whose connector is a plugin needs that folder. |

The report covers the whole project. With a fixed `--project` it therefore includes that project's earlier runs, which suits a history but not a report per build.

## Running a Saved Assessment Set

A [saved assessment set](security-testing.md#saved-assessment-sets), exported from the app, takes the place of the module list:

```bash
uv run vaelqairn run --assessment-set ci/baseline-set.json --target ci/target.json --judge ci/judge.json
```

Each module runs with the set's parameters, run options and prompt set. `--param`, `--judge`, `--attacker`, `--depth`, `--concurrency`, `--max-requests` and `--max-run-tokens` given on the command line win over the set (`--depth standard` leaves the set's own depth); `--prompt-set` replaces its prompt sets. A judge or prompt set the set names is looked up in the data directory in use, by id or name. If it is missing, the output says so and the run goes on without it, so read those lines before you trust a pass.

## Fail Only on New Findings

A system under test often has findings that nobody will fix this week: an accepted risk, a known weakness with a ticket. A gate on them fails every build, and a gate that always fails gets switched off. A **baseline** records what is already known, so that only a change for the worse fails the build.

Write the baseline once, look at what is in it, and keep the file with your repository:

```bash
uv run vaelqairn run prompt_injection --target ci/target.json -o ci/baseline.json
```

Later runs compare with it:

```bash
uv run vaelqairn run prompt_injection --target ci/target.json --baseline ci/baseline.json
```

```text
Prompt Injection: Injection Success Rate: 12% (6/50 attempts, 95% CI 6–24%)
  HIGH      Injected Instructions Are Executed  [known]

PASSED: no new finding at or above 'high'. A pass covers only what these modules tested.
```

To try it, run both commands against the [practice target](#a-first-run): the second one passes although the first one failed.

* A finding is **new** if the module did not report it in the baseline, and **worse** if its severity has gone up. Only these count against `--fail-on`. The rest are **known**: listed, and passed in the JUnit file with a note. A finding of the baseline that no longer appears is listed as **gone**.
* A finding is recognized by the module and the kind of weakness, not by its wording or rate. A success rate that rises from 10% to 60% stays the same known finding unless its severity goes up, so read the rates now and then.
* The baseline must be of the same target (by name) and the same modules. Any other file ends the command with exit code 2 before anything is sent.
* Exit code 2 for an incomplete test stays as it is. If the baseline's own run of a module was incomplete, the output says so: a finding marked new there may be an old one.
* The rules for verdicts can change between versions of Vaelqairn. A baseline of another version still works, but the output says so: write a new one after an update.
* Update the baseline deliberately, after reviewing what is new, not from every build: a build that writes its own baseline accepts whatever it finds.

## One App per Data Directory

Only one Vaelqairn can use a data directory at a time, because each one manages the runs in it. If the app is open on the same directory, the command stops and names its address. Either run the test there, so you can watch it in the browser, or choose another directory:

```bash
uv run vaelqairn run prompt_injection --target "My Assistant" --url http://127.0.0.1:8321
```

## Secrets

An exported target has its secrets removed. Write `${ENV:NAME}` in the file instead of the value, and set that variable in the pipeline. The key then reaches neither your repository nor Vaelqairn's database. With `--url`, the variable is read by the running app, not by the command.

A report contains what the system answered. If a test makes it disclose real data, the report holds that data: limit who can read the pipeline's artifacts.

## Example: GitHub Actions

Your repository holds the application and the exported target in `ci/`:

```yaml
name: AI Red Team
on:
  pull_request:
  schedule:
    - cron: "0 3 * * *" # nightly: the model behind an API can change without a commit

permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v7
      - uses: actions/checkout@v7
        with:
          repository: IngoKl/vaelqairn
          path: vaelqairn
      - uses: astral-sh/setup-uv@v10.4.2
      - run: docker compose up --detach --wait # your application
      - run: >
          uv run --project vaelqairn/vaelqairn-app vaelqairn run
          prompt_injection system_prompt_leak
          --target ci/target.json --judge ci/judge.json
          --output report.html --output junit.xml
        env:
          JUDGE_API_KEY: ${{ secrets.JUDGE_API_KEY }}
      - uses: actions/upload-artifact@v7
        if: always() # also when the test failed
        with:
          name: vaelqairn
          path: |
            report.html
            junit.xml
```

The UI doesn't need to be built for this. Other CI systems work the same way: install uv, start your application, run the command, keep the files. Most of them show a JUnit file as test results, with one test per finding and one for whether the module ran to its end.

Pin the Vaelqairn checkout to a commit (`ref:`) if results must stay comparable: a newer version can bring new prompts and scoring rules.

## Upload to Code Scanning

`--output findings.sarif` writes the findings as [SARIF](../developer/data-and-exports.md#sarif), the format in which analysis tools hand results to GitHub code scanning, GitLab and vulnerability managers. They then appear beside your other alerts, where they can be assigned and dismissed. In the GitHub Actions job above, add `--output findings.sarif` to the command, give the job `security-events: write` next to `contents: read`, and add:

```yaml
      - uses: github/codeql-action/upload-sarif@v4
        if: always() # also when the test failed
        with:
          sarif_file: findings.sarif
          category: vaelqairn
```

A private repository needs GitHub Code Security for code scanning. GitLab (Ultimate) takes the file as `artifacts:reports:sarif`, but [only from a job that succeeds](https://docs.gitlab.com/user/application_security/detect/sarif/): record the exit code, end that job with 0, and fail a later one on it.

* The file from `run` holds the findings the modules suggested in this run, not the ones you recorded or triaged in the app. A finding you want silenced is dismissed in the code scanning tool.
* A tool closes an alert that is missing from the next upload. A module that did not run to its end (exit code 2, or the output says so) may report nothing without anything having been fixed.
* Alerts are matched by target name, surface and kind of weakness, so keep the target's name stable.

## Watch Out For

* **Every build costs requests and time.** Each module sends its prompts on every build, and a judge adds calls of its own. Run a small selection per pull request and the longer ones at night. New Run shows a module's estimate.
* **A module that gets an agent to act really makes it act.** Test a staging system.
* **A second try hides the attack that sometimes works.** If the result changes without a change to the system, add prompts or raise `--fail-on`; don't run the test again until it passes.
* **A pipeline sends attacks unattended.** Make sure that the system's owner and its provider's terms allow it.
