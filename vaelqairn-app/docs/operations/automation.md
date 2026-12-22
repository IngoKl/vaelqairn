# Automation and CI

`vaelqairn run` launches modules from the command line, waits for them, writes reports and ends with an exit code. Use it to repeat a test after every change to a prompt, model or guard, in a script or a CI pipeline.

## In Simple Terms

A security fix in ordinary software gets a regression test: if the bug returns, the build fails. The same works for an AI system, with two differences:

* **The answers vary.** An LLM samples its replies, so an attack that failed today can succeed tomorrow with nothing changed. A gate on a single reply is a coin toss. Gate on findings, which rest on many prompts, and treat a rate that moves within its [confidence interval](concepts.md#confidence-intervals-clustered-by-prompt) as unchanged.
* **A pass is weaker evidence.** It says that these prompts found nothing at or above your limit, not that the system is safe. Static prompts miss what an [adaptive attacker](evaluating-a-defence.md) finds.

Automate what you have already explored by hand: first test the system in the UI, then pick the modules and parameters worth repeating.

## A First Run

Run the commands in the `vaelqairn-app` folder, after `uv sync`. To practise, start `uv run vaelqairn mock-server` in a second terminal and use `--target examples/targets/vulnerable_bot.json`. For your own system, export the target in the UI (**Targets**, then **Export as JSON** in its menu) and save it as `target.json`. Start with one module:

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
| 0 | Every module ran to its end and found nothing at or above `--fail-on`. |
| 1 | At least one finding is at or above `--fail-on` (default: `high`). |
| 2 | Something was not tested: a module could not be launched, a run failed or reached its request cap, or no request got an answer. Also returned for a mistake in the command. |
| 130 | You pressed Ctrl+C. The run in progress is cancelled. |

Code 2 matters most in a pipeline. A target that was down has no findings either, and without its own code that would look like a clean result. When a run is incomplete *and* has a finding at or above the limit, the code is 1.

**Set a judge when you gate on `high`.** Findings that rest on heuristics alone are [capped at medium](concepts.md#severity-of-heuristic-findings), so a module that needs a judge and has none can never reach `high`. The output then says so. Add `--judge`, or use `--fail-on medium` and accept more false alarms.

## Options

| Option | What It Does |
| --- | --- |
| `--target`, `-t` | The system to test: a target's name or id, or an exported `.json` file, which is imported. |
| `--surface` | The id of the target's surface to test (default: the primary one). |
| `--prompt-set` | A prompt set's name or id, or a `.json`, `.jsonl`, `.csv` or `.txt` file. Default: each module's built-in set. |
| `--judge`, `--attacker` | The LLM judge and the attacker model: a target's name, id or file. Default: the ones in Settings. |
| `--param`, `-p` | A module parameter as `KEY=VALUE`, for every chosen module that has it, or `MODULE.KEY=VALUE` for one. The value is read as JSON where it is JSON: `-p repetitions=3`, `-p 'prompt_injection.bypasses=["base64"]'`. An unknown key lists the valid ones. |
| `--concurrency`, `--max-requests` | [Pacing](concepts.md#pacing-and-limits) and the request cap of each module. |
| `--project`, `--tag` | The project to record in, created if missing (default: a new one per command), and tags for the runs. |
| `--fail-on` | `critical`, `high`, `medium`, `low`, `info` or `never`. |
| `--output`, `-o` | A file to write, by its ending: `.html`, `.md` or `.zip` for the [report](reviewing-results.md#the-report-and-exports), `.xml` for JUnit test results, `.json` for scripts. Repeat it for several. |
| `--url` | Use a Vaelqairn that is already running instead of starting one. |
| `--data-dir`, `--plugins-dir` | As for `serve`. |

The report covers the whole project. With a fixed `--project` it therefore includes that project's earlier runs, which suits a history but not a report per build.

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

## Watch Out For

* **Cost and time.** Every module sends its prompts on every build, and a judge adds calls of its own. Run a small selection per pull request and the longer ones at night. New Run shows a module's estimate.
* **Side effects.** Test a staging system: a module that gets an agent to act really makes it act.
* **Flaky gates.** If the result changes without a change to the system, add prompts or raise `--fail-on`. Running the test again until it passes hides exactly the attack that sometimes works.
* **Permission.** A pipeline sends attacks unattended. Make sure that the system's owner and its provider's terms allow it.
