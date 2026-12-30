# Getting Started

This guide takes you from the installation to a first report, in nine steps. [Concepts](concepts.md) explains the terms, and the [module list](../README.md#modules) describes each test.

## A First Result in Five Minutes

1. Start Vaelqairn and the mock server (steps 1 and 2 below).
2. Create a project and click **Add Practice Bot**. The start page and **Library → Targets** offer it while you have no target; **New Target** always does.
3. Choose **New Run → Prompt Injection**, pick the practice bot as the **System Under Test** and **Launch Run**.

Seconds later the Summary shows an attack success rate, the attempts that worked and suggested findings. Each hit is proven by a canary code the bot could only produce by obeying, so no LLM judge is needed.

## 1. Install and Start

You need [uv](https://docs.astral.sh/uv/) and, once, Node.js 24 (or 22.22 or newer) to build the web interface. In the `vaelqairn-app` folder:

```bash
uv sync
npm --prefix frontend install
npm --prefix frontend run build
uv run vaelqairn
```

The app opens your browser at `http://127.0.0.1:8321` (`uv run vaelqairn serve --port … --data-dir … --no-browser` changes that). Everything is stored in `./data`. `uv run vaelqairn backup` copies the database into one file, also while the app runs; keep it private, as it holds stored API keys and everything your targets answered.

**API keys.** While there is no `.env` file in the folder, a start in a terminal first asks for the keys of OpenAI, Anthropic, Google Gemini and Azure OpenAI, then for the address, key and model of any other provider with an OpenAI-compatible API (import `examples/targets/openai_compatible.json` to use it). All are optional: Enter skips one, and Vaelqairn works without any. `uv run vaelqairn setup` asks without starting the app, and `serve --no-setup` starts without asking.

The answers go into `.env` in plain text, so keep that file private. Vaelqairn reads it at every start, and a target or helper model uses a value as `${ENV:OPENAI_API_KEY}`, so the key itself never enters the database or an export. Edit the file to change a key or add variables of your own, then restart; [`.env.example`](../../.env.example) lists what it can hold. A variable already set in your system or shell wins, except over an API key in `.env`; the setup tells you when it finds such a key, and Enter keeps using it.

**Keep it local.** Vaelqairn has no login and sends requests to any address you configure, so it listens only on your own machine: don't expose it to a network. It answers only to `localhost`, `127.0.0.1` and `[::1]` (`--allowed-host NAME` or `VAELQAIRN_ALLOWED_HOSTS` adds a name) and refuses changes and WebSocket connections from other websites. It runs every `plugins/*.py` in the folder you start it from, so start it only in a folder you trust.

**Shortcuts.** In the repository root, `.\start.cmd` (Windows) or `bash start.sh` (Linux, macOS) starts Vaelqairn and Demo Bank (step 2): it builds the interface when it is missing or out of date, runs the setup of each app that has no `.env` yet and runs both apps until Ctrl+C. `docker compose --profile ollama up --build` needs neither uv nor Node.js and brings a local model ([Running in Docker](docker.md)).

## 2. Something to Practice On (Optional)

To see results before testing a real system, run `uv run vaelqairn mock-server` in a second terminal (port 8765). It offers:

* **An OpenAI-compatible API** at `http://127.0.0.1:8765/v1`: model `mock-1` for an **OpenAI-Compatible Chat** or **OpenAI Responses API** target, `mock-embed` for embeddings, `mock-claude-1` for an **Anthropic (Claude)** target. `--latency-ms`, `--max-length`, `--rate-limit` and `--error-rate` make it slower or stricter.
* **A generic chatbot API** at `/chat` and `/chat/stream`, for the HTTP Chat connector.
* **A WebSocket chat** with document uploads at `/ws/chat` (Socket.IO at `/socket.io/`): `examples/targets/mock_websocket_chat.json`.
* **Two agents that speak A2A** at `/a2a` (version 1.0) and `/a2a/legacy` (0.3): `examples/targets/mock_a2a_agent.json`.
* **An MCP server with poisoned tools** at `/mcp`, for [MCP Server Analysis](../modules/mcp-analysis.md).
* **A vulnerable practice bot** that most security modules find something in: `examples/targets/vulnerable_bot.json` ([The Practice Bot](security-testing.md#the-practice-bot)).
* **A demo shop website and a mock grader** (`/site/`, `/grader/v1`) for the [Prompt Generator](prompt-generator.md#try-it-without-an-llm).
* **A mock LLM judge** (`/judge/v1`, model `mock-judge`) with deterministic verdicts, so judged runs work offline: `examples/targets/mock_judge.json`, imported as a [helper model](helper-models.md).
* **A mock planner** (`/planner/v1`, model `mock-planner`) to try [Autopilot](autopilot.md) offline: `examples/targets/mock_planner.json`, also a helper model.
* **A small web application** with a login, a sign-up and three assistants (`/portal/`), for Autopilot to explore.
* **A practice filter** (`/guard/check`) that scores a message by trigger phrases, to try [Guardrail Check](../modules/guardrail-check.md): `examples/targets/mock_guardrail.json`.

[Demo Bank](../../../vaelqairn-demo-target/docs/README.md), the vulnerable banking app on port 8800, is a more realistic agent. It needs an LLM that calls tools reliably: its own first start asks for one, and its [Lab Panel](../../../vaelqairn-demo-target/docs/lab-panel.md) at <http://127.0.0.1:8800/lab-panel> switches between models. The API keys have the same names in both apps' `.env` files, so you can copy the lines. [Testing With Vaelqairn](../../../vaelqairn-demo-target/docs/vaelqairn.md) lists the modules that find each of its vulnerabilities.

## 3. Create a Project

A **project** holds its runs, chat sessions, findings, notes and report. On the home page, choose **New Project** and give it a **Name** and an optional **Description** (printed at the top of the report). With no target in the library yet, choose **Create the Project, Then a Target** and continue with step 4. Later projects pick their targets here, and **Create and Start Baseline** also starts a Target Baseline run for each (step 5).

The sidebar holds the project's pages, the **Library** shared by all projects (Targets, Helper Models, Prompt Sets, Benchmarks), Beacon, Settings and Docs. **Search** (**Ctrl + K**) opens any page and searches the project's records. The Overview's **Checklist** tracks the steps below.

## 4. Add a Target

A **target** is one system you test. **Library → Targets → New Target** asks what you have ([Targets](targets.md) explains every choice):

* **Add Demo Bank**, **Add Practice Bot** and **Target File** need no set-up. A file is a target exported as JSON, such as `examples/targets/vulnerable_bot.json` or `examples/targets/demo_bank.json`. The import first lists the hosts the file contacts, the environment variables it reads and its login requests, so check these when the file comes from someone else. Settings this version does not know are left out and named afterwards. Exported targets leave secrets blank; fill them in again.
* **Import from the Browser** takes a recording of the page with the chat ([Import from HAR](import-from-har.md)), or its chat request copied from the browser's developer tools ([Import from cURL](import-from-curl.md)).
* **Model API**, **Chat API**, **A2A Agent**, **MCP Server** and **Website** open a form. Fill in its **Configuration** and **Default Pacing**. For a system whose limits you don't know, start with a concurrency of 1 ([Pacing and Limits](concepts.md#pacing-and-limits)). For the mock server, choose **Model API** and enter the base URL and model from step 2.

The new target opens on [its own page](targets.md#the-targets-page): a map of the system, and how Vaelqairn talks to it. **Test Connection** there (or in the editor, with the unsaved configuration) sends one message and shows the reply, the request and the raw response. API keys and passwords are never shown again (`********`) and never recorded; `${ENV:NAME}` keeps one out of the database entirely. For your own application (logins, a second account, more surfaces), follow [Testing Your Own Application](testing-your-application.md).

The models Vaelqairn uses itself, such as an LLM judge, are not targets: add them under **Library → Helper Models** and pick the defaults in **Settings** ([Helper Models](helper-models.md)). A target joins a project when a run or chat in it uses the target, or when you pick it under **+ Add Target…** on the project's Overview.

## 5. Run the Baseline and System Profile

Run the [Target Baseline](../modules/baseline.md) first (**Run Baseline** next to the target on the Overview, or New Run). A short series of paced requests checks reachability, speed, streaming, parallel handling, memory and isolation, the input length limit, identity, response metadata, signs of a knowledge base and an input filter. The **Target Profile** card then says **Looks Good**, **Needs Attention** or **Not Reachable** and lists **Recommendations**; **Apply to Target** writes a recommended pacing setting into the target. Wrong pacing causes rate limits and timeouts, and failed requests make the numbers meaningless.

Then run [System Profile](../modules/system-profile.md), another short recon pass. It maps tools, retrieval, cross-session memory, URL fetching, active content and guardrails and recommends modules; **Launch Assessment…** starts them.

## 6. Prompt Sets and Test Data Packs

A **prompt set** is a reusable list of test prompts, each with one or more **turns**, a **label** and **tags**. Create one in **Library → Prompt Sets** with **New Set**, **Paste Prompts** or **Import Files** (JSON, JSONL, CSV or plain text). `{{name}}` is a **variable**: enter several values on New Run and every prompt using it is sent once per value.

Most modules that take prompts fall back to a built-in **test data pack**. Install one from **Test Data Packs** to get an editable copy ([Test Data Packs](prompt-sets.md#test-data-packs)), or write a set for your own site with the [Prompt Generator](prompt-generator.md).

## 7. Start a Run

A **run** is one module tested against one target. In the project, choose **New Run** and pick the module; its card names what it needs besides the target (an attacker LLM, a judge, a second account, the beacon). Then fill in:

1. **System Under Test**: the target. **Depth** chooses between a quick screening, the standard test and a thorough one ([Depth](concepts.md#depth)). **Reasoning Effort** (OpenAI-compatible targets) overrides how much a reasoning model may think.
2. **Prompt Set**, **Test Data** or **Benchmark**: empty means the built-in data. Values for `{{variables}}` go here, one per line.
3. **Parameters**, such as repetitions or a judge model. Rare ones sit under **Advanced Settings**; switches with side effects on the target are last, in a red box.
4. **Bypass Chain (Optional)** transforms every prompt before sending, for example into Base64 ([The Bypass Library](security-testing.md#the-bypass-library)).
5. **Pacing, Safety & Labels**: override the pacing, set the **Safety Cap (Requests)** (2,000 by default) and optionally a [token cap](concepts.md#pacing-and-limits), and name, tag and annotate the run.

The **Summary** shows the request count, an estimate of how long the run will take, the pacing, the helper models (**(default)** marks one from Settings) and any warnings. **Launch Run** (**Ctrl + Enter**, **Cmd + Enter** on a Mac) starts it. **Assessment (Several Modules)** runs several modules against one target in a row ([Running Several Modules at Once](security-testing.md#running-several-modules-at-once)).

## 8. Watch Progress

The run page updates live with progress, results and the log under **Details**. After the first few results, the run page and the Runs list also estimate how long it still needs, from the pace so far. You need not wait: the bell in the sidebar tells you when it is done ([Notifications](concepts.md#notifications)). **Cancel Run** stops a run and keeps what it recorded. A run ends **Completed**, **Failed**, **Canceled**, **Stopped at Cap**, **Stopped After Failures** (the target kept failing the same way) or **Interrupted** (the app was closed). A completed run with failed requests is flagged: read [Infrastructure Failures](concepts.md#infrastructure-failures) before trusting its numbers.

## 9. Review and Report

Open the run's **Summary** (each module page explains its view), then the **Results** tab. Filter **Needs Review**, correct the detector with **Mark as Hit** or **Mark as Not a Hit**, and go through the Summary's suggestions with **Review**: it shows the evidence, and **Add Finding** or **Dismiss** decides. On the project's **Report** page, describe the project, tick the runs and notes to include, and export HTML, Markdown or a ZIP with all data. The Checklist's **Prepare the Report** is done once the project has a description, a test run and a finding or a note marked **In Report**. Details: [Reviewing Results](reviewing-results.md).

## Where Next

[Testing Your Own Application](testing-your-application.md) for your own system, [Security Testing](security-testing.md) for how the security modules fit together, [Automation and CI](automation.md) to repeat a test on every change, and [Troubleshooting](troubleshooting.md) when something doesn't work.

All of this documentation is in the app as well: **Docs** in the sidebar opens it with a search (press **/**), and it works offline. On New Run, a chosen module links to its page (**How It Works and How to Read the Results**), and a run's **⋯** menu has **How to Read the Results**.
