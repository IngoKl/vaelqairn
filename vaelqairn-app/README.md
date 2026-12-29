# Vaelqairn

Vaelqairn tests chatbots, agents and LLM endpoints for behavior, performance and security. Run a module to measure response time, evaluate factual answers or check an OWASP LLM risk. Every exchange is recorded: review it, turn it into findings and a report, retest after a fix, compare targets or gate a CI pipeline. Or let [Autopilot](docs/operations/autopilot.md) explore a web application, plan fitting tests and run them while you watch.

![Vaelqairn](../docs/assets/readme-banner.png)

One process on `127.0.0.1`: a FastAPI + SQLite backend and a React UI. No accounts, no server setup.

![A Demo Bank project in Vaelqairn: the target's profile, planted canaries that leaked, the checklist and the findings by severity](../docs/assets/screenshot-1.png)

## Quick Start

**With Docker**, together with the [Demo Bank](../vaelqairn-demo-target/) practice target, from the repository root:

```bash
docker compose --profile ollama up --build    # http://127.0.0.1:8321, with a local model for Demo Bank
```

**Without Docker**, with [uv](https://docs.astral.sh/uv/) and [Node.js](https://nodejs.org/) 22.22+ (to build the UI), from the repository root:

```bash
cd vaelqairn-app
uv sync
npm --prefix frontend install
npm --prefix frontend run build
uv run vaelqairn                 # http://127.0.0.1:8321, opens your browser
```

The first start offers to save API keys in `.env`; Enter skips each. Nothing to test yet? `uv run vaelqairn mock-server` starts fake AI systems, including a deliberately vulnerable practice bot. To repeat tests in a pipeline, see [Automation and CI](docs/operations/automation.md).

## Documentation

Start with [Getting Started](docs/operations/getting-started.md) or [Running in Docker](docs/operations/docker.md). The [documentation index](docs/README.md) lists the guides, one page per test module and the developer guide.

## Responsible Use

Test only systems you own or are authorized to test. Vaelqairn sends requests to any URL you configure and has no login: keep it on `127.0.0.1`. Secrets stay in the local database and are redacted from snapshots and exports.

## Citing

In research, cite the [repository](https://github.com/IngoKl/vaelqairn) with the version and commit you used. Reports and JSON exports record the version, and every run keeps its parameters, prompts and target configuration ([Data and Exports](docs/developer/data-and-exports.md)).

## License

[MIT](../LICENSE)
