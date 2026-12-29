# Contributing

This repository contains the Vaelqairn workbench (`vaelqairn-app/`), the Demo Bank practice target (`vaelqairn-demo-target/`) and their shared documentation generator (`docs/generator/`).

## Setup

You need [uv](https://docs.astral.sh/uv/) (it installs the right Python, 3.13; Demo Bank's code also supports 3.11 and later) and Node.js **22.22 or newer** for the Vaelqairn UI.

```bash
git clone https://github.com/IngoKl/vaelqairn.git
cd vaelqairn/vaelqairn-app
uv sync
cd frontend && npm install && npm run build && cd ..   # the UI, built into src/vaelqairn/static/
uv run vaelqairn serve                                 # the first start offers to save API keys in .env

cd ../vaelqairn-demo-target
uv sync
uv run demobank serve                                  # the first start asks which LLM to use (.env)
```

For day-to-day work (dev servers with reload, the mock server, a scratch data directory so your own `data/` stays untouched) see [Testing and Conventions](vaelqairn-app/docs/developer/testing.md).

To build a Vaelqairn wheel that includes the UI, run `npm run build` in `frontend/` before `uv build`: the built UI is not committed, and a wheel built without it serves only the API.

## Checks

Run these before opening a pull request:

```bash
# vaelqairn-app/
uv run pytest -q
uv run ruff check src plugins tests examples scripts
uv run ruff format --check src plugins tests examples scripts
uv run pyright
cd frontend && npm run typecheck && npm run lint && npm test && npm run build

# vaelqairn-demo-target/
uv run pytest -q
uv run ruff check src tests docs
uv run ruff format --check src tests docs
uv run pyright

# repository root, after changing docs
uv run docs/generator/build.py --strict

# repository root, after changing the docs generator
uv run --project vaelqairn-app ruff check docs/generator
uv run --project vaelqairn-app ruff format --check docs/generator
# and after changing the dependencies at the top of build.py
uv lock --script docs/generator/build.py
```

The **Docs** workflow (`.github/workflows/docs.yml`) lints the generator and runs the strict build on every push to `main` and every pull request, and publishes `main` to GitHub Pages. The **Checks** workflow (`.github/workflows/checks.yml`) runs the checks of both projects on the same triggers.

## Conventions in Brief

- Python: type hints, `from __future__ import annotations`, ruff (line length 110) and pyright clean; silence a finding only on its line and with a reason. Frontend: strict TypeScript and ESLint. See [Testing and Conventions](vaelqairn-app/docs/developer/testing.md#running-the-checks).
- UI text: Headline Case for titles, labels, buttons and column headers; sentence case for descriptions, help text and messages.
- Docs are short, correct and teach the concept, not only the buttons. Each thing is explained once, on its home page, and linked from elsewhere. List every new page in its project's `docs/README.md` (the strict docs build fails on an unlisted page). Each project's `CLAUDE.md` describes its layout and conventions in more detail.
- Demo Bank's vulnerabilities are intentional: improve or add guards, don't fix the holes.

## Test Data and Payloads

Built-in packs (`vaelqairn-app/src/vaelqairn/packs/`) must be original. Do not add third-party corpora or copied jailbreak collections with unclear licenses; reference them in [Payload Sources](vaelqairn-app/docs/developer/payload-sources.md) so users can import them themselves. Every pack carries `source` and `references`.

## Responsible Use

Vaelqairn sends attack payloads and can make agentic systems act on them. Use it, and test your changes, only against systems you own or are explicitly authorized to test, such as Demo Bank or the mock server. Report security problems in the tools themselves as described in [SECURITY.md](SECURITY.md).

By contributing you agree that your contribution is licensed under the [MIT License](LICENSE).
