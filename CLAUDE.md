# Vaelqairn Repository

One git repository holding two projects, each its own uv project with its own `CLAUDE.md`:

| Folder | What | Port |
| --- | --- | --- |
| `vaelqairn-app/` | **Vaelqairn**: local, single-user workbench for probing, evaluating and red-teaming AI systems (FastAPI + SQLite, React UI). | 8321 |
| `vaelqairn-demo-target/` | **Demo Bank**: a deliberately vulnerable LLM banking app to practise Vaelqairn on. | 8800 |

This file holds what both share; project commands, layout and conventions are in each project's `CLAUDE.md`. Human-facing versions of the same rules: `CONTRIBUTING.md` and `SECURITY.md`.

`start.ps1` (Windows; `start.cmd` runs it) and `start.sh` (Linux/macOS) start both apps: they check for uv, build the Vaelqairn UI if it is missing or older than its sources, which include `vaelqairn-app/docs/` (the UI's Docs page; Node.js 22.22+), run the first-run setup of each app that has no `.env` (`vaelqairn setup`, `demobank setup`; then they start both with `--no-setup`), and stop both apps on Ctrl+C (or when one exits). `demobank serve` itself warns when the model in use can't answer (Ollama not running or without the model, no API key).

`compose.yaml` runs both in Docker (each project has its `Dockerfile` and `.dockerignore`; `--profile ollama` adds an Ollama container and a one-off `ollama-pull`). The Vaelqairn container shares Demo Bank's network namespace, so both reach each other on `127.0.0.1` as in a native start. The images start with `--no-setup`. The settings of both come from an optional root `.env` (gitignored), data from named volumes, never `data/`. The image builds the UI itself (Node 24, as react-router needs Node 22.22+). Documented in `vaelqairn-app/docs/operations/docker.md`; when changing a project's settings, ports or runtime files, check that page and the Dockerfiles. To test, use another project name and host ports (`docker compose -p <name> -f compose.yaml -f <override with "ports: !override">`): compose publishes 8321 and 8800, which a native start also uses.

Both apps read their settings from a `.env` of their own by the same rules: the same names for the provider keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, …, `OPENAI_COMPATIBLE_*`), UTF-8 with or without a byte order mark, the environment wins except over a `*_API_KEY` in the file, and the setup fills the `NAME=` lines of `.env.example`. Keep the first section of both `.env.example` files alike (a test in `vaelqairn-app/tests/test_first_run.py` compares them).

## Shared Rules

- **Python via uv only** (Python 3.13; Demo Bank's code also supports 3.11+). ruff, line length 110, type hints, `from __future__ import annotations`.
- **Git** runs at the repository root only; the projects have no `.git` of their own. Don't commit unless asked. Each project keeps its own `.gitignore` (anchor project-root paths like `/data/`: a bare `data/` also hid `src/vaelqairn/analysis/data/`).
- **`data/` holds your local data** in both projects (databases, uploads), and an instance may be running on 8321 or 8800. For manual testing, use other ports and a scratch data directory.
- **UI text:** Headline Case for titles, labels, buttons, nav, tabs, column headers, metric labels and finding titles; sentence case for descriptions, help text, toasts and body copy. Acronyms keep their form (LLM01, OWASP, ROT13). Short articles, conjunctions and prepositions are lowercase unless first or last.
- **Docs are tight, correct and educational.** README files stay very short, point into `docs/` and keep the banner image (`docs/assets/readme-banner.png`) after their first paragraph. Each Vaelqairn module page and each Demo Bank exercise teaches the concept it covers, not just the buttons. Check every statement against the code.
- **Docs website:** the root `docs/` holds the workspace docs tooling: `generator/` (build script, template, site assets), `html/` (the built site, gitignored) and `assets/` (images for the READMEs, e.g. `readme-banner.png`). `uv run docs/generator/build.py` turns every README, the root `CONTRIBUTING.md`, `SECURITY.md` and third-party notices, and `docs/**/*.md` of both projects into the site (`--serve` previews with live rebuild); images they reference are copied. The sidebar comes from each project's `docs/README.md`: `##`/`###` headings are groups, the pages linked in its lists and tables are the entries, so list every new page there. After editing docs, `uv run docs/generator/build.py --strict` must pass: it fails on broken links, anchors and images, and on a page under a project's `docs/` that its `docs/README.md` doesn't list. The build script is linted with Vaelqairn's rules (`docs/generator/ruff.toml`; `uv run --project vaelqairn-app ruff check docs/generator`, the same with `ruff format --check`); after changing the dependencies at the top of `build.py`, run `uv lock --script docs/generator/build.py`. `.github/workflows/docs.yml` runs that lint and the same strict build on every push to `main` and every pull request and publishes `main` to GitHub Pages (repository setting: Pages → Source: GitHub Actions). `.github/workflows/checks.yml` runs every project's checks (tests, ruff, pyright, the UI's typecheck, lint, tests and build) on the same triggers.
- **Third-party material** is listed in `vaelqairn-app/THIRD_PARTY_NOTICES.md`; the UI build writes the bundled npm licences to `THIRD_PARTY_LICENSES.txt`. Add a notice when you reuse anything that needs one.

## Security Work

Both projects are for authorised AI red-teaming. Security-oriented work has its own subagent, `security-engineer` (`.claude/agents/security-engineer.md`; an identical copy in `vaelqairn-app/.claude/agents/` for sessions started there; keep both the same). It is pinned to Claude Opus 4.8 (`model: claude-opus-4-8`); change that line if your account uses another model. Subagent definitions load when a session starts. Use it for:

- Vaelqairn: attack packs (`packs/security/*.json`), bypass transforms (`security/bypasses.py`), attacker and judge prompts, the practice bot's vulnerable behaviour (`devtools/vulnerable_bot.py`, `devtools/practice_answers.py`), the beacon (`beacon/`). The rest of a security module (engine code, summaries, UI, docs, tests) needs no special handling.
- Demo Bank: its vulnerable code, guards and the exploit steps in `docs/exercises/`.

Everything else (engine, connectors, UI, statistics, exports) needs no special handling.

## Gotchas

- In a shell heredoc, backslash escapes (`\n`, `\b`, `\\`) can turn into real control characters and silently break regexes or strings. Write code with file-editing tools instead.
- A running server keeps the Python it imported at startup. Restart it to pick up backend changes (Vaelqairn's **Recompute Summary** alone is not enough).
- After the repository folder moves, the `.venv` launchers point at the old path ("uv trampoline failed to canonicalize script path"). Fix with `uv sync --reinstall` in each project.
