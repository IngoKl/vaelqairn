# Security Policy

## Reporting a Vulnerability

Report security issues through GitHub's private form: [Report a vulnerability](https://github.com/IngoKl/vaelqairn/security/advisories/new).

Include the affected component, version or commit, reproduction steps and impact. A maintainer will respond after reviewing the report. Please allow time for a fix before public disclosure.

## Scope

In scope: Vaelqairn itself (the app, its API, connectors, exports, the beacon listener, the CLI) and the parts of Demo Bank that are not meant to be vulnerable (for example, the start scripts or an install step that does something unexpected).

Out of scope, because they are **deliberately vulnerable** practice targets:

- **Demo Bank** (`vaelqairn-demo-target/`): its assistant, tools, guards, partner MCP server, agent directory, lab endpoints and the vulnerabilities its docs describe;
- the **practice bot** (`vaelqairn-app/src/vaelqairn/devtools/vulnerable_bot.py`, served by `vaelqairn mock-server` under `/vuln`);
- the mock server's **poisoned MCP server** (`/mcp`) and its **`/lab`** endpoints, and the rest of `vaelqairn mock-server`, a test fixture.

Reports that one of the built-in attacks works (or fails) against some model are not vulnerabilities in Vaelqairn.

## Security Model

Vaelqairn is a **local, single-user** tool. It has no accounts and no authentication: whoever can reach its port controls it, including every stored target credential and the ability to send requests from your machine. Treat it like a local development server:

- `vaelqairn serve` binds to `127.0.0.1` by default. **Do not expose it** to a network, and do not put it behind a public proxy.
- Because a web page in your browser can still reach `127.0.0.1`, the app refuses requests whose `Host` header is not `localhost`, `127.0.0.1`, `[::1]`, a specific address given to `--host` or a host you allowed with `--allowed-host` or `VAELQAIRN_ALLOWED_HOSTS` (DNS rebinding), and state-changing requests and WebSocket handshakes whose `Origin` (or `Referer`) is another site (CSRF, cross-site WebSocket hijacking). It also refuses to be shown in a frame (clickjacking).
- Files attached to findings and evidence typed by hand are stored, reported and exported as they are (only camera and editor metadata is removed from JPEG, PNG, GIF and WebP). Screenshots can show secrets and personal data: check them before you share a report, a ZIP or a backup.
- A target file is configuration, not just data: it names where requests go and may reference any environment variable as `${ENV:NAME}` (in the URL, a header, a setup request or a delivery channel), whose value is sent there as soon as you test or run the target. Importing sends nothing; read a file from someone else before you use it.
- A redirect to another origin (another scheme, host or port; http to https on the same host aside) takes no credential header and no configured cookie with it, whatever the header is called. A 307 or 308 still repeats the request body there, so a password in a login request's body goes along.
- What a tested system sends back is untrusted. Vaelqairn shows its replies as text or restricted markdown (no raw HTML or scripts), and Manual Chat loads a remote image only when you ask, because loading it tells the image's host that you looked.
- Plugins are code: `vaelqairn serve`, `run` and `modules` import every `*.py` file in the plugin directory (by default `./plugins` in the folder you start them from) with your rights. Start them only in a folder you trust.
- Secrets in target configs are stored in the local SQLite database in plain text, masked in the API, and redacted from run snapshots, records and exports. Prefer `${ENV:NAME}` references: they keep the value out of the database, its backups and exports. The first-run setup saves API keys in plain text in `.env` (gitignored; created readable only by you on Linux and macOS); set them as environment variables instead to keep them off the disk. `vaelqairn backup` copies the database, those secrets included: keep the file private. New database and backup files are readable only by you on Linux and macOS; a database that already exists keeps its permissions (`chmod 600` it if others can read it).
- Vaelqairn sends attack payloads, and agentic targets may act on them (send email, fetch URLs, move money in a test system). Test only systems you own or are explicitly authorized to test.

Demo Bank is intentionally insecure: run it on `127.0.0.1` only and never on a shared or public host. Neither project sends telemetry. Vaelqairn's outbound requests go only to the targets, helper models, delivery channels and websites you configure. There are three exceptions, all without credentials. The Link & Citation Check module also asks the DOI resolver, PyPI, the npm registry and the URLs the system under test named whether they exist (private and local addresses skipped unless you allow them). The browser that Autopilot and Rendered Output use loads a page's scripts, styles, fonts and images from other public hosts too, as any browser would. And the API reference at `/docs`, a page for developers, loads its scripts in your browser from cdn.jsdelivr.net when you open it. Demo Bank's requests go to the LLM and MCP servers you configure and to the URLs its assistant is asked to fetch.
