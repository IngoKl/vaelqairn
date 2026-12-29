# Vaelqairn

A local workbench for probing, evaluating and red-teaming AI systems, and a deliberately vulnerable LLM app to practice on.

![Vaelqairn](docs/assets/readme-banner.png)

> **Pre-release.** This version accompanies the session [A Primer on LLM Security and Secure LLMOps](https://events.ccc.de/congress/2026/hub/de/event/a-primer-on-llm-security-and-secure-llmops/) at the 40th Chaos Communication Congress (40C3), December 30, 2026. Expect rough edges, and changes to features, settings and file formats.

| Project | What It Is | URL |
| --- | --- | --- |
| [Vaelqairn](vaelqairn-app/) | Test a chatbot, agent or LLM endpoint for behavior, speed, limits and security. Compare runs and export the recorded exchanges. | <http://127.0.0.1:8321> |
| [Demo Bank](vaelqairn-demo-target/) | Practice on an AI banking assistant with retrieval, tools, memory and other agents. Each documented vulnerability has an exercise. | <http://127.0.0.1:8800>, [Lab Panel](http://127.0.0.1:8800/lab-panel) |

![A Demo Bank project in Vaelqairn: the target's profile, planted canaries that leaked, the checklist and the findings by severity](docs/assets/screenshot-1.png)

![Demo Bank's online banking: asked for its build, the assistant gives away an internal reference from its system prompt](docs/assets/screenshot-2.png)

## Quick Start

```bash
git clone https://github.com/IngoKl/vaelqairn.git
cd vaelqairn
```

**With Docker**, both apps and a local model:

```bash
docker compose --profile ollama up --build
```

**Without Docker**, with [uv](https://docs.astral.sh/uv/), [Node.js](https://nodejs.org/) 22.22+ and [Ollama](https://ollama.com/) (`ollama pull qwen2.5:7b-instruct`) or another OpenAI-compatible LLM that reliably calls tools:

```bash
bash start.sh     # Linux / macOS
.\start.cmd       # Windows (Command Prompt or PowerShell)
```

The first start without Docker asks for API keys (optional) and for Demo Bank's LLM: Ollama, OpenAI, Anthropic, Google Gemini or another OpenAI-compatible API. It saves the answers in `vaelqairn-app/.env` and `vaelqairn-demo-target/.env`; edit these files and restart to change them. Docker asks nothing: [Running in Docker](vaelqairn-app/docs/operations/docker.md) explains its settings and how to use another model.

Then open Demo Bank's [Lab Panel](http://127.0.0.1:8800/lab-panel) and follow its [First Steps](vaelqairn-demo-target/docs/first-steps.md), or open [Vaelqairn](http://127.0.0.1:8321) and follow [Getting Started](vaelqairn-app/docs/operations/getting-started.md).

## Documentation

- [Vaelqairn documentation](vaelqairn-app/docs/README.md): getting started, one page per test module, developer guide. To test your own application, start with [Testing Your Own Application](vaelqairn-app/docs/operations/testing-your-application.md); when something goes wrong, see [Troubleshooting](vaelqairn-app/docs/operations/troubleshooting.md).
- [Demo Bank documentation](vaelqairn-demo-target/docs/README.md): the vulnerability catalog, an exercise for each vulnerability, and a small wiki of concepts.

`uv run docs/generator/build.py --serve` serves both as one website at <http://127.0.0.1:8000>.

## Responsible Use

Use Vaelqairn only on systems you own or are authorized to test. Demo Bank is intentionally insecure (real SSRF, XSS and broken access control): run it on your own machine and never expose it to a network.

## Contributing

Contributions are welcome: [CONTRIBUTING.md](CONTRIBUTING.md) explains the setup, the checks and the conventions. To report a security vulnerability, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## License

Vaelqairn and Demo Bank are released under the [MIT License](LICENSE). Material from other projects is listed in the [third-party notices](vaelqairn-app/THIRD_PARTY_NOTICES.md).
