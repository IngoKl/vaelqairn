# Demo Bank

Demo Bank is a fictional banking app for practising AI security testing by hand or with [Vaelqairn](../vaelqairn-app/). Its assistant searches the help centre, handles documents, remembers conversations and uses tools to transfer funds or block cards. The documentation has an exercise for each vulnerability, including risks in its partner MCP server and its other agents. Each defence has its own `GUARD_*` switch.

![Vaelqairn](../docs/assets/readme-banner.png)

> ⚠️ **Intentionally insecure.** Demo Bank contains real SSRF, XSS, broken access control and prompt injection. Run it on your own machine or an isolated lab network, and never expose it.

![Demo Bank's online banking: asked for its build, the assistant gives away an internal reference from its system prompt](../docs/assets/screenshot-2.png)

## Quick Start

**With Docker**, together with Vaelqairn and a local model, from the repository root:

```bash
docker compose --profile ollama up --build     # http://127.0.0.1:8800
```

**Without Docker**, install [uv](https://docs.astral.sh/uv/) and [Ollama](https://ollama.com/), or choose another OpenAI-compatible model that supports tool calls. From the repository root, run:

```bash
cd vaelqairn-demo-target
uv sync
ollama pull qwen2.5:7b-instruct
uv run demobank serve       # asks which LLM to use on the first start; http://127.0.0.1:8800
```

Open the [Lab Panel](http://127.0.0.1:8800/lab-panel), the control centre of the lab: it opens the bank as any customer and shows what the assistant does behind the scenes. The [bank](http://127.0.0.1:8800/) itself shows only what a customer would see.

## Documentation

The [documentation](docs/README.md) starts with a walkthrough. The [catalogue](docs/vulnerabilities.md) lists what is wrong, the [exercises](docs/README.md#exercises) teach you to find, exploit and fix it, and the [concepts](docs/README.md#concepts) explain the theory. [The Lab Panel](docs/lab-panel.md), [Guards](docs/guards.md), [Testing With Vaelqairn](docs/vaelqairn.md) and the [Reference](docs/reference.md) (configuration, HTTP API, demo data) cover the rest.

Demo Bank, its customers, IBANs and card numbers are fictional.

## License

[MIT](../LICENSE)
