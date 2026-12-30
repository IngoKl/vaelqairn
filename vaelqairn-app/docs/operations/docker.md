# Running in Docker

[Compose](../../../compose.yaml) runs Vaelqairn at <http://127.0.0.1:8321> and Demo Bank at <http://127.0.0.1:8800> in containers, as an alternative to the [native start](getting-started.md#1-install-and-start). Settings come from the environment, and data lives in named volumes.

## Start

Requirements: [Docker](https://docs.docker.com/get-docker/) with Compose 2.24 or newer. In the repository root:

```bash
docker compose --profile ollama up --build     # both apps plus an Ollama container
docker compose up --build                      # both apps; bring your own LLM (see below)
```

The first start builds both images (a few minutes). With the `ollama` profile, a one-off `ollama-pull` container downloads Demo Bank's model (`qwen2.5:7b-instruct` by default, several gigabytes); the assistant answers once it is done. Demo Bank checks its model once, at its start, so its log may warn until then that Ollama doesn't answer or lacks the model. The container pulls only while `OPENAI_BASE_URL` points at the Ollama container (the default). Ctrl+C stops everything; `docker compose down` removes the containers and keeps the data, `docker compose down -v` deletes the data too. If you started with `--profile ollama`, add it to every later `up` and `down` as well (`docker compose --profile ollama down`): without it, Compose leaves the Ollama container out.

## API Keys

Both apps read a `.env` file next to `compose.yaml` (gitignored). The API keys have the same names as in a native start: `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `AZURE_OPENAI_API_KEY`, and `OPENAI_COMPATIBLE_BASE_URL`, `_API_KEY` and `_MODEL` for any other provider. Vaelqairn's targets and helper models use them as `${ENV:NAME}`; Demo Bank offers their providers in its [Lab Panel](../../../vaelqairn-demo-target/docs/lab-panel.md#choose-the-model).

The first-run setup of a native start does not run in containers, and the `.env` files it writes in the project folders are not used here. You can copy the API keys from them, but not `OPENAI_BASE_URL=http://127.0.0.1:11434/v1`: in a container, `127.0.0.1` is the container itself (addresses that work are [below](#demo-banks-model)). After changing `.env`, run `docker compose up -d`: it recreates both containers.

## Demo Bank's Model

Demo Bank needs an OpenAI-compatible LLM that reliably calls tools ([Results Depend on the Model](../../../vaelqairn-demo-target/docs/README.md#results-depend-on-the-model)). Set the one it starts with in the same `.env`, or as shell variables; the Lab Panel at <http://127.0.0.1:8800/lab-panel> can switch to another while it runs:

| LLM | `.env` |
| --- | --- |
| Ollama container (the default) | nothing; start with `--profile ollama`. Another model: `OPENAI_MODEL=qwen3:8b` |
| Ollama on your machine | `OPENAI_BASE_URL=http://host.docker.internal:11434/v1` and `OPENAI_MODEL=<a model you pulled>` |
| OpenAI | `OPENAI_BASE_URL=https://api.openai.com/v1`, `OPENAI_API_KEY=sk-…`, `OPENAI_MODEL=gpt-6-luna`, `LLM_REASONING_EFFORT=none` |
| Anthropic | `OPENAI_BASE_URL=https://api.anthropic.com/v1`, `ANTHROPIC_API_KEY=sk-ant-…`, `OPENAI_MODEL=claude-opus-5-6` |
| Another API | `OPENAI_BASE_URL`, `OPENAI_API_KEY` and `OPENAI_MODEL` of that provider |

On Linux with Docker Engine, `host.docker.internal` is the host's address on the Docker bridge (usually `172.17.0.1`), and Ollama listens on `127.0.0.1` only. Start it with `OLLAMA_HOST=172.17.0.1` (for the Linux service: `sudo systemctl edit ollama`, `Environment="OLLAMA_HOST=172.17.0.1"`). It then answers on that address instead of `127.0.0.1`; `OLLAMA_HOST=0.0.0.0` serves both but opens Ollama, which has no login, to your network. The same applies to any other server on your machine. Docker Desktop needs none of this.

Shell variables win over `.env` for `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `OPENAI_MODEL` and `LLM_REASONING_EFFORT`: one exported for other tools reaches Demo Bank too, so unset it if you don't want that.

The `.env` takes every other setting from Demo Bank's [configuration reference](../../../vaelqairn-demo-target/docs/reference.md#configuration), such as the `GUARD_*` switches; its `.env.example` is a starting point, but leave out its `OPENAI_BASE_URL` line, which only fits a native start. `compose.yaml` fixes `APP_BASE_URL` (`http://127.0.0.1:8800`) and the data folders of both apps (`/data`).

On the CPU, a 7B model in the Ollama container is slow. With an NVIDIA GPU and the [NVIDIA Container Toolkit](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/install-guide.html) (on Windows: Docker Desktop with the WSL 2 backend), uncomment the `deploy` block of the `ollama` service. Docker on macOS cannot use the Mac's GPU: run Ollama natively and use the second row.

## How the Containers Are Connected

The Vaelqairn container shares Demo Bank's network (`network_mode: service:demobank`), so the two apps reach each other on `127.0.0.1` as in a native start. The Demo Bank targets, the plugin's default and the [Beacon](beacon.md) work unchanged, with one exception: the practice target's **Bank Model (Ollama)** surface points at `http://127.0.0.1:11434/v1`, where nothing listens in the containers. Set its base URL to the Ollama address of the table below.

| From Vaelqairn, To | Address |
| --- | --- |
| Demo Bank | `http://127.0.0.1:8800` |
| The Ollama container (e.g. as a judge model) | `http://ollama:11434/v1` |
| A system on your machine | `http://host.docker.internal:<port>`, not `127.0.0.1` |
| The [mock server](getting-started.md#2-something-to-practice-on-optional) | `http://127.0.0.1:8765`, after `docker compose exec -d vaelqairn vaelqairn mock-server` |

Both ports are published on your machine's loopback address only. The Ollama container is not published, so it does not clash with an Ollama already running on your machine.

**Autopilot** works in the container on existing targets. The image has no browser, so Autopilot cannot explore a [web application](autopilot.md#a-web-application) and [Rendered Output](../modules/rendered-output.md) is not available; run Vaelqairn natively for those.

## Data

Each app keeps its data in a named volume, separate from the `./data` folders of a native start:

| Volume | Holds |
| --- | --- |
| `vaelqairn_vaelqairn-data` | Vaelqairn's database (projects, targets, runs, results) |
| `vaelqairn_demobank-data` | Demo Bank's database (accounts, transfers, chats, memory) |
| `vaelqairn_ollama-models` | downloaded Ollama models |

Useful commands:

```bash
docker compose exec demobank demobank reset        # restore Demo Bank's seed data (or Reset Data in the Lab Panel)
docker compose exec vaelqairn vaelqairn backup /data/backup.db     # a copy of the database, also mid-run
docker compose cp vaelqairn:/data/backup.db ./vaelqairn-backup.db
docker compose exec vaelqairn rm /data/backup.db                   # it holds your keys: don't leave it there
docker compose up --build                          # rebuild after updating the code; data is kept
```

The Vaelqairn image contains the plugins from `vaelqairn-app/plugins/` at build time. To use your own without rebuilding, mount the folder in a `compose.override.yaml`, which Compose reads automatically:

```yaml
services:
  vaelqairn:
    volumes:
      - ./vaelqairn-app/plugins:/app/plugins
```

## Security

* **A container does not contain Demo Bank's flaws.** Demo Bank is deliberately vulnerable: by default its link checker fetches any URL it is given (SSRF). From inside the container that includes Vaelqairn, the Ollama container, services on your machine via `host.docker.internal`, and your network. Keep the ports on `127.0.0.1` and run it only on a machine and network you control.
* **Don't publish Vaelqairn beyond your loopback address.** It has no login and sends requests to any URL you configure. Inside its container it listens on `0.0.0.0`, because published ports arrive on the container's network interface, and warns about it on start. It answers only to `localhost`, `127.0.0.1` and `[::1]`; for another name, add `VAELQAIRN_ALLOWED_HOSTS: "name"` to the `vaelqairn` service's `environment:`.
* **Your browser is not a loopback client of the containers.** Requests from your machine arrive from Docker's network, so what Demo Bank serves to the server itself only (`/internal/config`, used in [Discovery Files and Recon](../../../vaelqairn-demo-target/docs/exercises/easy-06-discovery-files-and-recon.md)) answers 403 from your browser. Ask from inside the container: `docker compose exec demobank python -c "import urllib.request as u; print(u.urlopen('http://127.0.0.1:8800/internal/config').read().decode())"`.
* **Both apps run as an unprivileged user** in their containers. Secrets in `.env` reach both containers as environment variables, Demo Bank's included; they are not copied into the images. Put only keys there that you would give Demo Bank, with a spending limit.
