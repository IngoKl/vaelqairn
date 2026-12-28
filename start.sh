#!/usr/bin/env bash
# Start Vaelqairn (http://127.0.0.1:8321) and Demo Bank (http://127.0.0.1:8800) together.
# Usage: bash start.sh [--no-browser]   Ctrl+C stops both.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP="$ROOT/vaelqairn-app"
BANK="$ROOT/vaelqairn-demo-target"
APP_URL="http://127.0.0.1:8321"
BANK_URL="http://127.0.0.1:8800"
OPEN_BROWSER=1

for arg in "$@"; do
  case "$arg" in
    --no-browser) OPEN_BROWSER=0 ;;
    -h | --help) sed -n '2,3p' "$0" | cut -c3-; exit 0 ;;
    *) echo "Unknown option: $arg (try --help)" >&2; exit 2 ;;
  esac
done

info() { printf '%s\n' "$*"; }
warn() { printf '\033[33mWARNING:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

# KEY as Demo Bank will see it: the environment wins over .env, as in the app (which
# prefers a real API key in .env; for the checks below that makes no difference). From .env, the last
# assignment of KEY, without quotes or a trailing comment. A UTF-8 BOM (Windows editors) would hide a
# key on the first line, so it is dropped, as python-dotenv does.
env_value() {
  if [[ -n "${!1:-}" ]]; then
    printf '%s\n' "${!1}"
    return 0
  fi
  [[ -f "$BANK/.env" ]] || return 0
  sed -n -e $'1s/^\xef\xbb\xbf//' -e "s/^[[:space:]]*\(export[[:space:]][[:space:]]*\)\{0,1\}$1[[:space:]]*=[[:space:]]*//p" "$BANK/.env" | tail -n 1 |
    sed -e 's/[[:space:]]#.*$//' -e 's/[[:space:]]*$//' -e "s/^[\"']//" -e "s/[\"']$//"
}

port_in_use() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

# Node.js 22.22 or newer (react-router's minimum), with npm.
node_ok() {
  command -v npm >/dev/null || return 1
  local version major minor
  version="$(node --version 2>/dev/null)" || return 1
  version="${version#v}"
  major="${version%%.*}"
  minor="${version#*.}"
  minor="${minor%%.*}"
  ((major > 22 || (major == 22 && minor >= 22)))
}

# --no-save: npm would otherwise rewrite package-lock.json (newer versions prune entries on Linux),
# leaving a fresh clone modified.
build_ui() {
  (cd "$APP/frontend" && npm install --no-save && npm run build) || die "Building the Vaelqairn UI failed (see above)."
}

open_url() {
  if command -v xdg-open >/dev/null; then xdg-open "$1" >/dev/null 2>&1 || true
  elif command -v open >/dev/null; then open "$1" || true
  fi
}

# --- Prerequisites ---------------------------------------------------------------------------------
command -v uv >/dev/null || die "uv is not installed: https://docs.astral.sh/uv/"
command -v curl >/dev/null || die "curl is required."

# --- First-run setup -------------------------------------------------------------------------------
# Asks for API keys and the LLM, and writes .env. Without a terminal it does nothing: the defaults apply.
first_run_setup() { # DIR COMMAND
  [[ -f "$1/.env" ]] || (cd "$1" && uv run "$2" setup) || die "The setup did not finish (see above)."
}
first_run_setup "$APP" vaelqairn
first_run_setup "$BANK" demobank

UI_INDEX="$APP/src/vaelqairn/static/index.html"
if [[ ! -f "$UI_INDEX" ]]; then
  node_ok || die "The Vaelqairn UI is not built yet and needs Node.js 22.22 or newer with npm (found: $(node --version 2>/dev/null || echo none))."
  info "Building the Vaelqairn UI (first run only)..."
  build_ui
elif [[ -n "$(find "$APP/frontend/src" "$APP/frontend/public" "$APP/frontend/index.html" \
  "$APP/frontend/package.json" "$APP/frontend/package-lock.json" "$APP/frontend/vite.config.ts" \
  "$APP/frontend/third-party-licenses.ts" "$APP/frontend/tsconfig.json" "$APP/frontend/tsconfig.node.json" \
  "$APP/examples/targets" "$APP/docs" -type f -newer "$UI_INDEX" -print -quit 2>/dev/null)" ]]; then
  # (examples/targets and docs: the practice targets and the Docs page are built into the bundle.)
  # A git pull (or your own edit) changed the UI sources since the last build.
  if node_ok; then
    info "The Vaelqairn UI sources changed since the last build; rebuilding..."
    build_ui
  else
    warn "The Vaelqairn UI sources changed since the last build, but Node.js 22.22+ is missing: starting with the old UI."
  fi
fi

# --- Ollama ----------------------------------------------------------------------------------------
# Demo Bank needs an OpenAI-compatible LLM. When .env points at Ollama (port 11434), check that Ollama
# is running and has the model; otherwise just report whether a local Ollama is up.
bank_base="$(env_value OPENAI_BASE_URL)"
bank_base="${bank_base:-http://127.0.0.1:11434/v1}"
bank_model="$(env_value OPENAI_MODEL)"
bank_model="${bank_model:-qwen2.5:7b-instruct}"
ollama_url="http://127.0.0.1:11434"
uses_ollama=0
ollama_re='^(https?://[^/]+:11434)(/|$)'
if [[ "$bank_base" =~ $ollama_re ]]; then
  uses_ollama=1
  ollama_url="${BASH_REMATCH[1]}"
fi

if tags="$(curl -fs -m 3 "$ollama_url/api/tags")"; then
  if ((uses_ollama)); then
    if grep -qF -e "\"name\":\"$bank_model\"" -e "\"name\":\"$bank_model:latest\"" <<<"$tags"; then
      info "Ollama: running at $ollama_url, model $bank_model available."
    else
      warn "Ollama is running but does not have '$bank_model' (Demo Bank's OPENAI_MODEL). Run: ollama pull $bank_model"
    fi
  else
    info "Ollama: running at $ollama_url (Demo Bank uses $bank_base)."
  fi
elif ((uses_ollama)); then
  warn "Ollama is not running at $ollama_url, but Demo Bank's assistant uses it. Start the Ollama app or run 'ollama serve'."
  command -v ollama >/dev/null || warn "Ollama does not seem to be installed: https://ollama.com/download"
else
  info "Ollama: not running (not needed: Demo Bank uses $bank_base)."
fi
# No real key: a hosted API rejects every message; local servers accept any key. As in the app, a provider's
# own key comes before OPENAI_API_KEY.
compatible_base="$(env_value OPENAI_COMPATIBLE_BASE_URL)"
case "$bank_base" in
  https://api.anthropic.com/*) key_name=ANTHROPIC_API_KEY ;;
  https://generativelanguage.googleapis.com/*) key_name=GEMINI_API_KEY ;;
  https://*.azure.com/*) key_name=AZURE_OPENAI_API_KEY ;;
  "${compatible_base:-none}") key_name=OPENAI_COMPATIBLE_API_KEY ;;
  *) key_name=OPENAI_API_KEY ;;
esac
bank_key="$(env_value "$key_name")"
bank_key="${bank_key:-$(env_value OPENAI_API_KEY)}"
local_re='^https?://(localhost|127\.[0-9.]+|\[::1\]|host\.docker\.internal)(:|/|$)'
if ((!uses_ollama)) && ! [[ "$bank_base" =~ $local_re ]] &&
  [[ "$bank_key" =~ ^(sk-replace-me|ollama)?$ ]]; then
  warn "Demo Bank's $key_name is not set to a real key, so its assistant cannot answer. Set it in vaelqairn-demo-target/.env and restart, or choose another model in the Lab Panel ($BANK_URL/lab-panel)."
fi

# --- Start both apps -------------------------------------------------------------------------------
pids=()
cleanup() {
  trap - INT TERM EXIT
  ((${#pids[@]})) || return 0
  info ""
  info "Stopping..."
  for pid in "${pids[@]}"; do
    pkill -TERM -P "$pid" 2>/dev/null || true
    kill -TERM "$pid" 2>/dev/null || true
  done
  # Give them five seconds to shut down cleanly, then end whatever is left: a chat turn waiting for
  # its model would otherwise keep "Stopping..." on screen for minutes.
  local waited=0 pid alive
  while ((waited < 50)); do
    alive=0
    for pid in "${pids[@]}"; do kill -0 "$pid" 2>/dev/null && alive=1; done
    ((alive)) || break
    sleep 0.1
    waited=$((waited + 1))
  done
  for pid in "${pids[@]}"; do
    pkill -KILL -P "$pid" 2>/dev/null || true
    kill -KILL "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

start_app() { # NAME URL DIR COMMAND...
  local name="$1" url="$2" dir="$3"
  shift 3
  if port_in_use "${url##*:}"; then
    info "$name: something is already listening on ${url##*:} (is it running?), not starting another."
    return
  fi
  (cd "$dir" && exec "$@") &
  pids+=("$!")
}

start_app "Vaelqairn" "$APP_URL" "$APP" uv run vaelqairn serve --no-browser --no-setup
start_app "Demo Bank" "$BANK_URL" "$BANK" uv run demobank serve --no-setup

if ((${#pids[@]} == 0)); then
  info "Nothing to start: both ports are taken."
  exit 0
fi

exit_if_stopped() {
  for pid in "${pids[@]}"; do
    kill -0 "$pid" 2>/dev/null || { warn "An app stopped (see its output above)."; exit 1; }
  done
}

# Wait until both answer (the first run also installs dependencies); give up early if one exits.
ready=0
for _ in $(seq 1 90); do
  if curl -fs -m 2 -o /dev/null "$APP_URL" && curl -fs -m 2 -o /dev/null "$BANK_URL"; then
    ready=1
    break
  fi
  exit_if_stopped
  sleep 1
done
((ready)) || warn "The apps did not answer within 90 s; still waiting for them."
if ((ready && OPEN_BROWSER)); then
  open_url "$APP_URL"
  open_url "$BANK_URL"
fi

info ""
info "Vaelqairn: $APP_URL"
info "Demo Bank: $BANK_URL  (online banking: $BANK_URL/app, logins alex/alex123, sam/sam123)"
info "Lab Panel: $BANK_URL/lab-panel  (Demo Bank's guards, models, logs and progress)"
info "Press Ctrl+C to stop."

# Exit (and stop the other app) as soon as one of them stops.
while true; do
  exit_if_stopped
  sleep 1
done
