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
