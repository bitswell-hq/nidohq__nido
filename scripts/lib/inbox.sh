# shellcheck shell=bash
# Shared helpers for the inbox scripts (demo, rehearsal). Source it; do not
# run it. Everything it starts is stopped by inbox_cleanup (trap it).

INBOX_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INBOX_WS="$INBOX_ROOT/crates/nido-inbox"
INBOX_GATEWAY_DIR="$INBOX_ROOT/infra/inbox-gateway"
# shellcheck disable=SC2034 # used by the scripts that source this
INBOX_FIXTURES="$INBOX_WS/fixtures/eml"
INBOX_BIN="$INBOX_WS/target/debug"
INBOX_PIDS=()

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
note() { printf '   %s\n' "$*"; }
die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

# Pause between demo steps when asked to (INBOX_PAUSE=1); never in rehearsal.
pause() {
  if [[ "${INBOX_PAUSE:-0}" == 1 ]]; then
    read -r -p "   (enter to continue) " _
  fi
}

hex32() { openssl rand -hex 32; }

free_port() {
  node -e 'const s=require("net").createServer();s.listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close()})'
}

# Build the CLI and relay with the labelled test key (debug builds only).
inbox_build() {
  (cd "$INBOX_WS" && cargo build --quiet -p nido-inbox-cli -p nido-inbox-relay --features test-stand-ins) ||
    die "cargo build failed"
}

nido_inbox() { "$INBOX_BIN/nido-inbox" "$@"; }

wait_health() { # url [seconds]
  local url="$1" deadline=$((SECONDS + ${2:-90}))
  until curl -fsS "$url/health" >/dev/null 2>&1; do
    ((SECONDS < deadline)) || die "nothing healthy at $url/health"
    sleep 0.3
  done
}

# Start the gateway Worker under wrangler dev with throwaway secrets.
# Sets GATEWAY_URL and ADMIN_TOKEN. Logs to $1/wrangler.log. Any further
# arguments go to wrangler dev (e.g. --var RELAY_URL:http://...).
start_worker() { # workdir [wrangler-dev-args...]
  local dir="$1" port
  shift
  [[ -x "$INBOX_GATEWAY_DIR/node_modules/.bin/wrangler" ]] ||
    (cd "$INBOX_GATEWAY_DIR" && npm ci --no-audit --no-fund --silent) || die "npm ci failed"
  (cd "$INBOX_GATEWAY_DIR" && node scripts/build-wasm.mjs >/dev/null) || die "wasm build failed"
  port="$(free_port)"
  ADMIN_TOKEN="$(hex32)"
  GATEWAY_URL="http://127.0.0.1:$port"
  (cd "$INBOX_GATEWAY_DIR" && exec ./node_modules/.bin/wrangler dev \
    --ip 127.0.0.1 --port "$port" --persist-to "$dir/wrangler-state" \
    --var "ADMIN_TOKEN:$ADMIN_TOKEN" --var "GATEWAY_KEY:$(hex32)" \
    --show-interactive-dev-session=false "$@") >"$dir/wrangler.log" 2>&1 &
  INBOX_PIDS+=("$!")
  wait_health "$GATEWAY_URL" 120
  export ADMIN_TOKEN GATEWAY_URL
}

# Start the offline gateway: the Rust relay in gateway mode, no network.
# Sets GATEWAY_URL and ADMIN_TOKEN.
start_offline_gateway() { # workdir
  local dir="$1" port
  ADMIN_TOKEN="$(hex32)"
  printf '%s' "$ADMIN_TOKEN" >"$dir/admin-token"
  hex32 >"$dir/gateway-key"
  port="$(free_port)"
  GATEWAY_URL="http://127.0.0.1:$port"
  "$INBOX_BIN/nido-inbox-relay" --listen "127.0.0.1:$port" --gateway \
    --state-file "$dir/relay-state.json" \
    --gateway-key-file "$dir/gateway-key" --admin-token-file "$dir/admin-token" \
    >"$dir/relay.log" 2>&1 &
  INBOX_PIDS+=("$!")
  wait_health "$GATEWAY_URL" 30
  export ADMIN_TOKEN GATEWAY_URL
}

# Start a plain relay (no gateway) for the external-relay configuration.
start_relay() { # workdir; sets RELAY_URL
  local dir="$1" port
  port="$(free_port)"
  RELAY_URL="http://127.0.0.1:$port"
  "$INBOX_BIN/nido-inbox-relay" --listen "127.0.0.1:$port" \
    --state-file "$dir/plain-relay-state.json" >"$dir/plain-relay.log" 2>&1 &
  INBOX_PIDS+=("$!")
  wait_health "$RELAY_URL" 30
  export RELAY_URL
}

inbox_cleanup() {
  local pid
  for pid in "${INBOX_PIDS[@]:-}"; do
    [[ -n "$pid" ]] || continue
    pkill -TERM -P "$pid" 2>/dev/null || true
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  INBOX_PIDS=()
}
