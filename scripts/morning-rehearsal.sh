#!/usr/bin/env bash
# Rehearse every step of MORNING.md against local stand-ins, in order:
#
#   Cloudflare's API   -> scripts/lib/mock-cloudflare.mjs (fixture zone)
#   the deployed Worker -> the same Worker under wrangler dev
#   real email         -> .eml files through the Worker's real email() handler
#
# Each step runs the commands MORNING.md gives for it, pointed at the stand-in,
# and checks what the runbook says success looks like. One mock Cloudflare
# serves the whole run, so the final teardown must restore the snapshot step 1
# took. Stops at the first failing step.
#
#   scripts/morning-rehearsal.sh [--log-dir DIR]
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib/inbox.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/inbox.sh"
SCRIPTS="$INBOX_ROOT/scripts"

log_dir=""
if [[ "${1:-}" == --log-dir ]]; then log_dir="${2:?}"; fi
log_dir="${log_dir:-$(mktemp -d "${TMPDIR:-/tmp}/nido-morning-rehearsal.XXXXXX")}"
mkdir -p "$log_dir"
work="$log_dir/work"
mkdir -p "$work"
results=()
current=""  # "number title" of the step running, empty between steps
current_start=0

# A step is a function run with errexit in force (never inside `if`, where
# bash would ignore errexit for everything the function runs): the first
# failing command ends the run, and this trap reports which step it was in.
exec 3>&1 # the terminal, for the trap: a step's own output goes to its log
on_exit() {
  local rc=$?
  exec 1>&3 2>&3
  if [[ -n "$current" ]]; then
    printf 'FAIL (%ss)\n' $((SECONDS - current_start))
    echo "---- last lines of $log_dir/step-${current%% *}.log ----"
    tail -25 "$log_dir/step-${current%% *}.log"
    results+=("FAIL $current")
    summary
    rc=1
  fi
  inbox_cleanup
  exit "$rc"
}
trap on_exit EXIT

run_step() { # number title function
  local n="$1" title="$2" fn="$3"
  current="$n $title"
  current_start=$SECONDS
  printf '%-4s %-58s ' "$n" "$title"
  "$fn" >"$log_dir/step-$n.log" 2>&1
  printf 'PASS (%ss)\n' $((SECONDS - current_start))
  results+=("PASS $n $title")
  current=""
}
summary() {
  echo
  printf '%s\n' "${results[@]}"
  echo "logs: $log_dir"
}
expect() { # pattern file-or-text description
  if grep -qE -- "$1" <<<"$2"; then echo "ok: $3"; else
    echo "MISSING: $3 (pattern: $1)"
    return 1
  fi
}

# ---- stand-ins ----
start_mock_cloudflare() {
  local port
  port="$(free_port)"
  node "$SCRIPTS/lib/mock-cloudflare.mjs" --zone-file "$SCRIPTS/testdata/cloudflare-zone.json" \
    --state "$work/cloudflare-state.json" --port "$port" \
    --zone-id 0123456789abcdef0123456789abcdef --account-id fedcba9876543210fedcba9876543210 \
    >"$work/mock-cloudflare.log" 2>&1 &
  INBOX_PIDS+=("$!")
  export CF_API_BASE="http://127.0.0.1:$port/client/v4"
  export CLOUDFLARE_API_TOKEN="mock-token-not-a-secret"
  export CF_ZONE_ID=0123456789abcdef0123456789abcdef
  export CF_ACCOUNT_ID=fedcba9876543210fedcba9876543210
  export MAIL_SUBDOMAIN=mail.nido.fyi WORKER_NAME=nido-inbox-gateway
  for _ in $(seq 1 50); do
    curl -fsS "http://127.0.0.1:$port/__mock/state" >/dev/null 2>&1 && return 0
    sleep 0.1
  done
  return 1
}
mock_state() { curl -fsS "${CF_API_BASE%/client/v4}/__mock/state"; }

# ---- the steps (numbers match MORNING.md) ----

step0() { # Preflight: doctor, builds, every test suite.
  # A fresh clone has no node_modules yet; install them (the fix doctor
  # would print) before doctor checks for the repo-local wrangler.
  (cd "$INBOX_GATEWAY_DIR" && { [[ -d node_modules ]] || npm ci --no-audit --no-fund; })
  "$SCRIPTS/doctor.sh" | tee "$work/doctor.txt" | grep -E '\[kit\]|summary'
  (cd "$INBOX_WS" && cargo test --quiet --workspace 2>&1 | grep -E 'test result|FAILED|panicked')
  (cd "$INBOX_WS" && cargo test --quiet -p nido-inbox-cli --features test-stand-ins 2>&1 | grep -E 'test result|FAILED|panicked')
  inbox_build
  (cd "$INBOX_GATEWAY_DIR" && { [[ -d node_modules ]] || npm ci --no-audit --no-fund; } && npm test)
}

step1() { # Snapshot DNS.
  start_mock_cloudflare
  "$SCRIPTS/cloudflare-mail.sh" verify-token
  "$SCRIPTS/cloudflare-dns.sh" snapshot "$work/dns-before.json"
  [[ "$(jq length "$work/dns-before.json")" == "$(jq length "$SCRIPTS/testdata/cloudflare-zone.json")" ]]
}

step2() { # Deploy the Worker.
  (cd "$INBOX_GATEWAY_DIR" && npm run build && ./node_modules/.bin/wrangler deploy --dry-run --outdir "$work/deploy-bundle")
  ls -la "$work/deploy-bundle"
  # The deployed Worker's stand-in: the same code under wrangler dev, with the
  # secrets of step 3. Register it with the mock so teardown has to remove it.
  start_worker "$work"
  curl -fsS -X PUT -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" \
    "$CF_API_BASE/accounts/$CF_ACCOUNT_ID/workers/scripts/$WORKER_NAME" >/dev/null
  echo "GATEWAY_URL=$GATEWAY_URL" >"$work/gateway.env"
}

step3() { # Secrets set: /health says ok; without them it says not ok.
  local h
  h="$(curl -fsS "$GATEWAY_URL/health")"
  echo "$h"
  expect '"ok":true' "$h" "health ok with ADMIN_TOKEN and GATEWAY_KEY set"
  expect '"mail_domain":"mail.nido.fyi"' "$h" "serves mail.nido.fyi"
  # A Worker without secrets reports ok:false and refuses mail.
  local port h2 pid
  port="$(free_port)"
  (cd "$INBOX_GATEWAY_DIR" && exec ./node_modules/.bin/wrangler dev --ip 127.0.0.1 --port "$port" \
    --persist-to "$work/no-secrets-state" --show-interactive-dev-session=false) >"$work/no-secrets.log" 2>&1 &
  pid=$!
  wait_health "http://127.0.0.1:$port" 120
  h2="$(curl -fsS "http://127.0.0.1:$port/health")"
  pkill -TERM -P "$pid" 2>/dev/null || true
  kill "$pid" 2>/dev/null || true
  echo "$h2"
  expect '"ok":false' "$h2" "health not ok before secrets are set"
}

step4() { # Live check through the replay path (and the email() path).
  NIDO_INBOX_ADMIN_TOKEN="$ADMIN_TOKEN" nido_inbox check-gateway --gateway "$GATEWAY_URL" --via replay
  NIDO_INBOX_ADMIN_TOKEN="$ADMIN_TOKEN" nido_inbox check-gateway --gateway "$GATEWAY_URL" --via local --eml-dir "$INBOX_FIXTURES"
}

step4b() { # Optional config: sealed mail stored on an external relay.
  local gw="$GATEWAY_URL" admin="$ADMIN_TOKEN" h
  mkdir -p "$work/external"
  start_relay "$work/external"
  start_worker "$work/external" --var "RELAY_URL:$RELAY_URL"
  h="$(curl -fsS "$GATEWAY_URL/health")"
  echo "$h"
  expect '"relay":"external"' "$h" "the Worker reports the external relay"
  NIDO_INBOX_ADMIN_TOKEN="$ADMIN_TOKEN" nido_inbox check-gateway --gateway "$GATEWAY_URL" --relay "$RELAY_URL" --via replay
  GATEWAY_URL="$gw" ADMIN_TOKEN="$admin"
  export GATEWAY_URL ADMIN_TOKEN
}

step5() { # Email Routing on for mail.nido.fyi.
  "$SCRIPTS/cloudflare-mail.sh" enable
  local mx
  mx="$(mock_state | jq -r '.dns_records[] | select(.name == "mail.nido.fyi" and .type == "MX") | .content')"
  echo "$mx"
  expect 'route1.mx.cloudflare.net' "$mx" "MX for mail.nido.fyi points at Cloudflare"
}

step6() { # DNS diff: additions under mail.nido.fyi only.
  "$SCRIPTS/cloudflare-dns.sh" diff "$work/dns-before.json"
}

step7() { # The meeting inbox, its first alias and the alias's routing rule.
  export NIDO_INBOX_HOME="$work/meeting-inbox" NIDO_INBOX_ADMIN_TOKEN="$ADMIN_TOKEN"
  nido_inbox init --gateway "$GATEWAY_URL" --test-key --recovery-key-out "$work/recovery-key.txt"
  nido_inbox alias create --label meeting | tee "$work/alias.txt"
  "$SCRIPTS/cloudflare-mail.sh" route-add "$(tail -1 "$work/alias.txt")"
  "$SCRIPTS/cloudflare-mail.sh" route-list | grep -F "$(tail -1 "$work/alias.txt")"
}

step8() { # A test mail to the alias (the .eml sender stands in for Gmail).
  export NIDO_INBOX_HOME="$work/meeting-inbox"
  nido_inbox send --via local --to "$(tail -1 "$work/alias.txt")" "$INBOX_FIXTURES/01-plain.eml"
}

step9() { # The sealed blob arrived; it opens on this device.
  export NIDO_INBOX_HOME="$work/meeting-inbox"
  local out
  out="$(nido_inbox inbox --show-ciphertext)"
  echo "$out"
  expect 'sealed: yes, NIB1 envelope' "$out" "the relay holds a sealed envelope"
  expect 'subject visible in what the relay holds: no' "$out" "the subject is not in the stored bytes"
  expect 'Subject: Your order #1042 has shipped' "$out" "it opens to the message sent"
}

step10() { # Rehearse the demo: live script (replay), passkey and test-key unlock, offline backup.
  INBOX_PAUSE=0 NIDO_INBOX_ADMIN_TOKEN="$ADMIN_TOKEN" \
    "$SCRIPTS/inbox-demo.sh" --live "$GATEWAY_URL" --replay --home "$work/demo-live-home"
  "$SCRIPTS/cloudflare-mail.sh" route-list
  # Opened with a passkey's PRF output (a synthetic one here): no test key.
  local prf out
  prf="$(hex32)"
  out="$(INBOX_PAUSE=0 NIDO_INBOX_PRF_SECRET="$prf" \
    "$SCRIPTS/inbox-demo.sh" --local --unlock passkey --home "$work/demo-passkey-home" 2>&1)"
  echo "$out"
  expect 'Demo complete' "$out" "the demo runs with passkey unlock"
  if grep -q 'TEST KEY' <<<"$out"; then
    echo "the passkey demo used the test key"
    return 1
  fi
  if out="$(NIDO_INBOX_HOME="$work/demo-passkey-home" NIDO_INBOX_PRF_SECRET="$(hex32)" nido_inbox inbox 2>&1)"; then
    echo "a different PRF output opened the inbox"
    return 1
  fi
  echo "$out"
  expect 'unlocking the inbox: could not open' "$out" "a different PRF output does not unwrap the root key"
  INBOX_PAUSE=0 "$SCRIPTS/inbox-demo.sh" --local
  INBOX_PAUSE=0 "$SCRIPTS/demo-offline.sh"
}

step10b() { # Optional final act: Sign in with Nido (scripted run, then --serve).
  local dir="$INBOX_ROOT/infra/signin-provider" notes="$INBOX_ROOT/examples/demo-notes"
  [[ -d "$dir/node_modules" ]] || (cd "$dir" && npm ci --no-audit --no-fund)
  [[ -d "$notes/node_modules" ]] || (cd "$notes" && npm ci --no-audit --no-fund)
  # The whole act in headless Chromium with a virtual passkey: sign up, sign
  # in to Demo Notes with a hidden alias, the welcome mail sealed and opened,
  # revoke, refresh refused, next mail bounces.
  local pp gp np
  pp="$(free_port)" gp="$(free_port)" np="$(free_port)"
  SIWN_PROVIDER_PORT="$pp" SIWN_GATEWAY_PORT="$gp" SIWN_NOTES_PORT="$np" \
    node "$dir/e2e/run.mjs" --artifacts "$work/siwn-run"
  expect '"ok": *true' "$(cat "$work/siwn-run/summary.json")" "Sign in with Nido: every check passed"
  # The command the runbook gives: --serve starts the three pieces and waits.
  pp="$(free_port)" gp="$(free_port)" np="$(free_port)"
  SIWN_PROVIDER_PORT="$pp" SIWN_GATEWAY_PORT="$gp" SIWN_NOTES_PORT="$np" \
    node "$dir/e2e/run.mjs" --serve --artifacts "$work/siwn-serve" >"$work/siwn-serve.log" 2>&1 &
  INBOX_PIDS+=("$!")
  for _ in $(seq 1 240); do
    grep -q '^Running' "$work/siwn-serve.log" && break
    sleep 0.5
  done
  cat "$work/siwn-serve.log"
  expect '^Running' "$(cat "$work/siwn-serve.log")" "--serve reports it is running"
  curl -fsS "http://localhost:$pp/.well-known/openid-configuration" | jq -e '.issuer' >/dev/null
  echo "ok: provider discovery answers"
  curl -fsS -o /dev/null "http://localhost:$pp/register"
  echo "ok: the Nido sign-up page answers"
  curl -fsS -o /dev/null "http://localhost:$np/"
  echo "ok: Demo Notes answers"
}

step11() { # After the meeting: teardown back to the step 1 snapshot.
  "$SCRIPTS/cloudflare-teardown.sh" "$work/dns-before.json"
  local s
  s="$(mock_state)"
  [[ "$(jq '.rules | length' <<<"$s")" == 0 ]]
  [[ "$(jq '.workers | length' <<<"$s")" == 0 ]]
  [[ "$(jq '.violations | length' <<<"$s")" == 0 ]]
  echo "rules, Worker and records removed; no pre-existing record touched"
  "$SCRIPTS/test-cloudflare-teardown.sh"
}

echo "morning rehearsal: logs in $log_dir"
run_step 0 "Preflight: doctor, builds, all test suites" step0
run_step 1 "Snapshot the zone's DNS" step1
run_step 2 "Deploy the gateway Worker" step2
run_step 3 "Set secrets; /health ok" step3
run_step 4 "Live check: check-gateway (replay and email paths)" step4
run_step 4b "Optional: external relay (RELAY_URL)" step4b
run_step 5 "Turn on Email Routing for mail.nido.fyi" step5
run_step 6 "DNS diff: only additions under mail.nido.fyi" step6
run_step 7 "Meeting inbox, first alias, its routing rule" step7
run_step 8 "Send a test mail to the alias" step8
run_step 9 "Confirm the sealed blob arrives and opens" step9
run_step 10 "Rehearse the demo (live, passkey, test key, offline)" step10
run_step 10b "Optional final act: Sign in with Nido" step10b
run_step 11 "Teardown back to the snapshot" step11
summary
echo "morning rehearsal: all steps passed"
