#!/usr/bin/env bash
# The alias inbox demo: create an alias, send mail to it, show that the relay
# holds only ciphertext, open it, then revoke the alias and watch the next
# mail bounce.
#
#   scripts/inbox-demo.sh --local            gateway Worker under wrangler dev
#   scripts/inbox-demo.sh --offline          Rust gateway on this Mac, no network
#   scripts/inbox-demo.sh --live URL         the deployed Worker; you send real mail
#
# Options:
#   --pause        wait for Enter between steps (for presenting)
#   --replay       live mode: deliver a fixture through /v1/deliver instead of
#                  waiting for real mail
#   --home DIR     inbox home (default: a fresh temp dir; live: ~/.nido-inbox-demo)
#   --unlock passkey
#                  unlock with a passkey's PRF output, taken from
#                  NIDO_INBOX_PRF_SECRET (64 hex), instead of the test key
#
# Live mode needs NIDO_INBOX_ADMIN_TOKEN (the Worker's ADMIN_TOKEN). With
# CLOUDFLARE_API_TOKEN and CF_ZONE_ID set it also adds the alias's literal
# Email Routing rule (scripts/cloudflare-mail.sh route-add).
#
# By default the inbox is unlocked by the labelled test key, and every
# command prints the TEST KEY banner.
set -euo pipefail
# shellcheck source-path=SCRIPTDIR source=lib/inbox.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib/inbox.sh"

mode=""
live_url=""
replay=0
home=""
unlock=test-key
while (($#)); do
  case "$1" in
    --local) mode=local ;;
    --offline) mode=offline ;;
    --live)
      mode=live
      live_url="${2:?--live needs the Worker URL}"
      shift
      ;;
    --pause) export INBOX_PAUSE=1 ;;
    --replay) replay=1 ;;
    --unlock)
      unlock="${2:?--unlock needs passkey or test-key}"
      shift
      ;;
    --home)
      home="${2:?}"
      shift
      ;;
    -h | --help)
      sed -n '2,25p' "$0"
      exit 0
      ;;
    *) die "unknown option $1" ;;
  esac
  shift
done
[[ -n "$mode" ]] || die "pick --local, --offline or --live URL"

work="$(mktemp -d "${TMPDIR:-/tmp}/nido-inbox-demo.XXXXXX")"
trap 'inbox_cleanup' EXIT

say "Build"
inbox_build
note "nido-inbox and nido-inbox-relay built (test-key build)"

case "$mode" in
  local)
    say "Start the gateway Worker under wrangler dev"
    start_worker "$work"
    via=local
    ;;
  offline)
    say "Start the offline gateway (Rust, this Mac only)"
    start_offline_gateway "$work"
    via=replay
    ;;
  live)
    GATEWAY_URL="${live_url%/}"
    ADMIN_TOKEN="${NIDO_INBOX_ADMIN_TOKEN:?live mode needs NIDO_INBOX_ADMIN_TOKEN}"
    via=replay
    ;;
esac
note "gateway: $GATEWAY_URL"
curl -fsS "$GATEWAY_URL/health"
echo
export NIDO_INBOX_ADMIN_TOKEN="$ADMIN_TOKEN"

if [[ -z "$home" ]]; then
  if [[ "$mode" == live ]]; then home="$HOME/.nido-inbox-demo"; else home="$work/home"; fi
fi
export NIDO_INBOX_HOME="$home"

case "$unlock" in
  test-key) unlock_args=(--test-key) ;;
  passkey)
    unlock_args=()
    [[ "${NIDO_INBOX_PRF_SECRET:-}" =~ ^[0-9a-fA-F]{64}$ ]] ||
      die "--unlock passkey needs NIDO_INBOX_PRF_SECRET: the passkey's PRF output, 64 hex"
    ;;
  *) die "--unlock is passkey or test-key" ;;
esac

if [[ ! -f "$home/bundle.json" ]]; then
  say "1. A fresh inbox: random root key, wrapped by the $unlock and a recovery key"
  nido_inbox init --gateway "$GATEWAY_URL" ${unlock_args[@]+"${unlock_args[@]}"} --recovery-key-out "$work/recovery-key"
  note "recovery key saved to $work/recovery-key"
  pause
fi

say "2. Create a random alias"
alias="$(nido_inbox alias create --label "demo $(date +%H:%M)" | tail -1)"
printf '\n      \033[1m%s\033[0m\n\n' "$alias"
nido_inbox alias list
if [[ "$mode" == live && -n "${CLOUDFLARE_API_TOKEN:-}" && -n "${CF_ZONE_ID:-}" ]]; then
  "$INBOX_ROOT/scripts/cloudflare-mail.sh" route-add "$alias"
fi
pause

say "3. Send mail to it"
if [[ "$mode" == live && "$replay" == 0 ]]; then
  note "Send an email to $alias now (from any mail account)."
  note "Waiting for it to arrive..."
  for _ in $(seq 1 120); do
    if nido_inbox inbox --alias "$alias" 2>/dev/null | grep -q '^  #'; then break; fi
    sleep 5
  done
else
  nido_inbox send --via "$via" --to "$alias" "$INBOX_FIXTURES/07-signup.eml"
fi
pause

say "4. What the relay holds: only the sealed envelope"
nido_inbox inbox --alias "$alias" --show-ciphertext | sed -n '/received/,/opened with/p' | grep -v 'opened with'
pause

say "5. Open it on this device"
nido_inbox inbox --alias "$alias"
pause

say "6. Revoke the alias: the next mail bounces"
nido_inbox alias revoke "$alias"
if nido_inbox send --via "$via" --to "$alias" "$INBOX_FIXTURES/07-signup.eml"; then
  die "mail to a revoked alias was accepted"
fi
note "bounced, as it should"
note "mail already received stays readable:"
nido_inbox inbox --alias "$alias" | grep -E 'Subject' || true

say "Demo complete ($mode)"
