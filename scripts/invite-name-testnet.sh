#!/usr/bin/env bash
# An invitation that comes with a Nido name, on testnet. Bob reserves a name
# on Nido's testnet name registry and publishes his inbox record next to it,
# then opens Alice's one-use invite link under that name. Alice gets a new
# contact by that name, looks the name up on chain, and writes to Bob through
# the record. Carol, opening the same link afterwards, is refused.
#
#   scripts/invite-name-testnet.sh          # Nido's testnet name registry
#   scripts/invite-name-testnet.sh --keep   # leave the name and record up
#
# Testnet only. Two throwaway key pairs, made fresh, funded by friendbot and
# never saved under a name; the Stellar CLI's config lives in a scratch
# directory (STELLAR_CONFIG_HOME) that is deleted at the end. The relay and
# the three inboxes are local. Unless --keep, the run clears the record and
# releases the name, so the shared registry is left as it was.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/inbox.sh
source "$here/lib/inbox.sh"

# Nido's testnet name registry (DEPLOYED.md, "Name registry").
REGISTRY="CDVVRZAVXTUQLS5LCGUP3H26RGOIUFKNE2UEJ6CAWYMBWY5LNORF6POX"
NETWORK="testnet"
FRIENDBOT="https://friendbot.stellar.org"
keep=0
for arg in "$@"; do
  case "$arg" in
    --keep) keep=1 ;;
    -h | --help)
      sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) die "unknown argument: $arg" ;;
  esac
done

for tool in stellar node npm jq curl cargo openssl; do
  command -v "$tool" >/dev/null || die "$tool is needed"
done

work="$(mktemp -d "${TMPDIR:-/tmp}/nido-invite-name.XXXXXX")"
export STELLAR_CONFIG_HOME="$work/stellar"
mkdir -p "$STELLAR_CONFIG_HOME"
[[ "$(cd "$STELLAR_CONFIG_HOME" && pwd -P)" != "$(cd ~ && pwd -P)/.config/stellar" ]] ||
  die "refusing to use the real Stellar config"
unset STELLAR_ACCOUNT STELLAR_NETWORK STELLAR_RPC_URL STELLAR_NETWORK_PASSPHRASE
BOB_S="" RECORDS="" registered=0 published=0
finish() {
  local rc=$?
  # Leave the shared registry as it was, even when a later step failed.
  if ((!keep)) && [[ -n "$BOB_S" ]]; then
    if ((published)); then
      st "$BOB_S" contract invoke --network "$NETWORK" --id "$RECORDS" -- \
        clear --owner "$BOB_G" >/dev/null 2>&1 || true
    fi
    if ((registered)); then
      st "$BOB_S" contract invoke --network "$NETWORK" --id "$REGISTRY" -- \
        release --owner "$BOB_G" >/dev/null 2>&1 || true
    fi
  fi
  inbox_cleanup
  rm -rf "$work"
  exit "$rc"
}
trap finish EXIT

# The Stellar CLI, always on testnet, always with the scratch config. The
# source account's secret goes in through the environment, never argv.
st() { # secret args...
  local secret="$1"
  shift
  STELLAR_ACCOUNT="$secret" stellar --quiet --config-dir "$STELLAR_CONFIG_HOME" "$@"
}

say "Throwaway testnet keys"
[[ -d "$here/name-record/node_modules" ]] ||
  (cd "$here/name-record" && npm ci --no-audit --no-fund --silent) || die "npm ci failed"
read -r BOB_G BOB_S < <(node "$here/name-record/keypair.mjs")
read -r ALICE_G ALICE_S < <(node "$here/name-record/keypair.mjs")
for g in "$BOB_G" "$ALICE_G"; do
  curl -fsS "$FRIENDBOT/?addr=$g" >/dev/null || die "friendbot could not fund $g"
done
note "bob   $BOB_G (reserves the name, publishes the record)"
note "alice $ALICE_G (looks the name up)"

say "Build the record contract, the CLI and the relay"
(cd "$INBOX_ROOT" && SOROBAN_SDK_BUILD_SYSTEM_SUPPORTS_SPEC_SHAKING_V2=1 \
  cargo build --quiet --target wasm32v1-none --profile contract -p nido-inbox-record) ||
  die "contract build failed"
inbox_build
note "name registry $REGISTRY"
RECORDS="$(st "$BOB_S" contract deploy --network "$NETWORK" \
  --wasm "$INBOX_ROOT/target/wasm32v1-none/contract/nido_inbox_record.wasm" -- \
  --registry "$REGISTRY")"
note "inbox records $RECORDS"
note "https://stellar.expert/explorer/testnet/contract/$RECORDS"

say "Three local inboxes on one relay"
start_offline_gateway "$work"
for who in alice bob carol; do
  nido_inbox --home "$work/$who" init --gateway "$GATEWAY_URL" --test-key \
    --recovery-key-out "$work/$who.recovery" >/dev/null 2>&1
done
alice() { nido_inbox --home "$work/alice" "$@" 2>/dev/null; }
bob() { nido_inbox --home "$work/bob" "$@" 2>/dev/null; }
carol() { nido_inbox --home "$work/carol" "$@" 2>&1 | grep -v "TEST KEY"; }

say "Alice makes a one-use invite link"
alice msg name alice >/dev/null
LINK="$(alice msg invite --expires-in-secs 900)"
note "${LINK:0:48}... (one use, 15 minutes)"

say "Bob reserves a Nido name on testnet and publishes his record"
NAME="inv$(od -An -N4 -tu4 /dev/urandom | tr -d ' ' | cut -c1-8)"
record_hex="$(bob name publish "$NAME" --hex)"
st "$BOB_S" contract invoke --network "$NETWORK" --id "$REGISTRY" -- \
  register --owner "$BOB_G" --name "$NAME" >/dev/null
registered=1
st "$BOB_S" contract invoke --network "$NETWORK" --id "$RECORDS" -- \
  set --owner "$BOB_G" --record "$record_hex" >/dev/null
published=1
note "registered $NAME to $BOB_G and published the record next to it"

say "Bob opens the link under his new name"
bob msg name "$NAME" >/dev/null
out="$(bob msg accept "$LINK")"
note "$out"
grep -q "added alice" <<<"$out" || die "the invite did not seed the contact"

say "Carol opens the same link: refused"
if out="$(carol msg accept "$LINK")"; then die "a second use was accepted: $out"; fi
note "$out"
grep -q "invite link was already used" <<<"$out" || die "unexpected refusal: $out"

say "Alice reads: her new contact goes by Bob's name"
out="$(alice msg read)"
note "$out"
grep -q "new contact: $NAME" <<<"$out" || die "no new contact named $NAME"

say "Alice looks the name up on chain and writes to Bob through it"
found="$(st "$ALICE_S" contract invoke --network "$NETWORK" --id "$RECORDS" --send=no -- \
  lookup --name "$NAME")"
[[ "$(jq -r '.[0]' <<<"$found")" == "$BOB_G" ]] || die "lookup returned $found"
[[ "$(jq -r '.[1]' <<<"$found")" == "$record_hex" ]] || die "the record on chain is not Bob's"
note "lookup($NAME) -> $BOB_G and the record Bob published"
nido_inbox --home "$work/alice-mail" name send --record "$(jq -r '.[1]' <<<"$found")" \
  --from alice --subject "found you by name" \
  --text "Your invite worked; I looked up $NAME on testnet." >/dev/null
out="$(bob inbox --ack)"
grep -q "== name $NAME (1 message(s))" <<<"$out" || die "the mail to $NAME did not arrive"
grep -q "found you by name" <<<"$out" || die "the mail to $NAME did not open"
note "Bob's inbox: 1 message to $NAME, sealed end to end"

say "And they talk"
alice msg send "$NAME" "welcome, $NAME" >/dev/null
out="$(bob msg read)"
note "$out"
grep -q "\[alice\] welcome, $NAME" <<<"$out" || die "the message did not arrive"

if ((keep)); then
  say "Kept: $NAME stays registered and its record published"
  note "bob's secret (throwaway, testnet): $BOB_S"
else
  say "Clean up: clear the record and release the name"
  st "$BOB_S" contract invoke --network "$NETWORK" --id "$RECORDS" -- \
    clear --owner "$BOB_G" >/dev/null
  published=0
  st "$BOB_S" contract invoke --network "$NETWORK" --id "$REGISTRY" -- \
    release --owner "$BOB_G" >/dev/null
  registered=0
  after="$(st "$ALICE_S" contract invoke --network "$NETWORK" --id "$RECORDS" --send=no -- \
    lookup --name "$NAME")"
  [[ "$after" == "null" ]] || die "after release, lookup returned $after"
  note "lookup($NAME) -> null"
fi

say "PASS: an invite with a Nido name on testnet"
