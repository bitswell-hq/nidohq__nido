#!/usr/bin/env bash
# Name record on testnet: publish an inbox record next to a Nido name, then
# look the name up as somebody else and write to it, with no card exchanged.
#
#   scripts/name-record-testnet.sh                 # Nido's testnet name registry
#   scripts/name-record-testnet.sh --own-registry  # a fresh registry instance
#   scripts/name-record-testnet.sh --keep          # leave the name and record up
#
# Testnet only. Two throwaway key pairs, made fresh, funded by friendbot and
# never saved under a name; the Stellar CLI's config lives in a scratch
# directory (STELLAR_CONFIG_HOME) that is deleted at the end. The relay and
# both inboxes are local. Unless --keep, the run releases the name and clears
# the record when it is done, so the shared registry is left as it was.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/inbox.sh
source "$here/lib/inbox.sh"

# Nido's testnet name registry (DEPLOYED.md, "Name registry").
REGISTRY="CDVVRZAVXTUQLS5LCGUP3H26RGOIUFKNE2UEJ6CAWYMBWY5LNORF6POX"
NETWORK="testnet"
FRIENDBOT="https://friendbot.stellar.org"
own_registry=0
keep=0
for arg in "$@"; do
  case "$arg" in
    --own-registry) own_registry=1 ;;
    --keep) keep=1 ;;
    -h | --help)
      sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) die "unknown argument: $arg" ;;
  esac
done

for tool in stellar node npm jq curl cargo openssl; do
  command -v "$tool" >/dev/null || die "$tool is needed"
done

work="$(mktemp -d "${TMPDIR:-/tmp}/nido-name-record.XXXXXX")"
export STELLAR_CONFIG_HOME="$work/stellar"
mkdir -p "$STELLAR_CONFIG_HOME"
[[ "$(cd "$STELLAR_CONFIG_HOME" && pwd -P)" != "$(cd ~ && pwd -P)/.config/stellar" ]] ||
  die "refusing to use the real Stellar config"
unset STELLAR_ACCOUNT STELLAR_NETWORK STELLAR_RPC_URL STELLAR_NETWORK_PASSPHRASE
finish() {
  inbox_cleanup
  rm -rf "$work"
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
read -r OWNER_G OWNER_S < <(node "$here/name-record/keypair.mjs")
read -r READER_G READER_S < <(node "$here/name-record/keypair.mjs")
for g in "$OWNER_G" "$READER_G"; do
  curl -fsS "$FRIENDBOT/?addr=$g" >/dev/null || die "friendbot could not fund $g"
done
note "owner  $OWNER_G (publishes the name and the record)"
note "reader $READER_G (looks the name up and writes)"

say "Build the record contract, the CLI and the relay"
build=(-p nido-inbox-record)
((own_registry)) && build+=(-p nido-name-registry)
(cd "$INBOX_ROOT" && SOROBAN_SDK_BUILD_SYSTEM_SUPPORTS_SPEC_SHAKING_V2=1 \
  cargo build --quiet --target wasm32v1-none --profile contract "${build[@]}") ||
  die "contract build failed"
wasm_dir="$INBOX_ROOT/target/wasm32v1-none/contract"
inbox_build

if ((own_registry)); then
  say "Deploy a name registry of our own"
  REGISTRY="$(st "$OWNER_S" contract deploy --network "$NETWORK" \
    --wasm "$wasm_dir/nido_name_registry.wasm" -- --admin "$OWNER_G")"
fi
note "name registry $REGISTRY"

say "Deploy the inbox record contract, pinned to that registry"
RECORDS="$(st "$OWNER_S" contract deploy --network "$NETWORK" \
  --wasm "$wasm_dir/nido_inbox_record.wasm" -- --registry "$REGISTRY")"
note "inbox records $RECORDS"
note "https://stellar.expert/explorer/testnet/contract/$RECORDS"

say "The owner's inbox, its name and its record"
start_offline_gateway "$work"
owner_home="$work/owner"
sender_home="$work/sender-has-no-inbox"
nido_inbox --home "$owner_home" init --gateway "$GATEWAY_URL" --test-key \
  --recovery-key-out "$work/recovery-key" >/dev/null
NAME="inbox$(od -An -N4 -tu4 /dev/urandom | tr -d ' ' | cut -c1-8)"
record_hex="$(nido_inbox --home "$owner_home" name publish "$NAME" --hex)"
note "name $NAME"
note "record ($((${#record_hex} / 2)) bytes): $(printf '%s' "$record_hex" | xxd -r -p)"

st "$OWNER_S" contract invoke --network "$NETWORK" --id "$REGISTRY" -- \
  register --owner "$OWNER_G" --name "$NAME" >/dev/null
note "registered $NAME to the owner"
st "$OWNER_S" contract invoke --network "$NETWORK" --id "$RECORDS" -- \
  set --owner "$OWNER_G" --record "$record_hex" >/dev/null
note "published the record next to it"

say "Somebody else looks the name up on chain"
found="$(st "$READER_S" contract invoke --network "$NETWORK" --id "$RECORDS" --send=no -- \
  lookup --name "$NAME")"
[[ "$(jq -r '.[0]' <<<"$found")" == "$OWNER_G" ]] || die "lookup returned $found"
found_hex="$(jq -r '.[1]' <<<"$found")"
[[ "$found_hex" == "$record_hex" ]] || die "the record on chain is not the one published"
note "lookup($NAME) -> owner $OWNER_G and the published record"

say "...and writes to it, with no inbox of their own and no card"
nido_inbox --home "$sender_home" name send --record "$found_hex" \
  --from "a reader on testnet" --subject "found you by name" \
  --text "I looked up $NAME on testnet and wrote straight to your mailbox."
[[ ! -e "$sender_home" ]] || die "sending made an inbox"

say "The owner reads it"
out="$(nido_inbox --home "$owner_home" inbox --show-ciphertext --ack)"
printf '%s\n' "$out"
grep -q "== name $NAME (1 message(s))" <<<"$out" || die "the message did not arrive"
grep -q "subject visible in what the relay holds: no" <<<"$out" || die "the relay saw the subject"
grep -q "found you by name" <<<"$out" || die "the message did not open"

if ((keep)); then
  say "Kept: $NAME stays registered and its record published"
  note "owner secret (throwaway, testnet): $OWNER_S"
else
  say "Clean up: clear the record and release the name"
  st "$OWNER_S" contract invoke --network "$NETWORK" --id "$RECORDS" -- \
    clear --owner "$OWNER_G" >/dev/null
  st "$OWNER_S" contract invoke --network "$NETWORK" --id "$REGISTRY" -- \
    release --owner "$OWNER_G" >/dev/null
  after="$(st "$READER_S" contract invoke --network "$NETWORK" --id "$RECORDS" --send=no -- \
    lookup --name "$NAME")"
  [[ "$after" == "null" ]] || die "after release, lookup returned $after"
  note "lookup($NAME) -> null"
fi

say "PASS: name record on testnet"
