#!/usr/bin/env bash
# Name record on testnet: publish an inbox record next to a Nido name, then
# look the name up as somebody else and write to it, with no card exchanged.
#
#   scripts/name-record-testnet.sh                 # Nido's testnet name registry
#   scripts/name-record-testnet.sh --own-registry  # a fresh registry instance
#   scripts/name-record-testnet.sh --keep          # leave the name and record up
#   scripts/name-record-testnet.sh --gated         # writes need a grant on chain
#   scripts/name-record-testnet.sh --nido-account  # a Nido account owns it all
#
# With --gated the record publishes no write token: the owner grants each
# contact a token of their own on chain, the relay checks the grant over
# Soroban RPC before taking a message, and revoking one contact's grant stops
# their delivery while the other contact's still lands.
#
# With --nido-account the owner is a Nido account (a C address minted by
# Nido's testnet factory) holding a TEST-ONLY passkey: a Perch policy document
# adds a rule for each of the two contracts, and every owner call is signed by
# the passkey through that rule, as the wallet would sign it. The G key then
# only pays fees.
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
RPC="https://soroban-testnet.stellar.org"
own_registry=0
keep=0
gated=0
nido_account=0
for arg in "$@"; do
  case "$arg" in
    --own-registry) own_registry=1 ;;
    --keep) keep=1 ;;
    --gated) gated=1 ;;
    --nido-account) nido_account=1 ;;
    -h | --help)
      sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'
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
OWNER="$OWNER_G"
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

# Call CONTRACT.FN as the owner. Arguments in contract order: `owner`, or
# NAME=KIND:VALUE with KIND str, bytes or u32.
owner_invoke() { # contract fn [arg...]
  local contract="$1" fn="$2" a
  shift 2
  if ((nido_account)); then
    local specs=()
    for a in "$@"; do
      if [[ "$a" == owner ]]; then specs+=(owner); else specs+=("${a#*=}"); fi
    done
    NIDO_PAYER_SECRET="$OWNER_S" node "$here/name-record/nido-account.mjs" \
      call "$work/nido-account.json" "$contract" "$fn" "${specs[@]}" >/dev/null
  else
    local named=()
    for a in "$@"; do
      if [[ "$a" == owner ]]; then
        named+=(--owner "$OWNER")
      else
        named+=("--${a%%=*}" "${a#*:}")
      fi
    done
    st "$OWNER_S" contract invoke --network "$NETWORK" --id "$contract" -- "$fn" \
      "${named[@]}" >/dev/null
  fi
}

if ((nido_account)); then
  say "A Nido account owns the name: minted with a TEST-ONLY passkey"
  OWNER="$(NIDO_PAYER_SECRET="$OWNER_S" node "$here/name-record/nido-account.mjs" \
    mint "$work/nido-account.json")"
  note "owner $OWNER (a Nido account; $OWNER_G only pays fees)"
  NIDO_PAYER_SECRET="$OWNER_S" node "$here/name-record/nido-account.mjs" \
    allow "$work/nido-account.json" "$REGISTRY" "$RECORDS" >/dev/null
  note "its policy document now has a rule for each contract, signed by the passkey"
fi

say "The owner's inbox, its name and its record"
# A local relay that checks write grants on testnet.
relay_port="$(free_port)"
RELAY_URL="http://127.0.0.1:$relay_port"
"$INBOX_BIN/nido-inbox-relay" --listen "127.0.0.1:$relay_port" --grants-rpc "$RPC" \
  --state-file "$work/relay-state.json" >"$work/relay.log" 2>&1 &
INBOX_PIDS+=("$!")
wait_health "$RELAY_URL" 30
owner_home="$work/owner"
sender_home="$work/sender-has-no-inbox"
nido_inbox --home "$owner_home" init --gateway "$RELAY_URL" --test-key \
  --recovery-key-out "$work/recovery-key" >/dev/null
NAME="inbox$(od -An -N4 -tu4 /dev/urandom | tr -d ' ' | cut -c1-8)"
publish=(name publish "$NAME" --hex)
((gated)) && publish+=(--grants "$RECORDS")
record_hex="$(nido_inbox --home "$owner_home" "${publish[@]}")"
note "name $NAME"
note "record ($((${#record_hex} / 2)) bytes): $(printf '%s' "$record_hex" | xxd -r -p)"

owner_invoke "$REGISTRY" register owner "name=str:$NAME"
note "registered $NAME to the owner"
owner_invoke "$RECORDS" set owner "record=bytes:$record_hex"
note "published the record next to it"

say "Somebody else looks the name up on chain"
found="$(st "$READER_S" contract invoke --network "$NETWORK" --id "$RECORDS" --send=no -- \
  lookup --name "$NAME")"
[[ "$(jq -r '.[0]' <<<"$found")" == "$OWNER" ]] || die "lookup returned $found"
found_hex="$(jq -r '.[1]' <<<"$found")"
[[ "$found_hex" == "$record_hex" ]] || die "the record on chain is not the one published"
note "lookup($NAME) -> owner $OWNER and the published record"

expect_messages=1
send_as() { # token-or-empty text
  local token=()
  [[ -z "$1" ]] || token=(--token "$1")
  nido_inbox --home "$sender_home" name send --record "$found_hex" \
    ${token[@]+"${token[@]}"} --from "a reader on testnet" --subject "found you by name" \
    --text "$2"
}

if ((gated)); then
  say "Gated: the owner grants two contacts, each with a token of their own"
  grant_on_chain() { # verb json
    owner_invoke "$RECORDS" "$1" owner "mailbox=bytes:$(jq -r .mailbox <<<"$2")" \
      "token_hash=bytes:$(jq -r .token_hash <<<"$2")"
  }
  reader="$(nido_inbox --home "$owner_home" name grant "$NAME" --label reader)"
  other="$(nido_inbox --home "$owner_home" name grant "$NAME" --label other)"
  if send_as "$(jq -r .token <<<"$reader")" "before any grant" 2>"$work/refused.txt"; then
    die "a token with no grant on chain was accepted"
  fi
  note "before the grant is on chain, the reader's token is refused: $(tr -d '\n' <"$work/refused.txt")"
  grant_on_chain grant "$reader"
  grant_on_chain grant "$other"
  note "granted on chain: reader $(jq -r .token_hash <<<"$reader" | cut -c1-16)..., other $(jq -r .token_hash <<<"$other" | cut -c1-16)..."

  say "...the reader writes with their token"
  send_as "$(jq -r .token <<<"$reader")" "I looked up $NAME on testnet; my grant let me write."
  send_as "$(jq -r .token <<<"$other")" "The other contact, also granted."

  say "The owner revokes the reader's grant on chain"
  grant_on_chain revoke "$reader"
  if send_as "$(jq -r .token <<<"$reader")" "after the revoke" 2>"$work/refused.txt"; then
    die "a revoked grant still delivered"
  fi
  note "the reader's next message is refused: $(tr -d '\n' <"$work/refused.txt")"
  send_as "$(jq -r .token <<<"$other")" "Still granted, still delivered."
  note "the other contact still delivers"
  expect_messages=3
else
  say "...and writes to it, with no inbox of their own and no card"
  send_as "" "I looked up $NAME on testnet and wrote straight to your mailbox."
fi
[[ ! -e "$sender_home" ]] || die "sending made an inbox"

say "The owner reads it"
out="$(nido_inbox --home "$owner_home" inbox --show-ciphertext --ack)"
printf '%s\n' "$out"
grep -q "== name $NAME ($expect_messages message(s))" <<<"$out" || die "the messages did not arrive"
! grep -q "after the revoke" <<<"$out" || die "a revoked writer's message arrived"
grep -q "subject visible in what the relay holds: no" <<<"$out" || die "the relay saw the subject"
grep -q "found you by name" <<<"$out" || die "the message did not open"

if ((keep)); then
  say "Kept: $NAME stays registered and its record published"
  note "owner secret (throwaway, testnet): $OWNER_S"
  if ((nido_account)); then
    note "owner account $OWNER, passkey key (TEST-ONLY): $(jq -r .privateKey "$work/nido-account.json")"
  fi
else
  say "Clean up: clear the record and release the name"
  owner_invoke "$RECORDS" clear owner
  owner_invoke "$REGISTRY" release owner
  after="$(st "$READER_S" contract invoke --network "$NETWORK" --id "$RECORDS" --send=no -- \
    lookup --name "$NAME")"
  [[ "$after" == "null" ]] || die "after release, lookup returned $after"
  note "lookup($NAME) -> null"
fi

summary="name record on testnet"
((gated)) && summary+=", writes gated by grants on chain"
((nido_account)) && summary+=", owned by a Nido account"
say "PASS: $summary"
