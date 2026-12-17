#!/usr/bin/env bash
# Two CLI peers message each other through a local relay, no human input.
#
#   1. Alice and Bob each get an inbox (separate homes, labelled test key).
#   2. Bob makes a card; Alice imports it; Bob reads the hello.
#   3. Bob is offline; Alice sends three; Bob comes back and gets all three in
#      order. Then the reverse.
#   4. Both peers and the relay restart; the pickled sessions carry on.
#   5. Bob cuts Alice off; her next message is refused and nothing arrives.
#
# Each peer runs only for the length of one command, so "offline" is real:
# no process of Bob's exists while Alice sends. Every step is logged to
# $NIDO_E2E_LOG_DIR/run-<timestamp>.log (default: a new temporary directory).
#
# Usage: scripts/e2e-messaging.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CRATES="$ROOT/crates/nido-inbox"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/nido-e2e-msg.XXXXXX")"
LOG_DIR="${NIDO_E2E_LOG_DIR:-$WORK}"
mkdir -p "$LOG_DIR"
LOG="$LOG_DIR/run-$(date +%Y%m%dT%H%M%S).log"
RELAY_PID=""

cleanup() {
  [[ -n "$RELAY_PID" ]] && kill "$RELAY_PID" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

log() { printf '%s\n' "$*" | tee -a "$LOG"; }
note() { printf '%s\n' "$*" >>"$LOG"; printf '%s\n' "$*" >&2; }
step() { log ""; log "== $*"; }
fail() {
  log "FAIL: $*"
  exit 1
}

log "e2e-messaging: building (debug, test-stand-ins)"
(cd "$CRATES" && cargo build -q -p nido-inbox-relay -p nido-inbox-cli --features nido-inbox-cli/test-stand-ins) 2>&1 | tee -a "$LOG"
BIN="$CRATES/target/debug"

start_relay() { # [port]
  local listen="127.0.0.1:${1:-0}"
  "$BIN/nido-inbox-relay" --listen "$listen" --state-file "$WORK/relay.json" >"$WORK/relay.out" 2>&1 &
  RELAY_PID=$!
  for _ in $(seq 1 50); do
    if grep -q 'listening on' "$WORK/relay.out" 2>/dev/null; then
      RELAY_URL="$(sed -n 's/.*listening on //p' "$WORK/relay.out" | head -1)"
      return 0
    fi
    sleep 0.1
  done
  fail "relay did not start: $(cat "$WORK/relay.out")"
}

stop_relay() {
  kill "$RELAY_PID" 2>/dev/null || true
  wait "$RELAY_PID" 2>/dev/null || true
  RELAY_PID=""
}

peer() { # who args... -- one short-lived process, as if the app opened and closed
  local who="$1"
  shift
  local out status=0
  out="$("$BIN/nido-inbox" --home "$WORK/$who" "$@" 2>>"$WORK/$who.stderr")" || status=$?
  note "[$who] \$ nido-inbox $*"
  [[ -n "$out" ]] && note "$(printf '%s\n' "$out" | sed 's/^/    /')"
  [[ $status -eq 0 ]] || note "    (exit $status: $(tail -1 "$WORK/$who.stderr"))"
  printf '%s\n' "$out"
  return $status
}

expect_lines() { # actual expected... : the [contact] lines, in order, without their #id
  local actual="$1"
  shift
  local got
  got="$(printf '%s\n' "$actual" | grep '^\[' | sed 's/  #[0-9a-f]\{8\}$//' || true)"
  local want
  want="$(printf '%s\n' "$@")"
  [[ "$got" == "$want" ]] || fail "expected, in order:
$want
got:
$got"
  if [[ $# -eq 0 ]]; then log "ok: nothing new"; else log "ok: $# message(s), in order"; fi
}

relay_holds() { # needle: prints yes or no: does any blob the relay stores contain it?
  python3 -I -c '
import base64, json, sys
state, needle = json.load(open(sys.argv[1])), sys.argv[2].encode()
blobs = [
    base64.b64decode(m["blob"])
    for box in state["store"]["mailboxes"].values()
    for m in box["messages"].values()
]
print("yes" if any(needle in b for b in blobs) else "no")
' "$WORK/relay.json" "$1"
}

relay_blob_count() {
  python3 -I -c '
import json, sys
s = json.load(open(sys.argv[1]))
print(sum(len(b["messages"]) for b in s["store"]["mailboxes"].values()))
' "$WORK/relay.json"
}

step "relay and two inboxes"
start_relay
log "relay at $RELAY_URL"
for who in alice bob; do
  peer "$who" init --gateway "$RELAY_URL" --test-key --recovery-key-out "$WORK/$who.recovery" >/dev/null
done
peer alice msg name Alice >/dev/null

step "first contact: Bob's card, Alice's hello"
peer bob msg card --out "$WORK/bob.card" >/dev/null
peer alice msg add "@$WORK/bob.card" --name bob >/dev/null
out="$(peer bob msg read)"
grep -q '^new contact: Alice$' <<<"$out" || fail "Bob did not get Alice's hello: $out"
log "ok: Bob sees Alice as a contact"
if peer carol init --gateway "$RELAY_URL" --test-key --recovery-key-out "$WORK/carol.recovery" >/dev/null &&
  peer carol msg add "@$WORK/bob.card" --name bob >/dev/null 2>&1; then
  fail "a used card was accepted twice"
fi
log "ok: the card is single-use"

step "Bob offline; Alice sends three"
for t in "one" "two" "three"; do
  peer alice msg send bob "$t" >/dev/null
done
[[ "$(relay_blob_count)" == 3 ]] || fail "expected 3 blobs waiting on the relay, found $(relay_blob_count)"
for secret in one two three Alice bob; do
  [[ "$(relay_holds "$secret")" == no ]] || fail "a relay blob contains $secret (or the check failed)"
done
log "ok: the relay holds 3 sealed blobs and none contains a name or the text"

step "Bob comes back"
out="$(peer bob msg read)"
expect_lines "$out" "[Alice] one" "[Alice] two" "[Alice] three"
out="$(peer bob msg read)"
expect_lines "$out"

step "the reverse: Alice offline; Bob sends three"
for t in "four" "five" "six"; do
  peer bob msg send Alice "$t" >/dev/null
done
out="$(peer alice msg read)"
expect_lines "$out" "[bob] four" "[bob] five" "[bob] six"

step "restart everything: relay and both peers"
peer alice msg send bob "sent before the restart" >/dev/null
stop_relay
port="${RELAY_URL##*:}"
start_relay "$port"
log "relay restarted at $RELAY_URL"
out="$(peer bob msg read)"
expect_lines "$out" "[Alice] sent before the restart"
peer bob msg send Alice "after the restart" >/dev/null
out="$(peer alice msg read)"
expect_lines "$out" "[bob] after the restart"
for who in alice bob; do
  for secret in Alice "after the restart" "sent before"; do
    ! grep -q -- "$secret" "$WORK/$who/messaging.sealed" || fail "$who's state holds $secret"
  done
done
log "ok: sessions survived; both state files are sealed"

expect_has() { # text pattern what
  grep -q -- "$2" <<<"$1" || fail "$3: expected '$2' in:
$1"
  log "ok: $3"
}

sent_id() { sed -n 's/^sent to .* #\([0-9a-f]\{8\}\)$/\1/p'; }

step "rich messages: reply, reaction, edit, delete"
lunch="$(peer alice msg send bob "lunch?" | sent_id)"
[[ -n "$lunch" ]] || fail "no message id from send"
out="$(peer bob msg read)"
expect_lines "$out" "[Alice] lunch?"
peer bob msg send Alice "yes" --reply "$lunch" >/dev/null
peer bob msg react Alice "$lunch" "👍" >/dev/null
out="$(peer alice msg read)"
expect_lines "$out" "[bob] (re #$lunch) yes"
expect_has "$out" "bob reacted 👍 to #$lunch" "Alice sees Bob's reaction"
expect_has "$out" "bob read #$lunch" "Alice gets Bob's read receipt"
if peer bob msg edit Alice "$lunch" "dinner?" >/dev/null 2>&1; then
  fail "Bob edited Alice's message"
fi
peer alice msg edit bob "$lunch" "lunch at 1?" >/dev/null
out="$(peer bob msg read)"
expect_has "$out" "Alice edited #$lunch: lunch at 1?" "Bob sees the edit"
peer alice msg delete bob "$lunch" >/dev/null
out="$(peer bob msg read)"
expect_has "$out" "Alice deleted #$lunch" "Bob sees the delete"
out="$(peer bob msg history Alice)"
expect_has "$out" "\[Alice\] (deleted)  #$lunch" "the deleted message is a tombstone on Bob's side"
! grep -q "lunch at 1" <<<"$out" || fail "Bob's history still holds the deleted text"

step "receipts: read by default, delivery only once Bob turns them off"
peer bob msg receipts off >/dev/null
quiet="$(peer alice msg send bob "quiet" | sent_id)"
peer bob msg read >/dev/null
out="$(peer alice msg read)"
expect_has "$out" "bob received #$quiet" "a delivery receipt still comes"
! grep -q "bob read #$quiet" <<<"$out" || fail "a read receipt came with receipts off"
out="$(peer alice msg history bob)"
expect_has "$out" "quiet  #$quiet  (received)" "Alice's history shows received, not read"
peer bob msg receipts on >/dev/null

step "disappearing messages: off by default, then 2 seconds"
out="$(peer alice msg history bob)"
! grep -q "disappears" <<<"$out" || fail "a message disappears with no timer set"
peer alice msg timer bob 2s >/dev/null
gone="$(peer alice msg send bob "this goes" | sent_id)"
out="$(peer bob msg read)"
expect_has "$out" "Alice set disappearing messages to 2s" "Bob gets the timer"
expect_lines "$out" "[Alice] this goes"
sleep 3
for who in alice bob; do
  out="$(peer "$who" msg history)"
  ! grep -q "#$gone" <<<"$out" || fail "$who still shows the disappearing message"
done
log "ok: the message is gone on both sides; earlier messages stay"
peer bob msg timer Alice off >/dev/null
out="$(peer alice msg read)"
expect_has "$out" "bob turned off disappearing messages" "Alice gets the timer change"

step "a file: sealed on the relay, its key inside the message"
python3 -I -c '
import sys
with open(sys.argv[1], "w") as f:
    f.writelines(f"PLAINTEXT-MARKER line {i:010}\n" for i in range(100000))
' "$WORK/photo.txt"
photo="$(peer alice msg send bob --file "$WORK/photo.txt" "the view" | sent_id)"
[[ -n "$photo" ]] || fail "no message id for the file"
[[ "$(relay_holds PLAINTEXT-MARKER)" == no ]] || fail "the relay holds the file's plaintext (or the check failed)"
log "ok: the relay holds the file sealed, in pieces: $(relay_blob_count) blob(s) waiting"
out="$(peer bob msg read)"
expect_has "$out" "^\[Alice\] the view \[file photo.txt, 3.1 MiB\]  #$photo" "Bob sees the file and its caption"
peer bob msg save Alice "$photo" --out "$WORK/bob-photo.txt" >/dev/null
cmp -s "$WORK/photo.txt" "$WORK/bob-photo.txt" || fail "Bob's copy differs"
log "ok: Bob's copy is byte for byte the same"

step "a second device for Alice, with her history"
for who in alice2 alice3; do
  peer "$who" init --gateway "$RELAY_URL" --test-key --recovery-key-out "$WORK/$who.recovery" >/dev/null
done
peer alice2 msg link-card --out "$WORK/alice2.link" >/dev/null
peer alice msg link "@$WORK/alice2.link" --history transfer >/dev/null
out="$(peer alice2 msg read)"
expect_has "$out" "linked to your device .*: 1 contact(s), [1-9][0-9]* message(s) restored" "the archive arrives"
out="$(peer alice2 msg history bob)"
expect_has "$out" "\[bob\] four  #" "Bob's old messages are on the new device"
expect_has "$out" "\[me\] one  #" "and so are Alice's"
peer alice2 msg save bob "$photo" --out "$WORK/alice2-photo.txt" >/dev/null
cmp -s "$WORK/photo.txt" "$WORK/alice2-photo.txt" || fail "the new device's copy of the file differs"
log "ok: the new device opens the file from the transferred history"
out="$(peer alice msg read)"
expect_has "$out" "introduced to 1 contact" "the first device passes the new one's card to Bob"
out="$(peer bob msg read)"
expect_has "$out" "Alice connected another device" "Bob is told, inside his session with Alice"
out="$(peer alice2 msg read)"
expect_has "$out" "bob connected another device" "Bob connects to the new device"
peer bob msg send Alice "to both of you" >/dev/null
out="$(peer alice msg read)"
expect_lines "$out" "[bob] to both of you"
out="$(peer alice2 msg read)"
expect_lines "$out" "[bob] to both of you"
peer alice2 msg send bob "from the second device" >/dev/null
out="$(peer bob msg read)"
expect_lines "$out" "[Alice] from the second device"
out="$(peer alice msg read)"
expect_lines "$out" "[me to bob] from the second device"
out="$(peer alice msg devices)"
expect_has "$out" "^linked " "Alice's first device lists the second"

step "a third device, fresh: contacts but no history"
peer alice3 msg link-card --out "$WORK/alice3.link" >/dev/null
peer alice msg link "@$WORK/alice3.link" --history fresh >/dev/null
out="$(peer alice3 msg read)"
expect_has "$out" ": 1 contact(s), 0 message(s) restored" "only contacts come over"
out="$(peer alice3 msg history)"
[[ -z "$out" ]] || fail "a fresh device shows history: $out"
log "ok: the fresh device's history is empty"
out="$(peer alice3 msg contacts)"
expect_has "$out" "^bob " "and Bob is in its contacts"

step "Bob cuts Alice off"
peer bob msg remove Alice >/dev/null
if peer alice msg send bob "are you there?" >/dev/null; then
  fail "a message to a removed contact was accepted"
fi
grep -q "mailbox is gone" "$WORK/alice.stderr" || fail "Alice was not told why"
if peer alice2 msg send bob "and from here?" >/dev/null; then
  fail "Alice's second device could still write to Bob"
fi
log "ok: Alice's send is refused: $(grep 'mailbox is gone' "$WORK/alice.stderr" | tail -1)"
out="$(peer bob msg read)"
expect_lines "$out"
out="$(peer alice msg contacts)"
grep -q 'removed you' <<<"$out" || fail "Alice's contact list does not show the cut-off"

step "PASS"
log "log: $LOG"
