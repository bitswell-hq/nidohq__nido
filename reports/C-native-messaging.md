# C. Native messaging

## Step 1: sessions behind `SessionCrypto` (`crates/nido-inbox/messaging`)

### Working

- Olm sessions (vodozemac 0.12, pinned) behind one `SessionCrypto` trait; the
  messenger, cards and mailboxes never name vodozemac.
  `(cd crates/nido-inbox && cargo test -p nido-inbox-messaging olm::)`
- Single-use contact cards as `nido-card1:` text (identity key, one-time key,
  relay, intro mailbox, write token, mailbox key, reply read-token hash),
  tolerant of wrapped pastes. `cargo test -p nido-inbox-messaging card::`
- Handshake: the hello goes to the card's intro mailbox and carries the pair's
  two mailboxes; the maker deletes the intro mailbox once the contact is
  saved; a second import of the same card fails and is rolled back.
  `cargo test -p nido-inbox-messaging --test offline a_card_works_once`
- Offline scenario in process: Bob closed, Alice sends three, Bob reopens from
  disk and gets them in order; the reverse; both restart and carry on; the
  relay's blobs contain no text, names or the sender's name; the sealed state
  files contain no names or text and refuse the wrong key; Bob cuts Alice off
  and her sends fail with `CutOff`.
  `cargo test -p nido-inbox-messaging --test offline`
- Relay `DELETE /v1/mailboxes/{id}` (read token) in the store, the HTTP server
  and client. `cargo test -p nido-inbox-core relay:: && cargo test -p nido-inbox-relay --test http deleting`

### Could work

- Message length padding to fixed buckets before the mailbox seal (lengths are
  visible to the relay today).
- Verifying a card's identity key out of band (fingerprints are shown, nothing
  enforces a comparison); signing cards with the Ed25519 key the Olm account
  already has.
- Per-box relay URLs, so the two directions can live on different relays (one
  relay for now; the card's relay is the maker's).
- The gateway Worker's relay does not have `DELETE /v1/mailboxes/{id}` yet; cut
  off works against `nido-inbox-relay`.

### Dead ends

- Putting Olm messages on the relay as they are: an opening ("pre-key")
  message carries the sender's Curve25519 identity key in the clear, and every
  message is a pre-key message until the first reply. Hence the extra
  per-mailbox seal.

## Step 2: CLI messaging and `scripts/e2e-messaging.sh`

### Working

- `nido-inbox msg card | add | name | send | read | contacts | history | remove | whoami`;
  the messaging state sits next to the inbox in `<home>/messaging.sealed`,
  sealed under `messaging_state_key(root)`, so it unlocks like the inbox.
  `nido-inbox msg card --qr` also draws the card as a terminal QR code.
- The two-process offline scenario, no human input: relay on a random port,
  Alice and Bob with separate homes; card, hello, single-use card refused for a
  third peer; Bob offline while Alice sends three, then all three in order; the
  reverse; relay and both peers restarted and still talking; both state files
  sealed; Bob removes Alice, her send exits non-zero with "mailbox is gone",
  nothing reaches Bob, and her contact list shows the cut-off.
  `scripts/e2e-messaging.sh` (log in `$NIDO_E2E_LOG_DIR/run-<timestamp>.log`)
- The relay check decodes every stored blob and searches the bytes for the
  message text and both names, not the base64.

### Could work

- `msg read --watch N` polls every N seconds for a live two-terminal demo; a
  push-style wake-up is the notifications rung.
- Messages to a cut-off contact are kept in history marked "not delivered";
  there is no retry queue for a relay that is merely down.

### Dead ends

- None in this step.
