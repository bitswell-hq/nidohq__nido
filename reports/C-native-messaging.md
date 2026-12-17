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
