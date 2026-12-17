# Security seams: the encrypted alias inbox

Every place where this repository's own code, rather than a reviewed library,
decides how cryptography is used. A focused review starts here. Code lives in
`crates/nido-inbox/` (Rust) and `infra/inbox-gateway/` (the Cloudflare Worker).

Libraries: `hpke` 0.15 (RFC 9180), `vodozemac` 0.12 (Olm), `chacha20poly1305` 0.11, `hkdf` 0.13,
`hmac` 0.13, `sha2` 0.11, `subtle` 2.6, `rand` 0.10 (ChaCha20), `getrandom`
0.4. Nothing is hand-rolled; the seams below are how those calls are wired.

| # | Seam | Where | What to check |
|---|------|-------|---------------|
| 1 | PRF secret → wrapping key | `core/src/keys.rs` `wrapping_key` | HKDF-SHA256, salt `nido-inbox/v1`, info `nido-inbox/v1/root-wrap/passkey`. The PRF secret is never used as a key directly and never derives anything but this wrapping key. |
| 2 | Wrap and unwrap of the root key | `keys.rs` `wrap_one` / `unwrap_one` | XChaCha20-Poly1305, 192-bit random nonce per wrap, AAD names the path (`.../passkey` or `.../recovery`) so one copy cannot be presented as the other. Wrong secret → `Error::Decrypt`, no partial output. |
| 3 | Recovery path | `keys.rs` `AeadCustody::recover` | The recovery key is 256 random bits shown as 64 hex characters, so HKDF (not a password hash) is adequate. Every extra unwrap path is another way in; later paths (guardians) must be at least this strong. |
| 4 | Derivation from the root | `core/src/derive.rs` | HKDF-SHA256 with a distinct info label per key: `alias-hpke`, `mailbox-read`, `state`, `messaging-state`. The alias key and read token take the 32-byte random mailbox id as context. |
| 5 | Alias key pair | `derive.rs` `alias_keypair` → `seal.rs` `HpkeSealer::derive_keypair` | RFC 9180 `DeriveKeyPair` on 32 bytes of HKDF output. |
| 6 | Sealing inbound mail | `core/src/seal.rs` | HPKE base mode, DHKEM(X25519)/HKDF-SHA256/ChaCha20-Poly1305, info `nido-inbox/v1/mail`, AAD = the normalised alias address. Envelope `NIB1 ‖ enc ‖ ct`. |
| 7 | Randomness | `core/src/rng.rs` | Native: 32 bytes from `getrandom` seed a ChaCha20 RNG per process. Worker: 32 bytes from `crypto.getRandomValues` per message seed it inside wasm. A reused seed would reuse the HPKE ephemeral key; the Worker draws a fresh seed for every call. |
| 8 | Mailbox ids and tokens | `core/src/mailbox.rs` | 32 random bytes each. The relay stores SHA-256 of tokens and compares in constant time (`subtle`). The read token is derived from the root (seam 4); the gateway's write token is seam 9. |
| 9 | Gateway write tokens | `core/src/gateway.rs` `mailbox_write_token` | HMAC-SHA256(gateway secret, `nido-inbox/v1/gateway-write` ‖ mailbox id). The routing table holds no tokens; a leaked table cannot write. A leaked gateway secret can write to every gateway-fed mailbox (not read). |
| 10 | Local state | `core/src/state.rs` | The alias list is sealed with XChaCha20-Poly1305 under the root-derived state key; random nonce per save. |
| 11 | Gateway plaintext lifetime | `core/src/gateway.rs` `process`, the Worker's `email` handler | The raw message exists only in the Worker's memory for the one call; it is not logged, stored or forwarded. Logs carry the alias's local part and the outcome only. |
| 12 | Revocation races | routing table (Durable Object in the Worker) | Revoke marks the route revoked in one storage write; a message already past lookup when revoke lands is still delivered (sealed). Revoked aliases are never reissued. |
| 13 | Test stand-ins | `keys.rs` `TestPrf`, `grant.rs` `MockGrantChecker` | Behind the `test-stand-ins` feature, off by default; `lib.rs` refuses to compile it without `debug_assertions`. The test PRF's label is public: anything under it is readable by anyone. |
| 14 | Messaging sessions | `crates/nido-inbox/messaging/src/olm.rs` | vodozemac 0.12 Olm (pinned), `SessionConfig::version_1`, behind the `SessionCrypto` trait. One one-time key per contact card, spent by the first inbound session. The card maker accepts the identity key the hello's opening message states (trust on first use); fingerprints are shown for comparing in person. |
| 15 | Messaging mailbox sealing | `messaging/src/crypto.rs` `seal_box` / `open_box` | Every relay blob is sealed again with XChaCha20-Poly1305 under that mailbox's own 32-byte random key, random 192-bit nonce, AAD `nido-inbox/v1/msg-box` ‖ mailbox id. This keeps Olm's opening-message header (sender identity key, base key, one-time key) and ratchet keys away from the relay. Lengths are not padded. |
| 16 | Contact cards and the hello | `messaging/src/card.rs`, `messenger.rs` `add_contact` | A card carries the intro mailbox's write token and key and a one-time key: secret and single-use, its integrity rests on the channel it was shown over. The importer registers the maker's inbound mailbox with the read-token hash from the card, so never holds the token that reads or deletes it. Mailbox ids, write tokens and box keys otherwise travel only inside the session-encrypted hello. |
| 17 | Messaging state | `messaging/src/store.rs`, `messenger.rs` | Account, sessions and contacts sealed with XChaCha20-Poly1305 under a 32-byte key: in the CLI `messaging_state_key` from the root (seam 4); on phones a local key in the app sandbox (Keychain / Keystore is a follow-up). Saved before each PUT, so a crash never replays a ratchet step, and before each ACK, so acknowledged messages exist on disk. |
| 18 | Cutting a contact off | `core/src/relay.rs` `delete_mailbox`, `messenger.rs` `remove_contact` | Deleting a mailbox needs its read token; the sender's write token then gets 404. Messages already stored are dropped with it. Creating a mailbox needs no token, so the sender could re-create the id, but nobody reads it. |

Open items are tracked in `REPORT.md`.

## Design limits of this version

Choices made so the first version could ship end to end. Each is a known
limit, not an oversight. The fix is named where the design has one.

| Limit | What it means | Where it goes |
|---|---|---|
| One admin credential on the gateway | Creating and revoking aliases is checked against one shared bearer credential (`ADMIN_TOKEN`), not against the user's account. Whoever holds it can create or revoke any alias. | A Perch grant per account and action (the `GrantChecker` seam). |
| One gateway key for all mailboxes | The gateway derives every mailbox's write token from one secret, so it can deliver to any mailbox it routes. That is the gateway's job, but the credential is not per sender. | Per-sender revocable grants for mailbox writes. |
| Bearer tokens | Read and write tokens travel in `Authorization` headers. A captured request can be replayed until the token changes. | Per-mailbox signing keys (spike r9 notes SimpleX's approach). |
| One id per mailbox | The relay uses the same mailbox id for writers and the reader, so its logs can pair them. | Separate send and receive ids per mailbox (r9). |
| Message sizes are visible | Envelopes are not padded, so the relay learns each message's length. | Size buckets. |
| Alias space | Random aliases come from about 369,000 combinations, and a delivered message answers differently from a bounce, so active aliases can be probed. | A larger space; rate limits on the mail and HTTP paths. |
| No rate limits | Neither the Worker's HTTP API nor its mail path limits requests per client. | Cloudflare rate limiting in front of the Worker. |
| The gateway reads mail | Each message is readable by the gateway for one call before it is sealed (seam 11). | Inherent while mail arrives as plain SMTP; the user's record names the gateway they trust. |
