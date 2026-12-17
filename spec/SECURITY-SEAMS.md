# Security seams: the encrypted alias inbox

Every place where this repository's own code, rather than a reviewed library,
decides how cryptography is used. A focused review starts here. Code lives in
`crates/nido-inbox/` (Rust), `infra/inbox-gateway/` (the Cloudflare Worker)
and `infra/signin-provider/` (the Sign in with Nido provider).

Libraries: `hpke` 0.15 (RFC 9180), `vodozemac` 0.12 (Olm), `chacha20poly1305` 0.11, `hkdf` 0.13,
`hmac` 0.13, `sha2` 0.11, `subtle` 2.6, `rand` 0.10 (ChaCha20), `getrandom`
0.4, `x-wing` 0.1.1 (X25519 + ML-KEM-768, unaudited). Nothing is hand-rolled; the seams below are how those calls are wired.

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
| 14 | ID token signing | `infra/signin-provider/src/oidc.ts` `signIdToken`, `jwks` | `jose` ES256 with the key's `kid`; the JWK Set publishes `x`/`y` only. The private key lives only in a Worker secret. Tonight it is a labelled test key (`kid` `test-…`). |
| 15 | Pairwise subjects | `oidc.ts` `pairwiseSub` | HMAC-SHA256 (WebCrypto) under the provider's pairwise secret over length-prefixed label, sector and account id. Whoever holds the secret and the account ids can link one user's subjects across apps. |
| 16 | PKCE | `oidc.ts` `pkceMatches` | S256 only; the verifier's length and alphabet are checked (RFC 7636); the comparison is constant time. |
| 17 | Passkey checks | `infra/signin-provider/src/index.ts` `verifyPasskey`, `registerVerify` | `@simplewebauthn/server`; origin and RP id are fixed by `ISSUER` and `RP_ID`; user verification required; each challenge is single-use and lives 5 minutes; the signature counter is stored. |
| 18 | Codes and tokens | `index.ts` `authorizeConsent`, `token` | 256 random bits from `crypto.getRandomValues`, stored as SHA-256. Codes are single-use (120 s) and need an atomic take; refresh tokens rotate; every exchange and UserInfo call checks the grant. |
| 19 | Alias pool | `crates/nido-inbox/signin`, `index.ts` `registerVerify`, `src/gateway.ts` `parsePool` | The device uploads public halves only (alias, mailbox id, HPKE public key, read-token hash). The provider is trusted, like the gateway, to route an alias to the key it was given; a substituted key shows up as mail the device cannot open. |
| 20 | App revocation | `index.ts` `accountRevoke` | The grant is revoked before the alias, so refresh fails even if the gateway call fails; the alias revoke is idempotent and retried. ID tokens already issued stay valid until they expire (600 s). Mail already past the gateway's lookup is still delivered, sealed. |
| 21 | Messaging sessions | `crates/nido-inbox/messaging/src/olm.rs` | vodozemac 0.12 Olm (pinned), `SessionConfig::version_1`, behind the `SessionCrypto` trait. One one-time key per contact card, spent by the first inbound session. The card maker accepts the identity key the hello's opening message states (trust on first use); fingerprints are shown for comparing in person. |
| 22 | Messaging mailbox sealing | `messaging/src/crypto.rs` `seal_box` / `open_box` | Every relay blob is sealed again with XChaCha20-Poly1305 under that mailbox's own 32-byte random key, random 192-bit nonce, AAD `nido-inbox/v1/msg-box` ‖ mailbox id. This keeps Olm's opening-message header (sender identity key, base key, one-time key) and ratchet keys away from the relay. Lengths are not padded. |
| 23 | Contact cards and the hello | `messaging/src/card.rs`, `messenger.rs` `add_contact` | A card carries the intro mailbox's write token and key and a one-time key: secret and single-use, its integrity rests on the channel it was shown over. The importer registers the maker's inbound mailbox with the read-token hash from the card, so never holds the token that reads or deletes it. Mailbox ids, write tokens and box keys otherwise travel only inside the session-encrypted hello. |
| 24 | Messaging state | `messaging/src/store.rs`, `messenger.rs` | Account, sessions and contacts sealed with XChaCha20-Poly1305 under a 32-byte key: in the CLI `messaging_state_key` from the root (seam 4); on phones a local key in the app sandbox (Keychain / Keystore is a follow-up). Saved before each PUT, so a crash never replays a ratchet step, and before each ACK, so acknowledged messages exist on disk. |
| 25 | Cutting a contact off | `core/src/relay.rs` `delete_mailbox`, `messenger.rs` `remove_contact` | Deleting a mailbox needs its read token; the sender's write token then gets 404. Messages already stored are dropped with it. Creating a mailbox needs no token, so the sender could re-create the id, but nobody reads it. |
| 26 | Rich messages | `messaging/src/payload.rs` (schema v2), `chat.rs`, `messenger.rs` `apply` | Replies, reactions, edits, deletes, receipts and timers travel inside the session encryption, so the relay sees only another blob. Edits and deletes are accepted only for the sender's own messages within 24 hours; reactions only on live messages in that conversation; a repeated message id is dropped. Deletes and disappearing timers are requests the other client honours: a modified client can keep the text, as in every messenger. Read receipts tell the contact when a message was opened (on by default; off sends none and shows none). |
| 27 | Post-quantum session layer | `messaging/src/pq.rs` `HybridCrypto` (not the default) | An X-Wing one-time key per card, after Olm's 32 bytes. The opener encapsulates; HKDF-SHA256 over the shared secret, info `nido-inbox/v1/pq-session` ‖ length-prefixed responder identity key, Olm one-time key, ciphertext → one key per direction. Each Olm message is sealed again with XChaCha20-Poly1305, random nonce, AAD `nido-inbox/v1/pq-msg` ‖ kind ‖ opener; the outer kind must match the inner Olm message's. Keys are fixed per session (no post-quantum ratchet). The X-Wing seed is dropped only after Olm accepts; at most 100 are kept. Classical cards are refused, not downgraded. |
| 28 | Linking a device | `messaging/src/link.rs`, `messenger.rs` `link_device` / `restore` / `poll_link` | A link card is single-use and secret like a contact card. The archive is sealed with XChaCha20-Poly1305 under a fresh key that travels only inside the link session; the relay holds it in pieces until the new device reads and deletes it. A contact connects to the new device only from a card passed inside its existing session with the person, and is shown the new device's fingerprint. Each device has its own identity key; nothing secret is copied between devices except history and contacts in the archive. |
| 29 | Media | `messaging/src/blob.rs`, `messenger.rs` `send_file` / `attachment` | A file is sealed with XChaCha20-Poly1305 under a fresh key, bound to a fresh mailbox id, and put on the relay in pieces of at most 1 MiB. Its key, mailbox and read token travel only inside the session message (and the sealed state, and a link archive). The receiver checks the SHA-256 and size from the message after opening. The relay sees the blob's size and when it is fetched; receivers do not delete it (every device of the person fetches it), so it stays until the sender deletes the message or the relay's 45-day retention drops it. |

Open items are tracked in `REPORT.md`.

## Design limits of this version

Choices made so the first version could ship end to end. Each is a known
limit, not an oversight. The fix is named where the design has one.

| Limit | What it means | Where it goes |
|---|---|---|
| Write grants name a bearer token | A gated mailbox's grant is for `SHA-256(token)`: whoever holds a granted token can write, and a contact can pass theirs on. Revoking stops that token only. An open name record's write token is public by design. | Grants held by a contact's key, each write signed (a Perch grant with an ed25519 holder, as `contracts/grant-signer` does for agents) |
| The relay trusts its RPC endpoint | A gated write is accepted on the relay's reading of one RPC node; the relay holds its state lock during that call | Several RPC endpoints, or a light client; a short cache with a stated revoke delay |
| One admin credential on the gateway | Creating and revoking aliases is checked against one shared bearer credential (`ADMIN_TOKEN`), not against the user's account. Whoever holds it can create or revoke any alias. | A Perch grant per account and action (the `GrantChecker` seam). |
| One gateway key for all mailboxes | The gateway derives every mailbox's write token from one secret, so it can deliver to any mailbox it routes. That is the gateway's job, but the credential is not per sender. | Per-sender revocable grants for mailbox writes. |
| Bearer tokens | Read and write tokens travel in `Authorization` headers. A captured request can be replayed until the token changes. | Per-mailbox signing keys (spike r9 notes SimpleX's approach). |
| One id per mailbox | The relay uses the same mailbox id for writers and the reader, so its logs can pair them. | Separate send and receive ids per mailbox (r9). |
| Message sizes are visible | Envelopes are not padded, so the relay learns each message's length. | Size buckets. |
| Alias space | Random aliases come from about 369,000 combinations, and a delivered message answers differently from a bounce, so active aliases can be probed. | A larger space; rate limits on the mail and HTTP paths. |
| No rate limits | Neither the Worker's HTTP API nor its mail path limits requests per client. | Cloudflare rate limiting in front of the Worker. |
| The gateway reads mail | Each message is readable by the gateway for one call before it is sealed (seam 11). | Inherent while mail arrives as plain SMTP; the user's record names the gateway they trust. |

Messaging ([#166](https://github.com/bitswell-hq/nidohq__nido/pull/166),
[#171](https://github.com/bitswell-hq/nidohq__nido/pull/171),
[#173](https://github.com/bitswell-hq/nidohq__nido/pull/173)) adds these:

| Limit | What it means |
|---|---|
| Read receipts | A receipt tells the sender when a message was read. |
| Cooperative deletes | Deleting a sent message and disappearing messages rely on the other side's software honouring the request. A modified client can keep everything. |
| Linking a new device | When a contact has several devices, only one of them is linked to a new device of yours. |
| Device-link gap | Messages that arrive after the history archive is made and before the new device connects to each contact are not on the new device. |
| Attachment blobs | A blob stays on the relay until its sender deletes it or 45-day retention removes it. The relay sees each blob's size and when it is fetched. |
| Bearer read tokens for archives and attachments | Anyone holding an archive's or an attachment's read token can fetch it until it is deleted. |
