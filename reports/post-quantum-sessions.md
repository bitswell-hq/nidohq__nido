# Post-quantum messaging sessions

Rung: post-quantum. The question: can a post-quantum hybrid handshake go
behind `SessionCrypto` without touching cards, mailboxes, the relay or the
apps, and what does it cost?

**Yes.** `messaging/src/pq.rs` adds `HybridCrypto`, a second
implementation of the trait. The design is PQXDH-style:
- An X-Wing (X25519 + ML-KEM-768) one-time key rides in the contact card
  next to Olm's.
- The session opener encapsulates to it.
- HKDF-SHA-256 turns the shared secret and the handshake into one key per
  direction.
- Every Olm message is sealed again under its direction's key.

`Messenger<HybridCrypto>` runs the same offline scenario as the classical
messenger: cards, offline delivery both ways, restarts. The default stays
`OlmCrypto`, so the CLI, apps and morning rehearsal are unchanged.

Crates: `x-wing` 0.1.1 (RustCrypto), plus the `hkdf`, `sha2` and
`chacha20poly1305` the workspace already uses. No ratchet or KEM code is
written here. Note that RustCrypto's `ml-kem` and `x-wing` READMEs say they
have not been independently audited.

## How it differs from PQXDH

PQXDH mixes the KEM secret into X3DH's key derivation, so a single key
schedule depends on both. vodozemac 0.12 takes no external secret into
Olm's root key, and changing that would mean forking vodozemac. So the two
are nested instead:
- An attacker who records traffic and later breaks X25519 recovers every
  Olm key. They still face the outer layer, whose key comes from X-Wing
  (and so from ML-KEM-768).
- An attacker who breaks only ML-KEM still faces Olm.

The cost of nesting is about 41 bytes per message, for a second
nonce, tag and kind byte.

What is the same as PQXDH:
- The post-quantum part gives confidentiality, not authentication.
  Identities are still Curve25519 (Olm). The card's X-Wing key is as
  trustworthy as the channel the card was shown over, and anyone can
  encapsulate to it. A post-quantum identity would need a post-quantum
  signature on the card or name record: ML-DSA, as in R6.
- There is no silent downgrade. A hybrid device refuses a classical card,
  and a classical device refuses a hybrid card. There is no negotiation and
  no fallback (`tests/hybrid.rs`).

## Measurements

Release build on an Apple M5, averaged over 100 runs. Messages carry 100
bytes of text. Run with
`cargo run --release -p nido-inbox-messaging --example session_costs`;
two runs agreed within a few percent.

| | classical (Olm) | hybrid (Olm + X-Wing) | difference |
|---|---:|---:|---:|
| identity key | 32 B | 32 B | — |
| one-time key in the card | 32 B | 1,248 B | +1,216 B |
| card text (`nido-card1:…`) | 303 chars | 1,925 chars | 6.4x |
| opening message | 266 B | 1,459 B | +1,193 B |
| every later message | 160 B | 201 B | +41 B |
| state with one session (initiator) | ~1.9 KB | ~2.7 KB | +0.8 KB |
| make a one-time key (card) | 23–27 µs | 61 µs | +36 µs |
| open a session from a card | 92–96 µs | 156 µs | +62 µs |
| encrypt the opening message | 25 µs | 28–29 µs | +4 µs |
| accept a session | 71–72 µs | 191–193 µs | +120 µs |
| encrypt, per message | 25 µs | 27 µs | +2 µs |
| decrypt, per message | 2.4–2.7 µs | 4.3 µs | +1.7 µs |

Speed is not a concern: every operation stays under 0.2 ms. The costs are
size:
- **The card.** At 1,925 characters it still fits a QR code in byte mode,
  but only a dense one: about version 32 at the lowest error correction,
  against about version 11 for the classical card. The way out is to publish
  the X-Wing key in the intro mailbox or in the Nido name record, and put
  only its hash in the card.
- **Every opening message** carries the 1,120-byte X-Wing ciphertext, until
  the peer replies.
- **State.** Each unanswered card keeps a 32-byte X-Wing seed until it is
  answered. At most 100 are kept, oldest first. An expired card's answer
  fails cleanly as an unknown one-time key. This limit is tighter than
  vodozemac's own 5,000 Olm one-time keys.

## What this does not give: the ratchet

The handshake is post-quantum. The ratchet is not.
- The outer layer's two keys are fixed for the session's life.
- Against an attacker with a quantum computer, the classical Olm ratchet
  adds nothing, since every Diffie-Hellman step in recorded traffic can be
  undone.
- So the session's post-quantum security rests on those two fixed keys.
  Someone who records traffic, later steals the device state (where the
  keys sit in the sealed pickle), and has a quantum computer reads every
  message of that session, past and future.
- Classically, Olm's forward secrecy and recovery from compromise are
  unchanged.

That gap is what Signal's SPQR closes: a ratchet that runs ML-KEM exchanges
inside the session and mixes their secrets into the message keys. An
SPQR-style ratchet here would still need the following.

1. **A maintained implementation to call.** Writing one is ruled out. The
   candidates are Signal's own SPQR code and an MLS post-quantum
   ciphersuite. libsignal itself was ruled out for this project (AGPLv3,
   pinned nightly, built around Signal's servers). Signal's SPQR crate must
   be checked on the same grounds, licence first, before it is considered.
2. **Somewhere to put its keys.** Signal's Triple Ratchet derives each
   message key from both ratchets. vodozemac exposes no message keys, so
   that combination cannot happen inside Olm. It would happen in this outer
   layer instead: the fixed direction keys would become per-message keys
   from the post-quantum ratchet, with Olm still nested inside. The trait
   allows this, and nothing outside `pq.rs` would change.
3. **Room on the wire.** An ML-KEM-768 key (1,184 B) and ciphertext
   (1,088 B) per ratchet epoch are too large to send whole with each
   message. SPQR splits them into chunks spread over many messages, with
   erasure coding so lost or reordered messages don't stall it. The
   mailbox relay already tolerates blobs of any size. The cost is a few
   hundred bytes per message for a few messages per epoch.
4. **Persistence discipline.** The ratchet's state joins the sealed pickle
   under the same save-before-send rule (seam 17), or a restart can reuse a
   key.
5. **A decision about MLS first.** Milestone 3 decides whether one-to-one
   messaging moves to MLS, and the openmls spike is already open. If it
   does, post-quantum security comes from an MLS post-quantum ciphersuite.
   Recovery from compromise then comes from MLS commits, and an SPQR layer
   on Olm would be thrown away. Whether openmls supports a post-quantum
   ciphersuite should be checked before any SPQR work starts.

## Before the hybrid becomes the default

- **A card version.** The text form would gain a version, such as
  `nido-card2:`, so that the two kinds are told apart before import fails.
- **A switch in the FFI and CLI.** Both use `Messenger` with the default
  type.
- **Migration.** Classical state cannot be restored as hybrid state: the
  pickles differ. An existing install would move by re-introducing each
  contact with a new card.
- **Unaudited primitives.** Re-check `x-wing` and `ml-kem` audit status
  before relying on them. `x-wing` is pinned to `=0.1.1`, as vodozemac is,
  because the pickle holds X-Wing seeds; `ml-kem` is held only by the
  lockfile.

## Reproduce

```sh
cd crates/nido-inbox
cargo test -p nido-inbox-messaging          # 11 unit, 4 offline, 2 hybrid
cargo run --release -p nido-inbox-messaging --example session_costs
cargo clippy -p nido-inbox-messaging --all-targets -- -D warnings
```
