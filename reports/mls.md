# MLS decision: should 1:1 move to MLS before milestone 3?

**Recommendation: yes. From milestone 3, 1:1 is a two-member MLS group
(openmls), and vodozemac stays only behind `SessionCrypto` for the demo.**
Multi-device (milestone 3) and groups (milestone 4) both need MLS's model:
each device a leaf, one group per conversation. Moving 1:1 at the same time
means one crypto system instead of Olm sessions per device pair plus Megolm
for groups. The relay needs no change: MLS rides on the mailboxes as they are.

MLS needs four things that Olm did not:
1. **A commit ordering rule.** Without one, the group forks.
2. **An outer envelope.** It hides the MLS header, which links mailboxes.
3. **KeyPackage supply.** A KeyPackage opens only one Welcome.
4. **A past-epoch window**, so messages sent during a commit still open.

All four are shown below. On interop: **follow Marmot's profile choices, but
do not promise wire compatibility yet.** Marmot's identity is a Nostr key, so
Nido users could not join Marmot groups without an identity bridge.

Stacked on the relay pull request
(https://github.com/bitswell-hq/nidohq__nido/pull/137), whose HTTP server and
client this uses unchanged.

## Proof

```sh
cd spikes/mls
cargo test            # 10 tests over the relay's real HTTP server
cargo run             # the size table below
```

`spikes/mls/src/lib.rs` is a `Member`:
- **Setup.** Each member has a mailbox on the relay, an Ed25519 MLS
  signature key, and a BasicCredential that names its Nido name. The group
  uses suite 0x0001, which Marmot requires.
- **Starting.** A contact card carries the mailbox, its write token and a
  KeyPackage. The starter creates the group, adds the peer, and puts the
  Welcome in the peer's mailbox. Its first application message carries its
  own mailbox and write token, so the reply path travels end-to-end
  encrypted.
- **The envelope.** Every later MLS message can be sealed under a key from
  the MLS exporter (`ChaCha20-Poly1305`, through openmls' own crypto
  provider), the pattern of Marmot's kind 445.

The tests (`tests/two_members.rs`):

| Test | Shows |
|---|---|
| `alice_and_bob_talk_over_the_relay` | Welcome, join, both directions, the same exporter secret, ACKed mail gone from the relay |
| `a_self_update_moves_both_to_a_new_epoch` | A commit moves both to epoch 2. New exporter secret (post-compromise security) |
| `without_the_envelope_the_relay_can_link_both_mailboxes` | Content is encrypted, but the 16-byte group id is in the clear in **both** mailboxes |
| `with_the_envelope_the_relay_sees_no_group_id` | With the exporter-keyed envelope, no group id and no text in any blob, commits included |
| `a_replayed_message_is_refused` | Re-processing a fetched blob fails: per-message keys are deleted |
| `messages_arriving_out_of_order_still_open` | Three messages processed in reverse order all open |
| `group_state_survives_a_restart` | The group reloads from the store's key-value pairs and carries on |
| `a_key_package_opens_only_one_welcome` | Two people start with the same card: the second Welcome fails |
| `a_message_sent_across_a_commit_needs_a_past_epoch` | With openmls' default (0 past epochs), a message sent just before a commit is lost. With 1 it opens |
| `two_concurrent_commits_fork_the_group_without_an_ordering_rule` | Both update at once: each refuses the other's commit, and their secrets diverge |

## What it costs on the wire (measured by `cargo run`)

| Item | MLS 0x0001 over the relay | vodozemac Olm v1 |
|---|---|---|
| What the peer publishes to be contacted | KeyPackage, 284 B | identity + signing + one-time key, 96 B |
| Session setup message | Welcome, 805 B | none: the first message is a pre-key message, 249 B for 94 B of text |
| 94-byte message, framing as is | 241 B (+146 B) | 143 B (+49 B) |
| Same, MLS header sealed under the epoch exporter | 270 B (+175 B) | n/a (Olm has no group id in the clear) |
| Key update | self-update commit, 524 B (sealed) | none: every reply ratchets |

- **Message overhead.** The +146 B is mostly the Ed25519 signature on every
  message (64 B) plus the clear header. Inbound mail on the same relay costs
  +52 B. At chat sizes that is noise against the relay's limits and R10's
  costs: storage and requests dominate, not bytes.
- **Code size.** The openmls stack added no crypto crate beyond RustCrypto
  ones like those the inbox core already uses.

## The four things MLS needs here

1. **A commit ordering rule.** MLS assumes a delivery service that orders
   handshake messages per group. Our relay is a set of independent
   mailboxes, so it cannot. Two members who commit at once fork the group
   (last test).
   - Marmot orders by the Nostr event and publishes fork-resolution rules.
   - XMTP orders commits on its nodes.
   - openmls ships fork-resolution helpers (its `book_code_fork_resolution`
     tests).

   Proposal: one shared *group mailbox* per conversation for handshake
   messages. Every member holds its write and read tokens, and the relay's
   sequence number is the order: the first commit for an epoch wins, and
   the loser discards its pending commit and retries. Application messages
   stay in each member's own mailbox. This is the one new relay feature, and
   the relay crate has it already: it is just another mailbox.
2. **An outer envelope.** RFC 9420's PrivateMessage leaves the group id,
   epoch and content type in the clear. A relay can link the two mailboxes
   of one conversation, which undoes the unlinkable mailboxes.
   - Proposal: seal every group message under
     `MLS-Exporter("nido/relay-envelope/v1", "", 32)`. That is Marmot's
     construction (`group_event_key`, kind 445).
   - Cost: 29 B per message. Keep the previous epoch's key for messages in
     flight.
   - The Welcome is not covered: it shows only the KeyPackage reference.
     Marmot gift-wraps it to the account key. We could seal it with the
     inbox's existing HPKE.
3. **KeyPackage supply.** A KeyPackage is single-use (RFC 9420 §16.8), and
   the test shows a second Welcome on the same package fails.
   - Contact cards need a fresh KeyPackage each.
   - A Nido name record needs a small pool on the relay, plus a
     *last-resort* KeyPackage: XMTP's model, from draft-ietf-mls-extensions.
     It needs the extensions-draft feature in openmls.
4. **A past-epoch window.** openmls keeps no past-epoch secrets by default,
   and the test shows a message lost across a commit. Set
   `max_past_epochs(1)`, which costs one epoch's secrets in the store.

Also needed: a persistent store. `MemoryStorage` is key-value pairs (restart
test), so the real store can be the app's database, sealed by the root key.
openmls also offers SQLite storage.

## Interop: Marmot or XMTP

| | Marmot (White Noise) | XMTP |
|---|---|---|
| Suite | 0x0001 MUST; 0x0020 (ML-KEM-768 + X25519, ML-DSA-44) RECOMMENDED, provisional | `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519` (0x0003 in RFC 9420 §17.1) for KeyPackages |
| Credential | BasicCredential, 32-byte Nostr x-only key, bound to the leaf by a required BIP-340 proof component (0x8009) | BasicCredential holding an XMTP inbox id; installation keys registered with an identity service |
| Extensions | draft-ietf-mls-extensions-10 app components: routing 0x8004, devices 0x800d | Custom 0xff03 and 0xff04 for Welcome wrapping, last-resort KeyPackages |
| Transport | Nostr: KeyPackage kind 30443, Welcome gift-wrapped (kind 1059/13/444), group messages kind 445 sealed under an exporter key | XMTP nodes, topics per installation |
| Multi-device | One leaf per device | One leaf per installation, at most 10 per inbox by default |
| Library | openmls at a pinned git rev with `extensions-draft` | XMTP's own openmls fork |

Sources, read 2026-12-17:
- Marmot `foundation/mls-protocol.md`, `foundation/identity.md`,
  `foundation/registries.md`, `transports/nostr.md` and `changes.md` at
  https://github.com/marmot-protocol/marmot.
- MDK's `Cargo.toml` at https://github.com/marmot-protocol/mdk.
- XMTP's https://xmtp.org/specs/join-joining-groups/,
  https://xmtp.org/specs/ident-identity-updates/ and
  https://xmtp.org/protocol/identity/.
- libxmtp's `Cargo.toml` at https://github.com/xmtp/libxmtp.

The XMTP rows come from those pages' text and were not checked against
libxmtp's code. Neither project states interop with the other. No audit
report was found for the Marmot spec itself; its security document calls
itself a draft for maintainer review.

**Reading.**
- **Marmot is the closer fit.**
  - Its MLS layer is RFC 9420 with the stock suite, a BasicCredential and
    draft-standard extensions.
  - Its relays are dumb, like ours.
  - Its exporter envelope is what we need anyway.
  - XMTP needs its fork, its Welcome wrapper and its identity service.
- **But Marmot interop is not free.** A Marmot client accepts only a Nostr
  key as the credential, with a BIP-340 proof. A Nido user would need a
  Nostr key bound to their account, and a Nostr transport.
- **So: profile-aligned now, interop later.**
  - Use suite 0x0001.
  - Use the exporter envelope.
  - Use draft-standard app components rather than custom extension numbers.
  - Use one leaf per device.
  - Plan 0x0020 for post-quantum (milestone 9) once its draft settles.

  Decide interop when identity decouples from transport, which Marmot plans
  for its v2.
- **Library.** openmls 0.9.2 is the current stable release. 0.10 is at
  release candidate 3 (2026-12-15), and both Marmot and XMTP pin git
  revisions for draft extensions and post-quantum suites. Pin 0.10 when it
  ships, with `extensions-draft` for last-resort KeyPackages.

## Rough cost in days

- **`SessionCrypto` over openmls:** cards with KeyPackages, the envelope, a
  persistent store sealed by the root key (2 to 3 days).
- **Ordering:** the group mailbox and the retry on a lost commit, with tests
  for the fork (2 days).
- **Supply:** a KeyPackage pool and a last-resort package in the name record
  (1 to 2 days, after the name-record rung).
- **Multi-device on this base:** a device joins as a new leaf through an add
  commit from an existing device (milestone 3 itself).
