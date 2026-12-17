# The encrypted inbox, as a stack for nidohq/nido

The work merged into `nido-inbox` (and the pull requests still open against
it), re-cut as 23 branches for upstream. Each branch is one reviewable idea,
builds and passes its own tests, and lands in order: `upstream/NN-*` holds
every branch before it plus its own commits.

- **Base:** nidohq/nido `main` at `5468a56f` (#446).
- **Order:** open them in number order. Each one depends on the branch before
  it. "Depends on" below names the earlier pieces it actually uses.
- **Scope:** inbox code lives in its own Cargo workspace, `crates/nido-inbox`,
  which the root workspace excludes. The root workspace gains one contract,
  `contracts/inbox-record` (branch 19). Nothing touches the wallet, frontend
  or `.github`.
- **CI:** upstream CI does not build `crates/nido-inbox`, so each branch lists
  how to test it.

## Status: the branches are not on the fork yet

Pushing them to the fork was refused. Upstream `main` changes workflow files
(`.github/workflows/*`) that the fork's `main` does not have, and creating a
branch whose workflow files differ from the fork's `main` needs a token with
the `workflow` scope. The 23 branches are built and checked locally.

- **Alternate base tried:** the same stack rebased onto `0621f19c`, the
  newest upstream commit the fork has. That push was refused for the same
  reason.
- **Merge check for that base:** merging each of those branches into
  upstream `main` gives a tree identical to the matching branch below.
- **Next step:** whoever pushes them needs the `workflow` scope.

## Testing a branch

Unless a branch says otherwise:

```sh
cd crates/nido-inbox
cargo test --workspace
cargo test --workspace --all-features   # also the tests that need test-stand-ins
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all --check
```

On every branch, this pair passed (`cargo test` default and with the
stand-ins, clippy, fmt). It ends at 107 tests on branch 23.

## Test stand-ins

All Rust test stand-ins sit behind the Cargo feature `test-stand-ins`, off by
default. `core` refuses to compile it without `debug_assertions`.

- **The labelled test key:** `TestPrf`, in place of a passkey's PRF output.
  `nido-inbox init --test-key` and the FFI's `create_with_test_key` use it.
- **The mock grant checker:** `MockGrantChecker`.
- **The relay's offline gateway mode:** `nido-inbox-relay --gateway`.

Stand-ins outside Rust are listed with their branch (04, 06, 10, 21).

## The stack

### 01 `upstream/01-inbox-core`: core crate for the encrypted alias inbox

A random root key, wrapped by a passkey PRF secret and by a recovery key.
Per-alias HPKE keys and mailbox tokens are derived from the root. The crate
also covers:
- HPKE sealing of inbound mail;
- alias addresses and the gateway's routing table;
- a relay store with per-mailbox tokens, ACK and 45-day retention;
- the gateway's decisions;
- sealed local state.

Each role sits behind a trait. `spec/SECURITY-SEAMS.md` lists where each
security property is enforced. The root `Cargo.toml` excludes the new
workspace.

- **Depends on:** nothing.
- **Test:** as above.
- **Stand-ins:** `TestPrf`, `MockGrantChecker` (`test-stand-ins`).

### 02 `upstream/02-inbox-relay`: HTTP relay with tokens, ACK and 45-day retention

`nido-inbox-relay` serves mailboxes over HTTP: PUT, FETCH since and ACK.
Read and write tokens are held per mailbox as hashes, and state persists to
one JSON file. The crate also has the HTTP clients (`HttpMailbox`,
`GatewayAdmin`). `spec/inbox-relay.md` describes the API.

- **Depends on:** 01.
- **Test:** as above.
- **Stand-ins:** gateway mode (`--gateway`: routing table, admin token,
  sealing on `POST /v1/deliver`) exists only in a `test-stand-ins` build. It
  runs the whole mail pipeline offline.

### 03 `upstream/03-inbox-cli`: the `nido-inbox` CLI and the gateway's wasm functions

`nido-inbox` does everything an inbox owner needs from a terminal:
- creates an inbox and shows its recovery key once;
- creates, lists and revokes aliases;
- fetches and opens mail;
- recovers with the recovery key;
- sends `.eml` files to a gateway;
- runs `check-gateway`, one end-to-end suite for any gateway.

`inbox --show-ciphertext` shows the stored envelope. It also says whether
the subject appears in the stored bytes.

`nido-inbox-gateway-wasm` exposes the gateway functions as a wasm module with
no imports. Ten `.eml` fixtures are shared by the tests.

- **Depends on:** 01, 02.
- **Test:** as above. The CLI's end-to-end test needs `--all-features`.
- **Stand-ins:** `init --test-key` (`test-stand-ins`; a debug build without
  it refuses).

### 04 `upstream/04-email-gateway`: gateway Email Worker for mail.nido.fyi

A Cloudflare Email Worker. For each message it:
1. normalises the recipient;
2. looks up the alias, which gives only a mailbox id and a public key;
3. rejects unknown and revoked aliases with the same 5.1.1;
4. seals the raw message with HPKE in the Rust wasm module;
5. stores only the envelope.

Routes and mailboxes live in a SQLite-backed Durable Object. The relay and
admin APIs are served on workers.dev only, with no route on the nido.fyi
zone. `infra/inbox-gateway/README.md` has the deploy steps.

- **Depends on:** 03 (the wasm module, and `check-gateway` for its tests).
- **Test:** `cd infra/inbox-gateway && npm ci && npm test`. This runs the
  Worker under `wrangler dev` and sends the ten fixtures through the real
  `email()` handler. It needs the `wasm32-unknown-unknown` target.
- **Stand-ins:** alias changes are authorised by one bearer `ADMIN_TOKEN`, in
  place of a Perch grant check. It is a Worker secret, and it is listed under
  the design limits in `spec/SECURITY-SEAMS.md`.

### 05 `upstream/05-protocol-spec`: inbox protocol draft v1

`spec/` fixes the record formats:
- labels, the key bundle and the recovery key;
- alias keys and tokens, and the sealed envelope;
- gateway routes, local state and versioning.

It also fixes the mailbox protocol and the gateway's behaviour, as built.
Two tests keep the text and the code together:
- **`spec_vectors`:** re-derives every vector with a second implementation
  written from the text, and compares it with
  `spec/generated/inbox-v1-vectors.json`.
- **`spec_examples`:** fails if `inbox-relay.md` stops naming a field of
  the protocol types.

- **Depends on:** 01–04.
- **Test:** as above. After an intended format change, re-run with
  `NIDO_SPEC_UPDATE=1 cargo test -p nido-inbox-core --test spec_vectors`.
- **Stand-ins:** none.

### 06 `upstream/06-sign-in-with-nido`: Sign in with Nido

An OpenID Connect provider Worker (`infra/signin-provider`), with:
- passkey sign-in;
- pairwise subjects per app;
- PKCE;
- a hidden email alias per app, drawn from a pool of aliases the device
  uploads (public halves only).

Also in this branch:
- **The device side:** the `nido-inbox-signin` crate.
- **The spec:** `spec/sign-in-with-nido.md` (metadata, token format, alias
  pool), with security seams 14–20.
- **Demo Notes** (`examples/demo-notes`): a made-up third-party app that
  signs in with the stock `openid-client` library. Root's `exclude` already
  covers `examples`.

- **Depends on:** 01–04.
- **Test:** `cd infra/signin-provider && npm ci && npm test && npm run
  typecheck`, plus the Rust command above. `npm run e2e` drives a real browser
  through Demo Notes, the provider and the gateway Worker. It needs Chrome and
  was not re-run on this cut.
- **Stand-ins (TypeScript, not a Cargo feature):** the provider refuses to
  start without `TEST_STAND_INS=1`. Under that flag:
  - grants are kept in its own store in place of a Perch grant;
  - names come from a local registry;
  - the signing key is labelled `test-` and every page shows a TEST KEYS
    banner.

  The table in `spec/sign-in-with-nido.md` lists each one.

### 07 `upstream/07-messaging-sessions`: one-to-one messaging sessions over inbox mailboxes

The `nido-inbox-messaging` crate:
- **Sessions:** vodozemac Olm sessions behind a `SessionCrypto` trait.
- **Contact cards:** single-use cards for the first hello.
- **Mailboxes:** one mailbox per direction, each blob sealed again under that
  mailbox's own key.
- **State:** sealed messaging state.
- **Cutting someone off:** delete the mailbox (`DELETE /v1/mailboxes/{id}`,
  read token).

- **Depends on:** 01–03.
- **Test:** as above.
- **Stand-ins:** none.

### 08 `upstream/08-messaging-cli`: `nido-inbox msg` commands

`nido-inbox msg` covers cards, contacts, send, read and remove.
`scripts/e2e-messaging.sh` runs two real processes against a relay. It sends
both ways with the receiver offline, restarts the relay and both peers, and
cuts a contact off. It also checks that the relay's blobs and both state
files contain no names or text.

- **Depends on:** 07.
- **Test:** as above, plus `scripts/e2e-messaging.sh`.
- **Stand-ins:** none.

### 09 `upstream/09-messaging-ffi`: UniFFI Messenger for the iOS and Android apps

`nido-inbox-ffi` exposes `Messenger` and the alias inbox through UniFFI.
`scripts/ffi-bindings.sh` generates the Swift and Kotlin bindings.

- **Depends on:** 07, 08.
- **Test:** as above.
- **Stand-ins:** `create_with_test_key` / `unlock_with_test_key`
  (`test-stand-ins`).

### 10 `upstream/10-native-apps`: SwiftUI and Compose shells over the Rust core

Thin SwiftUI (`apps/ios`) and Jetpack Compose (`apps/android`) apps: aliases,
mail and chat over the FFI. `scripts/build-ios.sh` and
`scripts/build-android.sh` build and launch them in a simulator or emulator.

- **Depends on:** 09.
- **Test:** the FFI's Rust tests above. The app builds need Xcode with an iOS
  simulator runtime and the Android SDK. They were not run on this cut.
- **Stand-ins:** the build scripts build the FFI with `test-stand-ins`, so the
  apps unlock with the labelled test key and show a TEST KEY banner. Passkey
  unlock goes through the same `AliasInbox.create/unlock` calls with a PRF
  secret.

### 11 `upstream/11-rich-messages`: replies, reactions, edits, deletes, receipts, disappearing messages

Message schema v2. It adds replies, reactions, edits and deletes within a
time window, delivery and read receipts, and disappearing messages. The CLI,
FFI and `e2e-messaging.sh` cover them.

- **Depends on:** 07–09.
- **Test:** as above.
- **Stand-ins:** none.

### 12 `upstream/12-pq-handshake`: post-quantum hybrid handshake behind `SessionCrypto`

An X-Wing (X25519 + ML-KEM-768) layer over Olm. A recorder who later breaks
X25519 still faces ML-KEM-768. The layer's keys are fixed per session; there
is no post-quantum ratchet. The commit message lists the costs, and a
security seam row describes the layer.

- **Depends on:** 07, 11.
- **Test:** as above.
- **Stand-ins:** none.

### 13 `upstream/13-linked-devices`: link a second device, with an encrypted history archive

A new device makes a link card. An existing device seals an archive for it
on the relay: contacts and settings, plus the history with Transfer. It then
introduces the new device to each contact inside their existing session.
Every device keeps its own identity key, and each device copies what it sends
to its other devices. `spec/multi-device.md` maps this onto MLS for later.

- **Depends on:** 11.
- **Test:** as above.
- **Stand-ins:** none.

### 14 `upstream/14-media`: send files as sealed blobs, the key inside the message

Files of up to 25 MiB are sealed with XChaCha20-Poly1305 under a fresh key
and put in a fresh relay mailbox, in pieces of at most 1 MiB. The message
carries the file's name, type, size and SHA-256, plus the mailbox, read
token and key.

- **Depends on:** 11, 13.
- **Test:** as above.
- **Stand-ins:** none.

### 15 `upstream/15-invites`: one-use invite links that seed a first contact

The relay takes per-mailbox write limits: a count, a deadline, or both
(`PUT /v1/mailboxes/{id}/limit`, read token). A write past either limit gets
410.
- **Commands:** `nido-inbox msg invite` makes a `nido-invite1:` link whose
  intro mailbox takes one write before its deadline. `msg accept` opens it.
- **Refusals:** a second use is refused at once, and so is a late one.

The UniFFI layer reports a used or expired invite as a used card. The spec
is `spec/inbox-invites.md`.

- **Depends on:** 08, 09.
- **Test:** as above (`cli/tests/invites.rs`: four inboxes, one link).
- **Stand-ins:** none.

### 16 `upstream/16-groups`: MLS group chats over the relay

The `nido-inbox-groups` crate, on openmls (pinned). Its commands are create,
invite link, join, add, remove, send, read and members, under
`nido-inbox group`.
- **Room:** one shared mailbox per group. Envelopes are sealed under the MLS
  epoch's exporter key, so the relay sees neither the group nor the text.
- **Removal:** moves the group to a new room, announced inside the new epoch.
- **Committer:** only the creator commits.

The spec is `spec/inbox-groups.md`.

- **Depends on:** 03.
- **Test:** as above. `cli/tests/groups.rs` uses three inboxes; after one is
  removed, it can no longer read.
- **Stand-ins:** none.

### 17 `upstream/17-wake`: content-free wake-ups through a push gateway

A mailbox owner registers a random wake id with the read token. On each put,
the relay pings a push gateway with that id and nothing else. The spec is
`spec/inbox-wake.md`.

- **Depends on:** 02.
- **Test:** as above (`relay/tests/wake.rs`, against a mock push gateway that
  records every byte).
- **Stand-ins:** no APNs or FCM sender. The push gateway is an interface,
  tested with a mock.

### 18 `upstream/18-private-fetch`: private fetch through a second relay

Oblivious HTTP (RFC 9458) with Binary HTTP. Relay A sees the client but no
mailbox, and relay B sees the mailbox but not the client. The oblivious
client covers every mailbox call: create, put, fetch, ack, delete and write
limits. The spec is `spec/inbox-private-fetch.md`.

- **Depends on:** 02, 07, 15.
- **Test:** as above (`relay/tests/private_fetch.rs`).
- **Stand-ins:** none. The two relays must be run by different operators.

### 19 `upstream/19-name-records`: name records on testnet, look a contact up by name

An account publishes where to write to it next to its Nido name: the relay,
the mailbox, the sealing key and a write-only token.
- **Contract:** `contracts/inbox-record` sets and clears a record by owner,
  and resolves `lookup(name)` through the name registry pinned at
  construction.
- **CLI:** `nido-inbox name publish | list | send`.
- **Spec:** `inbox-records.md`, with generated vectors.
- **Script helpers:** `scripts/lib/inbox.sh` holds the shared helpers for the
  testnet scripts.

- **Depends on:** 03, 05.
- **Test:** as above, plus `cargo test -p nido-inbox-record` at the root.
  `scripts/name-record-testnet.sh` runs the whole path on testnet. It uses
  throwaway keys funded by friendbot and a scratch Stellar config, and
  releases the name at the end.
- **Stand-ins:** none. Testnet only.

### 20 `upstream/20-name-grants`: gate name mailboxes with write grants on testnet

A gated record publishes no write token. The owner grants each contact's
token hash on chain. The relay (`--grants-rpc`) takes a write only while that
grant's ledger entry is live, read with Soroban RPC. Revoking one contact's
grant stops only them.

- **Depends on:** 19.
- **Test:** as in 19, plus `scripts/name-record-testnet.sh --gated`.
- **Stand-ins:** none. Testnet only.

### 21 `upstream/21-name-passkey-owner`: a passkey Nido account owns the name record on testnet

With `scripts/name-record-testnet.sh --nido-account`, the owner is a Nido
account minted by Nido's testnet factory.
- **Policy:** a Perch policy document adds one rule per contract.
- **Signing:** every owner call is signed by the account's passkey through
  that rule, as the wallet signs. The G key only pays fees.

- **Depends on:** 20.
- **Test:** `scripts/name-record-testnet.sh --nido-account`.
- **Stand-ins:** the passkey is a TEST-ONLY software key in
  `scripts/name-record/nido-account.mjs`. It exists only in this testnet
  script.

### 22 `upstream/22-invite-name`: an invite with a Nido name, on testnet

`scripts/invite-name-testnet.sh` runs the whole flow:
1. Bob registers a random name on the testnet name registry and publishes his
   record.
2. Bob opens Alice's one-use invite link under that name, and a second person
   is refused.
3. Alice gets a contact by that name, looks it up on chain and mails Bob
   through the record.
4. The name is released at the end.

- **Depends on:** 15, 19.
- **Test:** `scripts/invite-name-testnet.sh`.
- **Stand-ins:** none. Testnet only.

### 23 `upstream/23-outbound-mail-spec`: outbound mail from aliases, design only

`spec/outbound-mail.md` (draft v0) covers sending from an alias:
- domains and the send path;
- the abuse model and the data the send path keeps;
- revocation and lifecycle;
- what has to exist first, and open questions.

Design only: no code.

- **Depends on:** 04, 05.
- **Test:** none (documentation).
- **Stand-ins:** none.

## Differences from the pull requests against nido-inbox

The re-cut follows the open pull requests, with these changes:
- **Integration fixes** where pull requests that never met on `nido-inbox`
  now share a branch:
  - **15:** the FFI's error mapping covers the invite errors.
  - **18:** the oblivious client implements `delete` and `limit_writes`, and
    a new test checks them through both relays.
  - **20:** private fetch creates ungated mailboxes.
  - **17, 18, 20:** the relay's routes, state and builder carry wake-ups,
    private fetch and grants together.
- **Samples:** sample names in tests and spec vectors are neutral. The
  vectors were regenerated with `NIDO_SPEC_UPDATE=1`.
- **Removed:** links to notes and reports that are not part of the stack.
- **Gateway README:** has its own deploy section.

## Left out of the stack (indexed only)

These stay on the fork as pull requests against `nido-inbox`.
- **Research spikes:**
  - #130 post-quantum sealing with HPKE over X-Wing;
  - #131 root key wrapped by a passkey PRF;
  - #132 yearly cost model;
  - #133 per-app keys through Sign in with Nido;
  - #134 Nido names as Bluesky handles;
  - #136 guardian recovery with Pedersen VSS;
  - #138 SEP-2 federation;
  - #139 ML-DSA-65 tokens and records;
  - #140 inbox ops on SimpleX's SMP;
  - #141 associated domains for iPhone passkeys;
  - #144 local IMAP bridge;
  - #145 per-alias forwarding;
  - #146 STARK proof of an old name;
  - #152 two-member openmls group, with the MLS decision;
  - #156 Matrix sign-in;
  - #158 Plonky3 verifier contract;
  - #164 TFHE counting on the relay.
- **Run notes and reports:**
  - `REPORT.md` and `NEXT.md` (#135, #155);
  - `reports/*`;
  - the morning report (#151);
  - the Sign in with Nido screenshots and logs (in #148).
- **Demo tooling:**
  - the morning runbook, rehearsal, demo scripts and fenced Cloudflare
    scripts (#147);
  - the Sign in with Nido demo act (#150);
  - `scripts/doctor.sh`.
- **The CI baseline run:** #149.
