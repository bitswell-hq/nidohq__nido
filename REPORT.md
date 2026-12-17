# REPORT: encrypted alias inbox

Everything built overnight, in three lists. Each entry names the command
that proves it. Entries marked with a PR are from another lane and live on
that PR's branch until it is merged. Each lane's full report is in
`reports/<lane>.md` on its branch.

## Incidents

None.

## Working

- **Rust core** (`crates/nido-inbox/core`): random root key wrapped by a passkey PRF secret and by a recovery key; per-alias HPKE keys and mailbox read tokens derived from the root; HPKE sealing of inbound mail; alias addresses and routing table; relay store with per-mailbox tokens, ACK and 45-day retention; gateway decisions; pickled local state. Proof: `(cd crates/nido-inbox && cargo test -p nido-inbox-core)`.
- **Relay over HTTP** (`crates/nido-inbox/relay`): PUT, FETCH since, ACK, per-mailbox read and write tokens, 45-day retention, persisted to one JSON file; with `--gateway` it also plays the gateway offline. Proof: `(cd crates/nido-inbox && cargo test -p nido-inbox-relay)` (10 messages to 3 aliases land sealed and open with the alias keys; a revoked alias and an unknown one bounce alike).
- **Gateway Worker** (`infra/inbox-gateway`): Cloudflare's Email Worker interface (`email(message)`, `message.raw`, `message.rawSize`, `setReject`), sealing in Rust compiled to a 200 KB wasm module with no imports, routing table and mailboxes in a SQLite-backed Durable Object, relay and admin API on workers.dev. Proof: `(cd infra/inbox-gateway && npm ci && npm test)`: under `wrangler dev`, 10 `.eml` fixtures through the real `email()` handler all land sealed and open to the exact bytes sent; a revoked alias bounces exactly like an unknown one; admin and relay tokens are enforced; oversized mail is rejected before it is read.
- **CLI** (`nido-inbox`): init, alias create / list / revoke, inbox (with `--show-ciphertext`), recover, send (.eml sender), check-gateway. Proof: `(cd crates/nido-inbox && cargo test -p nido-inbox-cli --features test-stand-ins)`, end to end with no human input, including a lost passkey recovered with the recovery key and old mail still readable.
- **Morning kit** (`MORNING.md`, `scripts/morning-rehearsal.sh`): one rehearsal per runbook step against local stand-ins (a mock of Cloudflare's API started from a 125-record fixture zone, the Worker under `wrangler dev`, `.eml` files through the real `email()` handler), plus the optional external relay. Proof: `scripts/morning-rehearsal.sh` ends `all steps passed`.
- **Demo** (`scripts/inbox-demo.sh --local | --offline | --live URL`): create an alias, send mail, show the relay holds only the sealed envelope (and that the subject is not in it), open it, revoke and bounce. Opens with the labelled test key or with a passkey PRF output (`--unlock passkey`). Offline backup in one command: `scripts/demo-offline.sh`. Proof: rehearsal step 10.
- **Cloudflare tooling, fenced** (`scripts/cloudflare-{dns,mail,teardown}.sh`, `scripts/lib/cloudflare.sh`): DNS snapshot and add-only diff, Email Routing for the subdomain, one literal rule per alias, teardown back to the snapshot. Every call passes an allowlist of method and path. Proof: `scripts/test-cloudflare-teardown.sh` (pagination, add-only diff, a changed record fails, apex records caught and rolled back, a zone already using Email Routing left alone, nothing pre-existing touched, the fence refuses the rest).
- **Protocol spec, draft v1** (`spec/`): record formats, the mailbox protocol and gateway behaviour, versioned as `nido-inbox/v1`. Known-answer vectors and HTTP examples are generated from the code, and a second implementation written from the spec text re-derives every vector. Proof: `(cd crates/nido-inbox && cargo test -p nido-inbox-core --test spec_vectors && cargo test -p nido-inbox-relay --test spec_examples)`.
- **Sign in with Nido** (G, #148): an OpenID Connect provider Worker (code flow with PKCE, ES256 ID tokens, pairwise `sub`, passkey sign-in) gives each app a hidden alias by default. The welcome email lands sealed through the gateway's `email()` handler. Revoking the app refuses refresh and bounces the next email. Demo Notes is a stock `openid-client` app. Proof: `node infra/signin-provider/e2e/run.mjs` (19 checks in headless Chromium with a virtual passkey), and rehearsal step 10b (#150).
- **Passkey PRF** (D, #131): a CTAP2 virtual authenticator returns the same 32-byte PRF output for the same credential and salt, a different one for another salt, and nothing after the credential is deleted. Root-key custody (PRF wrap, recovery-phrase wrap, recover, re-wrap) works behind one trait. Proof: `spikes/D-passkey-prf/run.sh`.
- **Post-quantum sealing** (r1, #130): the `hpke` crate's X-Wing (X25519 + ML-KEM-768) seals and opens mail with one type change. Per mail it adds 1,088 bytes, and the alias key grows from 32 to 1,216 bytes. Seal and open stay under 0.1 ms for 16 KiB. Proof: `cargo test --manifest-path spikes/r1/Cargo.toml`.
- **Forward an alias to Gmail or iCloud** (r2, #145): an alias set to forward goes to the user's own inbox through Email Routing's `forward()`; the rest stay sealed, and revocation still bounces both kinds. Proof: `(cd spikes/r2 && npm ci && npm test)` under `wrangler dev`.
- **Local IMAP bridge** (r3, #144): a Rust IMAP server on 127.0.0.1 opens sealed mail on fetch. Python's `imaplib` and `curl` read it. Proof: `(cd spikes/r3 && cargo test --features test-stand-ins && ./prove.sh)`.
- **Per-app encryption keys** (r4, #133): Sign in with Nido delivers each app a key derived from the root key, sealed to the app's browser client, in the URL fragment so the app's server never sees it. Demo Notes stores a note its server cannot read, and the note survives a lost passkey. Proof: `cargo test --manifest-path spikes/r4/Cargo.toml`.
- **Associated domains for iPhone passkeys** (r5, #141): the `apple-app-site-association` file and the entitlement pass every local check, served as Cloudflare Pages serves nido.fyi. Proof: `(cd spikes/r5 && npm ci && npm test)`.
- **ML-DSA-65 signed ID tokens and name records** (r6, #139): sign and verify both, with context strings keeping them apart. Proof: `cargo test --manifest-path spikes/r6/Cargo.toml`.
- **Proof of an old name** (r7, #146): Miden VM proves "I hold a registered name older than the cutoff" in 13 to 60 ms, with a 53 KiB proof at 96 bits. It is not zero-knowledge (see Dead ends). Proof: `cargo test --release --manifest-path spikes/r7/Cargo.toml`.
- **Cost model** (r10, #132): mail costs about $0.04 to $0.07 per user per year under relay retention; chain rent for the account, about $0.40, dominates. Proof: `python3 spikes/r10/costmodel.py`.
- **Guardian recovery of the root key** (r11, #136): Pedersen VSS 2-of-3 (`vsss-rs`), shares sealed to guardians, a cheating guardian caught, release gated on a (mocked) Perch recovery attempt. Proof: `cargo test --manifest-path spikes/r11/Cargo.toml --features test-stand-ins`.
- **Nido names as Bluesky handles** (r12, #134): one Worker answers `/.well-known/atproto-did` for every name from its record, with no per-user DNS. Bluesky's stock resolvers accept it. Proof: `(cd spikes/r12 && npm ci && npm test)`.
- **SEP-2 federation for Nido names** (r13, #138), on testnet: `willem*nido.fyi` resolves to a muxed (M) address. A stock SDK pays it, and the funds are forwarded to the user's C address. Proof: `(cd spikes/r13 && npm ci && R13_DATA=<scratch dir> npm test)`.
- **Release guard**: `test-stand-ins` refuses to compile in release. Proof: `(cd crates/nido-inbox && cargo build -p nido-inbox-core --release --features test-stand-ins)` fails with the guard's message.
- **Name record on testnet** (`contracts/inbox-record`, `nido-inbox name`, `scripts/name-record-testnet.sh`): an account publishes a record (relay, mailbox, sealing key, a write-only token) next to its Nido name; anyone looks the name up on chain and writes to it with no card and no inbox of their own; the owner reads it sealed end to end. The contract pins the name registry and keys records by owner, so a released or transferred name stops returning the old holder's record. Proof: `scripts/name-record-testnet.sh` (Nido's testnet name registry, released again at the end) and `--own-registry`, both ending `PASS`; offline, `(cd crates/nido-inbox && cargo test -p nido-inbox-cli --features test-stand-ins)` and `cargo test -p nido-inbox-record`. The owner in the testnet run is a throwaway G account; a Nido C account works the same way (`require_auth` on the owner) but signs with its passkey, which the script does not drive.
- **Writes gated by grants on testnet** (`contracts/inbox-record` `grant` / `revoke`, `nido-inbox-relay --grants-rpc`, `nido-inbox name publish --grants` / `name grant` / `name send --token`): a gated name record publishes no write token; the owner hands each contact a token of their own and grants its hash on chain with the owner account's authorization; the relay reads the grant's ledger entry over Soroban RPC before taking each message; revoking one contact's grant on chain stops their next delivery and nobody else's. Proof: `scripts/name-record-testnet.sh --gated` ends `PASS` (refused before the grant, delivered after it, refused after the revoke, the other contact still delivered); offline, the CLI e2e test `a_gated_name_takes_mail_only_from_granted_writers`.
- **Core builds for the Worker** with no OS randomness in the tree. Proof: `(cd crates/nido-inbox && cargo build -p nido-inbox-core --no-default-features --target wasm32-unknown-unknown --release)`.

## Could work

- **Grants held by a key, in Perch.** The gate grants a token hash in the inbox record contract, authorized by the owner's account. The Perch-native form is a grant whose holder is the contact's ed25519 key (as `contracts/grant-signer` holds agents' grants), with each write signed; the relay would then check the signature and the grant's lineage (`grant`, revocation) instead of a bearer token.
- **A real passkey PRF for the demo.** The CLI takes a passkey's PRF output (`NIDO_INBOX_PRF_SECRET`, `--unlock passkey`) and the rehearsal proves that path with a synthetic one; a page in the Nido app that evaluates the PRF extension and hands its output to the CLI would make it real. Chrome's virtual authenticator supports PRF, so it can be rehearsed without hardware.
- **A dedicated apex mail domain** instead of `mail.nido.fyi`: one catch-all rule instead of a rule per alias (see NAMES.md).
- **Unify the root-key code** (D, r4, r11): three spikes carry their own copy of root-key custody. Each should move onto the core crate's `RootKeyCustody`. The labels also differ: D uses `nido/root-wrap/v1`, the core `nido-inbox/v1/root-wrap/...`. Pick one before anything ships.
- **Native passkey PRF on iOS and Android** (D, r5): this needs iOS 18's PRF, Credential Manager, the association files, and simulators signed in to an account. Not tried, because the simulator runtimes are not installed.
- **X-Wing as the default suite** (r1, about 1 day): tag each envelope with its suite (a new magic), so v1 mail still opens. The KEM crates are unaudited and their standards are drafts.
- **Forwarding for everyone** (r2): `forward()` allows at most 200 verified destinations per account. Beyond that, Nido must re-send through Email Sending from a separate domain, at about $2.50 per user per year, about 35 times the sealed path.
- **GUI mail clients through the bridge** (r3, 2 to 3 days): ENVELOPE, BODYSTRUCTURE, IDLE and TLS on loopback. iOS cannot host such a bridge.
- **Per-app keys in the provider** (r4, 2 to 3 days), and a Nido-origin vault iframe so the key never reaches the app's JavaScript (3 to 5 days).
- **The real association file on nido.fyi** (r5): one static file and a `_headers` rule in `packages/frontend`, with the real Apple team ID. Put it live a day before any device demo.
- **ML-DSA-65 ID tokens as an opt-in per client** (r6, 1 to 2 days). RS256 stays the default, because stock OIDC libraries cannot parse ML-DSA.
- **A zero-knowledge proof of an old name** (r7, 3 to 5 days): a Plonky3 AIR with hiding.
- **Take three ideas from SimpleX's SMP** (r9): separate send and receive ids, per-mailbox signing keys instead of bearer tokens, and padded sizes.
- **Short-lived mail inline in the Durable Object** (r10, about 1 day): 44% cheaper than R2 under relay retention.
- **Guardian key recovery alongside Perch recovery** (r11, 3 to 4 days). Two colluding guardians leave no on-chain trace, which is the open risk.
- **Bluesky handles in production** (r12): one wildcard record and one Worker route, plus a reserved-name list shared with the registry.
- **Federation in production** (r13): a forwarder that is idempotent, refunds unknown payments and handles more assets; and a compatibility pass across wallets (M address against memo).
- **workers-rs for the whole Worker.** Not tried: the email handler is a 30-line JS shim over the Rust wasm module, which keeps all parsing and crypto in Rust without a bindings generator. workers-rs would move the routing and Durable Object glue into Rust too.

## Dead ends

- **Miden VM to hide which name** (r7): its proofs are sound but not zero-knowledge, in 0.36.7 and 1.0.0-rc.2. **winterfell**: no release since July 2025.
- **SMP as the relay's wire protocol** (r9): messages are about 16 KB, it needs raw TLS with pinned self-signed certificates (which a Worker cannot serve), and it brings no interoperability without SimpleX's agent and chat protocols too.
- **Stock OIDC libraries verifying ML-DSA tokens** (r6): `jsonwebtoken` 12 rejects the header, and OpenID Connect Discovery makes RS256 mandatory anyway.
- **Feldman VSS and `sharks`** (r11): Feldman publishes `g^s`, which a future quantum attacker could break; `sharks` is unmaintained, and plain Shamir cannot detect a wrong share.
- **Deriving app keys from the PRF secret directly, or sending them in tokens** (r4): a lost passkey would lose every app's data, and tokens reach the app's server.
- **Paying a C address from stock wallets** (r13): a classic payment cannot target a contract address.
- **A catch-all on `mail.nido.fyi`.** Cloudflare's catch-all rule exists only for the apex domain; subdomains take literal rules. The runbook adds one literal rule per alias instead (`scripts/cloudflare-mail.sh route-add`).

## Notes on repo fit

- The inbox crates are their own Cargo workspace at `crates/nido-inbox/`, excluded from the root workspace like `crates/agent-host`, so building them never resolves the Soroban contracts and the wasm build has no `soroban-sdk` in its tree.
- MANUAL on this Mac (not needed by the morning kit): iOS simulator runtime, JDK, Android SDK, NDK, emulator. `scripts/doctor.sh` lists them.
- `wrangler` is a repo-local devDependency of `infra/inbox-gateway` (4.x). `npm ci` reports that install scripts for `workerd` and `esbuild` were not run; `wrangler dev` and `wrangler deploy --dry-run` work regardless.
- Not provable locally, and listed at the end of MORNING.md: the real API's acceptance of the subdomain-enable and Worker-rule calls (both have a dashboard path), delivery latency, the zone's rule limit, and `wrangler deploy` against the account.
- The design limits of this version (shared admin credential, one gateway key, bearer tokens, visible sizes, alias space, no rate limits) are listed in `spec/SECURITY-SEAMS.md`, "Design limits of this version".
