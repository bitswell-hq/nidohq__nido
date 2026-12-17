# REPORT: encrypted alias inbox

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
- **Release guard**: `test-stand-ins` refuses to compile in release. Proof: `(cd crates/nido-inbox && cargo build -p nido-inbox-core --release --features test-stand-ins)` fails with the guard's message.
- **Core builds for the Worker** with no OS randomness in the tree. Proof: `(cd crates/nido-inbox && cargo build -p nido-inbox-core --no-default-features --target wasm32-unknown-unknown --release)`.
- **Post-quantum handshake** (`crates/nido-inbox/messaging/src/pq.rs`, `HybridCrypto` behind `SessionCrypto`, not the default): an X-Wing (X25519 + ML-KEM-768) secret from the card's one-time key keys a layer around every Olm message, in the manner of PQXDH. Speed is unchanged for practical purposes (accepting a session +120 µs). Size is the cost: card text 303 → 1,925 characters, opening messages +1,193 B, later messages +41 B. Proof: `(cd crates/nido-inbox && cargo test -p nido-inbox-messaging)`; costs from `cargo run --release -p nido-inbox-messaging --example session_costs`; details in `reports/post-quantum-sessions.md`.

## Could work

- **A post-quantum ratchet (SPQR-style).** The hybrid's layer keys are fixed per session, so a later theft of session state plus a quantum computer exposes the whole session. Closing that needs a maintained post-quantum ratchet whose per-message keys replace the fixed ones; the MLS decision should come first. See `reports/post-quantum-sessions.md`.

- **A real passkey PRF for the demo.** The CLI takes a passkey's PRF output (`NIDO_INBOX_PRF_SECRET`, `--unlock passkey`) and the rehearsal proves that path with a synthetic one; a page in the Nido app that evaluates the PRF extension and hands its output to the CLI would make it real. Chrome's virtual authenticator supports PRF, so it can be rehearsed without hardware.
- **A dedicated apex mail domain** instead of `mail.nido.fyi`: one catch-all rule instead of a rule per alias (see NAMES.md).
- **workers-rs for the whole Worker.** Not tried: the email handler is a 30-line JS shim over the Rust wasm module, which keeps all parsing and crypto in Rust without a bindings generator. workers-rs would move the routing and Durable Object glue into Rust too.

## Dead ends

- **A catch-all on `mail.nido.fyi`.** Cloudflare's catch-all rule exists only for the apex domain; subdomains take literal rules. The runbook adds one literal rule per alias instead (`scripts/cloudflare-mail.sh route-add`).

## Notes on repo fit

- The inbox crates are their own Cargo workspace at `crates/nido-inbox/`, excluded from the root workspace like `crates/agent-host`, so building them never resolves the Soroban contracts and the wasm build has no `soroban-sdk` in its tree.
- MANUAL on this Mac (not needed by the morning kit): iOS simulator runtime, JDK, Android SDK, NDK, emulator. `scripts/doctor.sh` lists them.
- `wrangler` is a repo-local devDependency of `infra/inbox-gateway` (4.x). `npm ci` reports that install scripts for `workerd` and `esbuild` were not run; `wrangler dev` and `wrangler deploy --dry-run` work regardless.
- Not provable locally, and listed at the end of MORNING.md: the real API's acceptance of the subdomain-enable and Worker-rule calls (both have a dashboard path), delivery latency, the zone's rule limit, and `wrangler deploy` against the account.
