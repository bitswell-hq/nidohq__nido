# REPORT: encrypted alias inbox

## Incidents

None.

## Working

- **Rust core** (`crates/nido-inbox/core`): random root key wrapped by a passkey PRF secret and by a recovery key; per-alias HPKE keys and mailbox read tokens derived from the root; HPKE sealing of inbound mail; alias addresses and routing table; relay store with per-mailbox tokens, ACK and 45-day retention; gateway decisions; pickled local state. Proof: `(cd crates/nido-inbox && cargo test -p nido-inbox-core)`.
- **Relay over HTTP** (`crates/nido-inbox/relay`): PUT, FETCH since, ACK, per-mailbox read and write tokens, 45-day retention, persisted to one JSON file; with `--gateway` it also plays the gateway offline. Proof: `(cd crates/nido-inbox && cargo test -p nido-inbox-relay)` (10 messages to 3 aliases land sealed and open with the alias keys; a revoked alias and an unknown one bounce alike).
- **Gateway Worker** (`infra/inbox-gateway`): Cloudflare's Email Worker interface (`email(message)`, `message.raw`, `message.rawSize`, `setReject`), sealing in Rust compiled to a 200 KB wasm module with no imports, routing table and mailboxes in a SQLite-backed Durable Object, relay and admin API on workers.dev. Proof: `(cd infra/inbox-gateway && npm ci && npm test)`: under `wrangler dev`, 10 `.eml` fixtures through the real `email()` handler all land sealed and open to the exact bytes sent; a revoked alias bounces exactly like an unknown one; admin and relay tokens are enforced; oversized mail is rejected before it is read.
- **CLI** (`nido-inbox`): init, alias create / list / revoke, inbox (with `--show-ciphertext`), recover, send (.eml sender), check-gateway. Proof: `(cd crates/nido-inbox && cargo test -p nido-inbox-cli --features test-stand-ins)`, end to end with no human input, including a lost passkey recovered with the recovery key and old mail still readable.
- **Release guard**: `test-stand-ins` refuses to compile in release. Proof: `(cd crates/nido-inbox && cargo build -p nido-inbox-core --release --features test-stand-ins)` fails with the guard's message.
- **Core builds for the Worker** with no OS randomness in the tree. Proof: `(cd crates/nido-inbox && cargo build -p nido-inbox-core --no-default-features --target wasm32-unknown-unknown --release)`.

## Could work

- **workers-rs for the whole Worker.** Not tried: the email handler is a 30-line JS shim over the Rust wasm module, which keeps all parsing and crypto in Rust without a bindings generator. workers-rs would move the routing and Durable Object glue into Rust too.

## Dead ends

## Notes on repo fit

- The inbox crates are their own Cargo workspace at `crates/nido-inbox/`, excluded from the root workspace like `crates/agent-host`, so building them never resolves the Soroban contracts and the wasm build has no `soroban-sdk` in its tree.
- MANUAL on this Mac (not needed by the morning kit): iOS simulator runtime, JDK, Android SDK, NDK, emulator. `scripts/doctor.sh` lists them.
