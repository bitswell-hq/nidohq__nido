# NEXT: read this first on restart

**Current rung:** 3 (Rust core); traits, key custody, sealing, relay store and gateway logic landed.
**Lane:** 1 (main path); owns the morning kit.
**Branch:** `fm/p2p-morning-kit` → PRs against `nido-inbox` on bitswell's fork.

## Next steps, in order

1. Rung 4: the relay. `crates/nido-inbox/relay`, an HTTP relay on the Mac over `MemoryRelayStore`. Gate: an integration test of PUT / FETCH since / ACK / tokens / 45-day retention over HTTP.
2. Rung 5: the gateway Worker in `infra/inbox-gateway/`: a JS `email()` handler that passes the raw message to the core compiled to wasm. Gate: 10 `.eml` through `wrangler dev`, all land sealed, one revoked alias bounces.
3. Rung 6: the CLI (`nido-inbox`): create, list and revoke aliases; read the inbox. Gate: an end-to-end script with no human input.
4. Morning kit: MORNING.md, `scripts/morning-rehearsal.sh`, demo script, offline backup demo, `scripts/cloudflare-teardown.sh` and its snapshot test, NAMES.md.

## How to check where things stand

```sh
(cd crates/nido-inbox && cargo test)
scripts/doctor.sh
```
