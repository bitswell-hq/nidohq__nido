# NEXT: read this first on restart

**Current rung:** 5 (gateway Worker). Rungs 3 (core) and 4 (relay over HTTP) are done.
**Lane:** 1 (main path); owns the morning kit.
**Branch:** `fm/p2p-morning-kit` → PRs against `nido-inbox` on bitswell's fork.

## Next steps, in order

1. Rung 5: the gateway Worker in `infra/inbox-gateway/`: a JS `email()` handler that passes the raw message to the core compiled to wasm. Gate: 10 `.eml` through `wrangler dev`, all land sealed, one revoked alias bounces.
2. Rung 6: the CLI (`nido-inbox`): create, list and revoke aliases; read the inbox. Gate: an end-to-end script with no human input.
3. Morning kit: MORNING.md, `scripts/morning-rehearsal.sh`, demo script, offline backup demo, `scripts/cloudflare-teardown.sh` and its snapshot test, NAMES.md.

## How to check where things stand

```sh
(cd crates/nido-inbox && cargo test)
scripts/doctor.sh
```
