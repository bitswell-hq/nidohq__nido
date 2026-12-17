# NEXT: read this first on restart

**Current rung:** morning kit. Rungs 3 (core), 4 (relay), 5 (gateway Worker under wrangler dev) and 6 (CLI) are done.
**Lane:** 1 (main path); owns the morning kit.
**Branch:** `fm/p2p-morning-kit` → PRs against `nido-inbox` on bitswell's fork.

## Next steps, in order

1. Morning kit: MORNING.md, `scripts/morning-rehearsal.sh`, demo script, offline backup demo, `scripts/cloudflare-teardown.sh` and its snapshot test, NAMES.md.

## How to check where things stand

```sh
(cd crates/nido-inbox && cargo test --workspace && cargo test -p nido-inbox-cli --features test-stand-ins)
(cd infra/inbox-gateway && npm ci && npm test)
scripts/doctor.sh
```
