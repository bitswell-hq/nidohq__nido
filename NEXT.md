# NEXT: read this first on restart

**Current rung:** morning kit, green: `scripts/morning-rehearsal.sh` passes end to end. Rungs 3 (core), 4 (relay), 5 (gateway Worker under wrangler dev) and 6 (CLI) are done.
**Lane:** 1 (main path); owns the morning kit.
**Branch:** `fm/p2p-morning-kit` → PRs against `nido-inbox` on bitswell's fork.

## Next steps, in order

1. At 08:00: follow MORNING.md from step 0.
2. A real passkey PRF for the demo (REPORT.md, Could work).

## How to check where things stand

```sh
scripts/morning-rehearsal.sh          # every runbook step against local stand-ins
scripts/test-cloudflare-teardown.sh   # Cloudflare tooling against the mock
scripts/doctor.sh
```
