# NEXT: read this first on restart

**Current rung:** name record on testnet and writes gated by grants on testnet, both done (`scripts/name-record-testnet.sh [--gated]`). The morning kit is green: `scripts/morning-rehearsal.sh` passes end to end. Rungs 3 (core), 4 (relay), 5 (gateway Worker under wrangler dev) and 6 (CLI) are done.
**Lane:** 1 (main path); owns the morning kit.
**Branch:** `fm/p2p-morning-kit` → PRs against `nido-inbox` on bitswell's fork.

## Next steps, in order

1. At 08:00: follow MORNING.md from step 0.
2. Grants held by a contact's key rather than a bearer token (REPORT.md, Could work).
3. A name record owned by a Nido C account, signed with its passkey (the contract already takes any owner address).
4. A real passkey PRF for the demo (REPORT.md, Could work).

## How to check where things stand

```sh
scripts/morning-rehearsal.sh          # every runbook step against local stand-ins
scripts/test-cloudflare-teardown.sh   # Cloudflare tooling against the mock
scripts/name-record-testnet.sh        # a name record on testnet (throwaway keys)
scripts/name-record-testnet.sh --gated  # ...with writes gated by grants on chain
scripts/doctor.sh
```
