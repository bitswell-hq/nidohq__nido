# Proof of an old Nido name (draft)

Status: draft from spike R7. Reference code: `spikes/r7/src/lib.rs`. Not
for production: the proof system used here is not zero-knowledge (see
below).

## Statement

"I hold a name in the registry with root `ROOT`, registered on or before
`CUTOFF`, and my tag for `SCOPE` is `TAG`."

| | Value | Who knows it |
|---|---|---|
| `SCOPE` | 4 field elements naming the verifier and request (domain, nonce) | public |
| `ROOT` | Poseidon2 Merkle root of the name registry | public (published by the registry) |
| `CUTOFF` | unix seconds, as u32 (now minus one year) | public |
| `TAG` | `H(SECRET, SCOPE)` | public output |
| `SECRET` | the holder's 4-element secret | holder only |
| `NAME`, `registered_at`, leaf index | the holder's record | holder only |

`H` is Miden's native 2-to-1 Poseidon2 (`hmerge`), over the Goldilocks
field.

## Registry leaves

```
OWNER = H(SECRET, 0)
DATE  = [registered_at, registered_at, registered_at, registered_at]
leaf  = H(NAME, H(DATE, OWNER))
```

The registry publishes the tree root, and a holder needs only their own
Merkle path to prove. A real registry keeps `OWNER` (not `SECRET`) in each
record, so the chain never sees the secret.

## Checks the proof makes

1. `registered_at` and `CUTOFF` are u32 and `registered_at <= CUTOFF`.
2. The leaf recomputed from the private inputs is at the claimed index under
   `ROOT` (`mtree_get`, depth fixed by the program).
3. `TAG = H(SECRET, SCOPE)` is the program's only output.

The verifier knows only the program hash (`ProgramInfo`), not the source,
and passes `SCOPE`, `ROOT` and `CUTOFF` as stack inputs.

## Tag rules

- A verifier picks a fresh `SCOPE` per request (it must contain a nonce) and
  records each `TAG` it accepts. The same holder proving twice to the same
  scope gives the same tag, so one name cannot claim twice.
- Tags for different scopes do not link, as long as the proof itself hides
  the secret. Today it does not (next section).

## Zero-knowledge gap

Miden VM 0.36.7 (and 1.0.0-rc.2) proofs are not zero-knowledge. The prover
neither randomises the execution trace nor salts its commitments, so the
FRI query openings reveal evaluations of trace columns that are derived
from `SECRET`, `NAME` and the index. The proof is sound, so nobody can fake
an old name. But it does not promise to hide which name. Before this ships,
the proof must come from a STARK with hiding commitments and a randomised
trace, such as Plonky3 `uni-stark` with `HidingFriPcs`, or a Miden release
that adds zero knowledge.

## Measured (see `reports/r7.md`)

About 53 KiB per proof, 96-bit conjectured security, 0.4–0.8 ms to verify,
and 13–60 ms to prove on one laptop or desktop core.
