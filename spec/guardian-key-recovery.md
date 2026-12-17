# Guardian recovery of the root key, mapped onto Perch (draft)

Status: draft from spike R11. Reference code: `spikes/r11/src/lib.rs`.

## Two recoveries, one guardian set

Perch recovery restores **control**. Guardians approve an attempt at the
account's recovery controller (`submit_guardian` over the statement digest),
the attempt becomes Authorized, and after `executableAfter` the completing
`apply_doc` installs the replacement signer set.

Key custody needs a second thing restored: the **root key**, which decrypts
mail, messages and app data. A new passkey on the account does not bring it
back. This draft makes the same guardians, at the same threshold, hold shares
of a secret that unwraps the root key. They release those shares only for
the same Perch attempt.

## Enrolment

Runs on the owner's device whenever the account's Perch recovery
configuration is set or changed (the `apply_doc` whose `recovery` member
changes):

1. Pick a fresh random scalar `s` (P-256). `KEK = HKDF-SHA256(salt =
   "nido/root-wrap/guardians/v1", ikm = s)`. Wrap the root key with
   XChaCha20-Poly1305 under `KEK` (AAD `"nido/root-key/v1"`).
2. Split `s` with **Pedersen VSS** (`vsss-rs`), `t`-of-`n` with Perch's `t`
   and `n`. Keep only the Pedersen verifier set `[g, h, C_0 … C_{t-1}]`.
   Drop the Feldman set and the blinder; never publish `g^s`.
3. For guardian `i`, seal `id ‖ share ‖ blinder_share` (96 bytes) with HPKE
   (X-Wing / HKDF-SHA256 / ChaCha20-Poly1305) to that guardian's X-Wing key,
   `info = "nido/guardian-share/enrol/v1"`,
   `aad = account ‖ 0x00 ‖ u32(i)`. 1,232 bytes each.
4. Store the wrapped root and the verifier set (132 bytes for 2-of-3) next to
   the other wrapped copies of the root key. Deliver each sealed bundle to
   its guardian (relay inbox).
5. Each guardian's wallet opens its bundle and checks it against the
   verifier set before it shows the guardian role as accepted.

The guardian's X-Wing key comes from the guardian's own Nido name record
(its messaging keys). A guardian with no Nido account cannot hold a share.

## Recovery

1. The new device makes a fresh X-Wing keypair `D` and a new passkey `P`.
2. It opens a Perch attempt whose replacement set installs `P`, as today.
3. **Binding `D` to the attempt.** The guardian must release only to the
   device that owns the attempt. Two options:
   - (a) No Perch change, recommended. `P` signs a WebAuthn assertion with
     challenge `SHA-256("nido/guardian-release/v1" ‖ account ‖ attempt_id ‖
     D)`. The guardian's wallet checks that the assertion verifies under the
     passkey key in the attempt's replacement set.
   - (b) Perch change. The recovery statement gains an opaque 32-byte
     auxiliary digest that the wallet sets to `SHA-256(D)`, so guardians
     approve it with the rest of the statement digest.

   The spike models the outcome of either as `Attempt::device_key_digest`.
4. Each guardian's wallet watches the attempt. Only when it is **Authorized
   and past `executableAfter`** does the wallet open the guardian's bundle and
   reseal it to `D` (`info = "nido/guardian-share/release/v1"`, `aad =
   account ‖ 0x00 ‖ u64(attempt_id)`). Waiting for the timelock means the
   owner's `cancel_recovery` window also stops key release.
5. The device opens the released bundles and drops any that fail Pedersen
   verification. It combines `t` good shares into `s`, derives `KEK` and
   unwraps the root key. It then registers `P`'s PRF wrap as in Key custody
   and deletes `D`.

## Reconfiguration

A change of guardians or threshold runs enrolment again with a fresh `s` and
replaces the stored wrapped root. Removed guardians still hold shares of the
old `s`. That is harmless only if no copy of the old wrapped root survives
anywhere they can reach. Deleting it from storage is necessary but not
provable, so a high-assurance change also rotates the root key.

## Where this differs from Perch's own guarantees

- **Silent collusion.** `t` guardians who pool their shares, and can fetch
  the wrapped root, can rebuild the root key without opening any attempt.
  Account recovery is public on chain and cancellable; this is not. The
  release gate binds honest guardians only. Mitigations:
  - the store serves the guardian wrap only to a device that presents an
    Authorized attempt, which moves the trust to the store;
  - guardian shares are held in hardware-backed keys;
  - the threshold is set higher than Perch's.
- **ZK and email evidence.** Perch attempts can also be authorized by
  `submit_zk` evidence (email recovery). Those factors hold no share, so a
  recovery that reaches quorum through them restores control but not the
  root key. Either every recovery path needs at least `t` share-holding
  guardians, or the email path needs its own wrap (out of scope here).
- **Post-quantum.** Shares travel under X-Wing. The Pedersen commitments hide
  `s` even from an unbounded attacker. A quantum attacker could break their
  binding and forge a share that verifies, but the result is only a failed
  unwrap, never a disclosure. The blinding generator `h` is chosen at random
  by the dealer (the owner), so binding also does not hold against the owner.
  That is harmless here, and a hash-to-curve `h` would remove it.
