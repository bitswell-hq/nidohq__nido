# ML-DSA signatures for ID tokens and name records (draft)

Status: draft from spike R6. Reference code: `spikes/r6/src/lib.rs`.

Parameter set: **ML-DSA-65** (FIPS 204). Public key 1,952 bytes, signature
3,309 bytes. Keys are generated from a 32-byte seed (`KeyGen_internal`), so a
signing key is stored or derived as 32 bytes.

## ID tokens (Sign in with Nido)

Compact JWS, following the IETF JOSE/COSE ML-DSA draft:

- Header: `{"alg":"ML-DSA-65","typ":"JWT","kid":"<thumbprint>"}`.
- Signature: ML-DSA-65 over the ASCII JWS signing input, with the **empty**
  FIPS 204 context string, as the draft specifies.
- `kid`: base64url SHA-256 of the encoded public key.
- JWKS entry: `{"kty":"AKP","alg":"ML-DSA-65","pub":"<base64url key>","kid":"…"}`.

A verifier takes the algorithm from the key it already trusts and checks that
the header's `alg` and `kid` match it. It never lets the header choose the
algorithm.

### Compatibility rules

OpenID Connect Discovery requires a provider to list `RS256` in
`id_token_signing_alg_values_supported`, and `RS256` is the default when a
client registers no `id_token_signed_response_alg`. So:

- The provider keeps a classical key (RS256, and EdDSA where clients take
  it) and signs with ML-DSA-65 only for clients that registered
  `id_token_signed_response_alg: "ML-DSA-65"`.
- The JWKS publishes both keys. Clients that do not understand `AKP` must
  skip it rather than fail. `jsonwebtoken` 12 does skip it; others are
  untested.
- An ML-DSA ID token is about 4.7 KB (the signature alone is 4,412 base64url
  characters). It does not fit a 4,096-byte cookie, so clients that keep the
  ID token in a cookie must keep a session id there instead.

## Name records

What a Nido name resolves to (name, sequence, account, identity key, relays,
expiry), signed by the registry or the name's owner.

Canonical encoding, one encoding per record:

```
0x01 (version)
‖ u32 len ‖ name
‖ u64 sequence
‖ u32 len ‖ account
‖ u32 len ‖ identity_key
‖ u32 count ‖ (u32 len ‖ relay)*
‖ u64 expires
```

All integers big-endian. Signature: ML-DSA-65 over the canonical bytes with
FIPS 204 context string `"nido/name-record/v1"`. One key may sign both kinds;
the context string keeps a token signature from verifying as a record
signature and the reverse.

A resolver keeps the highest `sequence` it has verified for a name and
refuses lower ones (rollback), and refuses records past `expires`.

## Open questions

- **On-chain verification.** If the registry contract checks record
  signatures with Soroban's ML-DSA host function (Protocol 30, CAP-87), the
  host function must accept the same parameter set and a context string. If
  it only verifies with an empty context, move the label into the message
  (`"nido/name-record/v1" ‖ 0x00 ‖ canonical`) and sign with the empty
  context.
- **Hybrid signatures.** A composite ML-DSA-65 + Ed25519 signature would keep
  security if either breaks. The JOSE composite drafts are less settled than
  plain ML-DSA. Not done here.
