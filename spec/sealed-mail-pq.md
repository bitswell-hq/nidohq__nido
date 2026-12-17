# Sealed mail with a post-quantum hybrid KEM (draft)

Status: draft from spike R1. Defines what the email gateway produces and what
a recipient device must accept. Reference code: `spikes/r1/src/lib.rs`.

## Suites

A sealed mail names its HPKE suite by the three RFC 9180 identifiers.

| Suite | KEM id | KDF id | AEAD id | Status |
|---|---|---|---|---|
| Classical | `0x0020` DHKEM(X25519, HKDF-SHA256) | `0x0001` HKDF-SHA256 | `0x0003` ChaCha20-Poly1305 | Accepted for opening; not used for new aliases |
| Hybrid | `0x647a` X-Wing | `0x0001` HKDF-SHA256 | `0x0003` ChaCha20-Poly1305 | Default for new aliases |

The X-Wing KEM id comes from `draft-ietf-hpke-pq` and may change before that
draft becomes an RFC. A change means a new suite row, not an edit to this one.

## Alias public key

Published by the alias's owner where the gateway reads it (the routing table
holds alias id → mailbox id + public key + suite):

- Classical: 32 bytes (X25519 public key).
- Hybrid: 1,216 bytes (X-Wing encapsulation key: ML-KEM-768 key ‖ X25519 key).

The private key is the KEM's 32-byte seed. It is derived from the root key
with HKDF and a distinct label per alias (see Key custody in the brief), then
expanded with the KEM's `DeriveKeyPair`.

## Sealing

HPKE base mode, single shot:

- `info` = `"nido-inbox/sealed-mail/v1"` (ASCII).
- `aad` = `info` ‖ `0x00` ‖ alias id bytes.
- plaintext = the raw RFC 5322 message as received.

Binding the alias id in the AAD means a relay cannot move a sealed mail into
another alias's mailbox and have it open.

## Blob layout

```
u16 kem_id ‖ u16 kdf_id ‖ u16 aead_id ‖ enc ‖ ciphertext
```

All integers big-endian. `enc` has the fixed length of the KEM (32 bytes for
`0x0020`, 1,120 bytes for `0x647a`); `ciphertext` runs to the end and carries
the 16-byte AEAD tag. A device that does not know the suite rejects the blob.

The spike measures without the 6-byte header; the header is the proposal.

## Open questions

- Whether old aliases are re-keyed to the hybrid suite, or only new ones.
- Whether the alias key ever goes on chain (1,216 bytes is large for a record;
  a hash on chain plus the key off chain is the likely answer).
