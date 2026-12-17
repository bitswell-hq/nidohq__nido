# Inbox records, v1

Status: **draft v1**, as built in `crates/nido-inbox/core`. Every value
below is pinned by known-answer vectors in
[`generated/inbox-v1-vectors.json`](generated/inbox-v1-vectors.json).
`crates/nido-inbox/core/tests/spec_vectors.rs` produces them with the crate,
then opens and re-derives each one with a second implementation written from
this document (the label strings typed out, the underlying crates called
directly). Change a label or a layout and that test fails.

Conventions: byte strings in JSON are lowercase hex, except message blobs
(base64, see [inbox-relay.md](inbox-relay.md)). `‖` is concatenation. Every
key, token, id and salt is 32 bytes unless stated.

## Labels

All derivations use HKDF-SHA256 with **salt `nido-inbox/v1`** and a distinct
info per use. The version is in every label, so v2 keys can never collide
with v1 keys.

| Use | Primitive | Key or input | Info, or associated data |
|---|---|---|---|
| Passkey copy of the root key | HKDF → XChaCha20-Poly1305 | PRF secret | info and AAD `nido-inbox/v1/root-wrap/passkey` |
| Recovery copy of the root key | HKDF → XChaCha20-Poly1305 | recovery key | info and AAD `nido-inbox/v1/root-wrap/recovery` |
| Alias HPKE key pair | HKDF → RFC 9180 `DeriveKeyPair` | root key | info `nido-inbox/v1/alias-hpke` ‖ mailbox id |
| Mailbox read token | HKDF | root key | info `nido-inbox/v1/mailbox-read` ‖ mailbox id |
| Local state key | HKDF → XChaCha20-Poly1305 | root key | info and AAD `nido-inbox/v1/state` |
| Sealing mail | HPKE base mode | alias public key | HPKE info `nido-inbox/v1/mail`; AAD the alias address |
| Gateway write token | HMAC-SHA256 | gateway key | message `nido-inbox/v1/gateway-write` ‖ mailbox id |

## Root key and key bundle

The **root key** is 32 random bytes made once per inbox. Every other key
comes from it, so recovering it recovers everything. It is stored only
wrapped, twice, in a **key bundle**:

```json
{
  "version": 1,
  "prf_salt": "<32 bytes>",
  "by_passkey":  {"nonce": "<24 bytes>", "ciphertext": "<48 bytes>"},
  "by_recovery": {"nonce": "<24 bytes>", "ciphertext": "<48 bytes>"}
}
```

- `version`: 1. A reader refuses other versions.
- `prf_salt`: the WebAuthn `prf` extension's `eval.first` input for this
  bundle. Evaluating the passkey's PRF with it gives the **PRF secret**.
- `by_passkey`, `by_recovery`: each is XChaCha20-Poly1305 of the 32-byte root
  key under `HKDF(ikm = secret, info = label)` with a random 24-byte `nonce`,
  and the label as associated data (see Labels). The ciphertext is the root
  key plus the 16-byte tag. Because the path is in the associated data, a copy
  cannot be passed off as the other.

The bundle is safe to store anywhere the user's devices can fetch it.

**Recovery key.** 32 random bytes, shown once as 64 lowercase hex characters
in 16 dash-separated groups of four (`a1b2-c3d4-...`). A reader accepts it
with or without dashes and whitespace. It is full-entropy, so HKDF is used
rather than a password hash.

## Aliases

An **alias address** is `local@domain`. The domain is the shared mail domain
(`mail.nido.fyi` today). The local part is 1 to 64 bytes of `[a-z0-9-]`, not
starting or ending with `-`. Readers lower-case the address and drop
surrounding `<>` and whitespace before checking it. Random aliases are
`adjective-animal-NN` (see [NAMES.md](../NAMES.md)).

Each alias has its own **mailbox id** (32 random bytes). From the root key
and that id the user's device derives:

- the **alias key pair**: X25519, by RFC 9180 `DeriveKeyPair` for
  DHKEM(X25519, HKDF-SHA256) on 32 bytes of HKDF output;
- the **mailbox read token**, which reads and acknowledges the mailbox.

Because both depend on the mailbox id, aliases share nothing a relay or
gateway could link.

## Sealed envelope

Mail to an alias is sealed with HPKE (RFC 9180) base mode: DHKEM(X25519,
HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305.

```text
envelope = "NIB1" ‖ enc (32 bytes) ‖ HPKE ciphertext (message ‖ 16-byte tag)
```

- `NIB1` names the format and its version.
- HPKE `info` is `nido-inbox/v1/mail`. The associated data is the normalized
  alias address (`quiet-otter-42@mail.nido.fyi`), so an envelope opens only
  for the alias it was sealed to.
- The sealed message is the raw RFC 5322 message exactly as received,
  headers included. Nothing is added or rewritten.

Overhead: 52 bytes per message. A relay stores envelopes up to 2 MiB; the
gateway seals messages up to 1,500,000 bytes.

## Gateway route

The gateway's routing table holds, per alias local part, only:

```json
{"mailbox_id": "<32 bytes>", "public_key": "<alias public key>", "status": "active"}
```

`status` is `active` or `revoked`. A revoked route is kept as a tombstone,
so its local part is never issued again. The table never holds the user's
identity, other aliases, or any token. The gateway derives each mailbox's
**write token** with HMAC-SHA256 under its own gateway key (see Labels) and
the relay stores only its SHA-256.

## Tokens on the relay

Read and write tokens are 32 bytes, sent as 64 hex characters in
`Authorization: Bearer`. A relay stores `SHA-256(token)` and compares in
constant time ([inbox-relay.md](inbox-relay.md)).

## Local state

What a device remembers about its aliases (`AliasRecord`s) is sealed under
the root key:

```text
state = nonce (24 bytes) ‖ XChaCha20-Poly1305(key = state key, AAD "nido-inbox/v1/state", JSON)
```

The JSON is `{"aliases": [AliasRecord...]}`, where each record is:

| Field | Meaning |
|---|---|
| `address` | `{"local", "domain"}` |
| `mailbox_id` | hex |
| `label` | optional note: who the alias was given to |
| `created_at` | Unix seconds |
| `status` | `active` or `revoked` |
| `read_up_to` | highest sequence number already read from the relay |

A new nonce is drawn for every save. The state never leaves the user's
devices except sealed.

## Versioning

- `v1` appears in every label, in the envelope's magic (`NIB1`), in the key
  bundle's `version`, and in the HTTP paths (`/v1/...`).
- A change that an older reader cannot handle starts v2: new labels, a new
  magic (`NIB2`), and a new bundle version. Readers keep opening v1.
- Adding an optional JSON field is not a version change. Readers ignore
  fields they do not know.
- Post-quantum sealing (spike r1, X-Wing) would be such a change: a new
  magic and suite, with v1 envelopes still opening.
