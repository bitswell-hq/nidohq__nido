# spec/: the encrypted alias inbox

Drafts of everything another party would rely on: another client, another
relay, another gateway, or a reviewer. All are **draft v1** and describe what
is built, not plans.

| Document | What it fixes |
|---|---|
| [inbox-records.md](inbox-records.md) | Labels, the root key and key bundle, recovery key, alias keys and tokens, the sealed envelope, gateway routes, local state, name records, versioning |
| [inbox-relay.md](inbox-relay.md) | The mailbox protocol: the relay and gateway HTTP API |
| [inbox-gateway.md](inbox-gateway.md) | What the gateway does with inbound mail, what it keeps, alias lifecycle, retention, limits |
| [SECURITY-SEAMS.md](SECURITY-SEAMS.md) | Every place this repository's code wires cryptography, for review; the design limits of this version |
| [generated/](generated/) | Known-answer vectors and HTTP examples, written by tests from the code |

## Generated from the code

Two tests keep the documents and the code from drifting:

- `crates/nido-inbox/core/tests/spec_vectors.rs` writes
  [generated/inbox-v1-vectors.json](generated/inbox-v1-vectors.json). It
  builds a key bundle, alias keys, tokens, an envelope and sealed state with
  the crate, then re-derives and opens each with a second implementation
  written from inbox-records.md.
- `crates/nido-inbox/relay/tests/spec_examples.rs` writes
  [generated/inbox-v1-http-examples.json](generated/inbox-v1-http-examples.json)
  from the protocol types, and fails if inbox-relay.md stops naming one of
  their fields.

Both fail when the committed file differs from what the code produces. After
an intended change:

```sh
(cd crates/nido-inbox && NIDO_SPEC_UPDATE=1 cargo test -p nido-inbox-core --test spec_vectors \
  && NIDO_SPEC_UPDATE=1 cargo test -p nido-inbox-relay --test spec_examples)
```

then update the documents' text to match.

## Versioning

The protocol is `nido-inbox/v1`: the version is in every key-derivation label,
the envelope magic (`NIB1`), the key bundle's `version` and the HTTP paths.
Rules are in [inbox-records.md](inbox-records.md#versioning).

## Related drafts in open pull requests

Each will be listed in the table above when it is merged:

- `sign-in-with-nido.md`: provider metadata, token format, pairwise ids, the
  alias pool, grants and revocation (#148).
- `sealed-mail-pq.md`: post-quantum sealing with X-Wing (#130).
- `oidc-app-data-key.md`: per-app encryption keys through Sign in with Nido
  (#133).
- `guardian-key-recovery.md`: guardian recovery of the root key (#136).
- `pq-signed-tokens-and-records.md`: ID tokens and name records signed with
  ML-DSA-65 (#139).
- `name-age-proof.md`: proving a name's age without naming it (#146).
