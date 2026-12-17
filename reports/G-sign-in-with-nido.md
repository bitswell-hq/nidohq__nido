# G: Sign in with Nido

Status: **green**. A browser test signs into Demo Notes with a passkey
(virtual authenticator), the welcome email lands sealed in the inbox and
opens on the device, and revoking Demo Notes bounces the next email and
refuses refresh. 19 of 19 checks; screenshots, logs and `summary.json` in
`artifacts/G-sign-in-with-nido/`.

## Working

- **OIDC provider** (`infra/signin-provider`, a Worker under `wrangler
  dev`): discovery and JWKS at the standard paths, authorization code flow
  with PKCE (S256 required), ES256 ID tokens via `jose`, pairwise `sub`,
  rotating refresh tokens, UserInfo. Passkey sign-in and sign-up via
  `@simplewebauthn/server`. State in one Durable Object, so codes are taken
  once and revocation is immediate.
  Proof: `(cd infra/signin-provider && npm test && npm run typecheck)`.
- **Consent with the hidden-alias default**: the app gets a private user id
  and either a new alias (preselected) or the name address; signing in again
  while the grant stands reuses it.
  Proof: `node infra/signin-provider/e2e/run.mjs` (checks "consent: hidden
  alias is the default", "Demo Notes got the hidden alias").
- **Alias creation through the core and the gateway**: the user's device
  derives an alias pool from its root key (`crates/nido-inbox/signin`) and
  uploads public halves only; at consent the provider routes the next entry
  at the gateway and registers its mailbox with the relay.
  Proof: `(cd crates/nido-inbox && cargo test -p nido-inbox-signin)`.
- **Welcome mail through the gateway Worker's `email()` handler** (the
  morning kit's `infra/inbox-gateway` under `wrangler dev`, mail in through
  its local email endpoint as SMTP would), sealed on arrival; the stored blob
  holds no subject or body; the device opens it with the alias key. Demo
  Notes holds no gateway credential. Also green against the relay's offline
  gateway mode: `SIWN_GATEWAY=relay node infra/signin-provider/e2e/run.mjs`.
  Proof: e2e checks "the relay holds it sealed", "device opens the welcome
  email with the alias key".
- **Revocation**: the grant is revoked, then the alias. Refresh gives
  `invalid_grant`; the next email bounces `5.1.1`; a new sign-in offers a
  fresh alias and never the revoked one.
  Proof: e2e checks "refresh is refused with invalid_grant", "the next email
  to the alias bounces".
- **Stock client**: Demo Notes (`examples/demo-notes`) is `openid-client`
  6 with discovery, PKCE, state and nonce; no Nido code.
- **Live demo mode**: `node infra/signin-provider/e2e/run.mjs --serve`
  starts the gateway, the provider and Demo Notes and prints the URLs, for
  a run with a real browser and passkey.
- **Spec**: `spec/sign-in-with-nido.md` (metadata, request and token
  formats, ID token claims, pairwise derivation, the alias pool, grants and
  revocation); seams 14 to 20 in `spec/SECURITY-SEAMS.md`.

## Could work

- **Provider in Rust (workers-rs)**. The ID token, pairwise `sub` and PKCE
  parts port directly (`jsonwebtoken` with its `rust_crypto` backend builds
  for wasm). What has no maintained wasm-ready crate is the WebAuthn relying
  party: `webauthn-rs` needs OpenSSL, and the pure-Rust alternatives are
  young single-author crates. A Rust Worker would need a JS shim for the
  passkey check, or a crate we trust less. So the provider is TypeScript,
  like the repo's other Workers, and the Rust core keeps the keys.
- **Deploy**: no route in `wrangler.toml` yet. Needs a real signing key,
  the Perch grant checker, and the gateway Worker's admin API.
- **Perch grants**: `GrantChecker` is the seam; `MockGrantChecker` keeps
  grants in the provider's own store.

## Dead ends

None hit.

## Stand-ins

Behind `TEST_STAND_INS=1` (the Worker refuses to start without it) and the
`test-stand-ins` Cargo feature: the signing key (`kid` `test-…`), the mock
grant checker, the name registry in the provider's store, the device's test
PRF, and Demo Notes handing mail to `wrangler dev`'s local email endpoint
instead of SMTP. Every provider page shows a TEST KEYS banner.

## Repo fit

- Only one kit file changes outside docs: `crates/nido-inbox/Cargo.toml`
  gains the `signin` workspace member, in its own commit. Core, relay and
  gateway code are untouched.
- `infra/signin-provider` and `examples/demo-notes` are standalone npm
  packages with their own lockfiles, like `infra/nido-resolver`; neither
  joins the root npm workspace.
