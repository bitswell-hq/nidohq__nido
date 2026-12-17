# Sign in with Nido: the provider

An OpenID Connect provider Worker. Apps sign users in with the authorization
code flow and PKCE; users sign in with a passkey and choose what the app
gets: a hidden email alias (the default) or their name address. Mail to
either lands sealed in their Nido inbox. Revoking an app in the Nido account
page switches its alias off and refuses its refresh tokens.

The protocol, metadata and token format: [`spec/sign-in-with-nido.md`](../../spec/sign-in-with-nido.md).

## Pieces

| Piece | Where |
|-------|-------|
| Provider Worker (this directory) | `src/index.ts` routes; `oidc.ts` metadata, PKCE, pairwise `sub`, ID tokens (`jose`); passkeys via `@simplewebauthn/server`; `grants.ts` the grant checker; `gateway.ts` the alias gateway and relay calls |
| The user's device | `crates/nido-inbox/signin`: the alias pool and the inbox reader; `nido-signin-device` CLI |
| Demo Notes, a made-up app | `examples/demo-notes`: stock `openid-client`, no Nido code |
| Alias gateway + relay | The Email Worker `infra/inbox-gateway` (or, offline, `crates/nido-inbox/relay` in `--gateway` mode) |

## Run

```sh
npm install                          # here, and in examples/demo-notes
npm test                             # unit tests
npm run typecheck
node e2e/run.mjs --artifacts <dir>   # the whole flow in headless Chromium
node e2e/run.mjs --serve             # start everything and wait, for a live demo
```

`e2e/run.mjs` builds the device CLI (`--features test-stand-ins`) and the
gateway Worker's wasm, writes fresh test secrets (`scripts/dev-secrets.mjs`),
starts the gateway Worker and the provider under `wrangler dev` and Demo
Notes on ports 18790, 18787 and 13000 (`SIWN_*_PORT` to change), then drives
Chromium with a CTAP2 virtual authenticator through sign-up, sign-in, the
welcome email, revocation, the refused refresh and the bounce. Demo Notes'
mail enters through the Worker's `email()` handler (wrangler's local email
endpoint), as SMTP would. `SIWN_GATEWAY=relay` runs the relay's offline
gateway mode instead. Screenshots, logs and `summary.json` go to the
artifacts directory.

## Stand-ins

The Worker refuses to start without `TEST_STAND_INS=1`: grants are checked
by a mock (records in the provider's Durable Object) until the Perch grant checker exists, and the
signing key is a labelled test key (`kid` starts with `test-`). Every page
shows a TEST KEYS banner. Demo Notes hands its mail to the gateway
Worker's local email endpoint, standing in for SMTP to the mail domain.
Nothing here is deployed: there is no route in `wrangler.toml`.
