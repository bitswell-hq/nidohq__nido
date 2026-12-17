# Sign in with Nido (draft, v1)

Nido is an OpenID Connect provider. An app signs a user in with the
authorization code flow and PKCE, gets a signed ID token with a per-app
(pairwise) user id, and an email address: a fresh hidden alias by default,
or the user's name address if they choose. Mail to either lands sealed in
the user's Nido inbox. The app's access is a grant on the user's account;
revoking it switches the alias off and ends the app's session.

Any OIDC client library works; Nido needs no app-specific code. Reference
code: `infra/signin-provider/` (provider), `crates/nido-inbox/signin/` (the
device side), `examples/demo-notes/` (an app using the stock `openid-client`).

Terms follow [OpenID Connect Core 1.0], [RFC 6749] and [RFC 7636]. MUST and
SHOULD are as in RFC 2119.

## Endpoints

All paths are relative to the issuer (`https://nido.fyi` in production; the
local demo uses `http://localhost:<port>`).

| Path | Method | Purpose |
|------|--------|---------|
| `/.well-known/openid-configuration` | GET | Provider metadata (OIDC Discovery 1.0) |
| `/.well-known/jwks.json` | GET | Public signing keys (RFC 7517 JWK Set) |
| `/authorize` | GET | Authorization endpoint; renders passkey sign-in and consent |
| `/token` | POST | Token endpoint: `authorization_code`, `refresh_token` |
| `/userinfo` | GET, POST | UserInfo endpoint (Bearer access token) |
| `/account` | GET | The user's list of apps, with revoke |

## Provider metadata

```json
{
  "issuer": "https://nido.fyi",
  "authorization_endpoint": "https://nido.fyi/authorize",
  "token_endpoint": "https://nido.fyi/token",
  "userinfo_endpoint": "https://nido.fyi/userinfo",
  "jwks_uri": "https://nido.fyi/.well-known/jwks.json",
  "scopes_supported": ["openid", "email", "offline_access"],
  "response_types_supported": ["code"],
  "response_modes_supported": ["query"],
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "subject_types_supported": ["pairwise"],
  "id_token_signing_alg_values_supported": ["ES256"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
  "code_challenge_methods_supported": ["S256"],
  "claims_supported": ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce",
                       "email", "email_verified", "nido_hidden_email"],
  "request_parameter_supported": false,
  "request_uri_parameter_supported": false,
  "claims_parameter_supported": false
}
```

- Only the code flow. No implicit or hybrid flow, no `id_token` from the
  authorization endpoint.
- PKCE is required, `S256` only. A request without `code_challenge`, or with
  `plain`, is refused with `invalid_request`.
- Subjects are always pairwise. There is no public subject type.

## JWK Set

One entry per active signing key, public parts only:

```json
{ "keys": [ { "kty": "EC", "crv": "P-256", "x": "…", "y": "…",
              "kid": "test-6da81116818f", "alg": "ES256", "use": "sig" } ] }
```

During a key rotation the set holds the old and the new key; tokens name
theirs in `kid`. A post-quantum algorithm is a later addition next to
ES256, not a replacement, so existing clients keep working.

## Authorization request

`GET /authorize` with:

| Parameter | Required | Notes |
|-----------|----------|-------|
| `response_type` | yes | `code` |
| `client_id` | yes | A registered app |
| `redirect_uri` | yes | Exact match with a registered URI |
| `scope` | yes | Must include `openid`; `email` and `offline_access` are accepted |
| `code_challenge` | yes | BASE64URL(SHA-256(verifier)), 43 characters |
| `code_challenge_method` | yes | `S256` |
| `state` | recommended | Returned unchanged |
| `nonce` | recommended | Copied into the ID token |
| `prompt` | no | `none` is refused with `login_required`: Nido always asks for the passkey |

`request` and `request_uri` are refused with `request_not_supported`.

An unknown `client_id` or unregistered `redirect_uri` gets an error page,
never a redirect. Other errors redirect to `redirect_uri` with `error`,
`error_description` and `state` (RFC 6749 4.1.2.1).

### What the user sees

1. **Passkey.** A WebAuthn assertion for the issuer's relying party id, with
   user verification required. Credentials are discoverable, so the user
   never types a name.
2. **Consent.** The app's name and what it will get: a private user id for
   this app only, and an email address. Two choices, the first preselected:
   - **Hide my email** — a new alias, shown in full (e.g.
     `wise-seal-36@mail.nido.fyi`), made for this app only.
   - **Share my name address** — `<name>@mail.nido.fyi`.

   If the user already has an active grant for this app, the consent shows
   the address the app already has and reuses the grant: the app gets the
   same alias and the same user id as before.
3. **Return.** Nido creates the alias if one was chosen, records the grant,
   and redirects to `redirect_uri?code=…&state=…`.

## Token endpoint

`POST /token`, `application/x-www-form-urlencoded`, client authenticated
with `client_secret_basic` or `client_secret_post`.

**Code exchange** (`grant_type=authorization_code`): `code`,
`redirect_uri` (must equal the authorization request's), `code_verifier`.
Codes are single-use and live 120 seconds. The provider MUST consume a code
atomically, so that two concurrent exchanges cannot both succeed.

**Refresh** (`grant_type=refresh_token`): `refresh_token`. Refresh tokens
rotate: each use returns a new one and spends the old. Every refresh checks
the grant; a revoked grant gives `invalid_grant`.

Response (both grants):

```json
{
  "access_token": "…",
  "token_type": "Bearer",
  "expires_in": 600,
  "refresh_token": "…",
  "id_token": "eyJhbGciOiJFUzI1NiIs…",
  "scope": "openid email offline_access"
}
```

Access and refresh tokens are opaque, 256 random bits, stored by the
provider as their SHA-256. A refresh token is issued on every grant, as Sign
in with Apple does; the grant, not the token's lifetime (30 days), is what
ends a session.

Errors are RFC 6749 5.2 JSON: `invalid_client` (401), `invalid_grant`,
`unsupported_grant_type`, `invalid_request` (400).

## ID token

A JWS in compact form (RFC 7515), signed with ES256 (ECDSA P-256 and
SHA-256, RFC 7518 3.4).

Header:

```json
{ "alg": "ES256", "kid": "test-6da81116818f", "typ": "JWT" }
```

Claims:

| Claim | Value |
|-------|-------|
| `iss` | The issuer, exactly as in the metadata |
| `sub` | Pairwise subject for this app's sector (below): 43 base64url characters |
| `aud` | The app's `client_id` |
| `iat`, `exp` | Issued at; expires 600 seconds later |
| `auth_time` | When the user's passkey was checked |
| `nonce` | The authorization request's `nonce`, when it had one (code exchange only) |
| `email` | The hidden alias or the name address the user chose |
| `email_verified` | Always `true`: Nido routes the address itself |
| `nido_hidden_email` | `true` when `email` is a hidden alias |

Example payload (from the local end-to-end run):

```json
{
  "iss": "http://localhost:18787",
  "sub": "t6tIIuWFVzfbot17_V-kRIjvYotbnvMRzgEpX_oabNo",
  "aud": "demo-notes",
  "iat": 1797488652,
  "exp": 1797489252,
  "auth_time": 1797488652,
  "nonce": "mGKAx5h7t81gu17yhAHWE_9Au14lbx9EJHZHUARFEBY",
  "email": "wise-seal-36@mail.nido.fyi",
  "email_verified": true,
  "nido_hidden_email": true
}
```

Refreshed ID tokens carry the same `sub`, `email` and `auth_time`, and no
`nonce`.

The UserInfo endpoint returns `sub`, `email`, `email_verified` and
`nido_hidden_email` for a valid access token whose grant is active, and
`401` with `WWW-Authenticate: Bearer error="invalid_token"` otherwise.

## Pairwise subjects

```
sub = BASE64URL( HMAC-SHA256( pairwise_secret,
        lp("nido-signin/v1/pairwise-sub") ‖ lp(sector) ‖ lp(account_id) ) )
lp(x) = u32_be(len(utf8(x))) ‖ utf8(x)
```

- `sector` is the app's `sector_identifier` if registered, otherwise the
  host (with port) of its first redirect URI (OIDC Core 8.1). Apps on one
  host share a subject; apps on different hosts get unrelated ones.
- `account_id` is the provider's internal id for the account, never the
  name.
- `pairwise_secret` is a provider secret. Rotating it changes every
  subject, so it is not rotated casually.

## Addresses and the alias pool

The email claim is one of the user's addresses on the shared mail domain
(`mail.nido.fyi`): their **name address** (`<name>@`) or a **hidden alias**
(`<adjective>-<animal>-<NN>@`). Both are ordinary gateway routes whose mail
is sealed with HPKE to a key only the user's devices hold
(`spec/inbox-relay.md`, `crates/nido-inbox/core`).

The provider cannot make those keys: they derive from the user's root key.
So the user's device makes a **pool** ahead of time and uploads only its
public half:

```json
{
  "version": 1,
  "mail_domain": "mail.nido.fyi",
  "entries": [
    { "local": "wise-seal-36",
      "mailbox_id": "<64 hex>",
      "public_key": "<64 hex: X25519 HPKE public key>",
      "read_token_hash": "<64 hex: SHA-256 of the relay read token>" }
  ]
}
```

Each entry's mailbox id is 32 random bytes; its key pair and read token
derive from the root key and the mailbox id as for any alias. When the user
consents to a hidden alias, the provider takes the next entry and:

1. `POST {gateway}/v1/aliases` `{local, mailbox_id, public_key}` → the
   gateway's write-token hash for that mailbox;
2. `PUT {relay}/v1/mailboxes/{mailbox_id}` `{read_token_hash,
   write_token_hash}`.

The device knows every mailbox in its pool, so it reads the new alias's mail
without being told which entry was used. The name address is the pool's
first entry, routed under `<name>` at account creation. This is the
one-time-prekey pattern: public material the server hands out while the
owner is offline.

A pool entry is used once. Revoked aliases are never reissued (the gateway
refuses a route that ever existed). When the pool runs out, consent to a
hidden alias fails until the device uploads more.

## Grants and revocation

A grant records: the account, the app, the scope, the email given, the
alias's local part (if hidden), and a status, `active` or `revoked`.

- One active grant per account and app. Signing in again while it is active
  reuses it.
- Every code exchange, refresh and UserInfo call checks the grant. Grants,
  codes and tokens live in a strongly consistent store (one Durable Object
  in the reference provider), so a revocation holds everywhere at once.
- **Revoke** (from `/account`): the grant becomes `revoked` first, so the
  app's refresh tokens fail from that moment even if the gateway is
  unreachable; then the alias is switched off at the gateway
  (`DELETE {gateway}/v1/aliases/{local}`), which is idempotent and is
  retried on the next revoke call if it failed. From then on mail to the
  alias bounces `5.1.1`, exactly like an address that never existed.
- Revoking an app that got the name address does not touch the name
  address, which other people use.
- Signing in to the same app after revoking is a new consent and a new
  grant: a new alias. The app sees a new email; the subject stays the same,
  because it depends only on the account and the sector.

The grant is meant to be a Perch grant on the user's smart account, checked
on chain or against a Perch indexer. Until then the provider keeps grants
itself (the mock grant checker below).

## Stand-ins in this version

| Piece | Here | Real thing |
|-------|------|------------|
| Signing key | A P-256 key in a Worker secret; its `kid` starts with `test-` and every page shows a TEST KEYS banner | A key in a managed key store, rotated through the JWK Set |
| Grant checker | Grants in the provider's KV store | Perch grant on the user's smart account |
| Name registry | Names in the provider's KV store | Nido names on Stellar |
| App registry | A JSON list in a Worker secret | Registration with review |
| Mail from the app | `wrangler dev`'s local email endpoint, into the gateway Worker's `email()` handler | SMTP to `mail.nido.fyi` through Cloudflare Email Routing |
| Device | `nido-signin-device` with the labelled test PRF | The Nido apps, with the passkey's PRF |

The provider refuses to run without `TEST_STAND_INS=1` until the Perch grant
checker exists.

[OpenID Connect Core 1.0]: https://openid.net/specs/openid-connect-core-1_0.html
[RFC 6749]: https://www.rfc-editor.org/rfc/rfc6749
[RFC 7636]: https://www.rfc-editor.org/rfc/rfc7636
