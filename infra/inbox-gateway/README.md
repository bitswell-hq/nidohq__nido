# nido-inbox-gateway

The Cloudflare Email Worker for `mail.nido.fyi`. Email Routing's catch-all
rule for the mail subdomain hands every message to `email()`, which:

1. normalises the recipient and looks up its route (alias → mailbox id +
   public key, nothing else);
2. rejects unknown and revoked aliases with the same `5.1.1` answer;
3. seals the raw message to the alias's key with HPKE, in Rust compiled to
   wasm (`crates/nido-inbox/gateway-wasm`);
4. stores only the sealed envelope in the alias's mailbox.

The Worker also serves the relay API, so clients fetch sealed mail from it.
It serves the admin API too, for creating and revoking aliases and replaying
a message. Both are in `spec/inbox-relay.md`. Storage is one Durable Object
class, `InboxStore`.

| Setting | Kind | Meaning |
|---|---|---|
| `MAIL_DOMAIN` | var | `mail.nido.fyi` |
| `RELAY_URL` | var, optional | store sealed mail on an external relay instead of the built-in one |
| `ADMIN_TOKEN` | secret | 64 hex: bearer for alias changes and replays (stands in for a Perch grant check) |
| `GATEWAY_KEY` | secret | 64+ hex: the key mailbox write tokens derive from |

## Develop and test

```sh
npm ci
npm test        # builds the wasm, runs wrangler dev, sends the .eml fixtures
npm run dev     # wrangler dev on :8787; mail in with POST /cdn-cgi/local/email?from=..&to=..
```

`npm test` runs `nido-inbox check-gateway` (the same suite the live check
uses) against `wrangler dev`. Ten `.eml` files go through the real `email()`
handler. Every stored blob must be a sealed envelope that opens only with
its alias's key, to the exact bytes sent, and a revoked alias must bounce
like an unknown one.

Deploying is `MORNING.md` at the repository root.
