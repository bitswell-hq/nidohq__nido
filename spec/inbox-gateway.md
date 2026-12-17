# Inbox gateway behaviour, v1

Status: **draft v1**, as built in `infra/inbox-gateway` (the Cloudflare
Email Worker) over `crates/nido-inbox/core` `gateway` (the same decisions,
compiled to wasm). The Rust relay's `--gateway` mode runs the same code
natively for offline use. Its HTTP API is in [inbox-relay.md](inbox-relay.md);
the formats it produces are in [inbox-records.md](inbox-records.md).

The gateway is the one place an inbound email is readable: for the length of
one call, between arrival and sealing. Everything below is about keeping that
moment short and that place small.

## Inbound email

Cloudflare Email Routing hands each message for an address on the mail
domain to the Worker's `email(message, env)` handler. For each message:

1. **Configured?** Without both secrets (`ADMIN_TOKEN`, 64 lowercase hex
   characters; `GATEWAY_KEY`, 64 or more) the handler throws and accepts
   nothing.
2. **Size**, from `message.rawSize`, before the body is read: over 1,500,000
   bytes → reject `5.3.4 Message too big for this address`.
3. **Recipient** (`message.to`, the envelope recipient): lower-cased,
   surrounding `<>` and whitespace dropped, the domain must be the mail
   domain, and the local part `[a-z0-9-]{1,64}` with no leading or trailing
   `-`.
4. **Route**: look up the local part in the routing table. A malformed
   address, a foreign domain, an unknown alias and a revoked alias all get
   the same answer: reject `5.1.1 Address does not exist`. A sender cannot
   tell them apart.
5. **Read and check** the raw message (`message.raw`). It must have a header
   block, or it is rejected with `5.6.0 Message could not be parsed`.
6. **Seal** it to the route's public key (envelope format in
   [inbox-records.md](inbox-records.md#sealed-envelope)), with fresh
   randomness from `crypto.getRandomValues`.
7. **Store** the envelope in the alias's mailbox with the mailbox's write
   token: the built-in relay (a Durable Object per mailbox), or with
   `RELAY_URL` set, `POST {RELAY_URL}/v1/mailboxes/{id}/messages`. If storing
   fails, the handler throws and the message is not accepted.
8. **Forget** the plaintext: the buffer holding the raw message is zeroed.

The sealed message is the raw message exactly as received, headers included.
The gateway adds nothing and filters nothing: no spam scoring, no content
scanning.

`POST /v1/deliver?to=<address>` (admin) runs steps 2 to 8 on a raw message
in the request body (the size from the body itself), with the same answers. It replays mail for a live check
without SMTP.

## What the gateway keeps

| Kept | Where | Never kept |
|---|---|---|
| Per alias: mailbox id, public key, `active`/`revoked` | Durable Object `routes` | who owns the alias, other aliases of the same user, tokens |
| Per mailbox: sealed envelopes, `seq`, `received_at`, read and write token hashes | Durable Object `mailbox:<id>` | plaintext, senders, subjects |
| Logs: `{"event": "deliver", "alias": "<local part>", "outcome", "reason" or "seq"}` | Workers logs | sender, subject, body, message size |

The gateway key is a Worker secret. It derives every mailbox's write token
(HMAC-SHA256, see [inbox-records.md](inbox-records.md#labels)), so no token is
stored.

## Aliases

- **Create** (`POST /v1/aliases`, admin): the client sends the local part,
  a mailbox id and the alias public key it derived. The gateway stores the
  route and returns the write token's hash for the client to register with
  the relay. A local part that exists, or ever existed, is refused with 409.
- **Revoke** (`DELETE /v1/aliases/{local}`, admin): one storage write sets
  the route to `revoked`. From then on, mail to it gets `5.1.1`. A message
  already past the lookup when the revoke lands is still delivered, sealed.
  Mail already received stays in the mailbox. The route is kept as a
  tombstone, so the address is never issued again.

The admin check is one shared bearer credential in this version, a
stand-in. The design replaces it with a grant on the user's account that
allows that one action on that one alias (Perch grants).

## Retention

Each mailbox deletes a message on ACK (`seq ≤ up_to`) and otherwise 45 days
after `received_at`, by a Durable Object alarm set for the oldest message.

## Routing mail to the gateway

On Cloudflare, Email Routing must send the mail domain's addresses to the
Worker. On an apex domain one catch-all rule does it. On a subdomain
(`mail.nido.fyi` today) Cloudflare offers only literal rules, one per
address, so creating an alias also adds its rule. The gateway behaves the
same either way: it rejects every address it does not route. See
[NAMES.md](../NAMES.md) for the production domain.

## Limits

| Limit | Value |
|---|---|
| Message the gateway seals | 1,500,000 bytes (`5.3.4` above) |
| Envelope a relay stores | 2 MiB |
| Local part | 64 bytes |
| Retention without ACK | 45 days |
