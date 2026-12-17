# Inbox relay and gateway HTTP API, draft v1

Two implementations speak this API: `nido-inbox-relay` (Rust, on any machine)
and the `nido-inbox-gateway` Cloudflare Worker, which hosts the relay in a
Durable Object next to the email handler. Clients find the relay through the
user's record; nothing hard-codes a Nido URL.

Conventions: tokens, hashes, ids and keys are lowercase hex; message blobs are
base64 in JSON and raw octets in a PUT body. Times are Unix seconds. Errors are
`{"error": "..."}` with 400, 401 (bad or missing token), 404, 409 or 413.

## Mailboxes

A mailbox is 32 random bytes. The relay stores `SHA-256(read token)` and
`SHA-256(write token)`, never the tokens, and compares them in constant time.

| Request | Auth | Body | Response |
|---|---|---|---|
| `PUT /v1/mailboxes/{id}` | none | `{"read_token_hash", "write_token_hash"}` | 201 `{}`. Same hashes again: 201. Different hashes: 409. |
| `POST /v1/mailboxes/{id}/messages` | `Bearer <write token>` | the sealed blob (≤ 2 MiB) | 201 `{"seq": n}` |
| `GET /v1/mailboxes/{id}/messages?since=n` | `Bearer <read token>` | | 200 `{"messages": [{"seq", "received_at", "blob"}]}`, every message with `seq > n`, in order |
| `POST /v1/mailboxes/{id}/ack` | `Bearer <read token>` | `{"up_to": n}` | 200 `{"deleted": k}`: messages with `seq ≤ n` are deleted |
| `DELETE /v1/mailboxes/{id}` | `Bearer <read token>` | | 200 `{"deleted": k}`: the mailbox and its `k` messages are gone; later writes get 404 |
| `PUT /v1/mailboxes/{id}/limit` | `Bearer <read token>` | `{"writes"?: n, "until"?: t}` | 200 `{}`: at most `n` more writes, none at or after unix time `t`. Past either limit a write gets 410 `{"error": "... already used"}` or `{"error": "... expired"}`. Used for [invite links](inbox-invites.md). |
| `GET /health` | none | | 200 `{"ok": true, "service", "mail_domain"?}` |

Sequence numbers start at 1 and never repeat within a mailbox. A message never
acknowledged is deleted 45 days after `received_at`.

The relay never sees plaintext, keys or names: only `(mailbox id, blob, time)`.

## Gateway

The routing table maps an alias's local part to `{mailbox_id, public_key,
status}` and nothing else. The gateway derives each mailbox's write token as
`HMAC-SHA256(gateway secret, "nido-inbox/v1/gateway-write" ‖ mailbox id)`.

| Request | Auth | Body | Response |
|---|---|---|---|
| `POST /v1/aliases` | admin | `{"local", "mailbox_id", "public_key"}` | 201 `{"address", "write_token_hash"}`; 409 if the alias exists or ever existed |
| `DELETE /v1/aliases/{local}` | admin | | 200 `{"status": "revoked"}` |
| `POST /v1/deliver?to=<address>` | admin | raw RFC 5322 message | 200 `{"outcome": "delivered", "seq"}` or `{"outcome": "rejected", "reason"}` |

The client creating an alias then registers the mailbox with the relay:
`PUT /v1/mailboxes/{id}` with its own read-token hash and the returned
`write_token_hash`.

`/v1/deliver` runs exactly the path inbound email takes. It exists to replay a
message for a live check without SMTP.

Admin is a stand-in: one shared bearer token (`ADMIN_TOKEN`), where the real
check is a Perch grant allowing the action on the user's account.

### Inbound email

For each message the Email Worker receives:

1. Normalise the envelope recipient (`message.to`): lower-case, require the
   mail domain, require a local part of `[a-z0-9-]{1,64}`.
2. Look up the route. Unknown, revoked or foreign → `setReject("5.1.1 Address
   does not exist")`; one answer for all three.
3. Read the raw message (`message.raw`), at most 1.5 MB, else
   `setReject("5.3.4 ...")`. It must have a header block, else
   `setReject("5.6.0 ...")`.
4. Seal it: HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
   ChaCha20-Poly1305, `info = "nido-inbox/v1/mail"`, `aad = alias address`.
   Envelope: `"NIB1" ‖ enc (32 bytes) ‖ ciphertext`.
5. Store the envelope in the mailbox with the derived write token.

The plaintext is not logged, stored or forwarded. Logs carry the local part and
the outcome.
