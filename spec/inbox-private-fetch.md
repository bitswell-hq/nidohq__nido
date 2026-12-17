# Private fetch, draft v1

A relay that serves a mailbox learns two things whenever the owner fetches:
who is asking (their network address) and which mailbox they ask about.
Together those link a person to their mailboxes, and so to the aliases behind
them. Private fetch splits the two across two relays:

| | Sees the client's address | Sees the mailbox id and token |
|---|---|---|
| Relay A (forwarding relay) | yes | no: one opaque encapsulated request per call |
| Relay B (the mailbox's relay) | no: every connection comes from A | yes, as for a direct request |

This is Oblivious HTTP (RFC 9458) carrying Binary HTTP (RFC 9292) requests.
The implementation is the `ohttp` and `bhttp` crates:
- **KEM:** DHKEM(X25519, HKDF-SHA256).
- **KDF and AEAD:** HKDF-SHA256 with ChaCha20-Poly1305, or AES-128-GCM.

Relay B is the mailbox API unchanged: an opened request is served exactly as
if it had arrived directly, tokens included.

## Wire

| Relay | Request | Body | Response |
|---|---|---|---|
| B | `GET /v1/ohttp/keys` | | `application/ohttp-keys`: the key configuration list |
| B | `POST /v1/ohttp` | `message/ohttp-req` | `message/ohttp-res`; 400 if it does not open |
| A | `GET /v1/ohttp-relay/keys` | | B's key configuration, fetched from B |
| A | `POST /v1/ohttp-relay` | `message/ohttp-req` | B's response bytes, as B sent them |

- **Inside the encapsulation** is a Binary HTTP request for any mailbox call:
  - `PUT /v1/mailboxes/{id}`;
  - `POST /v1/mailboxes/{id}/messages`;
  - `GET /v1/mailboxes/{id}/messages?since=n`;
  - `POST /v1/mailboxes/{id}/ack`.

  It carries `authorization` and `content-type` headers. The Binary HTTP
  answer carries the usual status and JSON.
- **Relay A** forwards the body and nothing else: none of the client's
  headers and no `Forwarded` or `Via` header. It does not hold the
  relay's state lock while waiting for B.
- **Switching it on:**
  - `nido-inbox-relay --oblivious-gateway` (relay B);
  - `nido-inbox-relay --oblivious-relay <B's URL>` (relay A);
  - `--access-log <file>` on either keeps one line per request.
- **Client:** `nido_inbox_relay::oblivious::ObliviousMailbox` is a
  `MailboxClient`. It opens one plain connection to relay A per call and
  sends only `Host`, `Content-Type` and `Content-Length`.

## Proof

`cargo test -p nido-inbox-relay --test private_fetch -- --nocapture` runs
two relays on loopback and prints their access logs. One run (the mailbox id
is shortened here):

```
relay A access log:
  peer=127.0.0.1:52129 GET /v1/ohttp-relay/keys forwarded 0 bytes -> 200
  peer=127.0.0.1:52131 POST /v1/ohttp-relay forwarded 358 bytes -> 200
  peer=127.0.0.1:52133 POST /v1/ohttp-relay forwarded 301 bytes -> 200
  peer=127.0.0.1:52135 POST /v1/ohttp-relay forwarded 301 bytes -> 200
  peer=127.0.0.1:52137 POST /v1/ohttp-relay forwarded 260 bytes -> 200
  peer=127.0.0.1:52139 POST /v1/ohttp-relay forwarded 289 bytes -> 200
relay B access log:
  peer=127.0.0.1:52130 GET /v1/ohttp/keys -> 200
  peer=127.0.0.1:52132 POST /v1/ohttp inner PUT /v1/mailboxes/023f3720…3638 -> 201 -> 200
  peer=127.0.0.1:52134 POST /v1/ohttp inner POST /v1/mailboxes/023f3720…3638/messages -> 201 -> 200
  peer=127.0.0.1:52136 POST /v1/ohttp inner POST /v1/mailboxes/023f3720…3638/messages -> 201 -> 200
  peer=127.0.0.1:52138 POST /v1/ohttp inner GET /v1/mailboxes/023f3720…3638/messages -> 200 -> 200
  peer=127.0.0.1:52140 POST /v1/ohttp inner POST /v1/mailboxes/023f3720…3638/ack -> 200 -> 200
```

The client's connections came from ports 52129, 52131 and so on. The test
asserts four things:
- Every line in A's log has one of the client's addresses, and none has the
  mailbox id or a token.
- Every opened request in B's log names the mailbox.
- No line in B's log has a client address.
- The mail is on B and not on A.

Three more tests check the rest:
- **Tokens decide as before:** a write token cannot read, and an unknown
  mailbox gets 404.
- **A forwards only the bytes,** against a recording stand-in for B: the
  client's User-Agent, Cookie and X-Forwarded-For never arrive.
- **Bad input and disabled relays:** a request that does not open gets 400,
  and neither route exists on a relay without the flags.

## Limits

- **Two operators, or none of this matters.** If one party runs both relays,
  or A and B share logs, they can join the two halves by time. Relay A
  should be run by someone other than the mailbox's relay: a second
  provider, or a public Oblivious HTTP relay service.
- **Timing and size.** A sees when the client fetches and how large each
  sealed request and answer is. B sees that a mailbox was fetched at that
  moment. Padding responses to fixed sizes and fetching every mailbox
  together, on a schedule, shrink what timing reveals. B still learns which
  mailboxes are fetched together, unless each call goes on its own
  schedule.
- **Key consistency.** The client fetches B's keys through A. A malicious B
  could hand each client a different key configuration and tell them apart
  that way. Publishing B's key configuration in the user's Nido record, or
  checking that every relay serves the same configuration, closes this.
- **Write path.** Senders who put to a mailbox can go through A in the same
  way, using `ObliviousMailbox::put`. The gateway writes to the relay
  directly.
- **Transport.** A and B speak plain HTTP here. Deployed, both legs are TLS.
  The encapsulation already hides the request from A, and TLS hides the
  rest from the network.
