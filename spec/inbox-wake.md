# Inbox wake-ups, draft v1

A phone cannot hold a connection to the relay in the background. The relay
therefore asks a push service to wake the app, and the app then fetches as
it always does. The wake-up carries no content and nothing that names a
mailbox.

## Parties

| Party | Holds | Never sees |
|---|---|---|
| Relay | mailbox id → wake id | device tokens, which mailboxes share a device |
| Push gateway (Nido's notifier) | wake id → device token (APNs/FCM) | mailbox ids, senders, content |
| APNs / FCM | device token | wake ids, mailbox ids, content |

This is SimpleX's split between its message server and its notification
server.
- **The relay** cannot link mailboxes through a device token, because it
  never has one.
- **The notifier** can tell which wake ids belong to one device, but not
  which mailboxes they stand for.
- **The push** reaching Apple or Google is a bare wake-up.

## Relay API

| Request | Auth | Body | Response |
|---|---|---|---|
| `PUT /v1/mailboxes/{id}/wake` | `Bearer <read token>` | `{"wake_id": "<64 lowercase hex>"}` | 200 `{}`. It replaces an earlier wake id. |
| `DELETE /v1/mailboxes/{id}/wake` | `Bearer <read token>` | | 200 `{}` |

- **Who may register.** Only the mailbox's reader may register: a write token
  is refused with 401, and an unknown mailbox gets 404.
- **The wake id.** It is 32 random bytes the client chooses, a different one
  per mailbox. Two mailboxes with one wake id would be linked at the relay.
- **Rotation.** The client rotates a wake id by registering a new one.
- **Persistence.** Registrations are saved with the relay's state.

## Wake-up

Each time a message is stored in a mailbox with a wake id, the relay sends
the push gateway exactly this, after answering the request that stored it:

```
POST {push gateway}/v1/wake
Content-Type: application/json

{"wake_id": "<the mailbox's wake id>"}
```

This covers both a client `POST /messages` and gateway delivery.
- **Best effort.** A failed or slow push gateway never fails or delays
  storage. The app finds the mail at its next fetch anyway.
- **On receiving it,** the app fetches every mailbox it reads, not only one,
  so its fetch pattern does not reveal which mailbox woke it.

The relay is started with `--push-gateway <url>`. Without it, wake ids can be
registered but nothing is sent.

## Push gateway (not built here)

It holds `wake_id → device token` and sends APNs or FCM the minimum payload:
- **iOS:** a background notification (`content-available: 1`, no alert).
- **Android:** a high-priority data message with no data.

Registration with the push gateway is between the app and the gateway, over
its own TLS connection.
- The gateway should coalesce wake-ups per device, at most one per few
  seconds, which also blurs timing.
- Apple throttles background pushes. If they prove unreliable, an alert push
  is the fallback: it would be a Notification Service Extension that fetches
  and decrypts on the device, still with no content in the push.

## What it still reveals

- **Timing.** The relay knows when each mailbox receives mail, which it knows
  anyway. The push gateway learns when a device gets mail, which is new.
  Apple and Google learn that a device was woken, as for any app.
- **Linking at the gateway.** The push gateway can link the wake ids of one
  device. Wake ids carry no mailbox id, and a relay operator who also runs
  the push gateway could join the two tables. Run them apart, or rotate wake
  ids, if that matters.

## Gate

`cargo test -p nido-inbox-relay --test wake` runs five tests against a mock
push gateway that records every byte it receives:
- **One ping per put,** carrying exactly `{"wake_id": …}`. It holds no
  mailbox id, token, blob or sequence number, and the client then fetches
  the mail.
- **Separate ids:** separate mailboxes wake under separate ids.
- **Registration rules:** only the read token registers, and unregistered or
  deregistered mailboxes stay quiet.
- **A dead gateway** does not delay puts.
- **Inbound email** through the gateway path wakes too, with no alias,
  subject or mailbox id in the ping.
