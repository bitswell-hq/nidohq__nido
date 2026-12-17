# Invite links, draft v1

An invite link is a one-use contact card with a deadline. The first person
to open it becomes the inviter's contact. Everyone after them is refused, and
so is everyone once the deadline passes. The relay enforces both limits on
the card's intro mailbox at the moment someone uses the link, so a second
use fails even before the inviter has read the first answer.

```sh
nido-inbox msg invite --expires-in-secs 86400   # alice: prints nido-invite1:...
nido-inbox msg accept nido-invite1:...          # bob: alice is now a contact
nido-inbox msg read                             # alice: "new contact: bob"
```

## Format

`nido-invite1:` followed by unpadded base64url of:

```text
8       deadline, unix seconds, big-endian
u16 len ‖ the inviter's name (UTF-8, may be empty)
...     the contact card's bytes, exactly as after `nido-card1:`
```

The card is the messaging card: identity key, one-time key, relay, intro
mailbox, its write token, the intro mailbox key, and the hash of the reply
read token. The link carries the same secrets as a card, so it belongs in a
message to one person, not a public post.

## Flow

1. **Making the link** (`Messenger::create_invite`): a card as usual, then
   `PUT /v1/mailboxes/{intro}/limit` with `{"writes": 1, "until": deadline}`.
   This needs the intro mailbox's read token, which only the inviter holds.
   If the relay refuses, the card is withdrawn and no link is printed.
2. **Opening the link** (`Messenger::accept_invite`):
   1. The joiner refuses a link past its deadline by its own clock.
   2. Otherwise it is the card import: open a session, register the pair's
      mailboxes, and post the hello to the intro mailbox.
   3. The relay takes that one write. Any later write gets 410: the joiner
      sees "this invite link was already used", or "has expired" if the
      deadline passed first. The joiner undoes the half-made contact.
3. **The inviter reads** (`msg read`): the hello becomes a contact and the
   intro mailbox is deleted, as for any card. An invite nobody used by its
   deadline is dropped and its mailbox deleted.

## What each side can and cannot do

- **The relay** sees one write to a mailbox with a limit. It cannot tell an
  invite from any other mailbox with a limit, or who invited whom.
- **Someone who intercepts the link** can use it first. They then become the
  contact, and the intended person is refused, which they notice. The
  inviter sees the hello's name and the contact's key fingerprint
  (`msg contacts`) before trusting it. Binding the name to a Nido name
  record is the next step.
- **The inviter** can withdraw an unused link by deleting the intro mailbox.

## Gate

`cargo test -p nido-inbox-cli --features test-stand-ins --test invites --
--nocapture` runs four inbox homes against a local relay:
1. Alice makes a link, and Bob opens it.
2. Carol opens the same link at once and is refused ("already used"),
   before Alice has read anything.
3. Alice reads, sees "new contact: bob", and they exchange messages.
4. Carol is still refused after that.
5. Dave opens a second link after its one-second deadline and is refused
   ("expired"). Neither Carol nor Dave ends up with a contact.

More tests check each part:

| Test | Where | What it shows |
|---|---|---|
| `a_write_limit_allows_that_many_puts_before_the_deadline` | core relay store | one write allowed, then `UsedUp`; a write at the deadline is `Expired`; only the read token sets limits |
| `write_limits_over_http_refuse_a_second_put_and_a_late_one` | relay over HTTP | the same refusals over HTTP, as 410 |
| `an_invite_seeds_one_contact_and_the_relay_refuses_a_second_use` | messaging | the first contact is seeded, and the second use is refused before the inviter reads |
| `the_relay_refuses_an_invite_after_its_deadline` | messaging | with the relay's clock past the deadline and the joiner's not, the relay refuses |

## With a Nido name, on testnet

`scripts/invite-name-testnet.sh` runs the invite on top of name records. It
uses throwaway keys funded by friendbot and a scratch Stellar config. The
relay and inboxes are local.
1. Bob registers a random name on Nido's testnet name registry and publishes
   his inbox record next to it.
2. Bob opens Alice's one-use link under that name. Carol, opening it next, is
   refused.
3. Alice reads "new contact: <name>", looks the name up on chain (owner and
   record match), and mails Bob through the record. Bob reads it.
4. They exchange a message.
5. The script clears the record and releases the name, so the shared
   registry is left as it was (`--keep` leaves them up).

## Next

- **Name invitations, as a protocol step.** On testnet today the joiner
  reserves the name with their own key (below). Next, the invite itself
  would carry a sponsor's grant to register one, so a new user gets a name
  without funding an account.
- **Group invites.** Groups have their own invite links, which admit any
  number of people up to a count (`nido-inbox group invite`). They could use
  the same relay write limit on their drop mailbox.
