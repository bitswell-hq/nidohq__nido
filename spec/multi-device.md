# Multi-device messaging

How a second device joins the same person, and how that maps onto MLS once
1:1 moves to it (the recommendation in https://github.com/bitswell-hq/nidohq__nido/pull/152,
`reports/mls.md`: one leaf per device, one group per conversation).

The code reference is `crates/nido-inbox/messaging/src/link.rs` (module docs)
and `messenger.rs`; the gate test is `messaging/tests/devices.rs`.

## Today: Olm sessions per device pair

| Step | Who | What |
|---|---|---|
| 1 | new device | `link_card()`: a single-use card, kept for linking |
| 2 | existing device | `link_device(card, Transfer \| Fresh)`: seals an archive (contacts, settings, and with Transfer the history) under a fresh 32-byte key, puts it in a fresh mailbox in pieces of at most 1 MiB, then sends a link hello with the pair's mailboxes and the archive's mailbox, read token and key |
| 3 | new device | opens the archive and deletes it from the relay; sends back one single-use card per contact |
| 4 | existing device | passes each card to its contact as `device-added`, inside their session |
| 5 | contact | imports the card as another device of the same person and says hello to it |

From then on a message to a person goes to each of their devices (one
encryption per device), and each device sends its other devices a copy
(`sent`) of what it sends, including reactions, edits, deletes, timers and
read receipts, so read state follows across devices. Every device keeps its own
identity key; no session or key is copied. Removing a contact deletes the
mailboxes all their devices write to.

The choice of Transfer or Fresh is Signal's: a fresh device gets contacts and
settings but no history.

## With MLS

| Here | In MLS |
|---|---|
| A device's Olm account (identity key) | A leaf: its own HPKE and signature keys, a BasicCredential naming the person (Marmot binds it to the account key; we would bind it to the Nido account) |
| A link card | A KeyPackage of the new device, plus the transport details the card carries now |
| `device-added` sent to each contact | One Add commit per conversation group, made by any member device of that person; the Welcome goes to the new leaf |
| Fan-out (one encryption per device) and `sent` copies | Gone: one group message reaches every leaf, the sender's other devices included |
| The archive | Still needed: MLS gives a new member no past messages. The same sealed archive (key passed in the link session, or in an exporter-keyed envelope) carries history |
| Cards per contact for the new device | Gone: contacts need no new card; a commit adds the leaf to each group |
| Removing a contact | Remove proposals for all of their leaves, plus deleting the mailboxes as today |

Three things carry over unchanged: the Transfer/Fresh choice, the encrypted
archive on the relay, and the rule that a new device is introduced only from
inside a session (or group) the contact already trusts. The commit ordering
rule and KeyPackage pool `reports/mls.md` asks for are what the per-contact
cards and the link card do today.
