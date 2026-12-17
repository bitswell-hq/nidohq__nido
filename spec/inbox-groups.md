# Group chats on MLS, draft v1

Group conversations for Nido inboxes:
- **Protocol:** MLS (RFC 9420), through the `openmls` crate, with suite
  0x0001 (X25519, AES-128-GCM, SHA-256, Ed25519).
- **Transport:** the inbox relay's mailboxes. The relay needs no change.
- **Code:** the `nido-inbox-groups` crate, with the `nido-inbox group`
  commands as its CLI.

## Model

| Piece | What it is | Who holds what |
|---|---|---|
| Room | one relay mailbox per group | every member: its read and write tokens |
| Envelope | `E ‖ nonce ‖ ChaCha20-Poly1305(epoch key, MLS message)` | the epoch key is the MLS exporter for `nido/group-envelope/v1`, so only members of that epoch have it |
| Invite link | `nido-group:` + base64url JSON: relay, drop mailbox, its write token, HPKE public key, expiry | anyone with the link can ask to join; only the inviter can open the requests |
| Welcome mailbox | a joiner's own mailbox | the joiner reads it; the inviter gets its write token in the sealed request |
| State | `<home>/groups.sealed`: openmls' key store plus group records, XChaCha20-Poly1305 under `HKDF(root, nido-inbox/v1/groups-state)` | this device |

- **Ordering.** Commits and messages go to the room once. Everyone reads
  from their own cursor, so the relay's sequence numbers are the group's
  total order.
- **Own posts.** Each member skips their own posts, by sequence number,
  because MLS does not decrypt your own messages.
- **Late messages.** `max_past_epochs` is 2, so a message sent just before
  a commit still opens after it.

## Flows

**Create.** A new signing key and credential for this group, an MLS group,
and a fresh room.

**Invite** (the creator only):
- The creator makes a drop mailbox and an HPKE key pair, seeded from 32
  random bytes and kept in the state.
- The link carries the drop mailbox, its write token and the public key. It
  is good until a deadline (default 7 days) and, optionally, for a number of
  uses.

**Join.** The joiner:
1. Checks the link's expiry.
2. Makes a signing key and a KeyPackage.
3. Creates a welcome mailbox.
4. Seals `{name, KeyPackage, welcome mailbox, its write token}` to the
   invite key, using the inbox's HPKE sealer with associated data
   `nido-inbox/v1/group-invite`.
5. Drops the request in the drop mailbox.

The relay sees an opaque blob in a mailbox and cannot tell which group it is
for.

**Add** (the creator):
1. Read the room, so the commit is made on the current epoch.
2. Open every request on the group's links. Refuse the ones that arrived
   after the link expired (by the relay's timestamp), that exceed its uses,
   or whose KeyPackage does not validate.
3. Admit the rest in one commit, posted to the room.
4. Post each joiner the Welcome and then, inside the new epoch, where the
   room is and which sequence number to read after.
5. Acknowledge the requests.

**Remove** (the creator):
1. Read the room.
2. Commit the removal to the room, sealed under the old epoch, so the
   removed member can open it and learn they were removed.
3. Make a new room. Announce it inside the new epoch on the old room, and
   move.

The removed member cannot open the announcement, so they never learn where
the group went. Their tokens still read the old room, but the group no
longer posts there.

**Send and read.** Each reads the room from the cursor and follows a move,
and `send` reads before it sends. Each received post is one of:
- a text;
- an add or a removal (names come from the commit);
- "you were removed", after which this member reads nothing more.

## What the relay sees

- **Rooms:** mailbox ids, sealed blobs, sizes and timing. It never sees the
  MLS header (group id, epoch, content type), which RFC 9420 leaves in the
  clear. Tests check for the group id and the message text in the stored
  blobs.
- **Members:** everyone fetching the same room, which reveals the group's
  size and activity to the relay. [Private fetch](inbox-private-fetch.md)
  hides who they are.
- **Invites and Welcomes:** one blob in a drop mailbox per join, and two
  blobs in a fresh welcome mailbox.

## Gate

`cargo test -p nido-inbox-cli --features test-stand-ins --test groups --
--nocapture` runs the CLI as three people, each with their own inbox home,
against a local relay, and prints every command and its output:
1. Alice creates `climbing` and an invite link; Bob and Carol join through
   it; `group add` admits both.
2. All three send and read.
3. Alice removes Carol. Bob sees the removal and Alice's next message.
4. Carol's `group read` says she was removed and shows nothing after it,
   not even later messages. Her `group send` fails.
5. No `groups.sealed` contains the group name, a member name or message text.
6. Only the creator can remove.

`cargo test -p nido-inbox-groups` covers the library over the real relay:
- what the room holds (no group id, no text);
- the removed member's view of the old room;
- state surviving a save and load, and refusing the wrong key;
- a one-use link admitting one of two requests;
- an expired link refused by the joiner and, by the relay's clock, by the
  inviter;
- only the creator adding and removing.

## Limits and next steps

- **One committer.** Only the creator adds and removes, so commits never
  race. Two members committing on the same epoch would fork the group (see
  the MLS decision report, `reports/mls.md`).
  - Admin hand-over, or a first-commit-wins rule on the room's order,
    comes next.
  - Members cannot self-update yet, so post-compromise security comes only
    from the creator's commits.
- **Names are self-asserted.** A credential's name is whatever the joiner
  typed. The inviter sees it before admitting, but nothing proves it.
  Binding it to a Nido name record, or to a key published there, is the
  next step.
- **No acknowledgements in rooms.** No member deletes from a shared room, so
  posts stay until the relay's 45-day retention drops them. A member offline
  longer than that misses posts.
- **The removed member keeps the old room's tokens.** They can still post
  junk there, which members log as unreadable and skip. The room has
  already moved, so nothing new lands there.
- **Leaving** and **re-inviting someone who was removed** are not
  implemented yet.
