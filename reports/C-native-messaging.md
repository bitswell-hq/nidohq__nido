# C. Native messaging

## Step 1: sessions behind `SessionCrypto` (`crates/nido-inbox/messaging`)

### Working

- Olm sessions (vodozemac 0.12, pinned) behind one `SessionCrypto` trait; the
  messenger, cards and mailboxes never name vodozemac.
  `(cd crates/nido-inbox && cargo test -p nido-inbox-messaging olm::)`
- Single-use contact cards as `nido-card1:` text (identity key, one-time key,
  relay, intro mailbox, write token, mailbox key, reply read-token hash),
  tolerant of wrapped pastes. `cargo test -p nido-inbox-messaging card::`
- Handshake: the hello goes to the card's intro mailbox and carries the pair's
  two mailboxes; the maker deletes the intro mailbox once the contact is
  saved; a second import of the same card fails and is rolled back.
  `cargo test -p nido-inbox-messaging --test offline a_card_works_once`
- Offline scenario in process: Bob closed, Alice sends three, Bob reopens from
  disk and gets them in order; the reverse; both restart and carry on; the
  relay's blobs contain no text, names or the sender's name; the sealed state
  files contain no names or text and refuse the wrong key; Bob cuts Alice off
  and her sends fail with `CutOff`.
  `cargo test -p nido-inbox-messaging --test offline`
- Relay `DELETE /v1/mailboxes/{id}` (read token) in the store, the HTTP server
  and client. `cargo test -p nido-inbox-core relay:: && cargo test -p nido-inbox-relay --test http deleting`

### Could work

- Message length padding to fixed buckets before the mailbox seal (lengths are
  visible to the relay today).
- Verifying a card's identity key out of band (fingerprints are shown, nothing
  enforces a comparison); signing cards with the Ed25519 key the Olm account
  already has.
- Per-box relay URLs, so the two directions can live on different relays (one
  relay for now; the card's relay is the maker's).
- The gateway Worker's relay does not have `DELETE /v1/mailboxes/{id}` yet; cut
  off works against `nido-inbox-relay`.

### Dead ends

- Putting Olm messages on the relay as they are: an opening ("pre-key")
  message carries the sender's Curve25519 identity key in the clear, and every
  message is a pre-key message until the first reply. Hence the extra
  per-mailbox seal.

## Step 2: CLI messaging and `scripts/e2e-messaging.sh`

### Working

- `nido-inbox msg card | add | name | send | read | contacts | history | remove | whoami`;
  the messaging state sits next to the inbox in `<home>/messaging.sealed`,
  sealed under `messaging_state_key(root)`, so it unlocks like the inbox.
  `nido-inbox msg card --qr` also draws the card as a terminal QR code.
- The two-process offline scenario, no human input: relay on a random port,
  Alice and Bob with separate homes; card, hello, single-use card refused for a
  third peer; Bob offline while Alice sends three, then all three in order; the
  reverse; relay and both peers restarted and still talking; both state files
  sealed; Bob removes Alice, her send exits non-zero with "mailbox is gone",
  nothing reaches Bob, and her contact list shows the cut-off.
  `scripts/e2e-messaging.sh` (log in `$NIDO_E2E_LOG_DIR/run-<timestamp>.log`)
- The relay check decodes every stored blob and searches the bytes for the
  message text and both names, not the base64.

### Could work

- `msg read --watch N` polls every N seconds for a live two-terminal demo; a
  push-style wake-up is the notifications rung.
- Messages to a cut-off contact are kept in history marked "not delivered";
  there is no retry queue for a relay that is merely down.

### Dead ends

- None in this step.

## Step 3: the UniFFI layer (`crates/nido-inbox/ffi`)

### Working

- One exported `Messenger` object (UniFFI 0.33.0, pinned) over the messaging
  crate: `open(dataDir, relayUrl)`, `openWithKey(...)`, `newCard`,
  `addContact`, `setName`, `send`, `poll`, `contacts`, `history`,
  `removeContact`, `fingerprint`; plus `generateLocalKey` and
  `isContactCard`. Errors arrive as `MessengerError.CutOff / CardUsed /
  BadCard / Contact / Relay / Local`, each with a sentence to show.
  `(cd crates/nido-inbox && cargo test -p nido-inbox-ffi)`
- Swift and Kotlin bindings generated from the built library
  (`NidoInbox.swift` + `NidoInboxFFI.h/.modulemap`, `fyi/nido/inbox/nido_inbox_ffi.kt`).
- The Swift bindings compile against the macOS SDK with swiftc 6.3 and a
  smoke program runs them against a live relay: card, hello, three messages
  to a closed peer reopened from disk, a reply, a cut-off refused with
  `MessengerError.CutOff`. `scripts/ffi-bindings.sh`

### Could work

- Kotlin: generated, not compiled; this Mac has no JDK or kotlinc. With a JDK,
  `JNA_JAR=/path/to/jna.jar scripts/ffi-bindings.sh` compiles them.
- The local key sits in a file next to the sealed state (`local.key`, mode
  600) inside the app sandbox; `openWithKey` is the door for the Keychain /
  Android Keystore follow-up.

### Dead ends

- Top-level Swift statements in a file other than `main.swift` do not compile
  when several files form one module; the smoke program is `main.swift`.

## Step 4: SwiftUI and Compose shells (`apps/`)

### Working

- `AliasInbox` in the ffi for the alias and mail screens: create (passkey PRF
  secret over a salt, recovery key returned once) or, in `test-stand-ins`
  builds only, the labelled test key; create, list and revoke aliases; fetch
  and open mail. Same data-directory layout as the CLI home.
  `(cd crates/nido-inbox && cargo test -p nido-inbox-ffi --features test-stand-ins)`
- The Rust core cross-compiles for `aarch64-apple-ios-sim`, and the SwiftUI
  shell (chats with QR card, add contact, conversation; aliases; mail; TEST
  KEY banner; debug launch arguments) compiles and links into an
  `IOSSIMULATOR` arm64 `NidoInbox.app` with no Xcode project.
  `scripts/build-ios.sh`

### Could work

- Running either app: this Mac has no iOS simulator runtime and no Android
  SDK, so neither has been launched. `scripts/build-ios.sh --run` and
  `scripts/build-android.sh --run` install, launch with debug arguments, and
  save a log and screenshot once they exist; `apps/README.md` has the
  device-to-device offline scenario as commands.
- The Compose shell is written against the generated Kotlin API but has not
  been compiled (no JDK, Gradle or SDK here). `scripts/build-android.sh`
  lists what is missing.
- The apps keep the gateway admin token (a stand-in for a Perch grant) in
  the app's data directory.

### Dead ends

- None in this step.

## Rung: rich messages

### Working

- A versioned message schema inside the encrypted payload (`v: 2`, a random
  16-byte id per message, `kind` = text, reaction, edit, delete, receipt or
  timer). Receivers read version 1 text and drop kinds they do not know
  (counted as `unsupported`), so newer clients can add kinds.
- Replies by id, one reaction per side (replace, take back), edits and
  deletes for everyone (own messages, within 24 hours), delivery receipts
  (always), read receipts (on by default; off sends none and shows none),
  disappearing messages per conversation (off by default; ours run from
  sending, theirs from reading, synced by a timer message).
  `(cd crates/nido-inbox && cargo test -p nido-inbox-messaging --test rich)`
- CLI: `msg send --reply`, `react`, `edit`, `delete`, `timer`, `receipts`;
  `read` marks messages read; `history` shows ids, reactions, edited,
  received/read and timers. `scripts/e2e-messaging.sh` runs all of it
  between two processes, including a 2-second timer that empties both
  histories.
- The ffi exposes the same calls (`sendMessage`, `react`, `edit`,
  `deleteMessage`, `setDisappearing`, `markRead`, `setReadReceipts`) and the
  Swift smoke run covers a reply, a reaction, a read receipt and an edit.

### Could work

- The app shells show the new fields only as far as the existing views do;
  reply, react and timer controls are not drawn yet.
- Timer races: two timer changes crossing in flight leave each side with the
  other's setting. Signal orders them with a version number; a counter on
  the timer message would do the same.

### Dead ends

- None.

## Rung: multi-device

### Working

- A second (or third) device links to an existing one through a single-use
  link card. The existing device sends an encrypted archive (contacts,
  settings, and the history with `--history transfer`; contacts and settings
  only with `fresh`) through a fresh relay mailbox. The new device restores it,
  deletes it, and sends back a card per contact, which the existing device
  passes on inside each contact's session. Each contact then connects to the
  new device.
- Afterwards messages to the person reach every device. Each device copies
  what it sends (texts, reactions, edits, deletes, timers, read receipts) to
  its other devices, so history and read state stay in step. Cutting the
  person off cuts off all their devices.
  `(cd crates/nido-inbox && cargo test -p nido-inbox-messaging --test devices)`
  and the device steps of `scripts/e2e-messaging.sh` (three CLI homes, one
  person).
- `spec/multi-device.md` maps each piece onto MLS leaves, after the MLS
  decision in https://github.com/bitswell-hq/nidohq__nido/pull/152.

### Could work

- If a contact has several devices of their own, only one of them connects
  to the new device: each card is single-use, and one card goes per contact.
  A card per contact device (the counts are in the archive) fixes it.
- Messages that reach the first device between the archive and the contact
  connecting are not on the new device. Forwarding received messages to
  linked devices until the contact connects would close the gap.
- A contact added or removed on one device after linking: the other keeps
  the conversation copies, but does not connect or cut off on its own.
- Unlinking a device: deleting its link mailboxes stops the copies; there is
  no command yet.

### Dead ends

- Copying the Olm account and sessions to the new device (a clone): two
  devices advancing the same ratchets diverge on the first message, and one
  device's acknowledgement deletes the other's mail.

## Rung: media

### Working

- Files up to 25 MiB as sealed blobs on the relay. Each file is sealed
  under a fresh key bound to a fresh mailbox and put in pieces of at most
  1 MiB. The text message carries the file's name, type, size, SHA-256 and
  the blob's mailbox, read token and key. The receiver fetches, opens and
  checks it on demand. Devices linked with history can open files from
  before they were linked. Deleting the message for everyone deletes the
  blob.
  `(cd crates/nido-inbox && cargo test -p nido-inbox-messaging --test media)`
- CLI `msg send <contact> --file <path> [caption]` and
  `msg save <contact> <id> [--out]`; `scripts/e2e-messaging.sh` sends a
  3 MiB file, checks the relay holds no plaintext, and compares Bob's and
  a linked device's copies byte for byte. ffi `sendFile` and
  `attachmentBytes`, covered by the Swift smoke run.

### Could work

- iroh-blobs instead of the relay for large files: the same key-in-message
  pointer, with a BLAKE3 hash and a node ticket in place of the mailbox. It
  would move bulk bytes peer-to-peer but needs both devices online and a
  second transport; the relay path already works offline.
- Thumbnails and streaming playback: the pointer has room for a small
  sealed preview; the app shells do not draw attachments yet.

### Dead ends

- None.
