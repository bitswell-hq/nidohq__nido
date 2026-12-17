//! Linking a second device to the same person, and the encrypted archive
//! that brings it the first device's contacts (and, if chosen, history).
//!
//! # Linking
//!
//! 1. The new device makes a link card (a [`ContactCard`](crate::card::ContactCard)
//!    kept for linking) and shows it.
//! 2. An existing device imports it with a [`History`] choice. It seals an
//!    archive under a fresh key, puts it in a fresh mailbox, and sends a link
//!    hello to the card: the two devices' mailboxes, and the archive's
//!    mailbox, read token and key. From here the two devices share a session
//!    like any contact.
//! 3. The new device fetches and opens the archive, deletes it from the
//!    relay, restores the contacts (and history), then makes one single-use
//!    card per contact and sends them back over the link.
//! 4. The existing device passes each card to its contact inside their
//!    session (`device-added`): the contact knows it comes from the person
//!    they already talk to.
//! 5. Each contact imports the card as a further device of the same person
//!    and says hello to it. From then on, everything sent to that person goes
//!    to each of their devices, and each device sends a copy of what it sends
//!    to its other devices.
//!
//! Every device keeps its own identity key and sessions; none are copied.

use serde::{Deserialize, Serialize};

use nido_inbox_core::mailbox::MailboxClient;
use zeroize::Zeroizing;

use crate::blob::{self, BlobRef};
use crate::chat::ChatMessage;
use crate::{Error, Result};

/// What a new device gets: Signal's choice when linking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum History {
    /// Contacts, settings and every message this device holds.
    Transfer,
    /// Contacts and settings only; the history starts empty.
    Fresh,
}

/// Everything a new device needs from an existing one.
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Archive {
    pub v: u32,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub no_read_receipts: bool,
    pub contacts: Vec<ArchiveContact>,
    #[serde(default)]
    pub history: Vec<ChatMessage>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ArchiveContact {
    pub name: String,
    pub created_at: u64,
    #[serde(default)]
    pub expires_in: Option<u64>,
}

/// Where the archive waits, and how to open it. Travels only inside the
/// link session.
pub(crate) type ArchiveGrant = BlobRef;

/// Seal `archive` under a fresh key and put it in a fresh mailbox.
pub(crate) fn upload(relay: &dyn MailboxClient, archive: &Archive) -> Result<ArchiveGrant> {
    let json = Zeroizing::new(serde_json::to_vec(archive).expect("serialisable"));
    blob::upload(relay, &json)
}

/// Fetch, open and delete the archive.
pub(crate) fn download(relay: &dyn MailboxClient, grant: &ArchiveGrant) -> Result<Archive> {
    let json = Zeroizing::new(blob::download(relay, grant)?);
    let archive = serde_json::from_slice(&json)
        .map_err(|e| Error::Session(format!("archive does not parse: {e}")))?;
    blob::delete(relay, grant);
    Ok(archive)
}

#[cfg(test)]
mod tests {
    use nido_inbox_core::mailbox::LocalMailbox;
    use nido_inbox_core::relay::MemoryRelayStore;

    use super::*;

    #[test]
    fn a_large_archive_crosses_the_relay_in_pieces_and_is_gone_after() {
        let relay = LocalMailbox::new(MemoryRelayStore::new(), || 1);
        let history = (0..30_000)
            .map(|i| ChatMessage {
                contact: "bob".into(),
                id: format!("{i:032x}"),
                text: "x".repeat(80),
                ..Default::default()
            })
            .collect::<Vec<_>>();
        let archive = Archive {
            v: 1,
            contacts: vec![ArchiveContact {
                name: "bob".into(),
                created_at: 5,
                expires_in: None,
            }],
            history,
            ..Default::default()
        };
        let grant = upload(&relay, &archive).unwrap();
        assert!(
            relay.with_store(|s| s.all_blobs().count()) > 1,
            "more than one piece"
        );
        let back = download(&relay, &grant).unwrap();
        assert_eq!(back.history.len(), 30_000);
        assert_eq!(back.history[29_999].id, archive.history[29_999].id);
        assert_eq!(
            relay.with_store(|s| s.mailbox_count()),
            0,
            "deleted once read"
        );
    }
}
