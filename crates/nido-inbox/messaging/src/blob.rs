//! Sealed blobs on the relay: a link archive or an attachment, sealed under
//! a fresh key and put in a fresh mailbox in pieces. Whoever is handed the
//! [`BlobRef`] (inside a session message) can fetch and open it.

use std::fmt;

use serde::{Deserialize, Serialize};

use nido_inbox_core::mailbox::{MailboxClient, MailboxId, Token};
use nido_inbox_core::rng::os_rng;

use crate::crypto::{open_box, seal_box, BoxKey};
use crate::Result;

/// The largest piece a blob is put in; the relay takes up to 2 MiB.
const PIECE_BYTES: usize = 1 << 20;

/// Where a sealed blob waits, and how to open it. Secret: travels only
/// inside session messages and the sealed state.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRef {
    /// Mailbox id, hex.
    pub(crate) mailbox: String,
    /// Its read token, hex.
    pub(crate) read: String,
    pub(crate) key: BoxKey,
}

impl fmt::Debug for BlobRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobRef")
            .field("mailbox", &self.mailbox)
            .finish_non_exhaustive()
    }
}

impl BlobRef {
    fn parts(&self) -> Result<(MailboxId, Token)> {
        Ok((
            MailboxId::from_hex(&self.mailbox)?,
            Token::from_hex(&self.read)?,
        ))
    }
}

/// Seal `bytes` under a fresh key and put them in a fresh mailbox.
pub(crate) fn upload(relay: &dyn MailboxClient, bytes: &[u8]) -> Result<BlobRef> {
    let mut rng = os_rng()?;
    let mailbox = MailboxId::generate(&mut rng);
    let read = Token::generate(&mut rng);
    let write = Token::generate(&mut rng);
    let key = BoxKey::generate(&mut rng);
    let sealed = seal_box(&key, &mailbox, bytes)?;
    relay.create(&mailbox, &read.hash(), &write.hash())?;
    for piece in sealed.chunks(PIECE_BYTES) {
        if let Err(e) = relay.put(&mailbox, &write, piece) {
            let _ = relay.delete(&mailbox, &read);
            return Err(e.into());
        }
    }
    Ok(BlobRef {
        mailbox: mailbox.to_hex(),
        read: read.to_hex(),
        key,
    })
}

/// Fetch the pieces in order and open them. The blob stays on the relay.
pub(crate) fn download(relay: &dyn MailboxClient, blob: &BlobRef) -> Result<Vec<u8>> {
    let (mailbox, read) = blob.parts()?;
    let mut pieces = relay.fetch_since(&mailbox, &read, 0)?;
    pieces.sort_by_key(|m| m.seq);
    let sealed: Vec<u8> = pieces.into_iter().flat_map(|m| m.blob).collect();
    open_box(&blob.key, &mailbox, &sealed)
}

/// Delete the blob from the relay; a blob already gone is fine.
pub(crate) fn delete(relay: &dyn MailboxClient, blob: &BlobRef) {
    if let Ok((mailbox, read)) = blob.parts() {
        let _ = relay.delete(&mailbox, &read);
    }
}
