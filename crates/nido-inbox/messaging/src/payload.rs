//! What a session message carries, as JSON inside the session's encryption.
//! Nothing here is ever visible to the relay.

use serde::{Deserialize, Serialize};

use crate::crypto::BoxKey;

/// One end of a mailbox, handed to the peer in a hello.
#[derive(Serialize, Deserialize)]
pub(crate) struct Grant {
    /// Mailbox id, hex.
    pub mailbox: String,
    /// The write token, hex, when the peer is to write here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write: Option<String>,
    pub key: BoxKey,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "kebab-case")]
pub(crate) enum Payload {
    /// The first message, to a card's intro mailbox: the sender's chosen name
    /// and the pair's two mailboxes.
    Hello {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        /// Where the sender writes and the card's maker reads (registered
        /// with the card's reply hash).
        to_you: Grant,
        /// Where the card's maker writes and the sender reads.
        from_you: Grant,
        sent_at: u64,
    },
    Text {
        text: String,
        sent_at: u64,
    },
}
