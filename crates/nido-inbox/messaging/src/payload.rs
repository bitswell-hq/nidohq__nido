//! What a session message carries, as JSON inside the session's encryption.
//! Nothing here is ever visible to the relay.
//!
//! # Message schema, version 2
//!
//! Every conversation message is a [`Payload::Msg`] envelope:
//!
//! ```json
//! {"t": "msg", "v": 2, "id": "<32 hex>", "sent_at": 1800000000,
//!  "expires_in": 3600, "body": {"kind": "text", "text": "hi", "reply_to": "<id>"}}
//! ```
//!
//! `id` is 16 random bytes chosen by the sender; replies, reactions, edits,
//! deletes and receipts name their target by it. `expires_in` (seconds) is
//! present when the conversation has disappearing messages on.
//!
//! A text may carry `attachments`: for each file its name, type, size,
//! SHA-256, and the relay mailbox, read token and key of the sealed blob.
//!
//! Body kinds: `text`, `reaction`, `edit`, `delete`, `receipt`, `timer`. A
//! receiver ignores a kind it does not know, and reads the fields it knows
//! from an envelope with a higher `v`, so the schema can grow without
//! breaking older clients. Version 1 (`{"t": "text", "text", "sent_at"}`,
//! with no id) is still read.

use serde::{Deserialize, Serialize};

use crate::chat::Attachment;
use crate::crypto::BoxKey;
use crate::link::ArchiveGrant;

/// The message schema version this crate writes.
pub const SCHEMA_VERSION: u32 = 2;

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
    /// Schema version 1: plain text with no id.
    Text { text: String, sent_at: u64 },
    /// Schema version 2 and later.
    Msg(Envelope),
    /// The first message from an existing device to a newly linked one of
    /// the same person: the pair's mailboxes and the archive.
    Link {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        to_you: Grant,
        from_you: Grant,
        sent_at: u64,
        archive: ArchiveGrant,
    },
    /// To our other devices: a copy of what this device sent a contact.
    Sent { contact: String, envelope: Envelope },
    /// From a newly linked device to the one that linked it: a single-use
    /// card for each contact, to pass on.
    DeviceCards { cards: Vec<DeviceCard> },
}

#[derive(Serialize, Deserialize)]
pub(crate) struct DeviceCard {
    pub contact: String,
    pub card: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Envelope {
    pub v: u32,
    pub id: String,
    pub sent_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u64>,
    pub body: Body,
}

/// A receipt for messages the contact sent: they reached the device, or
/// were shown to its user. `Read` outranks `Delivered`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReceiptKind {
    Delivered,
    Read,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub(crate) enum Body {
    Text {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to: Option<String>,
        /// Files: each sealed on the relay, its key and place here.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attachments: Vec<Attachment>,
    },
    /// One reaction per person per message: a new one replaces the old,
    /// `remove` takes it away.
    Reaction {
        target: String,
        emoji: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        remove: bool,
    },
    /// Replace the text of one of the sender's own messages.
    Edit { target: String, text: String },
    /// Delete one of the sender's own messages for everyone.
    Delete { target: String },
    Receipt {
        receipt: ReceiptKind,
        ids: Vec<String>,
    },
    /// Disappearing messages for this conversation: seconds, or off.
    Timer {
        #[serde(default)]
        expires_in: Option<u64>,
    },
    /// The sender linked another device: its single-use card, so the
    /// receiver connects to it too.
    DeviceAdded { card: String },
    /// A kind this version does not know.
    #[serde(other)]
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_kinds_and_newer_versions_still_parse() {
        let newer =
            r#"{"t":"msg","v":9,"id":"ab","sent_at":1,"body":{"kind":"poll","q":"?"},"extra":1}"#;
        let Payload::Msg(env) = serde_json::from_str(newer).unwrap() else {
            panic!("not a msg")
        };
        assert_eq!(env.body, Body::Unknown);

        let v1 = r#"{"t":"text","text":"hi","sent_at":5}"#;
        assert!(matches!(
            serde_json::from_str::<Payload>(v1).unwrap(),
            Payload::Text { .. }
        ));
    }

    #[test]
    fn envelopes_round_trip() {
        let env = Envelope {
            v: SCHEMA_VERSION,
            id: "00ff".into(),
            sent_at: 7,
            expires_in: Some(60),
            body: Body::Text {
                text: "hi".into(),
                reply_to: Some("aa".into()),
                attachments: Vec::new(),
            },
        };
        let json = serde_json::to_string(&Payload::Msg(env.clone())).unwrap();
        assert!(json.contains(r#""t":"msg""#) && json.contains(r#""kind":"text""#));
        let Payload::Msg(back) = serde_json::from_str(&json).unwrap() else {
            panic!("not a msg")
        };
        assert_eq!(back, env);
    }
}
