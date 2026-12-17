//! The conversation model: messages with replies, reactions, edits, deletes,
//! receipts and disappearing timers.
//!
//! Defaults follow Signal: disappearing messages are off until either side
//! sets a timer for the conversation, delivery receipts are always sent, and
//! read receipts are on (turning them off also stops showing the contact's).
//! A message can be edited or deleted for everyone by its sender for
//! [`CHANGE_WINDOW_SECS`] after it was sent.

use serde::{Deserialize, Serialize};

use crate::blob::BlobRef;
pub use crate::payload::ReceiptKind;

/// The largest file a message carries.
pub const MAX_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024;

/// A file sent with a message. Its bytes are sealed on the relay under a
/// key that travels only in the message; fetch them with
/// [`Messenger::attachment`](crate::Messenger::attachment).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    pub name: String,
    pub mime: String,
    pub size: u64,
    /// SHA-256 of the file, hex: checked after download.
    pub sha256: String,
    #[serde(flatten)]
    pub(crate) blob: BlobRef,
}

/// How long after sending a message its sender can still edit it or delete
/// it for everyone.
pub const CHANGE_WINDOW_SECS: u64 = 24 * 60 * 60;

/// The longest reaction accepted, in characters (an emoji with modifiers).
pub const MAX_REACTION_CHARS: usize = 16;

/// One person's reaction to a message. A 1:1 conversation has at most two.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reaction {
    pub from_me: bool,
    pub emoji: String,
}

/// One message in a conversation, or a notice about it (the timer changed).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    /// The contact's local name.
    pub contact: String,
    /// The sender's id for the message: 32 hex digits. Replies, reactions,
    /// edits, deletes and receipts refer to messages by it.
    #[serde(default)]
    pub id: String,
    pub outgoing: bool,
    /// Empty once deleted.
    pub text: String,
    /// When the sender says they sent it.
    pub sent_at: u64,
    /// Outgoing: the relay accepted it. Incoming: always true.
    pub delivered: bool,
    /// The id of the message this one answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reactions: Vec<Reaction>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Attachment>,
    #[serde(default)]
    pub edited: bool,
    /// Deleted for everyone by its sender.
    #[serde(default)]
    pub deleted: bool,
    /// Outgoing: the furthest the contact has acknowledged it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<ReceiptKind>,
    /// Incoming: shown to the user.
    #[serde(default)]
    pub read: bool,
    /// Disappearing messages: seconds the message lives once read (incoming)
    /// or sent (outgoing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u64>,
    /// When it disappears, once its timer has started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    /// Not a message: a change to the conversation, described in `text`.
    #[serde(default)]
    pub notice: bool,
}

impl ChatMessage {
    /// Whether this is a message (not a notice) that can still be replied
    /// to or reacted to.
    pub(crate) fn is_live(&self) -> bool {
        !self.notice && !self.deleted
    }

    pub(crate) fn set_reaction(&mut self, from_me: bool, emoji: Option<&str>) {
        self.reactions.retain(|r| r.from_me != from_me);
        if let Some(emoji) = emoji {
            self.reactions.push(Reaction {
                from_me,
                emoji: emoji.to_string(),
            });
        }
    }

    pub(crate) fn delete(&mut self) {
        self.deleted = true;
        self.text.clear();
        self.reactions.clear();
        self.attachments.clear();
        self.reply_to = None;
    }

    /// Start the disappearing timer, if the message has one and it has not
    /// started.
    pub(crate) fn start_timer(&mut self, now: u64) {
        if let (Some(e), None) = (self.expires_in, self.expires_at) {
            self.expires_at = Some(now.saturating_add(e));
        }
    }

    pub(crate) fn expired(&self, now: u64) -> bool {
        self.expires_at.is_some_and(|t| t <= now)
    }
}

/// A change a contact made to the conversation, reported by a poll.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Update {
    /// They reacted to a message (`emoji`), or took their reaction back.
    Reaction {
        contact: String,
        target: String,
        emoji: Option<String>,
    },
    Edit {
        contact: String,
        target: String,
        text: String,
    },
    Delete {
        contact: String,
        target: String,
    },
    /// Messages of ours reached their device, or were read.
    Receipt {
        contact: String,
        receipt: ReceiptKind,
        ids: Vec<String>,
    },
    /// They set the conversation's disappearing timer (seconds), or turned it off.
    Timer {
        contact: String,
        expires_in: Option<u64>,
    },
    /// A device of the contact's connected to this one: they linked a new
    /// device, or (on our newly linked device) they connected to it.
    DeviceAdded {
        contact: String,
        fingerprint: String,
    },
    /// This device was linked by our device `fingerprint`: the archive
    /// brought `contacts` contacts and `messages` messages.
    Linked {
        fingerprint: String,
        contacts: usize,
        messages: usize,
    },
    /// Our newly linked device was introduced to this many contacts.
    Introduced {
        contacts: usize,
    },
}

/// A timer as people say it: `30s`, `5m`, `8h`, `1d`, `1w`, or plain seconds.
pub fn parse_duration(text: &str) -> Option<u64> {
    let text = text.trim();
    let (number, unit) = match text.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => text.split_at(i),
        None => (text, "s"),
    };
    let n: u64 = number.parse().ok()?;
    let unit = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 604_800,
        _ => return None,
    };
    n.checked_mul(unit).filter(|s| *s > 0)
}

/// The shortest way to say a timer: `1w`, `8h`, `90s`.
pub fn format_duration(secs: u64) -> String {
    for (unit, size) in [("w", 604_800), ("d", 86_400), ("h", 3600), ("m", 60)] {
        if secs >= size && secs.is_multiple_of(size) {
            return format!("{}{unit}", secs / size);
        }
    }
    format!("{secs}s")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_round_trip() {
        for (text, secs) in [
            ("30s", 30),
            ("5m", 300),
            ("8h", 28_800),
            ("1d", 86_400),
            ("1w", 604_800),
            ("90", 90),
        ] {
            assert_eq!(parse_duration(text), Some(secs), "{text}");
        }
        assert_eq!(format_duration(90), "90s");
        assert_eq!(format_duration(28_800), "8h");
        assert_eq!(parse_duration("0"), None);
        assert_eq!(parse_duration("5y"), None);
    }

    #[test]
    fn one_reaction_per_side_and_deletes_clear_everything() {
        let mut m = ChatMessage {
            text: "hi".into(),
            reply_to: Some("aa".into()),
            ..Default::default()
        };
        m.set_reaction(true, Some("👍"));
        m.set_reaction(true, Some("❤️"));
        m.set_reaction(false, Some("😂"));
        assert_eq!(m.reactions.len(), 2);
        assert!(m.reactions.iter().any(|r| r.from_me && r.emoji == "❤️"));
        m.set_reaction(false, None);
        assert_eq!(m.reactions.len(), 1);
        m.delete();
        assert!(m.deleted && m.text.is_empty() && m.reactions.is_empty() && m.reply_to.is_none());
    }

    #[test]
    fn timers_start_once() {
        let mut m = ChatMessage {
            expires_in: Some(60),
            ..Default::default()
        };
        m.start_timer(100);
        m.start_timer(500);
        assert_eq!(m.expires_at, Some(160));
        assert!(!m.expired(159) && m.expired(160));
    }
}
