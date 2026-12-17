//! The apps' one door into the Rust core: a [`Messenger`] object for chat and
//! an [`AliasInbox`] for mail aliases, exported to Swift and Kotlin with
//! UniFFI.
//!
//! The app shells never touch keys, sessions or the network: they open a
//! messenger in their sandbox, show its card (as text or a QR code they draw),
//! hand it cards they scan or paste, and call `poll` on launch and every few
//! seconds while open.
//!
//! The state file is sealed under a 32-byte local key. [`Messenger::open`]
//! keeps that key in a file beside the state, inside the app's sandbox;
//! moving it into the Keychain or the Android Keystore is a follow-up, and
//! [`Messenger::open_with_key`] is the door for it.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use nido_inbox_core::rng::{os_rng, CryptoRng};
use nido_inbox_messaging::card::ContactCard;
use nido_inbox_messaging::messenger::Relay;
use nido_inbox_messaging::{Error, ReceiptKind, Update};
use nido_inbox_relay::client::HttpMailbox;

mod aliases;

pub use aliases::{
    new_prf_salt, stored_prf_salt, test_stand_ins_enabled, Alias, AliasInbox, InboxConfig, Mail,
};

uniffi::setup_scaffolding!();

/// Why a call failed. Each carries a sentence fit to show the user.
#[derive(Debug, uniffi::Error)]
#[uniffi(flat_error)]
pub enum MessengerError {
    /// The contact removed you: messages to them are no longer delivered.
    CutOff(String),
    /// The card or invite was already used, withdrawn, or has expired.
    CardUsed(String),
    /// Text that is not a card, or a card that cannot be used.
    BadCard(String),
    /// A contact name that is taken, unknown, empty or too long.
    Contact(String),
    /// The relay could not be reached or refused the call.
    Relay(String),
    /// The local state could not be read or written, or a session failed.
    Local(String),
    /// No such message, or a reply, reaction, edit or delete not allowed on it.
    Message(String),
}

impl std::fmt::Display for MessengerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::CutOff(m)
        | Self::CardUsed(m)
        | Self::BadCard(m)
        | Self::Contact(m)
        | Self::Relay(m)
        | Self::Local(m)
        | Self::Message(m)) = self;
        f.write_str(m)
    }
}

impl std::error::Error for MessengerError {}

impl From<Error> for MessengerError {
    fn from(e: Error) -> Self {
        let m = e.to_string();
        match e {
            Error::CutOff(_) => Self::CutOff(m),
            Error::CardUsed | Error::InviteUsed | Error::InviteExpired => Self::CardUsed(m),
            Error::BadCard(_) => Self::BadCard(m),
            Error::BadName | Error::UnknownContact(_) | Error::DuplicateContact(_) => {
                Self::Contact(m)
            }
            Error::Core(
                nido_inbox_core::Error::Transport(_)
                | nido_inbox_core::Error::Unauthorized
                | nido_inbox_core::Error::NotFound
                | nido_inbox_core::Error::Conflict
                | nido_inbox_core::Error::TooLarge { .. }
                | nido_inbox_core::Error::UsedUp
                | nido_inbox_core::Error::Expired,
            ) => Self::Relay(m),
            Error::Core(_) | Error::Session(_) | Error::Storage(_) => Self::Local(m),
            Error::UnknownMessage(_) | Error::NotAllowed(_) | Error::NotConnected(_) => {
                Self::Message(m)
            }
        }
    }
}

type Result<T> = std::result::Result<T, MessengerError>;

#[derive(uniffi::Record)]
pub struct Contact {
    pub name: String,
    /// The first 16 bytes of their identity key, for comparing in person.
    pub fingerprint: String,
    /// They removed you.
    pub cut_off: bool,
    pub created_at: u64,
    /// The conversation's disappearing timer in seconds; none when off.
    pub expires_in: Option<u64>,
    /// How many of their devices this device talks to.
    pub devices: u32,
}

/// A file sent with a message; fetch its bytes with `attachmentBytes`.
#[derive(uniffi::Record)]
pub struct AttachmentInfo {
    pub name: String,
    pub mime: String,
    pub size: u64,
}

#[derive(uniffi::Record)]
pub struct Reaction {
    pub from_me: bool,
    pub emoji: String,
}

/// How far an outgoing message got.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Receipt {
    Delivered,
    Read,
}

impl From<ReceiptKind> for Receipt {
    fn from(r: ReceiptKind) -> Self {
        match r {
            ReceiptKind::Delivered => Self::Delivered,
            ReceiptKind::Read => Self::Read,
        }
    }
}

#[derive(uniffi::Record)]
pub struct ChatMessage {
    pub contact: String,
    /// The sender's id for the message; replies, reactions, edits and
    /// deletes name it.
    pub id: String,
    pub outgoing: bool,
    /// Empty once deleted.
    pub text: String,
    pub sent_at: u64,
    /// Outgoing: the relay accepted it.
    pub delivered: bool,
    pub reply_to: Option<String>,
    pub reactions: Vec<Reaction>,
    pub attachments: Vec<AttachmentInfo>,
    pub edited: bool,
    pub deleted: bool,
    /// Outgoing: the contact's receipt, if any.
    pub receipt: Option<Receipt>,
    /// Incoming: marked read.
    pub read: bool,
    /// When it disappears (seconds since 1970), once its timer started.
    pub expires_at: Option<u64>,
    /// Not a message but a change to the conversation, described in `text`.
    pub notice: bool,
}

/// A change the contact made: kind is reaction, edit, delete, delivered,
/// read or timer. `target` is the message it applies to (for receipts, the
/// first of `targets`); `detail` is the emoji, new text, or timer seconds.
#[derive(uniffi::Record)]
pub struct ChatUpdate {
    pub contact: String,
    pub kind: String,
    pub targets: Vec<String>,
    pub detail: Option<String>,
}

impl From<Update> for ChatUpdate {
    fn from(u: Update) -> Self {
        let (contact, kind, targets, detail) = match u {
            Update::Reaction {
                contact,
                target,
                emoji,
            } => (contact, "reaction", vec![target], emoji),
            Update::Edit {
                contact,
                target,
                text,
            } => (contact, "edit", vec![target], Some(text)),
            Update::Delete { contact, target } => (contact, "delete", vec![target], None),
            Update::Receipt {
                contact,
                receipt,
                ids,
            } => (
                contact,
                match receipt {
                    ReceiptKind::Delivered => "delivered",
                    ReceiptKind::Read => "read",
                },
                ids,
                None,
            ),
            Update::Timer {
                contact,
                expires_in,
            } => (contact, "timer", vec![], expires_in.map(|s| s.to_string())),
            Update::DeviceAdded {
                contact,
                fingerprint,
            } => (contact, "device-added", vec![], Some(fingerprint)),
            Update::Linked {
                fingerprint,
                contacts,
                messages,
            } => (
                String::new(),
                "linked",
                vec![],
                Some(format!(
                    "{fingerprint}; {contacts} contacts, {messages} messages"
                )),
            ),
            Update::Introduced { contacts } => (
                String::new(),
                "introduced",
                vec![],
                Some(contacts.to_string()),
            ),
        };
        Self {
            contact,
            kind: kind.to_string(),
            targets,
            detail,
        }
    }
}

/// What one poll brought in.
#[derive(uniffi::Record)]
pub struct PollResult {
    pub new_contacts: Vec<String>,
    pub messages: Vec<ChatMessage>,
    pub updates: Vec<ChatUpdate>,
    /// Blobs that did not open and were dropped.
    pub skipped: u32,
    /// Messages of a kind this version does not know.
    pub unsupported: u32,
}

impl From<nido_inbox_messaging::ChatMessage> for ChatMessage {
    fn from(m: nido_inbox_messaging::ChatMessage) -> Self {
        Self {
            contact: m.contact,
            id: m.id,
            outgoing: m.outgoing,
            text: m.text,
            sent_at: m.sent_at,
            delivered: m.delivered,
            reply_to: m.reply_to,
            reactions: m
                .reactions
                .into_iter()
                .map(|r| Reaction {
                    from_me: r.from_me,
                    emoji: r.emoji,
                })
                .collect(),
            attachments: m
                .attachments
                .into_iter()
                .map(|a| AttachmentInfo {
                    name: a.name,
                    mime: a.mime,
                    size: a.size,
                })
                .collect(),
            edited: m.edited,
            deleted: m.deleted,
            receipt: m.receipt.map(Into::into),
            read: m.read,
            expires_at: m.expires_at,
            notice: m.notice,
        }
    }
}

/// One device's messaging. Every method blocks on the relay where it needs
/// it: call them off the main thread.
#[derive(uniffi::Object)]
pub struct Messenger {
    inner: Mutex<nido_inbox_messaging::Messenger>,
}

const STATE_FILE: &str = "messaging.sealed";
const KEY_FILE: &str = "local.key";

fn local(e: impl std::fmt::Display) -> MessengerError {
    MessengerError::Local(e.to_string())
}

/// The local key in `dir`, made on first use.
fn key_file(dir: &Path) -> Result<[u8; 32]> {
    let path = dir.join(KEY_FILE);
    if path.exists() {
        let bytes = std::fs::read(&path).map_err(local)?;
        return bytes
            .try_into()
            .map_err(|_| local(format!("{} is not 32 bytes", path.display())));
    }
    let key: [u8; 32] = generate_local_key()?
        .try_into()
        .expect("generate_local_key makes 32 bytes");
    std::fs::create_dir_all(dir).map_err(local)?;
    std::fs::write(&path, key).map_err(local)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(key)
}

/// 32 random bytes for [`Messenger::open_with_key`].
#[uniffi::export]
pub fn generate_local_key() -> Result<Vec<u8>> {
    fn fill(rng: &mut impl CryptoRng, buf: &mut [u8]) {
        rng.fill_bytes(buf);
    }
    let mut key = vec![0u8; 32];
    fill(&mut os_rng().map_err(local)?, &mut key);
    Ok(key)
}

/// Whether `text` looks like a contact card, for a paste field or a QR
/// scanner to check before offering "Add".
#[uniffi::export]
pub fn is_contact_card(text: String) -> bool {
    ContactCard::parse(&text).is_ok()
}

#[uniffi::export]
impl Messenger {
    /// Open (or create) the messenger in `data_dir`, sealed under a local key
    /// kept in the same directory. `relay_url` is how this device reaches the
    /// relay (the Android emulator reaches the Mac at `10.0.2.2`).
    #[uniffi::constructor]
    pub fn open(data_dir: String, relay_url: String) -> Result<Arc<Self>> {
        let dir = PathBuf::from(&data_dir);
        let key = key_file(&dir)?;
        Self::open_sealed(&dir, key, &relay_url)
    }

    /// As [`Messenger::open`], with the local key held by the caller (the
    /// Keychain or the Android Keystore).
    #[uniffi::constructor]
    pub fn open_with_key(data_dir: String, relay_url: String, key: Vec<u8>) -> Result<Arc<Self>> {
        let key: [u8; 32] = key
            .try_into()
            .map_err(|_| local("the local key must be 32 bytes"))?;
        Self::open_sealed(Path::new(&data_dir), key, &relay_url)
    }

    /// A new single-use card, as text to show, share or draw as a QR code.
    pub fn new_card(&self) -> Result<String> {
        Ok(self.lock().create_card()?.to_text())
    }

    /// Import a card under `name` and say hello.
    pub fn add_contact(&self, card: String, name: String) -> Result<()> {
        let card = ContactCard::parse(&card)?;
        Ok(self.lock().add_contact(&card, &name)?)
    }

    /// The name people who import this device's cards see.
    pub fn set_name(&self, name: Option<String>) -> Result<()> {
        Ok(self.lock().set_name(name.as_deref())?)
    }

    pub fn name(&self) -> Option<String> {
        self.lock().name().map(str::to_string)
    }

    pub fn fingerprint(&self) -> String {
        self.lock().fingerprint()
    }

    /// Send `text`; returns the relay's sequence number for it.
    pub fn send(&self, contact: String, text: String) -> Result<u64> {
        Ok(self.lock().send(&contact, &text)?)
    }

    /// Send `text`, as a reply to the message `reply_to` when given. Returns
    /// the new message's id.
    pub fn send_message(
        &self,
        contact: String,
        text: String,
        reply_to: Option<String>,
    ) -> Result<String> {
        Ok(self
            .lock()
            .send_text(&contact, &text, reply_to.as_deref())?
            .id)
    }

    /// Send a file (up to 25 MiB) with `text` as its caption. Returns the
    /// message's id.
    pub fn send_file(
        &self,
        contact: String,
        text: String,
        file_name: String,
        mime: String,
        bytes: Vec<u8>,
        reply_to: Option<String>,
    ) -> Result<String> {
        Ok(self
            .lock()
            .send_file(
                &contact,
                &text,
                &file_name,
                &mime,
                &bytes,
                reply_to.as_deref(),
            )?
            .id)
    }

    /// The bytes of file `index` of a message: fetched, opened and checked.
    pub fn attachment_bytes(
        &self,
        contact: String,
        message: String,
        index: u32,
    ) -> Result<Vec<u8>> {
        let (_, bytes) = self.lock().attachment(&contact, &message, index as usize)?;
        Ok(bytes)
    }

    /// React to a message with an emoji, or (none) take the reaction back.
    pub fn react(&self, contact: String, message: String, emoji: Option<String>) -> Result<()> {
        Ok(self.lock().react(&contact, &message, emoji.as_deref())?)
    }

    /// Change one of your messages, within 24 hours of sending it.
    pub fn edit(&self, contact: String, message: String, text: String) -> Result<()> {
        Ok(self.lock().edit(&contact, &message, &text)?)
    }

    /// Delete one of your messages for everyone, within 24 hours.
    pub fn delete_message(&self, contact: String, message: String) -> Result<()> {
        Ok(self.lock().delete(&contact, &message)?)
    }

    /// The conversation's disappearing timer, in seconds; none turns it off.
    pub fn set_disappearing(&self, contact: String, seconds: Option<u64>) -> Result<()> {
        Ok(self.lock().set_disappearing(&contact, seconds)?)
    }

    /// Mark a conversation read (when it is on screen): timers start and,
    /// with read receipts on, the contact is told. Returns how many were unread.
    pub fn mark_read(&self, contact: String) -> Result<u32> {
        let n = self.lock().mark_read(&contact)?;
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    /// On a new device: a single-use card that links it to an existing one.
    pub fn new_link_card(&self) -> Result<String> {
        Ok(self.lock().link_card()?.to_text())
    }

    /// On an existing device: link the device that made `card`. It gets the
    /// contacts and settings, and the history too when `transfer_history`.
    pub fn link_device(&self, card: String, transfer_history: bool) -> Result<()> {
        let card = ContactCard::parse(&card)?;
        let history = if transfer_history {
            nido_inbox_messaging::History::Transfer
        } else {
            nido_inbox_messaging::History::Fresh
        };
        Ok(self.lock().link_device(&card, history)?)
    }

    /// The fingerprints of our other linked devices.
    pub fn linked_devices(&self) -> Vec<String> {
        self.lock()
            .devices()
            .into_iter()
            .map(|d| d.fingerprint)
            .collect()
    }

    /// Read receipts, on by default.
    pub fn set_read_receipts(&self, on: bool) -> Result<()> {
        Ok(self.lock().set_read_receipts(on)?)
    }

    pub fn read_receipts(&self) -> bool {
        self.lock().read_receipts()
    }

    /// Fetch, open and acknowledge everything waiting.
    pub fn poll(&self) -> Result<PollResult> {
        let inbox = self.lock().poll()?;
        Ok(PollResult {
            new_contacts: inbox.new_contacts,
            messages: inbox.messages.into_iter().map(Into::into).collect(),
            updates: inbox.updates.into_iter().map(Into::into).collect(),
            skipped: u32::try_from(inbox.skipped).unwrap_or(u32::MAX),
            unsupported: u32::try_from(inbox.unsupported).unwrap_or(u32::MAX),
        })
    }

    pub fn contacts(&self) -> Vec<Contact> {
        self.lock()
            .contacts()
            .into_iter()
            .map(|c| Contact {
                name: c.name,
                fingerprint: c.fingerprint,
                cut_off: c.cut_off,
                created_at: c.created_at,
                expires_in: c.expires_in,
                devices: u32::try_from(c.devices).unwrap_or(u32::MAX),
            })
            .collect()
    }

    /// One conversation, or every conversation when `contact` is none.
    pub fn history(&self, contact: Option<String>) -> Vec<ChatMessage> {
        self.lock()
            .history(contact.as_deref())
            .into_iter()
            .map(Into::into)
            .collect()
    }

    /// Cut a contact off: their mailbox is deleted, nothing more arrives.
    pub fn remove_contact(&self, contact: String) -> Result<()> {
        Ok(self.lock().remove_contact(&contact)?)
    }
}

impl Messenger {
    fn open_sealed(dir: &Path, key: [u8; 32], relay_url: &str) -> Result<Arc<Self>> {
        let relay: Relay = Arc::new(HttpMailbox::new(relay_url));
        let inner =
            nido_inbox_messaging::Messenger::open(&dir.join(STATE_FILE), key, relay_url, relay)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(inner),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, nido_inbox_messaging::Messenger> {
        // After a panic in another call the in-memory state is at or ahead
        // of the file, never behind it, so carrying on is safe.
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Opening touches only the disk, so an unreachable relay is fine here.
    const NO_RELAY: &str = "http://127.0.0.1:9";

    fn dir_string(dir: &tempfile::TempDir) -> String {
        dir.path().to_string_lossy().into_owned()
    }

    #[test]
    fn the_local_key_is_made_once_and_the_identity_persists() {
        let dir = tempfile::tempdir().unwrap();
        let first = Messenger::open(dir_string(&dir), NO_RELAY.into()).unwrap();
        first.set_name(Some("Alice".into())).unwrap();
        let fingerprint = first.fingerprint();
        drop(first);
        let again = Messenger::open(dir_string(&dir), NO_RELAY.into()).unwrap();
        assert_eq!(again.fingerprint(), fingerprint);
        assert_eq!(again.name().as_deref(), Some("Alice"));
        assert_eq!(std::fs::read(dir.path().join(KEY_FILE)).unwrap().len(), 32);
    }

    #[test]
    fn a_wrong_or_short_key_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let key = generate_local_key().unwrap();
        drop(Messenger::open_with_key(dir_string(&dir), NO_RELAY.into(), key).unwrap());
        assert!(matches!(
            Messenger::open_with_key(dir_string(&dir), NO_RELAY.into(), vec![0; 31]),
            Err(MessengerError::Local(_))
        ));
        assert!(matches!(
            Messenger::open_with_key(dir_string(&dir), NO_RELAY.into(), vec![0; 32]),
            Err(MessengerError::Local(_))
        ));
    }

    #[test]
    fn errors_sort_into_what_the_app_can_act_on() {
        assert!(matches!(
            MessengerError::from(Error::CutOff("bob".into())),
            MessengerError::CutOff(_)
        ));
        assert!(matches!(
            MessengerError::from(Error::Core(nido_inbox_core::Error::Transport(
                "down".into()
            ))),
            MessengerError::Relay(_)
        ));
        assert!(!is_contact_card("hello".into()));
    }
}
