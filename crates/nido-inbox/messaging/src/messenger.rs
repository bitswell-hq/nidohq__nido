//! [`Messenger`]: one device's contacts, sessions and chat history, over one
//! relay.
//!
//! # Mailboxes
//!
//! | Mailbox | Made by | Written by | Read (and deleted) by |
//! |---|---|---|---|
//! | intro, one per card | card maker (Bob) | card importer (Alice), once | Bob, then deleted |
//! | Alice → Bob | Alice, with Bob's read-token hash from the card | Alice | Bob |
//! | Bob → Alice | Alice | Bob, with the write token from the hello | Alice |
//!
//! Each mailbox has its own [`BoxKey`]; ids, write tokens and keys travel only
//! inside the card or the session-encrypted hello.
//!
//! # Ordering and durability
//!
//! Session state is saved before a message goes to the relay (a ratchet step
//! must never be replayed after a crash) and before fetched messages are
//! acknowledged (an ACK whose effect was not saved would lose them). A
//! mailbox's sequence numbers order its messages; `read_up_to` keeps a
//! message that was fetched but not yet acknowledged from showing twice.

use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use nido_inbox_core::mailbox::{MailboxClient, MailboxId, Token};
use nido_inbox_core::rng::os_rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::blob;
use crate::card::ContactCard;
use crate::chat::{
    Attachment, ChatMessage, ReceiptKind, Update, CHANGE_WINDOW_SECS, MAX_ATTACHMENT_BYTES,
    MAX_REACTION_CHARS,
};
use crate::crypto::{fill, BoxKey, SessionCrypto};
use crate::invite::Invite;
use crate::link::{self, Archive, ArchiveContact, ArchiveGrant, History};
use crate::olm::OlmCrypto;
use crate::payload::{Body, DeviceCard, Envelope, Grant, Payload, SCHEMA_VERSION};
use crate::store::SealedFile;
use crate::{Error, Result};

/// The relay a messenger talks to.
pub type Relay = Arc<dyn MailboxClient + Send + Sync>;

/// The most attachments kept from one incoming message.
const MAX_ATTACHMENTS: usize = 16;

/// A fresh message id: 16 random bytes, hex.
fn new_id() -> Result<String> {
    let mut id = [0u8; 16];
    fill(&mut os_rng()?, &mut id);
    Ok(hex::encode(id))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

mod token_hex {
    use nido_inbox_core::mailbox::Token;
    use serde::{de, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(t: &Token, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&t.to_hex())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Token, D::Error> {
        Token::from_hex(&String::deserialize(d)?).map_err(de::Error::custom)
    }
}

/// One end of a mailbox: its id, the token this side uses on it (read or
/// write) and its key.
#[derive(Clone, Serialize, Deserialize)]
struct BoxEnd {
    mailbox: MailboxId,
    #[serde(with = "token_hex")]
    token: Token,
    key: BoxKey,
}

/// A card handed out and not yet answered.
#[derive(Serialize, Deserialize)]
struct PendingCard {
    /// The intro mailbox, with its read token.
    intro: BoxEnd,
    /// The read token for the mailbox the importer will write to.
    #[serde(with = "token_hex")]
    reply_read: Token,
    created_at: u64,
    /// For an invite link: the deadline the relay enforces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
    #[serde(default)]
    purpose: CardFor,
}

/// What answering a card makes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum CardFor {
    /// A new contact: a card shown to someone.
    #[default]
    NewContact,
    /// Another device of ours: a link card.
    Link,
    /// A further device for this contact: a card our other device passes on.
    Contact(String),
}

/// One device at the other end of a session: one of a contact's devices,
/// or another of ours.
#[derive(Clone, Serialize, Deserialize)]
struct Device {
    /// Local handle for the session; never leaves this device.
    handle: String,
    identity_key: String,
    /// The mailbox it writes to and we read.
    inbound: BoxEnd,
    read_up_to: u64,
    /// The mailbox we write to and it reads.
    outbound: BoxEnd,
    created_at: u64,
    /// Its mailbox is gone: it removed us.
    cut_off: bool,
}

impl Device {
    fn fingerprint(&self) -> String {
        fingerprint(&hex::decode(&self.identity_key).unwrap_or_default())
    }
}

/// Where a device reached through a card belongs.
enum Attach {
    NewContact(String),
    Contact(usize),
    Link,
}

/// A device's place in the state.
#[derive(Clone, Copy)]
enum At {
    Contact(usize, usize),
    Link(usize),
}

#[derive(Serialize, Deserialize)]
struct Contact {
    name: String,
    /// Their devices; empty on a newly linked device until they connect.
    devices: Vec<Device>,
    created_at: u64,
    /// The conversation's disappearing timer, in seconds; off when absent.
    #[serde(default)]
    expires_in: Option<u64>,
}

impl Contact {
    fn new(name: String, devices: Vec<Device>) -> Self {
        Self {
            name,
            devices,
            created_at: now(),
            expires_in: None,
        }
    }

    /// Every device of theirs removed us.
    fn cut_off(&self) -> bool {
        !self.devices.is_empty() && self.devices.iter().all(|d| d.cut_off)
    }
}

/// Another device of ours.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    pub fingerprint: String,
    pub created_at: u64,
    /// It unlinked itself: copies no longer reach it.
    pub cut_off: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactInfo {
    pub name: String,
    /// The first 16 bytes of their identity key, for comparing in person.
    pub fingerprint: String,
    /// They removed us: messages to them are no longer delivered.
    pub cut_off: bool,
    pub created_at: u64,
    /// The conversation's disappearing timer, in seconds.
    pub expires_in: Option<u64>,
    /// How many of their devices this device talks to.
    pub devices: usize,
}

/// A message that went out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sent {
    pub id: String,
    /// The relay's sequence number for it.
    pub seq: u64,
}

/// What one poll brought in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inbox {
    /// Contacts made by someone answering one of our cards.
    pub new_contacts: Vec<String>,
    /// New messages, each contact's in the order they were sent.
    pub messages: Vec<ChatMessage>,
    /// Reactions, edits, deletes, receipts and timer changes, in order.
    pub updates: Vec<Update>,
    /// Blobs that did not open (tampered, or not for us) and repeated
    /// message ids. Dropped.
    pub skipped: usize,
    /// Messages of a kind this version does not know, from a newer client.
    pub unsupported: usize,
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    pending: Vec<PendingCard>,
    #[serde(default)]
    contacts: Vec<Contact>,
    #[serde(default)]
    history: Vec<ChatMessage>,
    #[serde(default)]
    next_handle: u64,
    /// Read receipts are on unless this is set (the default is on).
    #[serde(default)]
    no_read_receipts: bool,
    /// Our other devices.
    #[serde(default)]
    links: Vec<Device>,
}

#[derive(Serialize)]
struct SavedRef<'a> {
    state: &'a State,
    crypto: &'a str,
}

#[derive(Deserialize)]
struct Saved {
    state: State,
    crypto: String,
}

/// Format an identity key's first 16 bytes as four groups of eight hex digits.
pub fn fingerprint(identity_key: &[u8]) -> String {
    let hex = hex::encode(&identity_key[..identity_key.len().min(16)]);
    hex.as_bytes()
        .chunks(8)
        .map(|c| std::str::from_utf8(c).expect("hex is ASCII"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn clean_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err(Error::BadName);
    }
    Ok(name.to_string())
}

fn timer_notice(who: &str, expires_in: Option<u64>) -> String {
    match expires_in {
        Some(s) => format!(
            "{who} set disappearing messages to {}",
            crate::chat::format_duration(s)
        ),
        None => format!("{who} turned off disappearing messages"),
    }
}

fn not_found_as(e: nido_inbox_core::Error, then: Error) -> Error {
    match e {
        nido_inbox_core::Error::NotFound => then,
        e => Error::Core(e),
    }
}

/// One device's messaging: contacts, sessions and history, sealed in one file.
pub struct Messenger<C: SessionCrypto = OlmCrypto> {
    crypto: C,
    state: State,
    relay: Relay,
    relay_url: String,
    file: SealedFile,
}

impl<C: SessionCrypto> Messenger<C> {
    /// Open the messenger stored at `path` under `key`, or make a new identity
    /// there. `relay_url` is what this device's cards tell others; `relay`
    /// is how this device reaches the same relay.
    pub fn open(path: &Path, key: [u8; 32], relay_url: &str, relay: Relay) -> Result<Self> {
        let file = SealedFile::new(path, key);
        let (crypto, state, fresh) = match file.load()? {
            Some(bytes) => {
                let Saved { state, crypto } = serde_json::from_slice(&bytes)
                    .map_err(|e| Error::Storage(format!("state: {e}")))?;
                let crypto = Zeroizing::new(crypto);
                let pickle = Zeroizing::new(
                    STANDARD
                        .decode(crypto.as_bytes())
                        .map_err(|_| Error::Storage("session pickle is not base64".into()))?,
                );
                (C::restore(&pickle)?, state, false)
            }
            None => (C::generate()?, State::default(), true),
        };
        let m = Self {
            crypto,
            state,
            relay,
            relay_url: relay_url.to_string(),
            file,
        };
        if fresh {
            m.save()?;
        }
        Ok(m)
    }

    fn save(&self) -> Result<()> {
        let pickle = Zeroizing::new(self.crypto.pickle()?);
        let crypto = Zeroizing::new(STANDARD.encode(&*pickle));
        let json = Zeroizing::new(
            serde_json::to_vec(&SavedRef {
                state: &self.state,
                crypto: &crypto,
            })
            .map_err(|e| Error::Storage(e.to_string()))?,
        );
        self.file.save(&json)
    }

    /// The name sent to people who import this device's cards.
    pub fn set_name(&mut self, name: Option<&str>) -> Result<()> {
        self.state.name = name.map(clean_name).transpose()?;
        self.save()
    }

    pub fn name(&self) -> Option<&str> {
        self.state.name.as_deref()
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(&self.crypto.identity_key())
    }

    fn next_handle(&mut self) -> String {
        self.state.next_handle += 1;
        format!("c{}", self.state.next_handle)
    }

    fn index(&self, name: &str) -> Result<usize> {
        self.state
            .contacts
            .iter()
            .position(|c| c.name == name.trim())
            .ok_or_else(|| Error::UnknownContact(name.to_string()))
    }

    fn unique_name(&self, wanted: &str) -> String {
        let base = clean_name(wanted).unwrap_or_else(|_| "contact".into());
        let taken = |n: &str| self.state.contacts.iter().any(|c| c.name == n);
        if !taken(&base) {
            return base;
        }
        (2..)
            .map(|i| format!("{base}-{i}"))
            .find(|n| !taken(n))
            .expect("some suffix is free")
    }

    /// A new single-use card. Registers its intro mailbox on the relay.
    pub fn create_card(&mut self) -> Result<ContactCard> {
        self.make_card(CardFor::NewContact)
    }

    /// A single-use card for linking this (new) device to another of ours,
    /// which imports it with [`link_device`](Self::link_device).
    pub fn link_card(&mut self) -> Result<ContactCard> {
        self.make_card(CardFor::Link)
    }

    fn make_card(&mut self, purpose: CardFor) -> Result<ContactCard> {
        let mut rng = os_rng()?;
        let one_time_key = self.crypto.new_one_time_key();
        let intro = MailboxId::generate(&mut rng);
        let read = Token::generate(&mut rng);
        let write = Token::generate(&mut rng);
        let key = BoxKey::generate(&mut rng);
        let reply_read = Token::generate(&mut rng);
        self.relay.create(&intro, &read.hash(), &write.hash())?;
        let reply_read_hash = reply_read.hash();
        self.state.pending.push(PendingCard {
            intro: BoxEnd {
                mailbox: intro,
                token: read,
                key: key.clone(),
            },
            reply_read,
            created_at: now(),
            purpose,
            expires_at: None,
        });
        self.save()?;
        Ok(ContactCard {
            identity_key: self.crypto.identity_key(),
            one_time_key,
            relay: self.relay_url.clone(),
            intro_mailbox: intro,
            intro_write: write,
            intro_key: key,
            reply_read_hash,
        })
    }

    /// A one-use invite link, good until `expires_at`: a card whose intro
    /// mailbox the relay closes after one write or at the deadline.
    pub fn create_invite(&mut self, expires_at: u64) -> Result<Invite> {
        if expires_at <= now() {
            return Err(Error::InviteExpired);
        }
        let card = self.create_card()?;
        let intro = self.state.pending.last().expect("just added").intro.clone();
        if let Err(e) =
            self.relay
                .limit_writes(&intro.mailbox, &intro.token, Some(1), Some(expires_at))
        {
            self.state.pending.pop();
            let _ = self.relay.delete(&intro.mailbox, &intro.token);
            self.save()?;
            return Err(e.into());
        }
        self.state
            .pending
            .last_mut()
            .expect("just added")
            .expires_at = Some(expires_at);
        self.save()?;
        Ok(Invite {
            card,
            expires_at,
            from: self.state.name.clone(),
        })
    }

    /// Open an invite link: refused if it has expired; otherwise as
    /// [`Messenger::add_contact`], and the relay refuses it if someone used
    /// the link first.
    pub fn accept_invite(&mut self, invite: &Invite, name: &str) -> Result<()> {
        if invite.expired(now()) {
            return Err(Error::InviteExpired);
        }
        self.add_contact(&invite.card, name).map_err(|e| match e {
            Error::CardUsed => Error::InviteUsed,
            e => e,
        })
    }

    /// Cards handed out and not yet answered.
    pub fn pending_cards(&self) -> usize {
        self.state.pending.len()
    }

    /// Import someone's card under `name`: open a session, register the
    /// pair's two mailboxes, and send the hello to the card's intro mailbox.
    pub fn add_contact(&mut self, card: &ContactCard, name: &str) -> Result<()> {
        let name = clean_name(name)?;
        if self.index(&name).is_ok() {
            return Err(Error::DuplicateContact(name));
        }
        let my_name = self.state.name.clone();
        self.connect(card, Attach::NewContact(name), |to_you, from_you| {
            Payload::Hello {
                name: my_name,
                to_you,
                from_you,
                sent_at: now(),
            }
        })
    }

    /// Link another device of ours from its link card. It gets our
    /// contacts and settings, and our history too with
    /// [`History::Transfer`]; then it connects to each contact through us.
    /// See [`crate::link`].
    pub fn link_device(&mut self, card: &ContactCard, history: History) -> Result<()> {
        let key = hex::encode(&card.identity_key);
        if self.state.links.iter().any(|d| d.identity_key == key) {
            return Err(Error::BadCard("that device is already linked"));
        }
        let archive = Archive {
            v: 1,
            name: self.state.name.clone(),
            no_read_receipts: self.state.no_read_receipts,
            contacts: self
                .state
                .contacts
                .iter()
                .map(|c| ArchiveContact {
                    name: c.name.clone(),
                    created_at: c.created_at,
                    expires_in: c.expires_in,
                })
                .collect(),
            history: match history {
                History::Transfer => self.history(None),
                History::Fresh => Vec::new(),
            },
        };
        let grant = link::upload(&*self.relay, &archive)?;
        let my_name = self.state.name.clone();
        let sent = grant.clone();
        let result = self.connect(card, Attach::Link, |to_you, from_you| Payload::Link {
            name: my_name,
            to_you,
            from_you,
            sent_at: now(),
            archive: sent,
        });
        if result.is_err() {
            blob::delete(&*self.relay, &grant);
        }
        result
    }

    /// Our other linked devices.
    pub fn devices(&self) -> Vec<DeviceInfo> {
        self.state
            .links
            .iter()
            .map(|d| DeviceInfo {
                fingerprint: d.fingerprint(),
                created_at: d.created_at,
                cut_off: d.cut_off,
            })
            .collect()
    }

    /// Open a session to the card's device, register the pair's two
    /// mailboxes, attach the device, and send `hello` (made from the two
    /// grants) to the card's intro mailbox. Undone if the hello cannot be
    /// delivered.
    fn connect(
        &mut self,
        card: &ContactCard,
        attach: Attach,
        hello: impl FnOnce(Grant, Grant) -> Payload,
    ) -> Result<()> {
        if card.identity_key == self.crypto.identity_key() {
            return Err(Error::BadCard("this is one of your own cards"));
        }
        let mut rng = os_rng()?;
        let outbound = BoxEnd {
            mailbox: MailboxId::generate(&mut rng),
            token: Token::generate(&mut rng),
            key: BoxKey::generate(&mut rng),
        };
        let inbound = BoxEnd {
            mailbox: MailboxId::generate(&mut rng),
            token: Token::generate(&mut rng),
            key: BoxKey::generate(&mut rng),
        };
        let their_write = Token::generate(&mut rng);
        self.relay.create(
            &outbound.mailbox,
            &card.reply_read_hash,
            &outbound.token.hash(),
        )?;
        self.relay
            .create(&inbound.mailbox, &inbound.token.hash(), &their_write.hash())?;

        let handle = self.next_handle();
        self.crypto
            .open_outbound(&handle, &card.identity_key, &card.one_time_key)?;
        let to_you = Grant {
            mailbox: outbound.mailbox.to_hex(),
            write: None,
            key: outbound.key.clone(),
        };
        let from_you = Grant {
            mailbox: inbound.mailbox.to_hex(),
            write: Some(their_write.to_hex()),
            key: inbound.key.clone(),
        };
        let plaintext =
            Zeroizing::new(serde_json::to_vec(&hello(to_you, from_you)).expect("serialisable"));
        let message = self.crypto.encrypt(&handle, &plaintext)?;
        let blob = self
            .crypto
            .seal_for_box(&card.intro_key, &card.intro_mailbox, &message)?;
        let (in_mailbox, in_read) = (inbound.mailbox, inbound.token.clone());
        let device = Device {
            handle: handle.clone(),
            identity_key: hex::encode(&card.identity_key),
            inbound,
            read_up_to: 0,
            outbound,
            created_at: now(),
            cut_off: false,
        };
        match &attach {
            Attach::NewContact(name) => self
                .state
                .contacts
                .push(Contact::new(name.clone(), vec![device])),
            Attach::Contact(i) => self.state.contacts[*i].devices.push(device),
            Attach::Link => self.state.links.push(device),
        }
        self.save()?;
        if let Err(e) = self
            .relay
            .put(&card.intro_mailbox, &card.intro_write, &blob)
        {
            // The card's maker never heard from us: undo.
            self.crypto.forget(&handle);
            match attach {
                Attach::NewContact(_) => drop(self.state.contacts.pop()),
                Attach::Contact(i) => drop(self.state.contacts[i].devices.pop()),
                Attach::Link => drop(self.state.links.pop()),
            }
            let _ = self.relay.delete(&in_mailbox, &in_read);
            self.save()?;
            return Err(match e {
                nido_inbox_core::Error::UsedUp => Error::CardUsed,
                nido_inbox_core::Error::Expired => Error::InviteExpired,
                e => not_found_as(e, Error::CardUsed),
            });
        }
        Ok(())
    }

    /// Send `text` to a contact. Returns the relay's sequence number.
    pub fn send(&mut self, name: &str, text: &str) -> Result<u64> {
        self.send_text(name, text, None).map(|s| s.seq)
    }

    /// Send `text` to a contact, as a reply to `reply_to` (a message id, or
    /// a unique prefix of one at least 4 digits long) when given.
    pub fn send_text(&mut self, name: &str, text: &str, reply_to: Option<&str>) -> Result<Sent> {
        self.send_with(name, text, reply_to, Vec::new())
    }

    /// Send a file, with `text` as its caption. The file is sealed under a
    /// fresh key and put on the relay; the message carries the key, so only
    /// the people (and devices) the message reaches can open it.
    pub fn send_file(
        &mut self,
        name: &str,
        text: &str,
        file_name: &str,
        mime: &str,
        bytes: &[u8],
        reply_to: Option<&str>,
    ) -> Result<Sent> {
        if bytes.len() > MAX_ATTACHMENT_BYTES {
            return Err(Error::NotAllowed(format!(
                "a file is at most {} MiB",
                MAX_ATTACHMENT_BYTES >> 20
            )));
        }
        self.index(name)?;
        let file_name = std::path::Path::new(file_name.trim())
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty() && !n.chars().any(char::is_control))
            .unwrap_or("file")
            .to_string();
        let blob = blob::upload(&*self.relay, bytes)?;
        let attachment = Attachment {
            name: file_name,
            mime: mime.to_string(),
            size: bytes.len() as u64,
            sha256: hex::encode(Sha256::digest(bytes)),
            blob,
        };
        let sent = self.send_with(name, text, reply_to, vec![attachment.clone()]);
        if sent.is_err() {
            blob::delete(&*self.relay, &attachment.blob);
        }
        sent
    }

    /// The bytes of attachment `index` of a message in the conversation with
    /// `name`, fetched from the relay, opened and checked against its hash.
    pub fn attachment(
        &self,
        name: &str,
        message: &str,
        index: usize,
    ) -> Result<(Attachment, Vec<u8>)> {
        let i = self.index(name)?;
        let t = self.find(i, message)?;
        let attachment = self.state.history[t]
            .attachments
            .get(index)
            .cloned()
            .ok_or_else(|| Error::NotAllowed("that message has no such file".into()))?;
        let bytes = blob::download(&*self.relay, &attachment.blob).map_err(|e| match e {
            Error::Core(nido_inbox_core::Error::NotFound) => {
                Error::NotAllowed("the file is no longer on the relay".into())
            }
            e => e,
        })?;
        if hex::encode(Sha256::digest(&bytes)) != attachment.sha256
            || bytes.len() as u64 != attachment.size
        {
            return Err(Error::Session("the file does not match its message".into()));
        }
        Ok((attachment, bytes))
    }

    fn send_with(
        &mut self,
        name: &str,
        text: &str,
        reply_to: Option<&str>,
        attachments: Vec<Attachment>,
    ) -> Result<Sent> {
        let i = self.index(name)?;
        let reply_to = match reply_to {
            Some(target) => {
                let t = self.find(i, target)?;
                if !self.state.history[t].is_live() {
                    return Err(Error::NotAllowed("that message was deleted".into()));
                }
                Some(self.state.history[t].id.clone())
            }
            None => None,
        };
        let record = ChatMessage {
            contact: self.state.contacts[i].name.clone(),
            outgoing: true,
            text: text.to_string(),
            reply_to: reply_to.clone(),
            attachments: attachments.clone(),
            ..Default::default()
        };
        let body = Body::Text {
            text: text.to_string(),
            reply_to,
            attachments,
        };
        self.send_body(i, body, Some(record))
    }

    /// React to a message in the conversation with `name`, or (`None`) take
    /// our reaction back. One reaction each: a new one replaces the old.
    pub fn react(&mut self, name: &str, target: &str, emoji: Option<&str>) -> Result<()> {
        let i = self.index(name)?;
        let t = self.find(i, target)?;
        if !self.state.history[t].is_live() {
            return Err(Error::NotAllowed("that message was deleted".into()));
        }
        let emoji = emoji.map(str::trim);
        if let Some(e) = emoji {
            if e.is_empty()
                || e.chars().count() > MAX_REACTION_CHARS
                || e.chars().any(char::is_control)
            {
                return Err(Error::NotAllowed("a reaction is one emoji".into()));
            }
        }
        let body = Body::Reaction {
            target: self.state.history[t].id.clone(),
            emoji: emoji.unwrap_or_default().to_string(),
            remove: emoji.is_none(),
        };
        self.send_body(i, body, None)?;
        self.state.history[t].set_reaction(true, emoji);
        self.save()
    }

    /// Change the text of one of our messages, within the change window.
    pub fn edit(&mut self, name: &str, target: &str, text: &str) -> Result<()> {
        let i = self.index(name)?;
        let t = self.own_changeable(i, target)?;
        let body = Body::Edit {
            target: self.state.history[t].id.clone(),
            text: text.to_string(),
        };
        self.send_body(i, body, None)?;
        let m = &mut self.state.history[t];
        m.text = text.to_string();
        m.edited = true;
        self.save()
    }

    /// Delete one of our messages for everyone, within the change window.
    pub fn delete(&mut self, name: &str, target: &str) -> Result<()> {
        let i = self.index(name)?;
        let t = self.own_changeable(i, target)?;
        let body = Body::Delete {
            target: self.state.history[t].id.clone(),
        };
        self.send_body(i, body, None)?;
        // Our files go from the relay too.
        for a in &self.state.history[t].attachments {
            blob::delete(&*self.relay, &a.blob);
        }
        self.state.history[t].delete();
        self.save()
    }

    /// Set the conversation's disappearing timer (seconds), or turn it off,
    /// for both sides: later messages either way disappear that long after
    /// they are sent (ours) or read (theirs).
    pub fn set_disappearing(&mut self, name: &str, expires_in: Option<u64>) -> Result<()> {
        let i = self.index(name)?;
        let expires_in = expires_in.filter(|s| *s > 0);
        let notice = ChatMessage {
            contact: self.state.contacts[i].name.clone(),
            outgoing: true,
            text: timer_notice("You", expires_in),
            notice: true,
            ..Default::default()
        };
        self.send_body(i, Body::Timer { expires_in }, Some(notice))?;
        self.state.contacts[i].expires_in = expires_in;
        self.save()
    }

    /// Mark the conversation's incoming messages read: their disappearing
    /// timers start, and (with read receipts on) the contact is told.
    /// Returns how many were unread.
    pub fn mark_read(&mut self, name: &str) -> Result<usize> {
        let i = self.index(name)?;
        let contact = self.state.contacts[i].name.clone();
        let at = now();
        let mut ids = Vec::new();
        for m in self.state.history.iter_mut() {
            if m.contact == contact && !m.outgoing && !m.read {
                m.read = true;
                m.start_timer(at);
                if !m.notice && !m.deleted {
                    ids.push(m.id.clone());
                }
            }
        }
        if ids.is_empty() {
            return Ok(0);
        }
        self.save()?;
        let n = ids.len();
        if !self.state.no_read_receipts && !self.state.contacts[i].cut_off() {
            let receipt = Body::Receipt {
                receipt: ReceiptKind::Read,
                ids,
            };
            match self.send_body(i, receipt, None) {
                Ok(_) | Err(Error::CutOff(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(n)
    }

    /// Read receipts: on by default. Off, we send none and show none of the
    /// contact's.
    pub fn set_read_receipts(&mut self, on: bool) -> Result<()> {
        self.state.no_read_receipts = !on;
        self.save()
    }

    pub fn read_receipts(&self) -> bool {
        !self.state.no_read_receipts
    }

    /// Drop the messages whose disappearing timer ran out by `at`. Returns
    /// how many went. [`poll`](Self::poll) does this with the current time.
    pub fn purge_expired_at(&mut self, at: u64) -> Result<usize> {
        let before = self.state.history.len();
        self.state.history.retain(|m| !m.expired(at));
        let gone = before - self.state.history.len();
        if gone > 0 {
            self.save()?;
        }
        Ok(gone)
    }

    /// The message in conversation `i` whose id is `target` or starts with
    /// it (at least 4 hex digits).
    fn find(&self, i: usize, target: &str) -> Result<usize> {
        let contact = &self.state.contacts[i].name;
        let target = target.trim().to_ascii_lowercase();
        if target.len() < 4 {
            return Err(Error::UnknownMessage(target));
        }
        let mut hits = self
            .state
            .history
            .iter()
            .enumerate()
            .filter(|(_, m)| &m.contact == contact && !m.notice && m.id.starts_with(&target));
        match (hits.next(), hits.next()) {
            (Some((t, _)), None) => Ok(t),
            _ => Err(Error::UnknownMessage(target)),
        }
    }

    /// One of our own messages, not deleted, still inside the change window.
    fn own_changeable(&self, i: usize, target: &str) -> Result<usize> {
        let t = self.find(i, target)?;
        let m = &self.state.history[t];
        if !m.outgoing {
            return Err(Error::NotAllowed(
                "only your own messages can be changed".into(),
            ));
        }
        if m.deleted {
            return Err(Error::NotAllowed("that message was deleted".into()));
        }
        if now() > m.sent_at.saturating_add(CHANGE_WINDOW_SECS) {
            return Err(Error::NotAllowed("too late to change that message".into()));
        }
        Ok(t)
    }

    /// Encrypt one envelope to each of contact `i`'s devices and put it in
    /// their mailboxes, recording `record` (a message or notice) in the
    /// history first. Our other devices get a copy of anything that changes
    /// the conversation.
    fn send_body(&mut self, i: usize, body: Body, record: Option<ChatMessage>) -> Result<Sent> {
        let contact_name = self.state.contacts[i].name.clone();
        if self.state.contacts[i].devices.is_empty() {
            return Err(Error::NotConnected(contact_name));
        }
        if self.state.contacts[i].cut_off() {
            return Err(Error::CutOff(contact_name));
        }
        let id = new_id()?;
        let sent_at = now();
        let expires_in = match body {
            Body::Text { .. } => self.state.contacts[i].expires_in,
            _ => None,
        };
        let copy = matches!(
            body,
            Body::Text { .. }
                | Body::Reaction { .. }
                | Body::Edit { .. }
                | Body::Delete { .. }
                | Body::Timer { .. }
                | Body::Receipt {
                    receipt: ReceiptKind::Read,
                    ..
                }
        );
        let envelope = Envelope {
            v: SCHEMA_VERSION,
            id: id.clone(),
            sent_at,
            expires_in,
            body,
        };
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&Payload::Msg(envelope.clone())).expect("serialisable"),
        );
        let mut to_contact = Vec::new();
        for (d, dev) in self.state.contacts[i].devices.iter().enumerate() {
            if dev.cut_off {
                continue;
            }
            let message = self.crypto.encrypt(&dev.handle, &plaintext)?;
            let blob =
                self.crypto
                    .seal_for_box(&dev.outbound.key, &dev.outbound.mailbox, &message)?;
            to_contact.push((d, blob));
        }
        let to_links = if copy {
            self.seal_for_links(&Payload::Sent {
                contact: contact_name.clone(),
                envelope,
            })?
        } else {
            Vec::new()
        };
        let entry = record.map(|mut m| {
            m.id = id.clone();
            m.sent_at = sent_at;
            if !m.notice {
                m.expires_in = expires_in;
                m.start_timer(sent_at);
            }
            self.state.history.push(m);
            self.state.history.len() - 1
        });
        // Saved before the PUTs: the ratchets have moved and must not move back.
        self.save()?;
        let mut first = None;
        let mut failed = None;
        for (d, blob) in to_contact {
            let dev = &self.state.contacts[i].devices[d];
            match self
                .relay
                .put(&dev.outbound.mailbox, &dev.outbound.token, &blob)
            {
                Ok(seq) => {
                    first.get_or_insert(seq);
                }
                Err(nido_inbox_core::Error::NotFound) => {
                    self.state.contacts[i].devices[d].cut_off = true
                }
                Err(e) => failed = Some(e),
            }
        }
        self.put_to_links(to_links);
        match first {
            Some(seq) => {
                if let Some(entry) = entry {
                    self.state.history[entry].delivered = true;
                }
                self.save()?;
                Ok(Sent { id, seq })
            }
            None => {
                self.save()?;
                match failed {
                    Some(e) if !self.state.contacts[i].cut_off() => Err(e.into()),
                    _ => Err(Error::CutOff(contact_name)),
                }
            }
        }
    }

    /// Seal `payload` for each of our other devices (moving their ratchets:
    /// save before putting).
    fn seal_for_links(&mut self, payload: &Payload) -> Result<Vec<(usize, Vec<u8>)>> {
        let plaintext = Zeroizing::new(serde_json::to_vec(payload).expect("serialisable"));
        let mut out = Vec::new();
        for (l, dev) in self.state.links.iter().enumerate() {
            if dev.cut_off {
                continue;
            }
            let message = self.crypto.encrypt(&dev.handle, &plaintext)?;
            let blob =
                self.crypto
                    .seal_for_box(&dev.outbound.key, &dev.outbound.mailbox, &message)?;
            out.push((l, blob));
        }
        Ok(out)
    }

    /// Put sealed copies to our other devices. Best effort: one that is
    /// offline finds them later; one whose mailbox is gone unlinked itself.
    fn put_to_links(&mut self, blobs: Vec<(usize, Vec<u8>)>) {
        for (l, blob) in blobs {
            let dev = &self.state.links[l];
            if let Err(nido_inbox_core::Error::NotFound) =
                self.relay
                    .put(&dev.outbound.mailbox, &dev.outbound.token, &blob)
            {
                self.state.links[l].cut_off = true;
            }
        }
    }

    fn send_to_links(&mut self, payload: &Payload) -> Result<()> {
        let blobs = self.seal_for_links(payload)?;
        self.save()?;
        self.put_to_links(blobs);
        self.save()
    }

    /// Fetch, open and acknowledge everything waiting: answers to our cards
    /// first, then each contact's mailbox.
    pub fn poll(&mut self) -> Result<Inbox> {
        self.purge_expired_at(now())?;
        let mut inbox = Inbox::default();
        self.poll_cards(&mut inbox)?;
        for l in 0..self.state.links.len() {
            self.poll_link(l, &mut inbox)?;
        }
        for i in 0..self.state.contacts.len() {
            self.poll_contact(i, &mut inbox)?;
        }
        Ok(inbox)
    }

    fn poll_cards(&mut self, inbox: &mut Inbox) -> Result<()> {
        let mut i = 0;
        while i < self.state.pending.len() {
            let card = &self.state.pending[i];
            let messages = match self
                .relay
                .fetch_since(&card.intro.mailbox, &card.intro.token, 0)
            {
                Ok(m) => m,
                Err(nido_inbox_core::Error::NotFound) => {
                    // Expired or deleted elsewhere: the card is dead.
                    self.state.pending.remove(i);
                    self.save()?;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let mut answered = None;
            for m in &messages {
                match self.accept_hello(i, &m.blob, inbox) {
                    Ok(archive) => {
                        answered = Some(archive);
                        break;
                    }
                    Err(_) => inbox.skipped += 1,
                }
            }
            match answered {
                Some(archive) => {
                    let card = self.state.pending.remove(i);
                    self.save()?;
                    // Single use: the intro mailbox goes as soon as the
                    // contact is saved.
                    let _ = self.relay.delete(&card.intro.mailbox, &card.intro.token);
                    if let Some(grant) = archive {
                        self.restore(&grant, inbox)?;
                    }
                }
                None if self.state.pending[i].expires_at.is_some_and(|t| now() >= t) => {
                    // An invite nobody used in time: the relay takes no more
                    // writes to it, so drop it.
                    let card = self.state.pending.remove(i);
                    self.save()?;
                    let _ = self.relay.delete(&card.intro.mailbox, &card.intro.token);
                }
                None => {
                    // Nothing usable: acknowledge the junk so it is not
                    // fetched again.
                    if let Some(last) = messages.last() {
                        let card = &self.state.pending[i];
                        let _ = self
                            .relay
                            .ack(&card.intro.mailbox, &card.intro.token, last.seq);
                    }
                    i += 1;
                }
            }
        }
        Ok(())
    }

    /// Open the first message to card `card` and attach the device it comes
    /// from, as the card's purpose says. A link hello's archive is returned
    /// for the caller to restore once the card is gone.
    fn accept_hello(
        &mut self,
        card: usize,
        blob: &[u8],
        inbox: &mut Inbox,
    ) -> Result<Option<ArchiveGrant>> {
        let pending = &self.state.pending[card];
        let message =
            self.crypto
                .open_from_box(&pending.intro.key, &pending.intro.mailbox, blob)?;
        let handle = self.next_handle();
        let inbound = self.crypto.accept_inbound(&handle, &message)?;
        let parsed = (|| {
            let payload: Payload = serde_json::from_slice(&inbound.plaintext)
                .map_err(|_| Error::Session("hello is not JSON".into()))?;
            let pending = &self.state.pending[card];
            let (name, to_you, from_you, archive) = match (payload, &pending.purpose) {
                (
                    Payload::Hello {
                        name,
                        to_you,
                        from_you,
                        ..
                    },
                    CardFor::NewContact | CardFor::Contact(_),
                ) => (name, to_you, from_you, None),
                (
                    Payload::Link {
                        name,
                        to_you,
                        from_you,
                        archive,
                        ..
                    },
                    CardFor::Link,
                ) => (name, to_you, from_you, Some(archive)),
                _ => return Err(Error::Session("not the hello this card expects".into())),
            };
            let write = from_you
                .write
                .as_deref()
                .ok_or(Error::Session("hello has no write token".into()))?;
            let device = Device {
                handle: handle.clone(),
                identity_key: hex::encode(&inbound.identity_key),
                inbound: BoxEnd {
                    mailbox: MailboxId::from_hex(&to_you.mailbox)?,
                    token: pending.reply_read.clone(),
                    key: to_you.key.clone(),
                },
                read_up_to: 0,
                outbound: BoxEnd {
                    mailbox: MailboxId::from_hex(&from_you.mailbox)?,
                    token: Token::from_hex(write)?,
                    key: from_you.key.clone(),
                },
                created_at: now(),
                cut_off: false,
            };
            Ok((pending.purpose.clone(), name, device, archive))
        })();
        let (purpose, name, device, archive) = match parsed {
            Ok(p) => p,
            Err(e) => {
                self.crypto.forget(&handle);
                return Err(e);
            }
        };
        match purpose {
            CardFor::NewContact => {
                let name = self.unique_name(name.as_deref().unwrap_or("contact"));
                self.state
                    .contacts
                    .push(Contact::new(name.clone(), vec![device]));
                inbox.new_contacts.push(name);
            }
            CardFor::Contact(contact) => {
                let i = self.contact_or_new(&contact);
                let fingerprint = device.fingerprint();
                self.state.contacts[i].devices.push(device);
                inbox.updates.push(Update::DeviceAdded {
                    contact: self.state.contacts[i].name.clone(),
                    fingerprint,
                });
            }
            CardFor::Link => {
                self.state.links.push(device);
                if self.state.name.is_none() {
                    self.state.name = name;
                }
            }
        }
        Ok(archive)
    }

    /// The contact named `name`, made (with no devices yet) if missing.
    fn contact_or_new(&mut self, name: &str) -> usize {
        match self.index(name) {
            Ok(i) => i,
            Err(_) => {
                let name = clean_name(name).unwrap_or_else(|_| "contact".into());
                self.state.contacts.push(Contact::new(name, Vec::new()));
                self.state.contacts.len() - 1
            }
        }
    }

    /// On a newly linked device: restore the archive, then send the device
    /// that linked us a single-use card for each contact to pass on.
    fn restore(&mut self, grant: &ArchiveGrant, inbox: &mut Inbox) -> Result<()> {
        let archive = link::download(&*self.relay, grant)?;
        self.state.no_read_receipts = archive.no_read_receipts;
        if self.state.name.is_none() {
            self.state.name = archive.name;
        }
        let contacts = archive.contacts.len();
        for c in archive.contacts {
            let i = self.contact_or_new(&c.name);
            self.state.contacts[i].created_at = c.created_at;
            self.state.contacts[i].expires_in = c.expires_in;
        }
        let messages = archive.history.len();
        let mut history = archive.history;
        history.append(&mut self.state.history);
        self.state.history = history;
        self.save()?;
        inbox.updates.push(Update::Linked {
            fingerprint: self
                .state
                .links
                .last()
                .map(Device::fingerprint)
                .unwrap_or_default(),
            contacts,
            messages,
        });
        let names: Vec<String> = self.state.contacts.iter().map(|c| c.name.clone()).collect();
        let mut cards = Vec::new();
        for contact in names {
            let card = self.make_card(CardFor::Contact(contact.clone()))?;
            cards.push(DeviceCard {
                contact,
                card: card.to_text(),
            });
        }
        if !cards.is_empty() {
            self.send_to_links(&Payload::DeviceCards { cards })?;
        }
        Ok(())
    }

    fn device(&self, at: At) -> &Device {
        match at {
            At::Contact(i, d) => &self.state.contacts[i].devices[d],
            At::Link(l) => &self.state.links[l],
        }
    }

    fn device_mut(&mut self, at: At) -> &mut Device {
        match at {
            At::Contact(i, d) => &mut self.state.contacts[i].devices[d],
            At::Link(l) => &mut self.state.links[l],
        }
    }

    /// Fetch and open what one device sent since last time: each blob's
    /// sequence number and payload (none if it did not open).
    fn fetch_from(&mut self, at: At) -> Result<Vec<(u64, Option<Payload>)>> {
        let dev = self.device(at);
        let messages =
            match self
                .relay
                .fetch_since(&dev.inbound.mailbox, &dev.inbound.token, dev.read_up_to)
            {
                Ok(m) => m,
                // Our own mailbox is gone (expired with the relay's
                // retention): nothing to read.
                Err(nido_inbox_core::Error::NotFound) => return Ok(Vec::new()),
                Err(e) => return Err(e.into()),
            };
        let handle = dev.handle.clone();
        let inbound = dev.inbound.clone();
        let mut out = Vec::new();
        for m in &messages {
            let opened = self
                .crypto
                .open_from_box(&inbound.key, &inbound.mailbox, &m.blob)
                .and_then(|bytes| self.crypto.decrypt(&handle, &bytes))
                .ok()
                .and_then(|plain| {
                    let plain = Zeroizing::new(plain);
                    serde_json::from_slice::<Payload>(&plain).ok()
                });
            out.push((m.seq, opened));
        }
        Ok(out)
    }

    /// Everything from this device up to `last` is handled: save, then
    /// acknowledge (once the relay deletes them, this file is the only copy).
    fn done_with(&mut self, at: At, last: u64) -> Result<()> {
        self.device_mut(at).read_up_to = last;
        self.save()?;
        let dev = self.device(at);
        let _ = self
            .relay
            .ack(&dev.inbound.mailbox, &dev.inbound.token, last);
        Ok(())
    }

    fn poll_contact(&mut self, i: usize, inbox: &mut Inbox) -> Result<()> {
        let mut received = Vec::new();
        let mut d = 0;
        // A device-added message can add a device while we go.
        while d < self.state.contacts[i].devices.len() {
            let at = At::Contact(i, d);
            let opened = self.fetch_from(at)?;
            if let Some(last) = opened.last().map(|(seq, _)| *seq) {
                for (seq, payload) in opened {
                    match payload {
                        // Schema version 1: no id of its own, so one from
                        // the relay's sequence number.
                        Some(Payload::Text { text, sent_at }) => {
                            let env = Envelope {
                                v: 1,
                                id: format!("{seq:032x}"),
                                sent_at,
                                expires_in: None,
                                body: Body::Text {
                                    text,
                                    reply_to: None,
                                    attachments: Vec::new(),
                                },
                            };
                            self.apply(i, env, inbox, &mut received);
                        }
                        Some(Payload::Msg(env)) => self.apply(i, env, inbox, &mut received),
                        _ => inbox.skipped += 1,
                    }
                }
                self.done_with(at, last)?;
            }
            d += 1;
        }
        // Delivery receipts are always sent; a failure to send one loses
        // nothing but the tick.
        if !received.is_empty() && !self.state.contacts[i].cut_off() {
            let receipt = Body::Receipt {
                receipt: ReceiptKind::Delivered,
                ids: received,
            };
            let _ = self.send_body(i, receipt, None);
        }
        Ok(())
    }

    /// What another of our devices sent us: copies of what it sent
    /// contacts, and (after linking) cards to pass on.
    fn poll_link(&mut self, l: usize, inbox: &mut Inbox) -> Result<()> {
        let at = At::Link(l);
        let opened = self.fetch_from(at)?;
        let Some(last) = opened.last().map(|(seq, _)| *seq) else {
            return Ok(());
        };
        for (_, payload) in opened {
            match payload {
                Some(Payload::Sent { contact, envelope }) => {
                    self.apply_own(&contact, envelope, inbox)
                }
                Some(Payload::DeviceCards { cards }) => {
                    let mut introduced = 0;
                    for DeviceCard { contact, card } in cards {
                        let Ok(i) = self.index(&contact) else {
                            continue;
                        };
                        if ContactCard::parse(&card).is_ok()
                            && self.send_body(i, Body::DeviceAdded { card }, None).is_ok()
                        {
                            introduced += 1;
                        }
                    }
                    inbox.updates.push(Update::Introduced {
                        contacts: introduced,
                    });
                }
                _ => inbox.skipped += 1,
            }
        }
        self.done_with(at, last)
    }

    /// Apply a copy of what another of our devices sent `contact`.
    fn apply_own(&mut self, contact: &str, env: Envelope, inbox: &mut Inbox) {
        let i = self.contact_or_new(contact);
        let name = self.state.contacts[i].name.clone();
        let ours = |m: &ChatMessage, id: &str| m.contact == name && m.outgoing && m.id == id;
        match env.body {
            Body::Text {
                text,
                reply_to,
                attachments,
            } => {
                if self
                    .state
                    .history
                    .iter()
                    .any(|m| m.contact == name && m.id == env.id)
                {
                    return;
                }
                let mut msg = ChatMessage {
                    contact: name.clone(),
                    id: env.id,
                    outgoing: true,
                    text,
                    sent_at: env.sent_at,
                    delivered: true,
                    reply_to,
                    attachments,
                    expires_in: env.expires_in,
                    ..Default::default()
                };
                msg.start_timer(env.sent_at);
                self.state.history.push(msg.clone());
                inbox.messages.push(msg);
            }
            Body::Reaction {
                target,
                emoji,
                remove,
            } => {
                if let Some(m) = self
                    .state
                    .history
                    .iter_mut()
                    .find(|m| m.contact == name && m.is_live() && m.id == target)
                {
                    m.set_reaction(true, (!remove).then_some(emoji.as_str()));
                }
            }
            Body::Edit { target, text } => {
                if let Some(m) = self.state.history.iter_mut().find(|m| ours(m, &target)) {
                    if !m.deleted {
                        m.text = text;
                        m.edited = true;
                    }
                }
            }
            Body::Delete { target } => {
                if let Some(m) = self.state.history.iter_mut().find(|m| ours(m, &target)) {
                    m.delete();
                }
            }
            Body::Timer { expires_in } => {
                let expires_in = expires_in.filter(|s| *s > 0);
                self.state.contacts[i].expires_in = expires_in;
                self.state.history.push(ChatMessage {
                    contact: name.clone(),
                    id: env.id,
                    outgoing: true,
                    text: timer_notice("You", expires_in),
                    sent_at: env.sent_at,
                    delivered: true,
                    notice: true,
                    ..Default::default()
                });
            }
            Body::Receipt {
                receipt: ReceiptKind::Read,
                ids,
            } => {
                let at = now();
                for m in self.state.history.iter_mut() {
                    if m.contact == name && !m.outgoing && ids.contains(&m.id) {
                        m.read = true;
                        m.start_timer(at);
                    }
                }
            }
            _ => {}
        }
    }

    /// Apply one envelope from contact `i`. A change that names a message we
    /// do not have (expired, or never ours to see) is dropped.
    fn apply(&mut self, i: usize, env: Envelope, inbox: &mut Inbox, received: &mut Vec<String>) {
        let contact = self.state.contacts[i].name.clone();
        let theirs = |m: &ChatMessage, id: &str| m.contact == contact && !m.outgoing && m.id == id;
        let in_window =
            |m: &ChatMessage| env.sent_at <= m.sent_at.saturating_add(CHANGE_WINDOW_SECS);
        match env.body {
            Body::Text {
                text,
                reply_to,
                attachments,
            } => {
                if env.id.is_empty() || self.state.history.iter().any(|m| theirs(m, &env.id)) {
                    inbox.skipped += 1;
                    return;
                }
                let msg = ChatMessage {
                    contact: contact.clone(),
                    id: env.id.clone(),
                    outgoing: false,
                    text,
                    sent_at: env.sent_at,
                    delivered: true,
                    reply_to,
                    attachments: attachments.into_iter().take(MAX_ATTACHMENTS).collect(),
                    expires_in: env.expires_in.filter(|s| *s > 0),
                    ..Default::default()
                };
                received.push(env.id);
                self.state.history.push(msg.clone());
                inbox.messages.push(msg);
            }
            Body::Reaction {
                target,
                emoji,
                remove,
            } => {
                let emoji = (!remove).then_some(emoji).filter(|e| {
                    !e.is_empty()
                        && e.chars().count() <= MAX_REACTION_CHARS
                        && !e.chars().any(char::is_control)
                });
                if !remove && emoji.is_none() {
                    return;
                }
                let Some(m) = self
                    .state
                    .history
                    .iter_mut()
                    .find(|m| m.contact == contact && m.is_live() && m.id == target)
                else {
                    return;
                };
                m.set_reaction(false, emoji.as_deref());
                inbox.updates.push(Update::Reaction {
                    contact,
                    target,
                    emoji,
                });
            }
            Body::Edit { target, text } => {
                let Some(m) = self.state.history.iter_mut().find(|m| theirs(m, &target)) else {
                    return;
                };
                if m.deleted || !in_window(m) {
                    return;
                }
                m.text = text.clone();
                m.edited = true;
                inbox.updates.push(Update::Edit {
                    contact,
                    target,
                    text,
                });
            }
            Body::Delete { target } => {
                let Some(m) = self.state.history.iter_mut().find(|m| theirs(m, &target)) else {
                    return;
                };
                if !in_window(m) {
                    return;
                }
                m.delete();
                inbox.updates.push(Update::Delete { contact, target });
            }
            Body::Receipt { receipt, ids } => {
                if receipt == ReceiptKind::Read && self.state.no_read_receipts {
                    return;
                }
                let mut acked = Vec::new();
                for m in self.state.history.iter_mut() {
                    if m.contact == contact && m.outgoing && !m.notice && ids.contains(&m.id) {
                        if m.receipt.is_none_or(|r| r < receipt) {
                            m.receipt = Some(receipt);
                        }
                        acked.push(m.id.clone());
                    }
                }
                if !acked.is_empty() {
                    inbox.updates.push(Update::Receipt {
                        contact,
                        receipt,
                        ids: acked,
                    });
                }
            }
            Body::Timer { expires_in } => {
                let expires_in = expires_in.filter(|s| *s > 0);
                self.state.contacts[i].expires_in = expires_in;
                self.state.history.push(ChatMessage {
                    contact: contact.clone(),
                    id: env.id,
                    text: timer_notice(&contact, expires_in),
                    sent_at: env.sent_at,
                    delivered: true,
                    read: true,
                    notice: true,
                    ..Default::default()
                });
                inbox.updates.push(Update::Timer {
                    contact,
                    expires_in,
                });
            }
            Body::DeviceAdded { card } => {
                let Ok(card) = ContactCard::parse(&card) else {
                    inbox.skipped += 1;
                    return;
                };
                let key = hex::encode(&card.identity_key);
                if self.state.contacts[i]
                    .devices
                    .iter()
                    .any(|d| d.identity_key == key)
                {
                    return;
                }
                let my_name = self.state.name.clone();
                let hello = |to_you, from_you| Payload::Hello {
                    name: my_name,
                    to_you,
                    from_you,
                    sent_at: now(),
                };
                match self.connect(&card, Attach::Contact(i), hello) {
                    Ok(()) => inbox.updates.push(Update::DeviceAdded {
                        contact,
                        fingerprint: fingerprint(&card.identity_key),
                    }),
                    Err(_) => inbox.skipped += 1,
                }
            }
            Body::Unknown => inbox.unsupported += 1,
        }
    }

    /// Cut a contact off: delete the mailboxes their devices write to, then
    /// forget the sessions. Their next message has nowhere to land. History
    /// stays.
    pub fn remove_contact(&mut self, name: &str) -> Result<()> {
        let i = self.index(name)?;
        for d in &self.state.contacts[i].devices {
            match self.relay.delete(&d.inbound.mailbox, &d.inbound.token) {
                Ok(_) | Err(nido_inbox_core::Error::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let c = self.state.contacts.remove(i);
        for d in &c.devices {
            self.crypto.forget(&d.handle);
        }
        self.save()
    }

    pub fn contacts(&self) -> Vec<ContactInfo> {
        self.state
            .contacts
            .iter()
            .map(|c| ContactInfo {
                name: c.name.clone(),
                fingerprint: c
                    .devices
                    .first()
                    .map(Device::fingerprint)
                    .unwrap_or_default(),
                cut_off: c.cut_off(),
                created_at: c.created_at,
                expires_in: c.expires_in,
                devices: c.devices.len(),
            })
            .collect()
    }

    /// The conversation with one contact (or everyone), oldest first,
    /// without messages whose disappearing timer has run out.
    pub fn history(&self, name: Option<&str>) -> Vec<ChatMessage> {
        let at = now();
        self.state
            .history
            .iter()
            .filter(|m| name.is_none_or(|n| m.contact == n.trim()) && !m.expired(at))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use nido_inbox_core::mailbox::LocalMailbox;
    use nido_inbox_core::relay::MemoryRelayStore;

    use super::*;

    #[test]
    fn a_newer_clients_unknown_kind_is_counted_and_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let relay: Relay = Arc::new(LocalMailbox::new(MemoryRelayStore::new(), || 1));
        let mut alice =
            Messenger::<OlmCrypto>::open(&dir.path().join("a"), [1; 32], "r", relay.clone())
                .unwrap();
        let mut bob =
            Messenger::<OlmCrypto>::open(&dir.path().join("b"), [2; 32], "r", relay).unwrap();
        let card = bob.create_card().unwrap();
        alice.add_contact(&card, "bob").unwrap();
        bob.poll().unwrap();

        alice.send_body(0, Body::Unknown, None).unwrap();
        alice.send("bob", "after").unwrap();
        let got = bob.poll().unwrap();
        assert_eq!((got.unsupported, got.skipped), (1, 0));
        assert_eq!(got.messages.len(), 1, "later messages still arrive");
    }
}
