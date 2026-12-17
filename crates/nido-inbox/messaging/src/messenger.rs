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
use zeroize::Zeroizing;

use crate::card::ContactCard;
use crate::chat::{ChatMessage, ReceiptKind, Update, CHANGE_WINDOW_SECS, MAX_REACTION_CHARS};
use crate::crypto::{fill, BoxKey, SessionCrypto};
use crate::olm::OlmCrypto;
use crate::payload::{Body, Envelope, Grant, Payload, SCHEMA_VERSION};
use crate::store::SealedFile;
use crate::{Error, Result};

/// The relay a messenger talks to.
pub type Relay = Arc<dyn MailboxClient + Send + Sync>;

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
}

#[derive(Serialize, Deserialize)]
struct Contact {
    /// Local handle for the session; never leaves the device.
    handle: String,
    name: String,
    identity_key: String,
    /// The mailbox they write to and we read.
    inbound: BoxEnd,
    read_up_to: u64,
    /// The mailbox we write to and they read.
    outbound: BoxEnd,
    created_at: u64,
    /// Their mailbox is gone: they removed us.
    cut_off: bool,
    /// The conversation's disappearing timer, in seconds; off when absent.
    #[serde(default)]
    expires_in: Option<u64>,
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
        let hello = Zeroizing::new(
            serde_json::to_vec(&Payload::Hello {
                name: self.state.name.clone(),
                to_you: Grant {
                    mailbox: outbound.mailbox.to_hex(),
                    write: None,
                    key: outbound.key.clone(),
                },
                from_you: Grant {
                    mailbox: inbound.mailbox.to_hex(),
                    write: Some(their_write.to_hex()),
                    key: inbound.key.clone(),
                },
                sent_at: now(),
            })
            .expect("serialisable"),
        );
        let message = self.crypto.encrypt(&handle, &hello)?;
        let blob = self
            .crypto
            .seal_for_box(&card.intro_key, &card.intro_mailbox, &message)?;
        let (in_mailbox, in_read) = (inbound.mailbox, inbound.token.clone());
        self.state.contacts.push(Contact {
            handle: handle.clone(),
            name,
            identity_key: hex::encode(&card.identity_key),
            inbound,
            read_up_to: 0,
            outbound,
            created_at: now(),
            cut_off: false,
            expires_in: None,
        });
        self.save()?;
        if let Err(e) = self
            .relay
            .put(&card.intro_mailbox, &card.intro_write, &blob)
        {
            // The card's maker never heard from us: undo the contact.
            self.crypto.forget(&handle);
            self.state.contacts.pop();
            let _ = self.relay.delete(&in_mailbox, &in_read);
            self.save()?;
            return Err(not_found_as(e, Error::CardUsed));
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
            ..Default::default()
        };
        let body = Body::Text {
            text: text.to_string(),
            reply_to,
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
        if !self.state.no_read_receipts && !self.state.contacts[i].cut_off {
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

    /// Encrypt one envelope to contact `i` and put it in their mailbox,
    /// recording `record` (a message or notice) in the history first.
    fn send_body(&mut self, i: usize, body: Body, record: Option<ChatMessage>) -> Result<Sent> {
        let contact_name = self.state.contacts[i].name.clone();
        if self.state.contacts[i].cut_off {
            return Err(Error::CutOff(contact_name));
        }
        let id = new_id()?;
        let sent_at = now();
        let expires_in = match body {
            Body::Text { .. } => self.state.contacts[i].expires_in,
            _ => None,
        };
        let envelope = Envelope {
            v: SCHEMA_VERSION,
            id: id.clone(),
            sent_at,
            expires_in,
            body,
        };
        let plaintext =
            Zeroizing::new(serde_json::to_vec(&Payload::Msg(envelope)).expect("serialisable"));
        let handle = self.state.contacts[i].handle.clone();
        let message = self.crypto.encrypt(&handle, &plaintext)?;
        let out = self.state.contacts[i].outbound.clone();
        let blob = self.crypto.seal_for_box(&out.key, &out.mailbox, &message)?;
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
        // Saved before the PUT: the ratchet has moved and must not move back.
        self.save()?;
        match self.relay.put(&out.mailbox, &out.token, &blob) {
            Ok(seq) => {
                if let Some(entry) = entry {
                    self.state.history[entry].delivered = true;
                    self.save()?;
                }
                Ok(Sent { id, seq })
            }
            Err(nido_inbox_core::Error::NotFound) => {
                self.state.contacts[i].cut_off = true;
                self.save()?;
                Err(Error::CutOff(contact_name))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Fetch, open and acknowledge everything waiting: answers to our cards
    /// first, then each contact's mailbox.
    pub fn poll(&mut self) -> Result<Inbox> {
        self.purge_expired_at(now())?;
        let mut inbox = Inbox::default();
        self.poll_cards(&mut inbox)?;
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
                match self.accept_hello(i, &m.blob) {
                    Ok(name) => {
                        answered = Some(name);
                        break;
                    }
                    Err(_) => inbox.skipped += 1,
                }
            }
            match answered {
                Some(name) => {
                    let card = self.state.pending.remove(i);
                    self.save()?;
                    // Single use: the intro mailbox goes as soon as the
                    // contact is saved.
                    let _ = self.relay.delete(&card.intro.mailbox, &card.intro.token);
                    inbox.new_contacts.push(name);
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

    fn accept_hello(&mut self, card: usize, blob: &[u8]) -> Result<String> {
        let pending = &self.state.pending[card];
        let message =
            self.crypto
                .open_from_box(&pending.intro.key, &pending.intro.mailbox, blob)?;
        let handle = self.next_handle();
        let inbound = self.crypto.accept_inbound(&handle, &message)?;
        let contact = (|| {
            let payload: Payload = serde_json::from_slice(&inbound.plaintext)
                .map_err(|_| Error::Session("hello is not JSON".into()))?;
            let Payload::Hello {
                name,
                to_you,
                from_you,
                ..
            } = payload
            else {
                return Err(Error::Session("first message is not a hello".into()));
            };
            let write = from_you
                .write
                .as_deref()
                .ok_or(Error::Session("hello has no write token".into()))?;
            let pending = &self.state.pending[card];
            Ok(Contact {
                handle: handle.clone(),
                name: self.unique_name(name.as_deref().unwrap_or("contact")),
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
                expires_in: None,
            })
        })();
        match contact {
            Ok(c) => {
                let name = c.name.clone();
                self.state.contacts.push(c);
                Ok(name)
            }
            Err(e) => {
                self.crypto.forget(&handle);
                Err(e)
            }
        }
    }

    fn poll_contact(&mut self, i: usize, inbox: &mut Inbox) -> Result<()> {
        let c = &self.state.contacts[i];
        let messages =
            match self
                .relay
                .fetch_since(&c.inbound.mailbox, &c.inbound.token, c.read_up_to)
            {
                Ok(m) => m,
                // Our own mailbox is gone (expired with the relay's retention):
                // nothing to read.
                Err(nido_inbox_core::Error::NotFound) => return Ok(()),
                Err(e) => return Err(e.into()),
            };
        let Some(last) = messages.last().map(|m| m.seq) else {
            return Ok(());
        };
        let handle = c.handle.clone();
        let inbound = c.inbound.clone();
        let mut received = Vec::new();
        for m in &messages {
            let opened = self
                .crypto
                .open_from_box(&inbound.key, &inbound.mailbox, &m.blob)
                .and_then(|bytes| self.crypto.decrypt(&handle, &bytes))
                .and_then(|plain| {
                    let plain = Zeroizing::new(plain);
                    serde_json::from_slice::<Payload>(&plain)
                        .map_err(|_| Error::Session("message is not JSON".into()))
                });
            match opened {
                // Schema version 1: no id of its own, so one from the relay's
                // sequence number.
                Ok(Payload::Text { text, sent_at }) => {
                    let env = Envelope {
                        v: 1,
                        id: format!("{:032x}", m.seq),
                        sent_at,
                        expires_in: None,
                        body: Body::Text {
                            text,
                            reply_to: None,
                        },
                    };
                    self.apply(i, env, inbox, &mut received);
                }
                Ok(Payload::Msg(env)) => self.apply(i, env, inbox, &mut received),
                _ => inbox.skipped += 1,
            }
        }
        self.state.contacts[i].read_up_to = last;
        // Saved before the ACK: once the relay deletes them, this file is the
        // only copy.
        self.save()?;
        let _ = self.relay.ack(&inbound.mailbox, &inbound.token, last);
        // Delivery receipts are always sent; a failure to send one loses
        // nothing but the tick.
        if !received.is_empty() && !self.state.contacts[i].cut_off {
            let receipt = Body::Receipt {
                receipt: ReceiptKind::Delivered,
                ids: received,
            };
            let _ = self.send_body(i, receipt, None);
        }
        Ok(())
    }

    /// Apply one envelope from contact `i`. A change that names a message we
    /// do not have (expired, or never ours to see) is dropped.
    fn apply(&mut self, i: usize, env: Envelope, inbox: &mut Inbox, received: &mut Vec<String>) {
        let contact = self.state.contacts[i].name.clone();
        let theirs = |m: &ChatMessage, id: &str| m.contact == contact && !m.outgoing && m.id == id;
        let in_window =
            |m: &ChatMessage| env.sent_at <= m.sent_at.saturating_add(CHANGE_WINDOW_SECS);
        match env.body {
            Body::Text { text, reply_to } => {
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
            Body::Unknown => inbox.unsupported += 1,
        }
    }

    /// Cut a contact off: delete the mailbox they write to, then forget the
    /// session. Their next message has nowhere to land. History stays.
    pub fn remove_contact(&mut self, name: &str) -> Result<()> {
        let i = self.index(name)?;
        let c = &self.state.contacts[i];
        match self.relay.delete(&c.inbound.mailbox, &c.inbound.token) {
            Ok(_) | Err(nido_inbox_core::Error::NotFound) => {}
            Err(e) => return Err(e.into()),
        }
        let c = self.state.contacts.remove(i);
        self.crypto.forget(&c.handle);
        self.save()
    }

    pub fn contacts(&self) -> Vec<ContactInfo> {
        self.state
            .contacts
            .iter()
            .map(|c| ContactInfo {
                name: c.name.clone(),
                fingerprint: fingerprint(&hex::decode(&c.identity_key).unwrap_or_default()),
                cut_off: c.cut_off,
                created_at: c.created_at,
                expires_in: c.expires_in,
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
