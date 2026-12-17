//! Mailboxes on a relay, as a client sees them.
//!
//! A mailbox is named by 32 random bytes. Two tokens guard it: the write token
//! lets a sender PUT, the read token lets the owner FETCH and ACK. The relay
//! stores only SHA-256 hashes of the tokens, so a copy of its database does
//! not let anyone write or read.
//!
//! The HTTP form of these operations is in `spec/inbox-relay.md`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::relay::RelayStore;
use crate::rng::{random_array, CryptoRng};
use crate::{Error, Result};

/// 32 random bytes naming a mailbox. Shown as hex.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MailboxId(#[serde(with = "crate::hexser")] [u8; 32]);

impl MailboxId {
    pub fn generate(rng: &mut impl CryptoRng) -> Self {
        Self(random_array(rng))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        crate::hexser::decode_array::<32>(s)
            .map(Self)
            .ok_or(Error::Malformed("mailbox id"))
    }
}

impl std::fmt::Debug for MailboxId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MailboxId({})", self.to_hex())
    }
}

/// A bearer token for one mailbox.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Token([u8; 32]);

impl Token {
    pub fn generate(rng: &mut impl CryptoRng) -> Self {
        Self(random_array(rng))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        crate::hexser::decode_array::<32>(s)
            .map(Self)
            .ok_or(Error::Malformed("token"))
    }

    /// What the relay stores in place of the token.
    pub fn hash(&self) -> TokenHash {
        TokenHash(Sha256::digest(self.0).into())
    }
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

/// SHA-256 of a [`Token`].
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenHash(#[serde(with = "crate::hexser")] [u8; 32]);

impl TokenHash {
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        crate::hexser::decode_array::<32>(s)
            .map(Self)
            .ok_or(Error::Malformed("token hash"))
    }

    /// Constant-time check that `token` hashes to this.
    pub fn matches(&self, token: &Token) -> bool {
        token.hash().0.ct_eq(&self.0).into()
    }
}

impl std::fmt::Debug for TokenHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TokenHash({})", self.to_hex())
    }
}

/// One stored message: a relay-assigned sequence number, the time the relay
/// received it, and the sealed bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMessage {
    pub seq: u64,
    pub received_at: u64,
    #[serde(with = "b64")]
    pub blob: Vec<u8>,
}

mod b64 {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use serde::{de, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        STANDARD.decode(s).map_err(de::Error::custom)
    }
}

/// The mailbox operations a client needs, whatever carries them: HTTP to a
/// relay on the Mac or the Worker, iroh later.
pub trait MailboxClient {
    /// Create a mailbox. Creating it again with the same hashes is a no-op;
    /// with different hashes it is [`Error::Conflict`].
    fn create(&self, id: &MailboxId, read: &TokenHash, write: &TokenHash) -> Result<()>;
    /// Store a sealed blob; returns its sequence number.
    fn put(&self, id: &MailboxId, write: &Token, blob: &[u8]) -> Result<u64>;
    /// Every stored message with a sequence number above `since`, in order.
    fn fetch_since(&self, id: &MailboxId, read: &Token, since: u64) -> Result<Vec<StoredMessage>>;
    /// Delete every message up to and including `up_to`; returns how many.
    fn ack(&self, id: &MailboxId, read: &Token, up_to: u64) -> Result<usize>;
    /// Delete the mailbox and everything in it; returns how many messages
    /// were dropped.
    fn delete(&self, id: &MailboxId, read: &Token) -> Result<usize>;
    /// Limit writes to a mailbox this side owns: at most `writes` more puts,
    /// none at or after `until`. Clients for relays without write limits
    /// refuse.
    fn limit_writes(
        &self,
        _id: &MailboxId,
        _read: &Token,
        _writes: Option<u32>,
        _until: Option<u64>,
    ) -> Result<()> {
        Err(Error::Transport(
            "this relay client cannot limit writes".into(),
        ))
    }
}

/// A [`MailboxClient`] that talks to an in-process [`RelayStore`]: for tests
/// and the offline demo.
pub struct LocalMailbox<S: RelayStore> {
    store: std::sync::Mutex<S>,
    clock: fn() -> u64,
}

impl<S: RelayStore> LocalMailbox<S> {
    pub fn new(store: S, clock: fn() -> u64) -> Self {
        Self {
            store: std::sync::Mutex::new(store),
            clock,
        }
    }

    /// Inspect the store, e.g. to show it holds only ciphertext.
    pub fn with_store<T>(&self, f: impl FnOnce(&mut S) -> T) -> T {
        f(&mut self.store.lock().expect("store lock"))
    }
}

impl<S: RelayStore> MailboxClient for LocalMailbox<S> {
    fn create(&self, id: &MailboxId, read: &TokenHash, write: &TokenHash) -> Result<()> {
        let now = (self.clock)();
        self.with_store(|s| s.create_mailbox(id, read, write, now))
    }

    fn put(&self, id: &MailboxId, write: &Token, blob: &[u8]) -> Result<u64> {
        let now = (self.clock)();
        self.with_store(|s| s.put(id, write, blob.to_vec(), now))
    }

    fn fetch_since(&self, id: &MailboxId, read: &Token, since: u64) -> Result<Vec<StoredMessage>> {
        let now = (self.clock)();
        self.with_store(|s| s.fetch_since(id, read, since, now))
    }

    fn ack(&self, id: &MailboxId, read: &Token, up_to: u64) -> Result<usize> {
        let now = (self.clock)();
        self.with_store(|s| s.ack(id, read, up_to, now))
    }

    fn delete(&self, id: &MailboxId, read: &Token) -> Result<usize> {
        self.with_store(|s| s.delete_mailbox(id, read))
    }

    fn limit_writes(
        &self,
        id: &MailboxId,
        read: &Token,
        writes: Option<u32>,
        until: Option<u64>,
    ) -> Result<()> {
        self.with_store(|s| s.limit_writes(id, read, writes, until))
    }
}
