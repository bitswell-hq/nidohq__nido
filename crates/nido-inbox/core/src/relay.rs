//! What a relay stores, and the rules it enforces: per-mailbox write and read
//! tokens (checked against stored hashes), sequence numbers, deletion on ACK,
//! and 45-day retention for anything never acknowledged.
//!
//! A relay never sees plaintext, identity keys or names: only
//! `(mailbox id, sealed blob, time received)`.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::mailbox::{MailboxId, StoredMessage, Token, TokenHash};
use crate::{Error, Result};

/// Undelivered mail is kept for 45 days, then dropped.
pub const RETENTION_SECS: u64 = 45 * 24 * 60 * 60;

/// The largest blob a relay accepts.
pub const MAX_BLOB_BYTES: usize = 2 * 1024 * 1024;

/// Relay storage. One implementation per backend: memory here, a Durable
/// Object in the Worker, iroh-backed storage later.
pub trait RelayStore {
    fn create_mailbox(
        &mut self,
        id: &MailboxId,
        read: &TokenHash,
        write: &TokenHash,
        now: u64,
    ) -> Result<()>;
    fn put(&mut self, id: &MailboxId, write: &Token, blob: Vec<u8>, now: u64) -> Result<u64>;
    /// Append a message whose writer the caller has already authorized by
    /// other means than the mailbox's write token (a write grant on chain).
    fn put_authorized(&mut self, id: &MailboxId, blob: Vec<u8>, now: u64) -> Result<u64>;
    fn fetch_since(
        &mut self,
        id: &MailboxId,
        read: &Token,
        since: u64,
        now: u64,
    ) -> Result<Vec<StoredMessage>>;
    fn ack(&mut self, id: &MailboxId, read: &Token, up_to: u64, now: u64) -> Result<usize>;
    /// Delete the mailbox and every message in it, so its id and write token
    /// stop working. Returns how many messages were dropped.
    fn delete_mailbox(&mut self, id: &MailboxId, read: &Token) -> Result<usize>;
    /// Limit writes to the mailbox: at most `writes` more puts, none at or
    /// after `until` (unix seconds). Needs the read token: only the owner
    /// sets limits. Once a limit is reached a put is [`Error::UsedUp`] or
    /// [`Error::Expired`].
    fn limit_writes(
        &mut self,
        id: &MailboxId,
        read: &Token,
        writes: Option<u32>,
        until: Option<u64>,
    ) -> Result<()>;
    /// Drop every message older than [`RETENTION_SECS`]; returns how many.
    fn sweep(&mut self, now: u64) -> usize;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Mailbox {
    read: TokenHash,
    write: TokenHash,
    next_seq: u64,
    messages: BTreeMap<u64, StoredMessage>,
    /// Puts still allowed, if limited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    writes_left: Option<u32>,
    /// No puts at or after this time, if set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    writes_until: Option<u64>,
}

impl Mailbox {
    fn expire(&mut self, now: u64) -> usize {
        let before = self.messages.len();
        self.messages
            .retain(|_, m| now.saturating_sub(m.received_at) < RETENTION_SECS);
        before - self.messages.len()
    }
}

/// A [`RelayStore`] in memory, serialisable as a whole so the Mac relay can
/// persist it to one file.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MemoryRelayStore {
    mailboxes: HashMap<MailboxId, Mailbox>,
}

impl MemoryRelayStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every stored blob, for showing that the relay holds only ciphertext.
    pub fn all_blobs(&self) -> impl Iterator<Item = (&MailboxId, &StoredMessage)> {
        self.mailboxes
            .iter()
            .flat_map(|(id, m)| m.messages.values().map(move |msg| (id, msg)))
    }

    pub fn mailbox_count(&self) -> usize {
        self.mailboxes.len()
    }

    /// Whether a mailbox with this id exists.
    pub fn has_mailbox(&self, id: &MailboxId) -> bool {
        self.mailboxes.contains_key(id)
    }

    fn mailbox(&mut self, id: &MailboxId) -> Result<&mut Mailbox> {
        self.mailboxes.get_mut(id).ok_or(Error::NotFound)
    }
}

impl RelayStore for MemoryRelayStore {
    fn create_mailbox(
        &mut self,
        id: &MailboxId,
        read: &TokenHash,
        write: &TokenHash,
        _now: u64,
    ) -> Result<()> {
        match self.mailboxes.get(id) {
            Some(m) if m.read == *read && m.write == *write => Ok(()),
            Some(_) => Err(Error::Conflict),
            None => {
                self.mailboxes.insert(
                    *id,
                    Mailbox {
                        read: *read,
                        write: *write,
                        next_seq: 1,
                        messages: BTreeMap::new(),
                        writes_left: None,
                        writes_until: None,
                    },
                );
                Ok(())
            }
        }
    }

    fn put(&mut self, id: &MailboxId, write: &Token, blob: Vec<u8>, now: u64) -> Result<u64> {
        if blob.len() > MAX_BLOB_BYTES {
            return Err(Error::TooLarge {
                size: blob.len(),
                limit: MAX_BLOB_BYTES,
            });
        }
        if !self.mailbox(id)?.write.matches(write) {
            return Err(Error::Unauthorized);
        }
        self.put_authorized(id, blob, now)
    }

    fn put_authorized(&mut self, id: &MailboxId, blob: Vec<u8>, now: u64) -> Result<u64> {
        if blob.len() > MAX_BLOB_BYTES {
            return Err(Error::TooLarge {
                size: blob.len(),
                limit: MAX_BLOB_BYTES,
            });
        }
        let mb = self.mailbox(id)?;
        if mb.writes_until.is_some_and(|until| now >= until) {
            return Err(Error::Expired);
        }
        match mb.writes_left.as_mut() {
            Some(0) => return Err(Error::UsedUp),
            Some(n) => *n -= 1,
            None => {}
        }
        mb.expire(now);
        let seq = mb.next_seq;
        mb.next_seq += 1;
        mb.messages.insert(
            seq,
            StoredMessage {
                seq,
                received_at: now,
                blob,
            },
        );
        Ok(seq)
    }

    fn fetch_since(
        &mut self,
        id: &MailboxId,
        read: &Token,
        since: u64,
        now: u64,
    ) -> Result<Vec<StoredMessage>> {
        let mb = self.mailbox(id)?;
        if !mb.read.matches(read) {
            return Err(Error::Unauthorized);
        }
        mb.expire(now);
        Ok(mb
            .messages
            .range(since.saturating_add(1)..)
            .map(|(_, m)| m.clone())
            .collect())
    }

    fn ack(&mut self, id: &MailboxId, read: &Token, up_to: u64, now: u64) -> Result<usize> {
        let mb = self.mailbox(id)?;
        if !mb.read.matches(read) {
            return Err(Error::Unauthorized);
        }
        mb.expire(now);
        let keep = mb.messages.split_off(&up_to.saturating_add(1));
        let removed = mb.messages.len();
        mb.messages = keep;
        Ok(removed)
    }

    fn delete_mailbox(&mut self, id: &MailboxId, read: &Token) -> Result<usize> {
        if !self.mailbox(id)?.read.matches(read) {
            return Err(Error::Unauthorized);
        }
        Ok(self.mailboxes.remove(id).map_or(0, |m| m.messages.len()))
    }

    fn limit_writes(
        &mut self,
        id: &MailboxId,
        read: &Token,
        writes: Option<u32>,
        until: Option<u64>,
    ) -> Result<()> {
        let mb = self.mailbox(id)?;
        if !mb.read.matches(read) {
            return Err(Error::Unauthorized);
        }
        mb.writes_left = writes;
        mb.writes_until = until;
        Ok(())
    }

    fn sweep(&mut self, now: u64) -> usize {
        self.mailboxes.values_mut().map(|m| m.expire(now)).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::rng_from_seed;

    struct Fixture {
        store: MemoryRelayStore,
        id: MailboxId,
        read: Token,
        write: Token,
    }

    fn fixture() -> Fixture {
        let mut rng = rng_from_seed([4; 32]);
        let id = MailboxId::generate(&mut rng);
        let read = Token::generate(&mut rng);
        let write = Token::generate(&mut rng);
        let mut store = MemoryRelayStore::new();
        store
            .create_mailbox(&id, &read.hash(), &write.hash(), 0)
            .unwrap();
        Fixture {
            store,
            id,
            read,
            write,
        }
    }

    #[test]
    fn put_fetch_ack() {
        let mut f = fixture();
        assert_eq!(
            f.store.put(&f.id, &f.write, b"one".to_vec(), 10).unwrap(),
            1
        );
        assert_eq!(
            f.store.put(&f.id, &f.write, b"two".to_vec(), 11).unwrap(),
            2
        );
        assert_eq!(
            f.store.put(&f.id, &f.write, b"three".to_vec(), 12).unwrap(),
            3
        );

        let all = f.store.fetch_since(&f.id, &f.read, 0, 13).unwrap();
        assert_eq!(all.iter().map(|m| m.seq).collect::<Vec<_>>(), [1, 2, 3]);
        let later = f.store.fetch_since(&f.id, &f.read, 2, 13).unwrap();
        assert_eq!(later.len(), 1);
        assert_eq!(later[0].blob, b"three");

        assert_eq!(f.store.ack(&f.id, &f.read, 2, 14).unwrap(), 2);
        let left = f.store.fetch_since(&f.id, &f.read, 0, 15).unwrap();
        assert_eq!(left.iter().map(|m| m.seq).collect::<Vec<_>>(), [3]);
        // Sequence numbers keep counting after an ACK.
        assert_eq!(
            f.store.put(&f.id, &f.write, b"four".to_vec(), 16).unwrap(),
            4
        );
    }

    #[test]
    fn tokens_are_per_mailbox_and_per_role() {
        let mut f = fixture();
        assert_eq!(
            f.store.put(&f.id, &f.read, b"x".to_vec(), 1),
            Err(Error::Unauthorized)
        );
        f.store.put(&f.id, &f.write, b"x".to_vec(), 1).unwrap();
        assert_eq!(
            f.store.fetch_since(&f.id, &f.write, 0, 1),
            Err(Error::Unauthorized)
        );
        assert_eq!(f.store.ack(&f.id, &f.write, 9, 1), Err(Error::Unauthorized));

        let other = MailboxId::from_bytes([0xaa; 32]);
        assert_eq!(
            f.store.put(&other, &f.write, b"x".to_vec(), 1),
            Err(Error::NotFound)
        );
    }

    #[test]
    fn create_is_idempotent_but_not_hijackable() {
        let mut f = fixture();
        f.store
            .create_mailbox(&f.id, &f.read.hash(), &f.write.hash(), 1)
            .unwrap();
        let mut rng = rng_from_seed([5; 32]);
        let attacker = Token::generate(&mut rng);
        assert_eq!(
            f.store
                .create_mailbox(&f.id, &attacker.hash(), &attacker.hash(), 1),
            Err(Error::Conflict)
        );
    }

    #[test]
    fn unacknowledged_mail_expires_after_45_days() {
        let mut f = fixture();
        let day = 24 * 60 * 60;
        f.store.put(&f.id, &f.write, b"old".to_vec(), 0).unwrap();
        f.store
            .put(&f.id, &f.write, b"new".to_vec(), 40 * day)
            .unwrap();
        let at_44 = f.store.fetch_since(&f.id, &f.read, 0, 44 * day).unwrap();
        assert_eq!(at_44.len(), 2);
        let at_45 = f.store.fetch_since(&f.id, &f.read, 0, 45 * day).unwrap();
        assert_eq!(at_45.len(), 1);
        assert_eq!(at_45[0].blob, b"new");
        assert_eq!(f.store.sweep(86 * day), 1);
        assert_eq!(f.store.all_blobs().count(), 0);
    }

    #[test]
    fn deleting_a_mailbox_needs_the_read_token_and_stops_delivery() {
        let mut f = fixture();
        f.store.put(&f.id, &f.write, b"x".to_vec(), 1).unwrap();
        assert_eq!(
            f.store.delete_mailbox(&f.id, &f.write),
            Err(Error::Unauthorized)
        );
        assert_eq!(f.store.delete_mailbox(&f.id, &f.read), Ok(1));
        assert_eq!(
            f.store.put(&f.id, &f.write, b"y".to_vec(), 2),
            Err(Error::NotFound)
        );
        assert_eq!(f.store.delete_mailbox(&f.id, &f.read), Err(Error::NotFound));
    }

    #[test]
    fn a_write_limit_allows_that_many_puts_before_the_deadline() {
        let mut f = fixture();
        assert_eq!(
            f.store.limit_writes(&f.id, &f.write, Some(1), Some(100)),
            Err(Error::Unauthorized)
        );
        f.store
            .limit_writes(&f.id, &f.read, Some(1), Some(100))
            .unwrap();
        assert_eq!(f.store.put(&f.id, &f.write, b"once".to_vec(), 10), Ok(1));
        assert_eq!(
            f.store.put(&f.id, &f.write, b"twice".to_vec(), 11),
            Err(Error::UsedUp)
        );
        // The owner still reads what arrived.
        assert_eq!(f.store.fetch_since(&f.id, &f.read, 0, 12).unwrap().len(), 1);

        let mut g = fixture();
        g.store
            .limit_writes(&g.id, &g.read, None, Some(100))
            .unwrap();
        assert_eq!(g.store.put(&g.id, &g.write, b"in time".to_vec(), 99), Ok(1));
        assert_eq!(
            g.store.put(&g.id, &g.write, b"late".to_vec(), 100),
            Err(Error::Expired)
        );
    }

    #[test]
    fn oversized_blobs_are_refused() {
        let mut f = fixture();
        let big = vec![0u8; MAX_BLOB_BYTES + 1];
        assert!(matches!(
            f.store.put(&f.id, &f.write, big, 1),
            Err(Error::TooLarge { .. })
        ));
    }
}
