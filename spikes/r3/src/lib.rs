//! A local IMAP server that shows the encrypted inbox to ordinary mail clients,
//! as Proton Bridge does. It listens on loopback only, fetches sealed envelopes
//! from the relay, and opens each one with the alias's key only when a client
//! asks for it. Plaintext lives in a zeroised buffer for the length of one
//! reply and is never written to disk.
//!
//! IMAP4rev1 subset (RFC 3501): CAPABILITY, NOOP, LOGOUT, LOGIN, LIST, LSUB,
//! STATUS, SELECT, EXAMINE, CHECK, CLOSE, FETCH, STORE, SEARCH ALL, and their
//! UID forms. FETCH items: FLAGS, UID, INTERNALDATE, RFC822.SIZE, RFC822,
//! RFC822.HEADER, RFC822.TEXT, BODY[...] and BODY.PEEK[...] with the sections
//! "", HEADER, TEXT, HEADER.FIELDS (...) and a <start.count> partial. ENVELOPE
//! and BODYSTRUCTURE are refused: GUI clients need them (see reports/r3.md).

pub mod imap;

use nido_inbox_core::alias::{AliasAddress, AliasRecord};
use nido_inbox_core::derive;
use nido_inbox_core::keys::RootKey;
use nido_inbox_core::mailbox::{MailboxClient, MailboxId};
use nido_inbox_core::seal::{HpkeSealer, MailSealer};
use nido_inbox_core::Result;
use zeroize::Zeroizing;

/// One sealed message as the relay holds it, with the alias it came in on.
#[derive(Clone, Debug)]
pub struct SealedMail {
    pub alias: AliasAddress,
    pub mailbox: MailboxId,
    pub seq: u64,
    pub received_at: u64,
    pub envelope: Vec<u8>,
}

/// Where sealed mail comes from. The bridge never sees plaintext here.
pub trait SealedSource: Send + Sync {
    fn list(&self) -> Result<Vec<SealedMail>>;
}

/// Reads every alias's mailbox through any [`MailboxClient`] (the in-process
/// relay in tests, HTTP to a relay in use). Read tokens come from the root key.
/// It does not ACK: the relay keeps the mail until a client that stores it
/// locally acknowledges it.
pub struct RelaySource<C> {
    client: std::sync::Arc<C>,
    root: RootKey,
    aliases: Vec<AliasRecord>,
}

impl<C: MailboxClient> RelaySource<C> {
    pub fn new(client: std::sync::Arc<C>, root: RootKey, aliases: Vec<AliasRecord>) -> Self {
        Self {
            client,
            root,
            aliases,
        }
    }
}

impl<C: MailboxClient + Send + Sync> SealedSource for RelaySource<C> {
    fn list(&self) -> Result<Vec<SealedMail>> {
        let mut out = Vec::new();
        for a in &self.aliases {
            let token = derive::mailbox_read_token(&self.root, &a.mailbox_id);
            for m in self.client.fetch_since(&a.mailbox_id, &token, 0)? {
                out.push(SealedMail {
                    alias: a.address.clone(),
                    mailbox: a.mailbox_id,
                    seq: m.seq,
                    received_at: m.received_at,
                    envelope: m.blob,
                });
            }
        }
        out.sort_by_key(|m| (m.received_at, m.alias.to_string(), m.seq));
        Ok(out)
    }
}

/// Opens envelopes with keys derived from the root key.
pub struct Opener {
    root: RootKey,
}

impl Opener {
    pub fn new(root: RootKey) -> Self {
        Self { root }
    }

    /// The message as the client should see it: bare LF line ends become CRLF,
    /// as IMAP requires.
    pub fn open(&self, mail: &SealedMail) -> Result<Zeroizing<Vec<u8>>> {
        let keys = derive::alias_keypair(&self.root, &mail.mailbox);
        let plain =
            Zeroizing::new(HpkeSealer.open(&keys.secret, &mail.alias.aad(), &mail.envelope)?);
        let mut out = Zeroizing::new(Vec::with_capacity(plain.len() + plain.len() / 32));
        for (i, b) in plain.iter().enumerate() {
            if *b == b'\n' && (i == 0 || plain[i - 1] != b'\r') {
                out.push(b'\r');
            }
            out.push(*b);
        }
        Ok(out)
    }
}

/// What the IMAP server serves.
pub struct Bridge {
    pub user: String,
    pub password: Zeroizing<String>,
    pub source: Box<dyn SealedSource>,
    pub opener: Opener,
}

/// A seeded root key, one alias, the in-process relay, and mail sent through
/// the real gateway path. Security-weakening: the root key is fixed.
#[cfg(feature = "test-stand-ins")]
pub mod demo {
    use super::*;
    use nido_inbox_core::alias::{AliasStatus, MemoryRouteTable, Route, RouteTable};
    use nido_inbox_core::gateway::{self, Outcome};
    use nido_inbox_core::mailbox::LocalMailbox;
    use nido_inbox_core::relay::MemoryRelayStore;
    use nido_inbox_core::rng::rng_from_seed;
    use std::sync::Arc;

    pub const MAIL_DOMAIN: &str = "mail.nido.fyi";
    pub const GATEWAY_KEY: &[u8] = b"test-stand-in gateway key";

    fn clock() -> u64 {
        1_797_487_200 // 2026-12-17 06:00:00 UTC, fixed so tests are stable
    }

    /// The pieces a test inspects: the relay (to show it holds only ciphertext)
    /// and the alias address mail was sent to.
    pub struct World {
        pub relay: Arc<LocalMailbox<MemoryRelayStore>>,
        pub alias: AliasAddress,
        pub root_seed: [u8; 32],
    }

    pub fn root(seed: [u8; 32]) -> RootKey {
        RootKey::generate(&mut rng_from_seed(seed))
    }

    /// Create one alias, deliver each message through `gateway::process`, and
    /// return the bridge's source and opener.
    pub fn world(
        seed: [u8; 32],
        local: &str,
        messages: &[&[u8]],
    ) -> (World, RelaySource<LocalMailbox<MemoryRelayStore>>, Opener) {
        let root_key = root(seed);
        let mut rng = rng_from_seed([7; 32]);
        let mailbox = MailboxId::generate(&mut rng);
        let alias =
            AliasAddress::parse(&format!("{local}@{MAIL_DOMAIN}"), MAIL_DOMAIN).expect("alias");
        let relay = Arc::new(LocalMailbox::new(MemoryRelayStore::new(), clock));
        let read = derive::mailbox_read_token(&root_key, &mailbox);
        let write = gateway::mailbox_write_token(GATEWAY_KEY, &mailbox);
        relay
            .create(&mailbox, &read.hash(), &write.hash())
            .expect("create mailbox");
        let mut routes = MemoryRouteTable::default();
        routes
            .insert(
                local,
                Route {
                    mailbox_id: mailbox,
                    public_key: derive::alias_keypair(&root_key, &mailbox).public,
                    status: AliasStatus::Active,
                },
            )
            .expect("route");
        for raw in messages {
            match gateway::process(&alias.to_string(), MAIL_DOMAIN, raw, &routes, &mut rng) {
                Outcome::Deliver {
                    mailbox_id,
                    envelope,
                } => {
                    relay.put(&mailbox_id, &write, &envelope).expect("put");
                }
                Outcome::Reject(r) => panic!("gateway rejected the fixture: {}", r.smtp_reason()),
            }
        }
        let record = AliasRecord {
            address: alias.clone(),
            mailbox_id: mailbox,
            label: Some("Demo Notes".into()),
            created_at: clock(),
            status: AliasStatus::Active,
            read_up_to: 0,
        };
        let source = RelaySource::new(relay.clone(), root(seed), vec![record]);
        (
            World {
                relay,
                alias,
                root_seed: seed,
            },
            source,
            Opener::new(root(seed)),
        )
    }
}
