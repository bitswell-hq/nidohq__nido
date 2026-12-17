//! MLS decision spike: a 1:1 conversation as a two-member openmls group,
//! carried over the inbox relay's mailboxes.
//!
//! Each member owns one mailbox on the relay (its read token stays private,
//! its write token goes to the people allowed to write to it). A contact card
//! carries the mailbox, the write token and a fresh MLS KeyPackage.
//!
//! - The member who starts creates the group, adds the peer's KeyPackage and
//!   puts the Welcome in the peer's mailbox. Its first application message
//!   carries its own mailbox and write token, so the reply capability travels
//!   end-to-end encrypted.
//! - Every later MLS message (application or commit) goes to the peer's
//!   mailbox. With `wrap` on, it is first sealed under a key exported from the
//!   current MLS epoch, the pattern Marmot uses for its kind-445 events. That
//!   hides the MLS header (group id, epoch, content type), which RFC 9420
//!   leaves in the clear and which would let the relay link the two
//!   mailboxes of one conversation.
//!
//! The outer layer uses openmls' own crypto provider (ChaCha20-Poly1305 and
//! the RFC 9420 exporter); nothing here implements a primitive.

use std::collections::HashMap;

use nido_inbox_core::mailbox::{MailboxClient, MailboxId, Token};
use nido_inbox_core::rng::os_rng;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::{MemoryStorage, RustCrypto};
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::random::OpenMlsRand;
use openmls_traits::types::AeadType;
use openmls_traits::OpenMlsProvider;

/// Suite 0x0001, the one every Marmot implementation MUST support.
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

const ENVELOPE_LABEL: &str = "nido/relay-envelope/v1";
const ENVELOPE_AAD: &[u8] = b"nido/relay-envelope/v1";
const KIND_WELCOME: u8 = b'W';
const KIND_GROUP: u8 = b'G';
const KIND_GROUP_WRAPPED: u8 = b'E';
const BODY_CARD: u8 = 1;
const BODY_TEXT: u8 = 2;

pub type Res<T> = Result<T, String>;

fn err<E: std::fmt::Debug>(what: &'static str) -> impl FnOnce(E) -> String {
    move |e| format!("{what}: {e:?}")
}

/// openmls' Rust crypto with an in-memory store whose contents can be taken
/// out and put back, to show the group state survives a restart.
#[derive(Default)]
pub struct Provider {
    crypto: RustCrypto,
    storage: MemoryStorage,
}

impl Provider {
    /// Every key and group secret the member holds, as opaque key-value pairs.
    pub fn snapshot(&self) -> HashMap<Vec<u8>, Vec<u8>> {
        self.storage.values.read().unwrap().clone()
    }

    pub fn restore(values: HashMap<Vec<u8>, Vec<u8>>) -> Self {
        let p = Self::default();
        *p.storage.values.write().unwrap() = values;
        p
    }
}

impl OpenMlsProvider for Provider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = MemoryStorage;
    fn storage(&self) -> &MemoryStorage {
        &self.storage
    }
    fn crypto(&self) -> &RustCrypto {
        &self.crypto
    }
    fn rand(&self) -> &RustCrypto {
        &self.crypto
    }
}

/// What one member hands another: where to write, and a KeyPackage.
#[derive(Clone)]
pub struct Card {
    pub inbox: MailboxId,
    pub write: Token,
    pub key_package: Vec<u8>,
}

/// What a member got out of its mailbox.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Joined { epoch: u64 },
    Text(String),
    Epoch(u64),
}

pub struct Member<'r, C: MailboxClient> {
    pub name: String,
    relay: &'r C,
    provider: Provider,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    inbox: MailboxId,
    read: Token,
    write: Token,
    peer: Option<(MailboxId, Token)>,
    group: Option<MlsGroup>,
    /// Envelope keys by epoch: the current one and the one before it, so a
    /// message sent just before a commit still opens.
    keys: Vec<(u64, Vec<u8>)>,
    cursor: u64,
    pub wrap: bool,
    /// How many past epochs' secrets openmls keeps, so a message sent just
    /// before a commit still decrypts after it (openmls' default is 0).
    pub past_epochs: usize,
}

impl<'r, C: MailboxClient> Member<'r, C> {
    /// `identity` goes in the MLS BasicCredential: a Nido name here; Marmot
    /// puts a 32-byte Nostr key there and XMTP an inbox id.
    pub fn new(identity: &str, relay: &'r C, wrap: bool) -> Res<Self> {
        let provider = Provider::default();
        let signer =
            SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).map_err(err("signer"))?;
        signer
            .store(provider.storage())
            .map_err(err("store signer"))?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(identity.as_bytes().to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        let mut rng = os_rng().map_err(err("rng"))?;
        let (inbox, read, write) = (
            MailboxId::generate(&mut rng),
            Token::generate(&mut rng),
            Token::generate(&mut rng),
        );
        relay
            .create(&inbox, &read.hash(), &write.hash())
            .map_err(err("create mailbox"))?;
        Ok(Self {
            name: identity.to_string(),
            relay,
            provider,
            signer,
            credential,
            inbox,
            read,
            write,
            peer: None,
            group: None,
            keys: Vec::new(),
            cursor: 0,
            wrap,
            past_epochs: 0,
        })
    }

    pub fn inbox(&self) -> &MailboxId {
        &self.inbox
    }

    pub fn epoch(&self) -> Option<u64> {
        self.group.as_ref().map(|g| g.epoch().as_u64())
    }

    pub fn group_id(&self) -> Option<Vec<u8>> {
        self.group
            .as_ref()
            .map(|g| g.group_id().as_slice().to_vec())
    }

    /// A secret both members can derive in the same epoch and nobody else
    /// can: the check that they share one group state.
    pub fn exporter(&self, label: &str) -> Res<Vec<u8>> {
        let g = self.group.as_ref().ok_or("no group")?;
        g.export_secret(self.provider.crypto(), label, b"", 32)
            .map_err(err("export"))
    }

    /// A contact card with a fresh KeyPackage (its private half stays in this
    /// member's store until a Welcome consumes it).
    pub fn card(&self) -> Res<Card> {
        let bundle = KeyPackage::builder()
            .build(
                CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential.clone(),
            )
            .map_err(err("key package"))?;
        Ok(Card {
            inbox: self.inbox,
            write: Token::from_bytes(*self.write.as_bytes()),
            key_package: bundle
                .key_package()
                .tls_serialize_detached()
                .map_err(err("encode kp"))?,
        })
    }

    /// Start the conversation: a group with the peer in it, the Welcome in the
    /// peer's mailbox, and the reply card as the first message.
    pub fn start_with(&mut self, card: &Card) -> Res<()> {
        let kp = KeyPackageIn::tls_deserialize_exact(&card.key_package)
            .map_err(err("decode kp"))?
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(err("validate kp"))?;
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .max_past_epochs(self.past_epochs)
            .build();
        let mut group = MlsGroup::new(
            &self.provider,
            &self.signer,
            &config,
            self.credential.clone(),
        )
        .map_err(err("new group"))?;
        let (_commit, welcome, _info) = group
            .add_members(&self.provider, &self.signer, &[kp])
            .map_err(err("add member"))?;
        group
            .merge_pending_commit(&self.provider)
            .map_err(err("merge add"))?;
        self.group = Some(group);
        self.peer = Some((card.inbox, Token::from_bytes(*card.write.as_bytes())));
        self.remember_epoch_key()?;

        let mut blob = vec![KIND_WELCOME];
        blob.extend(
            welcome
                .tls_serialize_detached()
                .map_err(err("encode welcome"))?,
        );
        self.put(blob)?;
        let mut body = vec![BODY_CARD];
        body.extend(self.inbox.as_bytes());
        body.extend(self.write.as_bytes());
        self.send_body(&body)
    }

    pub fn send(&mut self, text: &str) -> Res<()> {
        let mut body = vec![BODY_TEXT];
        body.extend(text.as_bytes());
        self.send_body(&body)
    }

    /// A self-update commit: fresh leaf keys, a new epoch (post-compromise
    /// security for this member).
    pub fn update(&mut self) -> Res<()> {
        let group = self.group.as_mut().ok_or("no group")?;
        let (commit, _, _) = group
            .self_update(&self.provider, &self.signer, LeafNodeParameters::default())
            .map_err(err("self update"))?
            .into_contents();
        let bytes = commit
            .tls_serialize_detached()
            .map_err(err("encode commit"))?;
        // Sealed under the epoch the commit belongs to, then merged.
        let blob = self.frame(bytes)?;
        self.put(blob)?;
        self.group
            .as_mut()
            .unwrap()
            .merge_pending_commit(&self.provider)
            .map_err(err("merge update"))?;
        self.remember_epoch_key()
    }

    /// Fetch, process and acknowledge everything new in this member's mailbox.
    pub fn receive(&mut self) -> Res<Vec<Event>> {
        let msgs = self
            .relay
            .fetch_since(&self.inbox, &self.read, self.cursor)
            .map_err(err("fetch"))?;
        let mut events = Vec::new();
        for m in &msgs {
            events.extend(self.process(&m.blob)?);
            self.cursor = m.seq;
        }
        if let Some(last) = msgs.last() {
            self.relay
                .ack(&self.inbox, &self.read, last.seq)
                .map_err(err("ack"))?;
        }
        Ok(events)
    }

    /// The blobs waiting in this member's mailbox, exactly as the relay holds
    /// them, without processing or acknowledging them.
    pub fn peek(&self) -> Res<Vec<Vec<u8>>> {
        let msgs = self
            .relay
            .fetch_since(&self.inbox, &self.read, self.cursor)
            .map_err(err("fetch"))?;
        Ok(msgs.into_iter().map(|m| m.blob).collect())
    }

    /// Process one blob as fetched from the relay (also used to show a replay
    /// is refused).
    pub fn process(&mut self, blob: &[u8]) -> Res<Vec<Event>> {
        let (&kind, rest) = blob.split_first().ok_or("empty blob")?;
        match kind {
            KIND_WELCOME => {
                let msg =
                    MlsMessageIn::tls_deserialize_exact(rest).map_err(err("decode welcome"))?;
                let MlsMessageBodyIn::Welcome(welcome) = msg.extract() else {
                    return Err("not a welcome".into());
                };
                let join = MlsGroupJoinConfig::builder()
                    .use_ratchet_tree_extension(true)
                    .max_past_epochs(self.past_epochs)
                    .build();
                let group = StagedWelcome::new_from_welcome(&self.provider, &join, welcome, None)
                    .map_err(err("stage welcome"))?
                    .into_group(&self.provider)
                    .map_err(err("join"))?;
                let epoch = group.epoch().as_u64();
                self.group = Some(group);
                self.remember_epoch_key()?;
                Ok(vec![Event::Joined { epoch }])
            }
            KIND_GROUP => self.process_mls(rest),
            KIND_GROUP_WRAPPED => {
                let mls = self.unwrap(rest)?;
                self.process_mls(&mls)
            }
            _ => Err(format!("unknown blob kind {kind}")),
        }
    }

    fn process_mls(&mut self, bytes: &[u8]) -> Res<Vec<Event>> {
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(err("decode mls"))?;
        let proto = msg
            .try_into_protocol_message()
            .map_err(err("not a group message"))?;
        let group = self.group.as_mut().ok_or("no group")?;
        let processed = group
            .process_message(&self.provider, proto)
            .map_err(err("process"))?;
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                let body = app.into_bytes();
                match body.split_first() {
                    Some((&BODY_CARD, rest)) if rest.len() == 64 => {
                        let inbox = MailboxId::from_bytes(rest[..32].try_into().unwrap());
                        let write = Token::from_bytes(rest[32..].try_into().unwrap());
                        self.peer = Some((inbox, write));
                        Ok(vec![])
                    }
                    Some((&BODY_TEXT, rest)) => Ok(vec![Event::Text(
                        String::from_utf8_lossy(rest).into_owned(),
                    )]),
                    _ => Err("unknown body".into()),
                }
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                group
                    .merge_staged_commit(&self.provider, *staged)
                    .map_err(err("merge commit"))?;
                let epoch = group.epoch().as_u64();
                self.remember_epoch_key()?;
                Ok(vec![Event::Epoch(epoch)])
            }
            other => Err(format!("unexpected content {other:?}")),
        }
    }

    fn send_body(&mut self, body: &[u8]) -> Res<()> {
        let group = self.group.as_mut().ok_or("no group")?;
        let msg = group
            .create_message(&self.provider, &self.signer, body)
            .map_err(err("encrypt"))?;
        let blob = self.frame(msg.tls_serialize_detached().map_err(err("encode msg"))?)?;
        self.put(blob)
    }

    fn put(&self, blob: Vec<u8>) -> Res<()> {
        let (inbox, write) = self.peer.as_ref().ok_or("no peer mailbox yet")?;
        self.relay
            .put(inbox, write, &blob)
            .map(|_| ())
            .map_err(err("put"))
    }

    fn frame(&self, mls: Vec<u8>) -> Res<Vec<u8>> {
        if !self.wrap {
            let mut b = vec![KIND_GROUP];
            b.extend(mls);
            return Ok(b);
        }
        let (_, key) = self.keys.last().ok_or("no envelope key")?;
        let nonce: [u8; 12] = self.provider.rand().random_array().map_err(err("nonce"))?;
        let ct = self
            .provider
            .crypto()
            .aead_encrypt(AeadType::ChaCha20Poly1305, key, &mls, &nonce, ENVELOPE_AAD)
            .map_err(err("seal envelope"))?;
        let mut b = vec![KIND_GROUP_WRAPPED];
        b.extend(nonce);
        b.extend(ct);
        Ok(b)
    }

    fn unwrap(&self, sealed: &[u8]) -> Res<Vec<u8>> {
        if sealed.len() < 12 + 16 {
            return Err("short envelope".into());
        }
        let (nonce, ct) = sealed.split_at(12);
        for (_, key) in self.keys.iter().rev() {
            if let Ok(pt) = self.provider.crypto().aead_decrypt(
                AeadType::ChaCha20Poly1305,
                key,
                ct,
                nonce,
                ENVELOPE_AAD,
            ) {
                return Ok(pt);
            }
        }
        Err("no epoch key opens this envelope".into())
    }

    fn remember_epoch_key(&mut self) -> Res<()> {
        let epoch = self.epoch().ok_or("no group")?;
        let key = self.exporter(ENVELOPE_LABEL)?;
        self.keys.retain(|(e, _)| *e + 1 >= epoch);
        self.keys.push((epoch, key));
        Ok(())
    }

    /// Simulate an app restart: drop the in-memory group, keep only the
    /// store's key-value pairs, and load the group back from them.
    pub fn restart(&mut self) -> Res<usize> {
        let group_id = self.group.as_ref().ok_or("no group")?.group_id().clone();
        let values = self.provider.snapshot();
        let n = values.len();
        self.group = None;
        self.provider = Provider::restore(values);
        self.group = MlsGroup::load(self.provider.storage(), &group_id).map_err(err("load"))?;
        if self.group.is_none() {
            return Err("group not in store".into());
        }
        Ok(n)
    }
}
