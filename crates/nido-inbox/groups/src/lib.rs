//! Group messaging for Nido: MLS (RFC 9420, via openmls) groups carried over
//! inbox mailboxes. See `spec/inbox-groups.md`.
//!
//! - **The room.** Each group has one mailbox on the relay, the room. Every
//!   member holds its read and write tokens. Commits and messages are put
//!   there once; each member fetches from its own cursor. The relay's
//!   sequence numbers give everyone the same order.
//! - **The envelope.** Everything put in the room is sealed under a key
//!   exported from the MLS epoch it was sent in (ChaCha20-Poly1305 from
//!   openmls' crypto provider). The relay never sees the MLS header: no group
//!   id, epoch or content type.
//! - **Invite links.** A member with the creator role makes a drop mailbox
//!   and an HPKE key pair, and the link carries the mailbox, its write token
//!   and the public key. A joiner seals a request (its name, a KeyPackage,
//!   and a mailbox of its own for the Welcome) to that key and drops it
//!   there. Nothing on the relay says which group it is for.
//! - **Adds and removes.** Only the creator commits, so commits never race.
//!   `add` admits every request waiting on the group's invite links in one
//!   commit, then posts each joiner the Welcome and, inside the group, where
//!   the room is. `remove` commits the removal and then moves the group to a
//!   new room, announced inside the new epoch: the removed member cannot read
//!   the announcement, so it never learns where the group went.
//!
//! Nothing here implements a primitive: MLS is openmls, the envelope and the
//! exporter are openmls' provider, invite requests are sealed with the
//! inbox's HPKE sealer, and the state file is XChaCha20-Poly1305.

mod store;

use std::collections::HashMap;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use nido_inbox_core::mailbox::{MailboxClient, MailboxId, Token};
use nido_inbox_core::rng::os_rng;
use nido_inbox_core::seal::{AliasPublicKey, HpkeSealer, MailSealer};
use nido_inbox_core::PROTOCOL_LABEL;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::{MemoryStorage, RustCrypto};
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::random::OpenMlsRand;
use openmls_traits::types::AeadType;
use openmls_traits::OpenMlsProvider;
use serde::{Deserialize, Serialize};

pub use store::SealedFile;

/// Suite 0x0001: X25519, AES-128-GCM, SHA-256, Ed25519.
pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
/// Epochs back a member can still decrypt, for messages sent just before a
/// commit landed.
pub const PAST_EPOCHS: usize = 2;
/// What an invite link starts with.
pub const LINK_PREFIX: &str = "nido-group:";

const ENVELOPE_LABEL: &str = "nido/group-envelope/v1";
const KIND_WELCOME: u8 = b'W';
const KIND_SEALED: u8 = b'E';

pub type Res<T> = Result<T, String>;

fn err<E: std::fmt::Debug>(what: &'static str) -> impl FnOnce(E) -> String {
    move |e| format!("{what}: {e:?}")
}

fn invite_aad() -> String {
    format!("{PROTOCOL_LABEL}/group-invite")
}

/// openmls' Rust crypto with an in-memory store whose contents are saved,
/// sealed, between runs.
#[derive(Default)]
struct Provider {
    crypto: RustCrypto,
    storage: MemoryStorage,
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

/// A mailbox with both of its tokens, as group members share it.
#[derive(Clone, Serialize, Deserialize)]
struct Room {
    mailbox: String,
    read: String,
    write: String,
}

impl Room {
    fn create(client: &dyn MailboxClient) -> Res<Self> {
        let mut rng = os_rng().map_err(err("rng"))?;
        let (id, read, write) = (
            MailboxId::generate(&mut rng),
            Token::generate(&mut rng),
            Token::generate(&mut rng),
        );
        client
            .create(&id, &read.hash(), &write.hash())
            .map_err(err("create mailbox"))?;
        Ok(Self {
            mailbox: id.to_hex(),
            read: read.to_hex(),
            write: write.to_hex(),
        })
    }

    fn id(&self) -> Res<MailboxId> {
        MailboxId::from_hex(&self.mailbox).map_err(err("mailbox id"))
    }

    fn read(&self) -> Res<Token> {
        Token::from_hex(&self.read).map_err(err("read token"))
    }

    fn write(&self) -> Res<Token> {
        Token::from_hex(&self.write).map_err(err("write token"))
    }
}

/// One invite link's drop mailbox and key, kept by the member who made it.
#[derive(Clone, Serialize, Deserialize)]
struct Invite {
    room: Room,
    /// HPKE key pair seed (RFC 9180 `DeriveKeyPair` input).
    seed: String,
    expires_at: u64,
    uses_left: Option<u32>,
}

/// What an invite link carries.
#[derive(Serialize, Deserialize)]
struct Link {
    v: u8,
    /// The relay the group lives on.
    relay: String,
    /// The inviter's name for the group, shown to the joiner.
    name: String,
    mailbox: String,
    write: String,
    /// HPKE public key the request is sealed to.
    key: String,
    expires_at: u64,
}

/// A request to join, sealed to the invite's key.
#[derive(Serialize, Deserialize)]
struct JoinRequest {
    identity: String,
    key_package: String,
    mailbox: String,
    write: String,
}

/// What members say inside the group.
#[derive(Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "kebab-case")]
enum Body {
    Text {
        text: String,
    },
    /// Where the group is: the room, and the sequence number to read after.
    Room {
        room: Room,
        after: u64,
    },
}

#[derive(Serialize, Deserialize)]
pub struct GroupRecord {
    /// This member's local name for the group.
    pub name: String,
    /// The name in this member's MLS credential.
    pub identity: String,
    pub relay: String,
    pub creator: bool,
    pub removed: bool,
    group_id: String,
    signer: String,
    room: Room,
    cursor: u64,
    /// Sequence numbers of this member's own posts in the room, skipped on
    /// read (MLS does not decrypt your own messages).
    own: Vec<u64>,
    /// Envelope keys by epoch, newest last.
    keys: Vec<(u64, String)>,
    invites: Vec<Invite>,
}

/// A join request sent, waiting for a member to admit it.
#[derive(Serialize, Deserialize)]
pub struct PendingJoin {
    pub name: String,
    pub identity: String,
    pub relay: String,
    signer: String,
    welcome: Room,
}

#[derive(Deserialize)]
struct Saved {
    storage: Vec<(String, String)>,
    groups: Vec<GroupRecord>,
    pending: Vec<PendingJoin>,
}

#[derive(Serialize)]
struct SavedRef<'a> {
    storage: Vec<(String, String)>,
    groups: &'a [GroupRecord],
    pending: &'a [PendingJoin],
}

/// What `add` did.
#[derive(Debug, Default)]
pub struct Admitted {
    /// What arrived in the room first.
    pub events: Vec<Event>,
    pub added: Vec<String>,
    /// Requests turned away, each with the reason.
    pub refused: Vec<String>,
}

/// What a member learned on reading a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Still waiting for a member to admit this join request.
    Waiting,
    Joined {
        members: Vec<String>,
    },
    Text {
        from: String,
        text: String,
    },
    Added(Vec<String>),
    Removed(Vec<String>),
    /// This member was removed: nothing after this can be read.
    YouWereRemoved,
    /// The group moved to a new room (after a removal).
    Moved,
    /// A blob in the room that did not open, by sequence number.
    Unreadable(u64),
}

impl std::fmt::Display for Event {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Event::Waiting => write!(f, "waiting for a member to admit you"),
            Event::Joined { members } => write!(f, "joined; members: {}", members.join(", ")),
            Event::Text { from, text } => write!(f, "{from}: {text}"),
            Event::Added(who) => write!(f, "added: {}", who.join(", ")),
            Event::Removed(who) => write!(f, "removed: {}", who.join(", ")),
            Event::YouWereRemoved => write!(f, "you were removed from this group"),
            Event::Moved => write!(f, "the group moved to a new room"),
            Event::Unreadable(seq) => write!(f, "#{seq} did not open"),
        }
    }
}

/// A summary line for `list`.
pub struct Summary {
    pub name: String,
    pub identity: String,
    pub state: &'static str,
    pub members: usize,
    pub epoch: u64,
}

/// Every group and pending join of one person, with the MLS keys behind
/// them.
pub struct Book {
    provider: Provider,
    groups: Vec<GroupRecord>,
    pending: Vec<PendingJoin>,
}

fn identity_of(c: &Credential) -> String {
    BasicCredential::try_from(c.clone())
        .map(|b| String::from_utf8_lossy(b.identity()).into_owned())
        .unwrap_or_else(|_| "?".into())
}

fn new_signer(provider: &Provider, identity: &str) -> Res<(SignatureKeyPair, CredentialWithKey)> {
    let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm()).map_err(err("signer"))?;
    signer
        .store(provider.storage())
        .map_err(err("store signer"))?;
    let credential = CredentialWithKey {
        credential: BasicCredential::new(identity.as_bytes().to_vec()).into(),
        signature_key: signer.to_public_vec().into(),
    };
    Ok((signer, credential))
}

fn group_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(PAST_EPOCHS)
        .build()
}

/// The relay an invite link points at, so the caller can connect before
/// [`Book::join`].
pub fn link_relay(link: &str) -> Res<String> {
    Ok(parse_link(link)?.relay)
}

fn parse_link(link: &str) -> Res<Link> {
    let body = link
        .trim()
        .strip_prefix(LINK_PREFIX)
        .ok_or("not a Nido group invite link")?;
    let json = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| "the invite link is damaged")?;
    let link: Link = serde_json::from_slice(&json).map_err(|_| "the invite link is damaged")?;
    if link.v != 1 {
        return Err(format!("unknown invite link version {}", link.v));
    }
    Ok(link)
}

impl Book {
    pub fn new() -> Self {
        Self {
            provider: Provider::default(),
            groups: Vec::new(),
            pending: Vec::new(),
        }
    }

    /// Open the book sealed in `file`, or start an empty one.
    pub fn load(file: &SealedFile) -> Res<Self> {
        let Some(bytes) = file.load()? else {
            return Ok(Self::new());
        };
        let saved: Saved = serde_json::from_slice(&bytes).map_err(err("group state"))?;
        let provider = Provider::default();
        {
            let mut values = provider.storage.values.write().unwrap();
            for (k, v) in saved.storage {
                values.insert(
                    hex::decode(k).map_err(err("group state"))?,
                    hex::decode(v).map_err(err("group state"))?,
                );
            }
        }
        Ok(Self {
            provider,
            groups: saved.groups,
            pending: saved.pending,
        })
    }

    pub fn save(&self, file: &SealedFile) -> Res<()> {
        let values: HashMap<Vec<u8>, Vec<u8>> =
            self.provider.storage.values.read().unwrap().clone();
        let saved = SavedRef {
            storage: values
                .into_iter()
                .map(|(k, v)| (hex::encode(k), hex::encode(v)))
                .collect(),
            groups: &self.groups,
            pending: &self.pending,
        };
        let bytes =
            zeroize::Zeroizing::new(serde_json::to_vec(&saved).map_err(err("group state"))?);
        file.save(&bytes)
    }

    fn record(&self, name: &str) -> Res<&GroupRecord> {
        self.groups
            .iter()
            .find(|g| g.name == name)
            .ok_or_else(|| format!("no group {name}"))
    }

    fn record_mut(&mut self, name: &str) -> Res<&mut GroupRecord> {
        self.groups
            .iter_mut()
            .find(|g| g.name == name)
            .ok_or_else(|| format!("no group {name}"))
    }

    fn check_new_name(&self, name: &str) -> Res<()> {
        if self.groups.iter().any(|g| g.name == name) || self.pending.iter().any(|p| p.name == name)
        {
            return Err(format!("there is already a group called {name} here"));
        }
        Ok(())
    }

    fn mls(&self, rec: &GroupRecord) -> Res<MlsGroup> {
        let id = GroupId::from_slice(&hex::decode(&rec.group_id).map_err(err("group id"))?);
        MlsGroup::load(self.provider.storage(), &id)
            .map_err(err("load group"))?
            .ok_or_else(|| format!("group {} is missing from the key store", rec.name))
    }

    fn signer(&self, public: &str) -> Res<SignatureKeyPair> {
        let public = hex::decode(public).map_err(err("signer"))?;
        SignatureKeyPair::read(
            self.provider.storage(),
            &public,
            CIPHERSUITE.signature_algorithm(),
        )
        .ok_or_else(|| "this member's signing key is missing".to_string())
    }

    /// Start a group with this member alone in it.
    pub fn create(
        &mut self,
        name: &str,
        identity: &str,
        relay: &str,
        client: &dyn MailboxClient,
    ) -> Res<()> {
        self.check_new_name(name)?;
        let (signer, credential) = new_signer(&self.provider, identity)?;
        let group = MlsGroup::new(&self.provider, &signer, &group_config(), credential)
            .map_err(err("new group"))?;
        let mut rec = GroupRecord {
            name: name.into(),
            identity: identity.into(),
            relay: relay.into(),
            creator: true,
            removed: false,
            group_id: hex::encode(group.group_id().as_slice()),
            signer: hex::encode(signer.public()),
            room: Room::create(client)?,
            cursor: 0,
            own: Vec::new(),
            keys: Vec::new(),
            invites: Vec::new(),
        };
        self.remember_key(&mut rec, &group)?;
        self.groups.push(rec);
        Ok(())
    }

    /// An invite link for `name`, good until `expires_at` (unix seconds) and
    /// for `uses` joins (or any number).
    pub fn invite(
        &mut self,
        name: &str,
        now: u64,
        expires_at: u64,
        uses: Option<u32>,
        client: &dyn MailboxClient,
    ) -> Res<String> {
        if expires_at <= now {
            return Err("an invite has to expire in the future".into());
        }
        let rec = self.record(name)?;
        if !rec.creator {
            return Err(format!(
                "only the member who created {name} can invite to it"
            ));
        }
        let room = Room::create(client)?;
        let seed = Token::generate(&mut os_rng().map_err(err("rng"))?);
        let public = HpkeSealer::derive_keypair(seed.as_bytes()).public;
        let link = Link {
            v: 1,
            relay: rec.relay.clone(),
            name: name.into(),
            mailbox: room.mailbox.clone(),
            write: room.write.clone(),
            key: public.to_hex(),
            expires_at,
        };
        self.record_mut(name)?.invites.push(Invite {
            room,
            seed: seed.to_hex(),
            expires_at,
            uses_left: uses,
        });
        let json = serde_json::to_vec(&link).map_err(err("link"))?;
        Ok(format!("{LINK_PREFIX}{}", URL_SAFE_NO_PAD.encode(json)))
    }

    /// Ask to join through an invite link. Returns the local name used.
    pub fn join(
        &mut self,
        link: &str,
        identity: &str,
        name: Option<&str>,
        now: u64,
        client: &dyn MailboxClient,
    ) -> Res<String> {
        let link = parse_link(link)?;
        if now >= link.expires_at {
            return Err("this invite link has expired".into());
        }
        let name = name.unwrap_or(&link.name).to_string();
        self.check_new_name(&name)?;
        let (signer, credential) = new_signer(&self.provider, identity)?;
        let bundle = KeyPackage::builder()
            .build(CIPHERSUITE, &self.provider, &signer, credential)
            .map_err(err("key package"))?;
        let welcome = Room::create(client)?;
        let request = JoinRequest {
            identity: identity.into(),
            key_package: URL_SAFE_NO_PAD.encode(
                bundle
                    .key_package()
                    .tls_serialize_detached()
                    .map_err(err("encode key package"))?,
            ),
            mailbox: welcome.mailbox.clone(),
            write: welcome.write.clone(),
        };
        let json = zeroize::Zeroizing::new(serde_json::to_vec(&request).map_err(err("request"))?);
        let key = AliasPublicKey::from_hex(&link.key).map_err(err("invite key"))?;
        let sealed = HpkeSealer
            .seal(
                &key,
                invite_aad().as_bytes(),
                &json,
                &mut os_rng().map_err(err("rng"))?,
            )
            .map_err(err("seal request"))?;
        let drop = MailboxId::from_hex(&link.mailbox).map_err(err("invite mailbox"))?;
        let write = Token::from_hex(&link.write).map_err(err("invite token"))?;
        client.put(&drop, &write, &sealed).map_err(|e| match e {
            nido_inbox_core::Error::NotFound | nido_inbox_core::Error::Unauthorized => {
                "this invite link is no longer valid".to_string()
            }
            e => format!("sending the join request: {e}"),
        })?;
        self.pending.push(PendingJoin {
            name: name.clone(),
            identity: identity.into(),
            relay: link.relay,
            signer: hex::encode(signer.public()),
            welcome,
        });
        Ok(name)
    }

    /// Admit everyone waiting on this group's invite links, in one commit.
    /// Returns who was added, and who was refused and why.
    pub fn add(&mut self, name: &str, client: &dyn MailboxClient) -> Res<Admitted> {
        let events = self.sync(name, client)?;
        let rec = self.record(name)?;
        if !rec.creator {
            return Err(format!("only the member who created {name} can add to it"));
        }
        if rec.removed {
            return Err(format!("you were removed from {name}"));
        }
        let mut admitted: Vec<(KeyPackage, JoinRequest)> = Vec::new();
        let mut refused = Vec::new();
        let mut invites = rec.invites.clone();
        for invite in invites.iter_mut() {
            let (id, read) = (invite.room.id()?, invite.room.read()?);
            let msgs = client
                .fetch_since(&id, &read, 0)
                .map_err(err("fetch invite requests"))?;
            let seed = Token::from_hex(&invite.seed).map_err(err("invite key"))?;
            let pair = HpkeSealer::derive_keypair(seed.as_bytes());
            for m in &msgs {
                let Ok(json) = HpkeSealer.open(&pair.secret, invite_aad().as_bytes(), &m.blob)
                else {
                    refused.push(format!("#{} (did not open)", m.seq));
                    continue;
                };
                let Ok(req) = serde_json::from_slice::<JoinRequest>(&json) else {
                    refused.push(format!("#{} (not a join request)", m.seq));
                    continue;
                };
                if m.received_at >= invite.expires_at {
                    refused.push(format!("{} (the link had expired)", req.identity));
                    continue;
                }
                if invite.uses_left == Some(0) {
                    refused.push(format!("{} (the link was used up)", req.identity));
                    continue;
                }
                let kp = URL_SAFE_NO_PAD
                    .decode(&req.key_package)
                    .ok()
                    .and_then(|b| KeyPackageIn::tls_deserialize_exact(&b).ok())
                    .and_then(|kp| {
                        kp.validate(self.provider.crypto(), ProtocolVersion::Mls10)
                            .ok()
                    });
                let Some(kp) = kp else {
                    refused.push(format!("{} (invalid key package)", req.identity));
                    continue;
                };
                if let Some(n) = invite.uses_left.as_mut() {
                    *n -= 1;
                }
                admitted.push((kp, req));
            }
            if let Some(last) = msgs.last() {
                client
                    .ack(&id, &read, last.seq)
                    .map_err(err("ack invite requests"))?;
            }
        }
        self.record_mut(name)?.invites = invites;
        if admitted.is_empty() {
            return Ok(Admitted {
                events,
                added: Vec::new(),
                refused,
            });
        }

        let rec = self.record(name)?;
        let signer = self.signer(&rec.signer)?;
        let mut group = self.mls(rec)?;
        let kps: Vec<KeyPackage> = admitted.iter().map(|(kp, _)| kp.clone()).collect();
        let (commit, welcome, _) = group
            .add_members(&self.provider, &signer, &kps)
            .map_err(err("add members"))?;
        let commit = self.seal(
            rec,
            commit
                .tls_serialize_detached()
                .map_err(err("encode commit"))?,
        )?;
        let seq = self.post(rec, &commit, client)?;
        group
            .merge_pending_commit(&self.provider)
            .map_err(err("merge add"))?;

        let mut rec = self.take(name)?;
        rec.own.push(seq);
        self.remember_key(&mut rec, &group)?;
        // Each joiner: the Welcome, then where the room is, inside the group.
        let mut welcome_blob = vec![KIND_WELCOME];
        welcome_blob.extend(
            welcome
                .tls_serialize_detached()
                .map_err(err("encode welcome"))?,
        );
        let here = self.message(
            &mut group,
            &signer,
            &rec,
            &Body::Room {
                room: rec.room.clone(),
                after: seq,
            },
        );
        let mut added = Vec::new();
        let result = (|| -> Res<()> {
            let here = here?;
            for (_, req) in &admitted {
                let id = MailboxId::from_hex(&req.mailbox).map_err(err("joiner mailbox"))?;
                let write = Token::from_hex(&req.write).map_err(err("joiner token"))?;
                client
                    .put(&id, &write, &welcome_blob)
                    .map_err(err("post welcome"))?;
                client.put(&id, &write, &here).map_err(err("post room"))?;
                added.push(req.identity.clone());
            }
            Ok(())
        })();
        self.groups.push(rec);
        result?;
        Ok(Admitted {
            events,
            added,
            refused,
        })
    }

    /// Remove the member named `identity`, then move the group to a new room
    /// the removed member never hears about.
    pub fn remove(
        &mut self,
        name: &str,
        identity: &str,
        client: &dyn MailboxClient,
    ) -> Res<Vec<Event>> {
        let events = self.sync(name, client)?;
        let rec = self.record(name)?;
        if !rec.creator {
            return Err(format!(
                "only the member who created {name} can remove from it"
            ));
        }
        if rec.removed {
            return Err(format!("you were removed from {name}"));
        }
        if identity == rec.identity {
            return Err("you cannot remove yourself".into());
        }
        let signer = self.signer(&rec.signer)?;
        let mut group = self.mls(rec)?;
        let leaves: Vec<LeafNodeIndex> = group
            .members()
            .filter(|m| identity_of(&m.credential) == identity)
            .map(|m| m.index)
            .collect();
        if leaves.is_empty() {
            return Err(format!("{identity} is not in {name}"));
        }
        let (commit, _, _) = group
            .remove_members(&self.provider, &signer, &leaves)
            .map_err(err("remove members"))?;
        let commit = self.seal(
            rec,
            commit
                .tls_serialize_detached()
                .map_err(err("encode commit"))?,
        )?;
        let seq = self.post(rec, &commit, client)?;
        group
            .merge_pending_commit(&self.provider)
            .map_err(err("merge remove"))?;

        let mut rec = self.take(name)?;
        rec.own.push(seq);
        let result = (|| -> Res<()> {
            self.remember_key(&mut rec, &group)?;
            let new_room = Room::create(client)?;
            let moved = self.message(
                &mut group,
                &signer,
                &rec,
                &Body::Room {
                    room: new_room.clone(),
                    after: 0,
                },
            )?;
            self.post(&rec, &moved, client)?;
            rec.room = new_room;
            rec.cursor = 0;
            rec.own.clear();
            Ok(())
        })();
        self.groups.push(rec);
        result?;
        Ok(events)
    }

    /// Send a text to the group. Returns what arrived first.
    pub fn send(&mut self, name: &str, text: &str, client: &dyn MailboxClient) -> Res<Vec<Event>> {
        let events = self.sync(name, client)?;
        let rec = self.record(name)?;
        if rec.removed {
            return Err(format!("you were removed from {name}"));
        }
        let signer = self.signer(&rec.signer)?;
        let mut group = self.mls(rec)?;
        let blob = self.message(&mut group, &signer, rec, &Body::Text { text: text.into() })?;
        let seq = self.post(rec, &blob, client)?;
        self.record_mut(name)?.own.push(seq);
        Ok(events)
    }

    /// Fetch and open everything new for `name`: the Welcome if this is a
    /// pending join, then the room.
    pub fn read(&mut self, name: &str, client: &dyn MailboxClient) -> Res<Vec<Event>> {
        let mut events = Vec::new();
        if self.pending.iter().any(|p| p.name == name) {
            match self.accept_welcome(name, client)? {
                Some(e) => events.push(e),
                None => return Ok(vec![Event::Waiting]),
            }
        }
        events.extend(self.sync(name, client)?);
        Ok(events)
    }

    fn accept_welcome(&mut self, name: &str, client: &dyn MailboxClient) -> Res<Option<Event>> {
        let p = self
            .pending
            .iter()
            .find(|p| p.name == name)
            .expect("checked");
        let (id, read) = (p.welcome.id()?, p.welcome.read()?);
        let msgs = client
            .fetch_since(&id, &read, 0)
            .map_err(err("fetch welcome"))?;
        let Some(first) = msgs.first() else {
            return Ok(None);
        };
        let rest = first
            .blob
            .strip_prefix(&[KIND_WELCOME])
            .ok_or("the first post in the welcome mailbox is not a Welcome")?;
        let welcome = match MlsMessageIn::tls_deserialize_exact(rest)
            .map_err(err("decode welcome"))?
            .extract()
        {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err("not a Welcome".into()),
        };
        let join = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .max_past_epochs(PAST_EPOCHS)
            .build();
        let mut group = StagedWelcome::new_from_welcome(&self.provider, &join, welcome, None)
            .map_err(err("stage welcome"))?
            .into_group(&self.provider)
            .map_err(err("join"))?;
        let p = self
            .pending
            .iter()
            .position(|p| p.name == name)
            .expect("checked");
        let p = self.pending.remove(p);
        let mut rec = GroupRecord {
            name: p.name,
            identity: p.identity,
            relay: p.relay,
            creator: false,
            removed: false,
            group_id: hex::encode(group.group_id().as_slice()),
            signer: p.signer,
            room: p.welcome.clone(),
            cursor: 0,
            own: Vec::new(),
            keys: Vec::new(),
            invites: Vec::new(),
        };
        self.remember_key(&mut rec, &group)?;
        let mut placed = false;
        for m in &msgs[1..] {
            if let Ok(Opened::Body(Body::Room { room, after }, _)) =
                self.open(&rec, &mut group, &m.blob)
            {
                rec.room = room;
                rec.cursor = after;
                placed = true;
            }
        }
        if !placed {
            self.groups.push(rec);
            return Err("the Welcome came without the group's room".into());
        }
        if let Some(last) = msgs.last() {
            let _ = client.ack(&id, &read, last.seq);
        }
        let members = group
            .members()
            .map(|m| identity_of(&m.credential))
            .collect();
        self.groups.push(rec);
        Ok(Some(Event::Joined { members }))
    }

    /// Read the room from this member's cursor, following a move.
    fn sync(&mut self, name: &str, client: &dyn MailboxClient) -> Res<Vec<Event>> {
        let mut rec = self.take(name)?;
        let result = self.sync_record(&mut rec, client);
        self.groups.push(rec);
        result
    }

    fn sync_record(
        &mut self,
        rec: &mut GroupRecord,
        client: &dyn MailboxClient,
    ) -> Res<Vec<Event>> {
        let mut events = Vec::new();
        if rec.removed {
            return Ok(events);
        }
        let mut group = self.mls(rec)?;
        loop {
            let (id, read) = (rec.room.id()?, rec.room.read()?);
            let msgs = client
                .fetch_since(&id, &read, rec.cursor)
                .map_err(err("fetch room"))?;
            let mut moved = None;
            for m in &msgs {
                rec.cursor = m.seq;
                if rec.own.contains(&m.seq) {
                    continue;
                }
                match self.open(rec, &mut group, &m.blob) {
                    Ok(Opened::Body(Body::Text { text }, from)) => {
                        events.push(Event::Text { from, text })
                    }
                    Ok(Opened::Body(Body::Room { room, after }, _)) => {
                        moved = Some((room, after));
                        break;
                    }
                    Ok(Opened::Commit {
                        added,
                        removed,
                        self_removed,
                    }) => {
                        if self_removed {
                            rec.removed = true;
                            events.push(Event::YouWereRemoved);
                            return Ok(events);
                        }
                        self.remember_key(rec, &group)?;
                        if !added.is_empty() {
                            events.push(Event::Added(added));
                        }
                        if !removed.is_empty() {
                            events.push(Event::Removed(removed));
                        }
                    }
                    Ok(Opened::Other) => {}
                    Err(_) => events.push(Event::Unreadable(m.seq)),
                }
            }
            match moved {
                Some((room, after)) => {
                    rec.room = room;
                    rec.cursor = after;
                    rec.own.clear();
                    events.push(Event::Moved);
                }
                None => break,
            }
        }
        let cursor = rec.cursor;
        rec.own.retain(|s| *s > cursor);
        Ok(events)
    }

    fn take(&mut self, name: &str) -> Res<GroupRecord> {
        let i = self
            .groups
            .iter()
            .position(|g| g.name == name)
            .ok_or_else(|| format!("no group {name}"))?;
        Ok(self.groups.remove(i))
    }

    fn post(&self, rec: &GroupRecord, blob: &[u8], client: &dyn MailboxClient) -> Res<u64> {
        client
            .put(&rec.room.id()?, &rec.room.write()?, blob)
            .map_err(err("post to room"))
    }

    fn message(
        &self,
        group: &mut MlsGroup,
        signer: &SignatureKeyPair,
        rec: &GroupRecord,
        body: &Body,
    ) -> Res<Vec<u8>> {
        let json = zeroize::Zeroizing::new(serde_json::to_vec(body).map_err(err("encode body"))?);
        let msg = group
            .create_message(&self.provider, signer, &json)
            .map_err(err("encrypt"))?;
        self.seal(
            rec,
            msg.tls_serialize_detached()
                .map_err(err("encode message"))?,
        )
    }

    /// The envelope: `E ‖ nonce ‖ ChaCha20-Poly1305(epoch key, MLS message)`.
    fn seal(&self, rec: &GroupRecord, mls: Vec<u8>) -> Res<Vec<u8>> {
        let (_, key) = rec.keys.last().ok_or("no envelope key")?;
        let key = hex::decode(key).map_err(err("envelope key"))?;
        let nonce: [u8; 12] = self.provider.rand().random_array().map_err(err("nonce"))?;
        let ct = self
            .provider
            .crypto()
            .aead_encrypt(
                AeadType::ChaCha20Poly1305,
                &key,
                &mls,
                &nonce,
                ENVELOPE_LABEL.as_bytes(),
            )
            .map_err(err("seal envelope"))?;
        let mut b = vec![KIND_SEALED];
        b.extend(nonce);
        b.extend(ct);
        Ok(b)
    }

    fn open(&self, rec: &GroupRecord, group: &mut MlsGroup, blob: &[u8]) -> Res<Opened> {
        let sealed = blob
            .strip_prefix(&[KIND_SEALED])
            .ok_or("not a sealed group post")?;
        if sealed.len() < 12 + 16 {
            return Err("short envelope".into());
        }
        let (nonce, ct) = sealed.split_at(12);
        let mls = rec
            .keys
            .iter()
            .rev()
            .find_map(|(_, key)| {
                let key = hex::decode(key).ok()?;
                self.provider
                    .crypto()
                    .aead_decrypt(
                        AeadType::ChaCha20Poly1305,
                        &key,
                        ct,
                        nonce,
                        ENVELOPE_LABEL.as_bytes(),
                    )
                    .ok()
            })
            .ok_or("no epoch key opens this envelope")?;
        let proto = MlsMessageIn::tls_deserialize_exact(&mls)
            .map_err(err("decode"))?
            .try_into_protocol_message()
            .map_err(err("not a group message"))?;
        let processed = group
            .process_message(&self.provider, proto)
            .map_err(err("process"))?;
        let from = identity_of(processed.credential());
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => {
                let body = serde_json::from_slice(&app.into_bytes()).map_err(err("body"))?;
                Ok(Opened::Body(body, from))
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                let added = staged
                    .add_proposals()
                    .map(|p| identity_of(p.add_proposal().key_package().leaf_node().credential()))
                    .collect();
                let removed = staged
                    .remove_proposals()
                    .filter_map(|p| group.member(p.remove_proposal().removed()).map(identity_of))
                    .collect();
                let self_removed = staged.self_removed();
                group
                    .merge_staged_commit(&self.provider, *staged)
                    .map_err(err("merge commit"))?;
                Ok(Opened::Commit {
                    added,
                    removed,
                    self_removed,
                })
            }
            _ => Ok(Opened::Other),
        }
    }

    fn remember_key(&self, rec: &mut GroupRecord, group: &MlsGroup) -> Res<()> {
        let epoch = group.epoch().as_u64();
        let key = group
            .export_secret(self.provider.crypto(), ENVELOPE_LABEL, b"", 32)
            .map_err(err("export"))?;
        rec.keys
            .retain(|(e, _)| *e + PAST_EPOCHS as u64 >= epoch && *e != epoch);
        rec.keys.push((epoch, hex::encode(key)));
        Ok(())
    }

    /// Everyone in the group, by the name in their credential.
    pub fn members(&self, name: &str) -> Res<Vec<String>> {
        let rec = self.record(name)?;
        if rec.removed {
            return Err(format!("you were removed from {name}"));
        }
        Ok(self
            .mls(rec)?
            .members()
            .map(|m| identity_of(&m.credential))
            .collect())
    }

    pub fn list(&self) -> Vec<Summary> {
        let mut out: Vec<Summary> = self
            .groups
            .iter()
            .map(|g| {
                let mls = if g.removed { None } else { self.mls(g).ok() };
                Summary {
                    name: g.name.clone(),
                    identity: g.identity.clone(),
                    state: if g.removed {
                        "removed"
                    } else if g.creator {
                        "creator"
                    } else {
                        "member"
                    },
                    members: mls.as_ref().map(|m| m.members().count()).unwrap_or(0),
                    epoch: mls.as_ref().map(|m| m.epoch().as_u64()).unwrap_or(0),
                }
            })
            .collect();
        out.extend(self.pending.iter().map(|p| Summary {
            name: p.name.clone(),
            identity: p.identity.clone(),
            state: "pending",
            members: 0,
            epoch: 0,
        }));
        out
    }

    /// The relay `name` lives on (a pending join's too).
    pub fn relay(&self, name: &str) -> Res<String> {
        if let Some(p) = self.pending.iter().find(|p| p.name == name) {
            return Ok(p.relay.clone());
        }
        Ok(self.record(name)?.relay.clone())
    }

    /// The room's mailbox id, for tests that look at what the relay holds.
    pub fn room_mailbox(&self, name: &str) -> Res<(MailboxId, Token)> {
        let rec = self.record(name)?;
        Ok((rec.room.id()?, rec.room.read()?))
    }

    /// The MLS group id, for tests that look for it in what the relay holds.
    pub fn group_id(&self, name: &str) -> Res<Vec<u8>> {
        hex::decode(&self.record(name)?.group_id).map_err(err("group id"))
    }
}

impl Default for Book {
    fn default() -> Self {
        Self::new()
    }
}

enum Opened {
    Body(Body, String),
    Commit {
        added: Vec<String>,
        removed: Vec<String>,
        self_removed: bool,
    },
    Other,
}
