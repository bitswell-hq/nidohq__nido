//! [`AliasInbox`]: mail aliases and their sealed inbox, for the apps' alias
//! list and inbox screens.
//!
//! The data directory has the CLI home's layout (`config.json`,
//! `bundle.json`, `state.sealed`), so an inbox made on one can be inspected
//! with the other.
//!
//! Unlocking takes a passkey's PRF secret: the app reads the salt with
//! [`stored_prf_salt`] (or makes one with [`new_prf_salt`] for a new inbox),
//! evaluates its passkey's PRF over it, and passes the 32-byte result in. The
//! labelled test key in place of a passkey exists only in `test-stand-ins`
//! builds, which release builds refuse.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use nido_inbox_core::alias::{AliasAddress, AliasRecord, AliasStatus};
use nido_inbox_core::derive::{alias_keypair, mailbox_read_token};
use nido_inbox_core::keys::{
    AeadCustody, KeyBundle, PrfSecret, RecoveryKey, RootKey, RootKeyCustody,
};
use nido_inbox_core::mailbox::{MailboxClient, MailboxId, TokenHash};
use nido_inbox_core::rng::os_rng;
use nido_inbox_core::seal::{HpkeSealer, MailSealer};
use nido_inbox_core::state::{pickle, unpickle, InboxState};
use nido_inbox_relay::client::{GatewayAdmin, HttpMailbox};
use nido_inbox_relay::protocol::CreateAlias;
use serde::{Deserialize, Serialize};

use crate::MessengerError;

type Result<T> = std::result::Result<T, MessengerError>;

fn local(e: impl std::fmt::Display) -> MessengerError {
    MessengerError::Local(e.to_string())
}

fn relay(e: impl std::fmt::Display) -> MessengerError {
    MessengerError::Relay(e.to_string())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Where the inbox's gateway and relay are, and the gateway admin credential
/// (a stand-in for a Perch grant).
#[derive(Clone, uniffi::Record, Serialize, Deserialize)]
pub struct InboxConfig {
    pub gateway_url: String,
    pub relay_url: String,
    pub mail_domain: String,
    pub admin_token: String,
}

#[derive(uniffi::Record)]
pub struct Alias {
    pub address: String,
    pub label: Option<String>,
    pub active: bool,
    pub created_at: u64,
}

/// One message, opened on this device.
#[derive(uniffi::Record)]
pub struct Mail {
    pub alias: String,
    pub seq: u64,
    pub received_at: u64,
    pub from: String,
    pub subject: String,
    pub body: String,
    /// How many sealed bytes the relay held for it.
    pub sealed_size: u64,
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let bytes = std::fs::read(path).map_err(|e| local(format!("{}: {e}", path.display())))?;
    serde_json::from_slice(&bytes).map_err(|e| local(format!("{}: {e}", path.display())))
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(local)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(local)
}

fn array32(bytes: Vec<u8>, what: &str) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| local(format!("{what} must be 32 bytes")))
}

/// A fresh salt for a new inbox's passkey PRF evaluation.
#[uniffi::export]
pub fn new_prf_salt() -> Result<Vec<u8>> {
    Ok(KeyBundle::new_prf_salt(&mut os_rng().map_err(local)?).to_vec())
}

/// The salt the inbox in `data_dir` was wrapped with, or none if there is no
/// inbox there yet.
#[uniffi::export]
pub fn stored_prf_salt(data_dir: String) -> Result<Option<Vec<u8>>> {
    let path = Path::new(&data_dir).join("bundle.json");
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(read_json::<KeyBundle>(&path)?.prf_salt.to_vec()))
}

/// Whether this build carries the security-weakening stand-ins; the apps show
/// a TEST KEY banner when it does.
#[uniffi::export]
pub fn test_stand_ins_enabled() -> bool {
    cfg!(feature = "test-stand-ins")
}

struct Inner {
    dir: PathBuf,
    root: RootKey,
    config: InboxConfig,
    state: InboxState,
    recovery_once: Option<String>,
}

impl Inner {
    fn save(&self) -> Result<()> {
        let bytes =
            pickle(&self.root, &self.state, &mut os_rng().map_err(local)?).map_err(local)?;
        write_private(&self.dir.join("state.sealed"), &bytes)
    }

    fn admin(&self) -> GatewayAdmin {
        GatewayAdmin::new(&self.config.gateway_url, &self.config.admin_token)
    }
}

/// The CLI's config file, kept compatible so either can open the inbox.
#[derive(Serialize, Deserialize)]
struct CliConfig {
    gateway: String,
    relay: String,
    mail_domain: String,
    unlock: String,
}

#[derive(uniffi::Object)]
pub struct AliasInbox {
    inner: Mutex<Inner>,
}

impl AliasInbox {
    fn create_inner(
        data_dir: &str,
        config: InboxConfig,
        salt: [u8; 32],
        prf: &PrfSecret,
        unlock: &str,
    ) -> Result<Arc<Self>> {
        let dir = PathBuf::from(data_dir);
        if dir.join("bundle.json").exists() {
            return Err(local(format!("an inbox already exists in {data_dir}")));
        }
        std::fs::create_dir_all(&dir).map_err(local)?;
        let mut rng = os_rng().map_err(local)?;
        let root = RootKey::generate(&mut rng);
        let recovery = RecoveryKey::generate(&mut rng);
        let bundle = AeadCustody
            .wrap(&root, salt, prf, &recovery, &mut rng)
            .map_err(local)?;
        write_private(
            &dir.join("config.json"),
            &serde_json::to_vec_pretty(&CliConfig {
                gateway: config.gateway_url.clone(),
                relay: config.relay_url.clone(),
                mail_domain: config.mail_domain.clone(),
                unlock: unlock.into(),
            })
            .expect("serialisable"),
        )?;
        write_private(
            &dir.join("bundle.json"),
            &serde_json::to_vec_pretty(&bundle).expect("serialisable"),
        )?;
        write_private(
            &dir.join("app-config.json"),
            &serde_json::to_vec_pretty(&config).expect("serialisable"),
        )?;
        let inner = Inner {
            dir,
            root,
            config,
            state: InboxState::default(),
            recovery_once: Some(recovery.to_display()),
        };
        inner.save()?;
        Ok(Arc::new(Self {
            inner: Mutex::new(inner),
        }))
    }

    fn unlock_inner(data_dir: &str, prf: &PrfSecret) -> Result<Arc<Self>> {
        let dir = PathBuf::from(data_dir);
        let bundle: KeyBundle = read_json(&dir.join("bundle.json"))?;
        let root = AeadCustody
            .unwrap(&bundle, prf)
            .map_err(|_| local("this passkey does not open the inbox"))?;
        let config: InboxConfig = read_json(&dir.join("app-config.json"))?;
        let state_path = dir.join("state.sealed");
        let state = if state_path.exists() {
            unpickle(&root, &std::fs::read(&state_path).map_err(local)?).map_err(local)?
        } else {
            InboxState::default()
        };
        Ok(Arc::new(Self {
            inner: Mutex::new(Inner {
                dir,
                root,
                config,
                state,
                recovery_once: None,
            }),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }
}

#[uniffi::export]
impl AliasInbox {
    /// Make a new inbox in `data_dir`: a random root key wrapped by the
    /// passkey's PRF secret (evaluated over `prf_salt`) and by a recovery key,
    /// which [`AliasInbox::take_recovery_key`] returns once.
    #[uniffi::constructor]
    pub fn create(
        data_dir: String,
        config: InboxConfig,
        prf_salt: Vec<u8>,
        prf_secret: Vec<u8>,
    ) -> Result<Arc<Self>> {
        let salt = array32(prf_salt, "the PRF salt")?;
        let prf = PrfSecret::from_bytes(array32(prf_secret, "the PRF secret")?);
        Self::create_inner(&data_dir, config, salt, &prf, "passkey")
    }

    /// Open the inbox in `data_dir` with the passkey's PRF secret over
    /// [`stored_prf_salt`].
    #[uniffi::constructor]
    pub fn unlock(data_dir: String, prf_secret: Vec<u8>) -> Result<Arc<Self>> {
        let prf = PrfSecret::from_bytes(array32(prf_secret, "the PRF secret")?);
        Self::unlock_inner(&data_dir, &prf)
    }

    /// The recovery key, the first time it is asked for after `create`.
    pub fn take_recovery_key(&self) -> Option<String> {
        self.lock().recovery_once.take()
    }

    pub fn aliases(&self) -> Vec<Alias> {
        self.lock()
            .state
            .aliases
            .iter()
            .map(|r| Alias {
                address: r.address.to_string(),
                label: r.label.clone(),
                active: r.status == AliasStatus::Active,
                created_at: r.created_at,
            })
            .collect()
    }

    /// A new random alias routed to a new mailbox; returns its address.
    pub fn create_alias(&self, label: Option<String>) -> Result<String> {
        let mut inner = self.lock();
        let mut rng = os_rng().map_err(local)?;
        let admin = inner.admin();
        let (address, mailbox, created) = loop {
            let address = AliasAddress::generate(&mut rng, &inner.config.mail_domain);
            let mailbox = MailboxId::generate(&mut rng);
            match admin.create_alias(&CreateAlias {
                local: address.local().into(),
                mailbox_id: mailbox.to_hex(),
                public_key: alias_keypair(&inner.root, &mailbox).public.to_hex(),
            }) {
                Err(nido_inbox_core::Error::Conflict) => continue,
                other => break (address, mailbox, other.map_err(relay)?),
            }
        };
        let write = TokenHash::from_hex(&created.write_token_hash).map_err(relay)?;
        HttpMailbox::new(&inner.config.relay_url)
            .create(
                &mailbox,
                &mailbox_read_token(&inner.root, &mailbox).hash(),
                &write,
            )
            .map_err(relay)?;
        inner.state.aliases.push(AliasRecord {
            address: address.clone(),
            mailbox_id: mailbox,
            label,
            created_at: now(),
            status: AliasStatus::Active,
            read_up_to: 0,
        });
        inner.save()?;
        Ok(address.to_string())
    }

    /// Stop an alias: new mail to it bounces. Mail already received stays.
    pub fn revoke_alias(&self, address: String) -> Result<()> {
        let mut inner = self.lock();
        let local_part = address
            .split('@')
            .next()
            .unwrap_or(&address)
            .to_ascii_lowercase();
        let i = inner
            .state
            .aliases
            .iter()
            .position(|r| r.address.local() == local_part)
            .ok_or_else(|| MessengerError::Contact(format!("no alias {address} here")))?;
        inner.admin().revoke_alias(&local_part).map_err(relay)?;
        inner.state.aliases[i].status = AliasStatus::Revoked;
        inner.save()
    }

    /// Every message waiting on the relay for any alias, opened, oldest first
    /// per alias. With `acknowledge`, the relay then deletes them.
    pub fn fetch_mail(&self, acknowledge: bool) -> Result<Vec<Mail>> {
        let mut inner = self.lock();
        let mailbox = HttpMailbox::new(&inner.config.relay_url);
        let mut out = Vec::new();
        let root = &inner.root;
        let mut read_up_to = Vec::new();
        for (i, record) in inner.state.aliases.iter().enumerate() {
            let read = mailbox_read_token(root, &record.mailbox_id);
            let messages = mailbox
                .fetch_since(&record.mailbox_id, &read, 0)
                .map_err(relay)?;
            let pair = alias_keypair(root, &record.mailbox_id);
            for m in &messages {
                let opened = HpkeSealer.open(&pair.secret, &record.address.aad(), &m.blob);
                let (from, subject, body) = match opened {
                    Ok(raw) => describe(&raw),
                    Err(e) => ("?".into(), "(could not open)".into(), e.to_string()),
                };
                out.push(Mail {
                    alias: record.address.to_string(),
                    seq: m.seq,
                    received_at: m.received_at,
                    from,
                    subject,
                    body,
                    sealed_size: m.blob.len() as u64,
                });
            }
            if let Some(last) = messages.last() {
                read_up_to.push((i, last.seq));
                if acknowledge {
                    mailbox
                        .ack(&record.mailbox_id, &read, last.seq)
                        .map_err(relay)?;
                }
            }
        }
        for (i, seq) in read_up_to {
            let r = &mut inner.state.aliases[i];
            r.read_up_to = r.read_up_to.max(seq);
        }
        inner.save()?;
        Ok(out)
    }
}

/// From, subject and text body of a raw message.
fn describe(raw: &[u8]) -> (String, String, String) {
    match mail_parser::MessageParser::default().parse(raw) {
        Some(m) => {
            let from = m
                .from()
                .and_then(|f| f.first())
                .map(|a| match (a.name(), a.address()) {
                    (Some(n), Some(addr)) => format!("{n} <{addr}>"),
                    (None, Some(addr)) => addr.to_string(),
                    (Some(n), None) => n.to_string(),
                    (None, None) => "?".into(),
                })
                .unwrap_or_else(|| "?".into());
            let subject = m.subject().unwrap_or("(no subject)").to_string();
            let body = m
                .body_text(0)
                .map(|b| b.trim().to_string())
                .unwrap_or_else(|| "(no text part)".into());
            (from, subject, body)
        }
        None => ("?".into(), "(not a mail message)".into(), String::new()),
    }
}

#[cfg(feature = "test-stand-ins")]
#[uniffi::export]
impl AliasInbox {
    /// Make a new inbox unlocked by the labelled test key instead of a
    /// passkey. Test builds only; the app must show its TEST KEY banner.
    #[uniffi::constructor]
    pub fn create_with_test_key(data_dir: String, config: InboxConfig) -> Result<Arc<Self>> {
        use nido_inbox_core::keys::{PrfSource, TestPrf};
        let salt = KeyBundle::new_prf_salt(&mut os_rng().map_err(local)?);
        let prf = TestPrf.prf_secret(&salt).map_err(local)?;
        Self::create_inner(&data_dir, config, salt, &prf, "test-key")
    }

    /// Open an inbox made with the labelled test key. Test builds only.
    #[uniffi::constructor]
    pub fn unlock_with_test_key(data_dir: String) -> Result<Arc<Self>> {
        use nido_inbox_core::keys::{PrfSource, TestPrf};
        let salt: [u8; 32] = array32(
            stored_prf_salt(data_dir.clone())?.ok_or_else(|| local("no inbox here"))?,
            "the PRF salt",
        )?;
        let prf = TestPrf.prf_secret(&salt).map_err(local)?;
        Self::unlock_inner(&data_dir, &prf)
    }
}
