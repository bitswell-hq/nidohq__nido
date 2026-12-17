//! The device side of Sign in with Nido.
//!
//! When an app signs a user in, the provider hands the app a hidden alias.
//! Mail to that alias must be sealed to a key only the user's devices hold,
//! so the provider cannot make the alias's key itself. Instead the user's
//! device derives a pool of aliases ahead of time, each with its own mailbox
//! id, HPKE public key and relay read-token hash (all from the root key, as
//! for any alias), and uploads only the public half. At consent the provider
//! takes the next entry, registers it with the gateway and the relay, and
//! names it in the ID token. The device already knows every mailbox in its
//! pool, so it reads mail to whichever alias was handed out.
//!
//! This is the same shape as Signal's one-time prekeys: the server holds
//! public material it can hand out while the owner is offline, and nothing
//! it could open mail with.

use nido_inbox_core::alias::{AliasAddress, AliasRecord, AliasStatus};
use nido_inbox_core::derive::{alias_keypair, mailbox_read_token};
use nido_inbox_core::keys::RootKey;
use nido_inbox_core::mailbox::{MailboxClient, MailboxId};
use nido_inbox_core::rng::CryptoRng;
use nido_inbox_core::seal::{HpkeSealer, MailSealer};
use nido_inbox_core::{Error, Result};
use serde::{Deserialize, Serialize};

/// The label a device puts on aliases it made for the provider's pool.
pub const POOL_LABEL: &str = "sign-in pool";

/// One alias the provider may hand out: public material only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolEntry {
    /// The alias's local part, e.g. `quiet-otter-42`.
    pub local: String,
    /// Hex of the 32-byte mailbox id.
    pub mailbox_id: String,
    /// Hex of the alias's X25519 HPKE public key.
    pub public_key: String,
    /// Hex of SHA-256 of the mailbox read token, for registering the mailbox
    /// with the relay. The token itself never leaves the device.
    pub read_token_hash: String,
}

/// What the device uploads to the provider.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasPool {
    pub version: u32,
    pub mail_domain: String,
    pub entries: Vec<PoolEntry>,
}

impl AliasPool {
    pub const VERSION: u32 = 1;
}

/// Make `count` new aliases on `mail_domain`: the records the device keeps
/// (in its sealed local state) and the pool it uploads.
pub fn new_pool(
    root: &RootKey,
    count: usize,
    mail_domain: &str,
    now: u64,
    rng: &mut impl CryptoRng,
) -> (Vec<AliasRecord>, AliasPool) {
    let mut records = Vec::with_capacity(count);
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let address = AliasAddress::generate(rng, mail_domain);
        let mailbox_id = MailboxId::generate(rng);
        entries.push(PoolEntry {
            local: address.local().to_string(),
            mailbox_id: mailbox_id.to_hex(),
            public_key: alias_keypair(root, &mailbox_id).public.to_hex(),
            read_token_hash: mailbox_read_token(root, &mailbox_id).hash().to_hex(),
        });
        records.push(AliasRecord {
            address,
            mailbox_id,
            label: Some(POOL_LABEL.to_string()),
            created_at: now,
            status: AliasStatus::Active,
            read_up_to: 0,
        });
    }
    let pool = AliasPool {
        version: AliasPool::VERSION,
        mail_domain: mail_domain.to_ascii_lowercase(),
        entries,
    };
    (records, pool)
}

/// One message opened on the device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenedMail {
    /// The address the gateway sealed it for (the alias, or the name address
    /// when the provider used this mailbox for the user's name).
    pub sealed_for: String,
    pub mailbox_id: String,
    pub seq: u64,
    /// Size of the sealed blob the relay stored.
    pub sealed_bytes: usize,
    pub from: Option<String>,
    pub to: Option<String>,
    pub subject: Option<String>,
    pub body: String,
    /// Whether the stored blob contains the subject or the body in the
    /// clear. Always false for a sealed envelope; shown so a demo can say so.
    pub sealed_has_plaintext: bool,
}

/// Read every mailbox in `records` from the relay and open what is there.
///
/// Mailboxes the provider has not handed out yet are not registered with
/// the relay and are skipped. A message is opened against each address the
/// mailbox could carry: the record's own alias, then `name_address` (the
/// provider may give one pool entry to the user's name address). The sealed
/// envelope binds the address as associated data, so only the right one
/// opens.
pub fn read_inbox(
    root: &RootKey,
    records: &[AliasRecord],
    name_address: Option<&str>,
    relay: &impl MailboxClient,
) -> Result<Vec<OpenedMail>> {
    let mut out = Vec::new();
    for record in records {
        let token = mailbox_read_token(root, &record.mailbox_id);
        let messages = match relay.fetch_since(&record.mailbox_id, &token, 0) {
            Ok(m) => m,
            Err(Error::NotFound) => continue,
            Err(e) => return Err(e),
        };
        let secret = alias_keypair(root, &record.mailbox_id).secret;
        let mut candidates = vec![record.address.to_string()];
        if let Some(n) = name_address {
            candidates.push(n.to_ascii_lowercase());
        }
        for message in messages {
            let opened = candidates.iter().find_map(|address| {
                HpkeSealer
                    .open(&secret, address.as_bytes(), &message.blob)
                    .ok()
                    .map(|plain| (address.clone(), plain))
            });
            let (sealed_for, plain) = opened.ok_or(Error::Decrypt)?;
            let (headers, body) = split_message(&plain);
            let subject = header(&headers, "subject");
            let leaks = |needle: &str| {
                !needle.is_empty()
                    && message
                        .blob
                        .windows(needle.len())
                        .any(|w| w == needle.as_bytes())
            };
            let sealed_has_plaintext =
                subject.as_deref().is_some_and(leaks) || body.lines().next().is_some_and(leaks);
            out.push(OpenedMail {
                sealed_for,
                mailbox_id: record.mailbox_id.to_hex(),
                seq: message.seq,
                sealed_bytes: message.blob.len(),
                from: header(&headers, "from"),
                to: header(&headers, "to"),
                subject,
                body,
                sealed_has_plaintext,
            });
        }
    }
    Ok(out)
}

fn split_message(raw: &[u8]) -> (String, String) {
    let text = String::from_utf8_lossy(raw).replace("\r\n", "\n");
    match text.split_once("\n\n") {
        Some((h, b)) => (h.to_string(), b.trim_end().to_string()),
        None => (text, String::new()),
    }
}

/// The first `name:` header, unfolded. Display only: no MIME decoding.
fn header(headers: &str, name: &str) -> Option<String> {
    let mut value: Option<String> = None;
    for line in headers.lines() {
        if let Some(v) = value.as_mut() {
            if line.starts_with(' ') || line.starts_with('\t') {
                v.push(' ');
                v.push_str(line.trim());
                continue;
            }
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case(name) {
                value = Some(v.trim().to_string());
            }
        }
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use nido_inbox_core::rng::rng_from_seed;

    #[test]
    fn pool_entries_carry_public_material_that_matches_the_root() {
        let mut rng = rng_from_seed([4; 32]);
        let root = RootKey::generate(&mut rng);
        let (records, pool) = new_pool(&root, 3, "mail.nido.fyi", 1, &mut rng);
        assert_eq!(records.len(), 3);
        assert_eq!(pool.entries.len(), 3);
        for (r, e) in records.iter().zip(&pool.entries) {
            assert_eq!(r.address.local(), e.local);
            assert_eq!(r.mailbox_id.to_hex(), e.mailbox_id);
            assert_eq!(
                alias_keypair(&root, &r.mailbox_id).public.to_hex(),
                e.public_key
            );
            assert_eq!(
                mailbox_read_token(&root, &r.mailbox_id).hash().to_hex(),
                e.read_token_hash
            );
        }
        let json = serde_json::to_string(&pool).unwrap();
        // Public halves only: no read token, no secret key.
        for r in &records {
            let token = mailbox_read_token(&root, &r.mailbox_id).to_hex();
            assert!(!json.contains(&token));
        }
    }

    #[test]
    fn header_unfolds_and_ignores_case() {
        let h = "From: Demo Notes <hello@demo-notes.example>\nSubject: Welcome\n to Demo Notes\nTo: x@y";
        assert_eq!(
            header(h, "subject").as_deref(),
            Some("Welcome to Demo Notes")
        );
        assert_eq!(
            header(h, "FROM").as_deref(),
            Some("Demo Notes <hello@demo-notes.example>")
        );
        assert_eq!(header(h, "cc"), None);
    }
}
