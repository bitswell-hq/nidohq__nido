//! The one seam every messaging cryptographic operation goes through.
//!
//! [`SessionCrypto`] owns the long-term identity, the one-time keys handed out
//! in contact cards, one session per contact, and the sealing of whatever
//! lands on the relay. Swapping in a post-quantum hybrid means a new
//! implementation of this trait; cards, mailboxes, the relay and the apps do
//! not change. Keys cross the trait as byte strings, so their size is the
//! implementation's business.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use nido_inbox_core::mailbox::MailboxId;
use nido_inbox_core::rng::{os_rng, CryptoRng};
use nido_inbox_core::PROTOCOL_LABEL;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Error, Result};

/// A 32-byte key shared by the two ends of one mailbox. Everything stored in
/// that mailbox is sealed under it, so the relay holding the blobs learns
/// nothing from them, not even the sender's identity key that an opening
/// session message carries.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
pub struct BoxKey(#[serde(with = "hex32")] [u8; 32]);

impl BoxKey {
    pub fn generate(rng: &mut impl CryptoRng) -> Self {
        let mut k = [0u8; 32];
        rng.fill_bytes(&mut k);
        Self(k)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for BoxKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BoxKey(<redacted>)")
    }
}

/// What accepting a peer's first message yields.
pub struct Inbound {
    /// The peer's long-term identity key, as their opening message states it.
    pub identity_key: Vec<u8>,
    /// The opening message's plaintext.
    pub plaintext: Vec<u8>,
}

/// Identity, sessions and sealing for one device.
///
/// Peers are named by a local handle chosen by the caller; it never leaves
/// the device. Every method that changes state (`new_one_time_key`,
/// `open_outbound`, `accept_inbound`, `encrypt`, `decrypt`, `forget`) must be
/// followed by persisting [`SessionCrypto::pickle`] before the result is
/// acted on, or a restart can reuse a message key.
pub trait SessionCrypto: Send {
    /// A new identity with no sessions.
    fn generate() -> Result<Self>
    where
        Self: Sized;
    /// Restore from [`SessionCrypto::pickle`]'s output.
    fn restore(pickle: &[u8]) -> Result<Self>
    where
        Self: Sized;
    /// The whole state, secrets included. Callers seal it before it touches
    /// storage.
    fn pickle(&self) -> Result<Vec<u8>>;

    /// The long-term public identity key, as it goes in a contact card.
    fn identity_key(&self) -> Vec<u8>;
    /// A fresh public one-time key for exactly one contact card. Its secret
    /// half is spent by the first [`SessionCrypto::accept_inbound`] that uses
    /// it.
    fn new_one_time_key(&mut self) -> Vec<u8>;

    /// Start a session with the owner of a card, from the card's keys.
    fn open_outbound(&mut self, peer: &str, identity_key: &[u8], one_time_key: &[u8])
        -> Result<()>;
    /// Accept the first message a peer sent to one of our cards.
    fn accept_inbound(&mut self, peer: &str, first: &[u8]) -> Result<Inbound>;
    fn encrypt(&mut self, peer: &str, plaintext: &[u8]) -> Result<Vec<u8>>;
    fn decrypt(&mut self, peer: &str, message: &[u8]) -> Result<Vec<u8>>;
    /// Drop the session with this peer.
    fn forget(&mut self, peer: &str);

    /// Seal `bytes` for storage in `mailbox`.
    fn seal_for_box(&self, key: &BoxKey, mailbox: &MailboxId, bytes: &[u8]) -> Result<Vec<u8>> {
        seal_box(key, mailbox, bytes)
    }
    /// Open a blob fetched from `mailbox`.
    fn open_from_box(&self, key: &BoxKey, mailbox: &MailboxId, sealed: &[u8]) -> Result<Vec<u8>> {
        open_box(key, mailbox, sealed)
    }
}

pub(crate) fn fill(rng: &mut impl CryptoRng, buf: &mut [u8]) {
    rng.fill_bytes(buf);
}

fn box_aad(mailbox: &MailboxId) -> Vec<u8> {
    let mut aad = format!("{PROTOCOL_LABEL}/msg-box").into_bytes();
    aad.extend_from_slice(mailbox.as_bytes());
    aad
}

/// XChaCha20-Poly1305 under the mailbox's key, a random 192-bit nonce, and the
/// mailbox id in the associated data so a blob cannot be replayed into another
/// mailbox. Form: `nonce (24) ‖ ciphertext`.
pub fn seal_box(key: &BoxKey, mailbox: &MailboxId, bytes: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 24];
    fill(&mut os_rng()?, &mut nonce);
    let ct = XChaCha20Poly1305::new_from_slice(key.as_bytes())
        .expect("32-byte key")
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: bytes,
                aad: &box_aad(mailbox),
            },
        )
        .map_err(|_| Error::Core(nido_inbox_core::Error::Encrypt))?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open_box(key: &BoxKey, mailbox: &MailboxId, sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < 24 {
        return Err(Error::Core(nido_inbox_core::Error::Malformed(
            "mailbox blob",
        )));
    }
    let (nonce, ct) = sealed.split_at(24);
    let nonce: [u8; 24] = nonce.try_into().expect("24 bytes");
    XChaCha20Poly1305::new_from_slice(key.as_bytes())
        .expect("32-byte key")
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: ct,
                aad: &box_aad(mailbox),
            },
        )
        .map_err(|_| Error::Core(nido_inbox_core::Error::Decrypt))
}

pub(crate) mod hex32 {
    use serde::{de, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| de::Error::custom("expected 64 hex characters"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nido_inbox_core::rng::rng_from_seed;

    #[test]
    fn box_seal_is_bound_to_key_and_mailbox() {
        let mut rng = rng_from_seed([7; 32]);
        let key = BoxKey::generate(&mut rng);
        let a = MailboxId::generate(&mut rng);
        let b = MailboxId::generate(&mut rng);
        let sealed = seal_box(&key, &a, b"hello").unwrap();
        assert_eq!(open_box(&key, &a, &sealed).unwrap(), b"hello");
        assert!(open_box(&key, &b, &sealed).is_err());
        assert!(open_box(&BoxKey::generate(&mut rng), &a, &sealed).is_err());
        assert_ne!(seal_box(&key, &a, b"hello").unwrap(), sealed);
    }
}
