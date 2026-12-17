//! Minimal mirror of Key custody from the brief: a random root key, wrapped
//! once by a key from the passkey's PRF secret and once by a recovery secret.
//! Every other key comes from the root key by HKDF with its own label.
//!
//! This is a stand-in for the core crate's root-key trait, which was not on
//! the integration branch when this spike ran. The two must be unified: the
//! labels and the wrap format here are proposals, not the core's.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use sha2::Sha256;

/// Label for the key that wraps the root under a passkey's PRF output.
const PRF_WRAP_LABEL: &[u8] = b"nido/root-wrap/prf/v1";
/// Label for the key that wraps the root under the recovery secret.
const RECOVERY_WRAP_LABEL: &[u8] = b"nido/root-wrap/recovery/v1";
/// AAD for the wrapped root, so a wrapped blob is only ever a root key.
const WRAP_AAD: &[u8] = b"nido/root-key/v1";

#[derive(Debug, PartialEq, Eq)]
pub struct Error;

/// The 256-bit root key. Never leaves the device unwrapped.
pub struct RootKey([u8; 32]);

impl RootKey {
    pub fn generate() -> Self {
        let mut k = [0u8; 32];
        getrandom::fill(&mut k).expect("OS RNG");
        RootKey(k)
    }

    /// HKDF-SHA256 expand from the root with a distinct label per key.
    /// The root is already uniform, so it is used as the PRK input with no
    /// salt; the label is HKDF `info`.
    pub fn derive(&self, label: &[&[u8]]) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(None, &self.0);
        let mut out = [0u8; 32];
        hk.expand_multi_info(label, &mut out)
            .expect("32 bytes is a valid HKDF-SHA256 length");
        out
    }
}

/// A wrapped copy of the root key: XChaCha20-Poly1305 with a random nonce.
#[derive(Clone)]
pub struct Wrapped {
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

fn kek(secret: &[u8], label: &[u8], context: &[u8]) -> XChaCha20Poly1305 {
    let hk = Hkdf::<Sha256>::new(Some(label), secret);
    let mut k = [0u8; 32];
    hk.expand(context, &mut k).expect("valid length");
    XChaCha20Poly1305::new_from_slice(&k).expect("32-byte key")
}

fn wrap(cipher: XChaCha20Poly1305, root: &RootKey) -> Wrapped {
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).expect("OS RNG");
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &root.0,
                aad: WRAP_AAD,
            },
        )
        .expect("encrypt");
    Wrapped { nonce, ciphertext }
}

fn unwrap(cipher: XChaCha20Poly1305, w: &Wrapped) -> Result<RootKey, Error> {
    let pt = cipher
        .decrypt(
            &XNonce::from(w.nonce),
            Payload {
                msg: &w.ciphertext,
                aad: WRAP_AAD,
            },
        )
        .map_err(|_| Error)?;
    let k: [u8; 32] = pt.as_slice().try_into().map_err(|_| Error)?;
    Ok(RootKey(k))
}

/// Wrap under a passkey's PRF output. The credential id is HKDF context so
/// two passkeys never share a wrapping key.
pub fn wrap_with_prf(prf_secret: &[u8], credential_id: &[u8], root: &RootKey) -> Wrapped {
    wrap(kek(prf_secret, PRF_WRAP_LABEL, credential_id), root)
}

pub fn unwrap_with_prf(
    prf_secret: &[u8],
    credential_id: &[u8],
    w: &Wrapped,
) -> Result<RootKey, Error> {
    unwrap(kek(prf_secret, PRF_WRAP_LABEL, credential_id), w)
}

/// Wrap under the recovery secret (256 random bits shown once as words).
/// HKDF is enough only because that secret is full-entropy; a user-chosen
/// password would need a password hash instead.
pub fn wrap_with_recovery(recovery_secret: &[u8; 32], root: &RootKey) -> Wrapped {
    wrap(kek(recovery_secret, RECOVERY_WRAP_LABEL, b""), root)
}

pub fn unwrap_with_recovery(recovery_secret: &[u8; 32], w: &Wrapped) -> Result<RootKey, Error> {
    unwrap(kek(recovery_secret, RECOVERY_WRAP_LABEL, b""), w)
}
