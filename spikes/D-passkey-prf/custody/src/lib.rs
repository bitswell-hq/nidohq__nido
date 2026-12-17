//! Root-key custody spike.
//!
//! The passkey is never the key; it only unlocks it. A random 256-bit
//! [`RootKey`] is generated on the device and wrapped (ChaCha20-Poly1305)
//! two ways:
//!
//! - by a key derived with HKDF-SHA256 from the passkey's WebAuthn PRF output
//!   ([`PasskeyUnlocker`]);
//! - by a key derived with HKDF-SHA256 from a 24-word recovery phrase, which
//!   encodes 256 random bits ([`RecoveryUnlocker`]).
//!
//! Every other key is derived from the root with [`RootKey::derive`], never
//! from the PRF output, so replacing the passkey changes no derived key.
//!
//! [`RootKeyUnlocker`] is the seam: the core crate's root-key trait should
//! take this shape (or this spike should move onto the core crate's trait).
//! Later unlock paths, such as threshold guardians, implement it too.

#[cfg(all(feature = "test-stand-ins", not(debug_assertions)))]
compile_error!("the `test-stand-ins` feature must not be enabled in release builds");

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Wire format version of [`WrappedRootKey`].
const FORMAT_V1: u8 = 1;
/// HKDF salt for every wrapping key, and the prefix of the AEAD associated data.
const WRAP_DOMAIN: &[u8] = b"nido/root-wrap/v1";
/// HKDF info prefix for keys derived from the root.
const DERIVE_DOMAIN: &str = "nido/derive/v1/";
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
/// Root key plus the Poly1305 tag.
const CIPHERTEXT_LEN: usize = KEY_LEN + 16;
const RECOVERY_WORDS: usize = 24;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CustodyError {
    #[error("recovery phrase is not a valid {RECOVERY_WORDS}-word phrase")]
    InvalidRecoveryPhrase,
    /// The AEAD tag did not verify: wrong passkey, wrong phrase, or tampering.
    #[error("this key does not open any wrapped copy of the root key")]
    WrongKey,
    #[error("wrapped root key is malformed")]
    Malformed,
    #[error("system randomness unavailable: {0}")]
    Randomness(getrandom::Error),
}

/// The 256-bit root every identity, alias and session key derives from.
pub struct RootKey(Zeroizing<[u8; KEY_LEN]>);

impl RootKey {
    pub fn generate() -> Result<Self, CustodyError> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        getrandom::getrandom(key.as_mut()).map_err(CustodyError::Randomness)?;
        Ok(Self(key))
    }

    /// A 32-byte key for one purpose, HKDF-SHA256 with a distinct label per
    /// key (for example `alias/<id>/mail`).
    pub fn derive(&self, label: &str) -> Zeroizing<[u8; KEY_LEN]> {
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        let info = format!("{DERIVE_DOMAIN}{label}");
        Hkdf::<Sha256>::new(None, self.0.as_ref())
            .expand(info.as_bytes(), out.as_mut())
            .expect("32 bytes is a valid HKDF-SHA256 output length");
        out
    }
}

impl fmt::Debug for RootKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RootKey(..)")
    }
}

/// Which unlock path a wrapped copy belongs to. Bound into the AEAD
/// associated data, so a copy cannot be relabelled as another path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WrapPath {
    Passkey = 1,
    Recovery = 2,
    #[cfg(feature = "test-stand-ins")]
    TestKey = 0xff,
}

impl WrapPath {
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Passkey),
            2 => Some(Self::Recovery),
            #[cfg(feature = "test-stand-ins")]
            0xff => Some(Self::TestKey),
            _ => None,
        }
    }

    fn hkdf_info(self) -> &'static [u8] {
        match self {
            Self::Passkey => b"passkey-prf",
            Self::Recovery => b"recovery-phrase",
            #[cfg(feature = "test-stand-ins")]
            Self::TestKey => b"test-key",
        }
    }
}

/// One wrapped copy of the root key: `version || path || nonce || ciphertext`.
/// Safe to store where any of the user's devices can fetch it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedRootKey {
    path: WrapPath,
    nonce: [u8; NONCE_LEN],
    ciphertext: [u8; CIPHERTEXT_LEN],
}

impl WrappedRootKey {
    pub fn path(&self) -> WrapPath {
        self.path
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + NONCE_LEN + CIPHERTEXT_LEN);
        out.push(FORMAT_V1);
        out.push(self.path as u8);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CustodyError> {
        let [version, path, rest @ ..] = bytes else {
            return Err(CustodyError::Malformed);
        };
        if *version != FORMAT_V1 || rest.len() != NONCE_LEN + CIPHERTEXT_LEN {
            return Err(CustodyError::Malformed);
        }
        let path = WrapPath::from_byte(*path).ok_or(CustodyError::Malformed)?;
        let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
        Ok(Self {
            path,
            nonce: nonce.try_into().expect("length checked"),
            ciphertext: ciphertext.try_into().expect("length checked"),
        })
    }
}

/// One way to unlock the root key. Implementations hold a high-entropy
/// secret and turn it into a wrapping key with HKDF; the AEAD is shared.
pub trait RootKeyUnlocker {
    fn path(&self) -> WrapPath;

    /// The 32-byte ChaCha20-Poly1305 key for this path.
    fn wrapping_key(&self) -> Zeroizing<[u8; KEY_LEN]>;

    fn wrap(&self, root: &RootKey) -> Result<WrappedRootKey, CustodyError> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce).map_err(CustodyError::Randomness)?;
        let path = self.path();
        let ciphertext = cipher(&self.wrapping_key())
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: root.0.as_ref(),
                    aad: &aad(path),
                },
            )
            .expect("ChaCha20-Poly1305 encryption of 32 bytes cannot fail");
        Ok(WrappedRootKey {
            path,
            nonce,
            ciphertext: ciphertext.try_into().expect("32-byte key + 16-byte tag"),
        })
    }

    fn unwrap(&self, wrapped: &WrappedRootKey) -> Result<RootKey, CustodyError> {
        if wrapped.path != self.path() {
            return Err(CustodyError::WrongKey);
        }
        let plain = Zeroizing::new(
            cipher(&self.wrapping_key())
                .decrypt(
                    Nonce::from_slice(&wrapped.nonce),
                    Payload {
                        msg: &wrapped.ciphertext,
                        aad: &aad(wrapped.path),
                    },
                )
                .map_err(|_| CustodyError::WrongKey)?,
        );
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(&plain);
        Ok(RootKey(key))
    }
}

fn cipher(key: &[u8; KEY_LEN]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(Key::from_slice(key))
}

fn aad(path: WrapPath) -> Vec<u8> {
    let mut aad = WRAP_DOMAIN.to_vec();
    aad.push(path as u8);
    aad
}

fn hkdf_wrapping_key(ikm: &[u8], path: WrapPath) -> Zeroizing<[u8; KEY_LEN]> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    Hkdf::<Sha256>::new(Some(WRAP_DOMAIN), ikm)
        .expand(path.hkdf_info(), out.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

/// Unlocks with a passkey's WebAuthn PRF output (the `prf.results.first`
/// value for the fixed wrap salt). Drop it and the passkey path is gone.
pub struct PasskeyUnlocker {
    prf_output: Zeroizing<[u8; KEY_LEN]>,
}

impl PasskeyUnlocker {
    pub fn from_prf_output(prf_output: [u8; KEY_LEN]) -> Self {
        Self {
            prf_output: Zeroizing::new(prf_output),
        }
    }
}

impl RootKeyUnlocker for PasskeyUnlocker {
    fn path(&self) -> WrapPath {
        WrapPath::Passkey
    }

    fn wrapping_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        hkdf_wrapping_key(self.prf_output.as_ref(), WrapPath::Passkey)
    }
}

/// Unlocks with the recovery phrase: 24 BIP-39 words encoding 256 random
/// bits. The words are already full-entropy, so HKDF (not a password hash)
/// turns them into the wrapping key.
pub struct RecoveryUnlocker {
    entropy: Zeroizing<[u8; KEY_LEN]>,
}

impl RecoveryUnlocker {
    /// A fresh recovery secret and the words to show the user once.
    pub fn generate() -> Result<(Self, Zeroizing<String>), CustodyError> {
        let mut entropy = Zeroizing::new([0u8; KEY_LEN]);
        getrandom::getrandom(entropy.as_mut()).map_err(CustodyError::Randomness)?;
        let words = bip39::Mnemonic::from_entropy(entropy.as_ref())
            .expect("32 bytes is valid BIP-39 entropy")
            .to_string();
        Ok((Self { entropy }, Zeroizing::new(words)))
    }

    /// Parse the words the user typed back. Case and spacing are ignored; a
    /// wrong word count or a failed BIP-39 checksum is rejected here, before
    /// any unwrap is tried.
    pub fn from_phrase(phrase: &str) -> Result<Self, CustodyError> {
        let normalized = Zeroizing::new(
            phrase
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_lowercase(),
        );
        let mnemonic = bip39::Mnemonic::parse_normalized(&normalized)
            .map_err(|_| CustodyError::InvalidRecoveryPhrase)?;
        if mnemonic.word_count() != RECOVERY_WORDS {
            return Err(CustodyError::InvalidRecoveryPhrase);
        }
        let raw = Zeroizing::new(mnemonic.to_entropy());
        let mut entropy = Zeroizing::new([0u8; KEY_LEN]);
        entropy.copy_from_slice(&raw);
        Ok(Self { entropy })
    }
}

impl RootKeyUnlocker for RecoveryUnlocker {
    fn path(&self) -> WrapPath {
        WrapPath::Recovery
    }

    fn wrapping_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        hkdf_wrapping_key(self.entropy.as_ref(), WrapPath::Recovery)
    }
}

/// TEST KEY: a fixed, public wrapping key standing in for a passkey where
/// PRF is unavailable (for example a simulator without PRF support). Anyone
/// can unwrap a copy made with it. Apps must show a "TEST KEY" banner
/// whenever this feature is on.
#[cfg(feature = "test-stand-ins")]
pub struct TestKeyUnlocker;

#[cfg(feature = "test-stand-ins")]
impl TestKeyUnlocker {
    pub const BANNER: &'static str = "TEST KEY";
}

#[cfg(feature = "test-stand-ins")]
impl RootKeyUnlocker for TestKeyUnlocker {
    fn path(&self) -> WrapPath {
        WrapPath::TestKey
    }

    fn wrapping_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        hkdf_wrapping_key(
            b"NIDO TEST KEY - NOT A PASSKEY - NOT SECRET",
            WrapPath::TestKey,
        )
    }
}

/// The stored bundle: every wrapped copy of one root key.
#[derive(Clone, Debug, Default)]
pub struct KeyBundle {
    wraps: Vec<WrappedRootKey>,
}

impl KeyBundle {
    /// First setup: wrap `root` for the passkey and for the recovery path.
    pub fn new(
        root: &RootKey,
        passkey: &dyn RootKeyUnlocker,
        recovery: &RecoveryUnlocker,
    ) -> Result<Self, CustodyError> {
        Ok(Self {
            wraps: vec![passkey.wrap(root)?, recovery.wrap(root)?],
        })
    }

    pub fn wraps(&self) -> &[WrappedRootKey] {
        &self.wraps
    }

    /// Try every copy on the unlocker's path.
    pub fn unlock(&self, unlocker: &dyn RootKeyUnlocker) -> Result<RootKey, CustodyError> {
        self.wraps
            .iter()
            .filter(|w| w.path == unlocker.path())
            .find_map(|w| unlocker.unwrap(w).ok())
            .ok_or(CustodyError::WrongKey)
    }

    /// After recovery: drop every passkey copy (the lost passkey's included)
    /// and wrap `root` for the new passkey. The recovery copy stays.
    pub fn replace_passkey(
        &mut self,
        root: &RootKey,
        new_passkey: &dyn RootKeyUnlocker,
    ) -> Result<(), CustodyError> {
        let new_wrap = new_passkey.wrap(root)?;
        self.wraps.retain(|w| w.path != new_passkey.path());
        self.wraps.push(new_wrap);
        Ok(())
    }
}
