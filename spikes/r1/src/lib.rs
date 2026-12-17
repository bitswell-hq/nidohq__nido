//! Spike R1: seal inbound mail to an alias with HPKE, using a hybrid
//! classical + post-quantum KEM instead of plain DHKEM(X25519).
//!
//! The gateway knows only the alias id and the alias's public key. It calls
//! [`seal`] the moment it has parsed a message and keeps nothing else. The
//! recipient's device calls [`open`] with the alias's private key.
//!
//! The whole construction is a ciphersuite choice inside one maintained crate
//! (`hpke` 0.15.3). Nothing here combines keys or secrets by hand: X-Wing is
//! itself the hybrid (X25519 + ML-KEM-768 with a SHA3 combiner), and HPKE's
//! key schedule and AEAD are the crate's.
//!
//! The suite is generic so the same code runs the classical baseline and the
//! hybrid side by side for measurement.

use hpke::{
    aead::{Aead, ChaCha20Poly1305},
    kdf::{HkdfSha256, Kdf as KdfTrait},
    kem::{X25519HkdfSha256, XWing},
    Deserializable, HpkeError, Kem as KemTrait, OpModeR, OpModeS, Serializable,
};

/// Domain label carried in HPKE's `info`, so a sealed mail cannot be opened
/// as any other kind of HPKE message addressed to the same key.
pub const INFO_LABEL: &[u8] = b"nido-inbox/sealed-mail/v1";

/// A sealing suite: one KEM, one KDF, one AEAD, all from `hpke`.
pub trait Suite {
    type Kem: KemTrait;
    type Kdf: KdfTrait;
    type Aead: Aead;
    /// Human name for reports.
    const NAME: &'static str;
}

/// Today's plan in the brief: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
/// ChaCha20-Poly1305. Classical only.
pub struct Classical;
impl Suite for Classical {
    type Kem = X25519HkdfSha256;
    type Kdf = HkdfSha256;
    type Aead = ChaCha20Poly1305;
    const NAME: &'static str = "DHKEM(X25519) + HKDF-SHA256 + ChaCha20-Poly1305";
}

/// The hybrid: X-Wing (X25519 + ML-KEM-768), HKDF-SHA256,
/// ChaCha20-Poly1305. Only the KEM changes; the KDF and AEAD stay as in the
/// classical suite so the comparison isolates the KEM.
pub struct Hybrid;
impl Suite for Hybrid {
    type Kem = XWing;
    type Kdf = HkdfSha256;
    type Aead = ChaCha20Poly1305;
    const NAME: &'static str = "X-Wing (X25519+ML-KEM-768) + HKDF-SHA256 + ChaCha20-Poly1305";
}

/// What the gateway hands to the relay: the encapsulated key and the
/// ciphertext (which carries the AEAD tag). Both are opaque bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub enc: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl Sealed {
    /// Bytes on the wire, without any framing.
    pub fn len(&self) -> usize {
        self.enc.len() + self.ciphertext.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// An alias keypair, serialised the way it would be stored and published.
pub struct AliasKeys {
    pub private: Vec<u8>,
    pub public: Vec<u8>,
}

/// Generate an alias keypair from the OS RNG.
///
/// In the app this would be `derive_keypair` over an HKDF output from the
/// root key (one label per alias); random generation is enough to measure.
pub fn generate<S: Suite>() -> AliasKeys {
    let (sk, pk) = S::Kem::gen_keypair();
    AliasKeys {
        private: sk.to_bytes().to_vec(),
        public: pk.to_bytes().to_vec(),
    }
}

/// Derive an alias keypair deterministically from input keying material
/// (RFC 9180 `DeriveKeyPair`; for X-Wing, the 32-byte seed path).
pub fn derive<S: Suite>(ikm: &[u8]) -> AliasKeys {
    let (sk, pk) = S::Kem::derive_keypair(ikm);
    AliasKeys {
        private: sk.to_bytes().to_vec(),
        public: pk.to_bytes().to_vec(),
    }
}

/// The AAD binds the ciphertext to the alias it was sealed for, so a relay
/// cannot move a sealed mail from one alias's mailbox to another's.
fn aad(alias_id: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(INFO_LABEL.len() + 1 + alias_id.len());
    v.extend_from_slice(INFO_LABEL);
    v.push(0);
    v.extend_from_slice(alias_id);
    v
}

/// Seal `plaintext` (a raw RFC 5322 message) to the alias's public key.
pub fn seal<S: Suite>(
    alias_public: &[u8],
    alias_id: &[u8],
    plaintext: &[u8],
) -> Result<Sealed, HpkeError> {
    let pk = <S::Kem as KemTrait>::PublicKey::from_bytes(alias_public)?;
    let (enc, ciphertext) = hpke::single_shot_seal::<S::Aead, S::Kdf, S::Kem>(
        &OpModeS::Base,
        &pk,
        INFO_LABEL,
        plaintext,
        &aad(alias_id),
    )?;
    Ok(Sealed {
        enc: enc.to_bytes().to_vec(),
        ciphertext,
    })
}

/// Open a sealed mail with the alias's private key.
pub fn open<S: Suite>(
    alias_private: &[u8],
    alias_id: &[u8],
    sealed: &Sealed,
) -> Result<Vec<u8>, HpkeError> {
    let sk = <S::Kem as KemTrait>::PrivateKey::from_bytes(alias_private)?;
    let enc = <S::Kem as KemTrait>::EncappedKey::from_bytes(&sealed.enc)?;
    hpke::single_shot_open::<S::Aead, S::Kdf, S::Kem>(
        &OpModeR::Base,
        &sk,
        &enc,
        INFO_LABEL,
        &sealed.ciphertext,
        &aad(alias_id),
    )
}

/// Byte sizes of the suite's public objects.
pub fn sizes<S: Suite>() -> (usize, usize, usize) {
    let k = generate::<S>();
    let s = seal::<S>(&k.public, b"a", b"").expect("seal empty");
    (k.public.len(), k.private.len(), s.enc.len())
}
