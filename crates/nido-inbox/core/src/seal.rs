//! Sealing inbound mail to an alias's public key with HPKE (RFC 9180).
//!
//! Suite: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, base
//! mode, from the `hpke` crate. The envelope is
//!
//! ```text
//! "NIB1" ‖ encapsulated key (32 bytes) ‖ HPKE ciphertext
//! ```
//!
//! with HPKE `info` = `nido-inbox/v1/mail` and the alias address as the
//! associated data, so an envelope only opens for the alias it was sealed to.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::rng::CryptoRng;
use crate::{Error, Result};

type Kem = X25519HkdfSha256;

/// The envelope's leading magic and version.
pub const ENVELOPE_MAGIC: &[u8; 4] = b"NIB1";
const ENC_LEN: usize = 32;
const SEAL_INFO: &[u8] = b"nido-inbox/v1/mail";

/// An alias's public key: what the gateway's routing table holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AliasPublicKey(#[serde(with = "crate::hexser")] pub [u8; 32]);

impl AliasPublicKey {
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        crate::hexser::decode_array::<32>(s)
            .map(Self)
            .ok_or(Error::Malformed("alias public key"))
    }
}

/// An alias's private key. Only the user's devices hold it, derived from the
/// root key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AliasSecretKey([u8; 32]);

impl std::fmt::Debug for AliasSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AliasSecretKey(<redacted>)")
    }
}

#[derive(Clone, Debug)]
pub struct AliasKeyPair {
    pub secret: AliasSecretKey,
    pub public: AliasPublicKey,
}

/// Seals inbound mail. Swappable for a post-quantum hybrid without touching
/// the gateway, relay or clients.
pub trait MailSealer {
    /// Seal `plaintext` to `recipient`, binding `aad` (the alias address).
    fn seal(
        &self,
        recipient: &AliasPublicKey,
        aad: &[u8],
        plaintext: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Vec<u8>>;

    /// Open an envelope sealed to this key pair with the same `aad`.
    fn open(&self, secret: &AliasSecretKey, aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>>;
}

/// [`MailSealer`] with HPKE base mode, X25519 and ChaCha20-Poly1305.
#[derive(Clone, Copy, Debug, Default)]
pub struct HpkeSealer;

impl HpkeSealer {
    /// RFC 9180 `DeriveKeyPair` from 32 bytes of input keying material.
    pub fn derive_keypair(ikm: &[u8; 32]) -> AliasKeyPair {
        let (sk, pk) = Kem::derive_keypair(ikm);
        let secret: [u8; 32] = sk.to_bytes().into();
        let public: [u8; 32] = pk.to_bytes().into();
        AliasKeyPair {
            secret: AliasSecretKey(secret),
            public: AliasPublicKey(public),
        }
    }
}

/// True when `bytes` starts like a sealed envelope.
pub fn is_envelope(bytes: &[u8]) -> bool {
    bytes.len() > ENVELOPE_MAGIC.len() + ENC_LEN && bytes.starts_with(ENVELOPE_MAGIC)
}

impl MailSealer for HpkeSealer {
    fn seal(
        &self,
        recipient: &AliasPublicKey,
        aad: &[u8],
        plaintext: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Vec<u8>> {
        let pk = <Kem as hpke::Kem>::PublicKey::from_bytes(&recipient.0)
            .map_err(|_| Error::Malformed("alias public key"))?;
        let (enc, ciphertext) =
            hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem>(
                &OpModeS::Base,
                &pk,
                SEAL_INFO,
                plaintext,
                aad,
                rng,
            )
            .map_err(|_| Error::Encrypt)?;
        let enc = enc.to_bytes();
        let mut out = Vec::with_capacity(ENVELOPE_MAGIC.len() + enc.len() + ciphertext.len());
        out.extend_from_slice(ENVELOPE_MAGIC);
        out.extend_from_slice(&enc);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    fn open(&self, secret: &AliasSecretKey, aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>> {
        if !is_envelope(envelope) {
            return Err(Error::Malformed("sealed envelope"));
        }
        let rest = &envelope[ENVELOPE_MAGIC.len()..];
        let (enc, ciphertext) = rest.split_at(ENC_LEN);
        let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(enc)
            .map_err(|_| Error::Malformed("encapsulated key"))?;
        let sk = <Kem as hpke::Kem>::PrivateKey::from_bytes(&secret.0)
            .map_err(|_| Error::Malformed("alias secret key"))?;
        hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &OpModeR::Base,
            &sk,
            &enc,
            SEAL_INFO,
            ciphertext,
            aad,
        )
        .map_err(|_| Error::Decrypt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::rng_from_seed;

    const MAIL: &[u8] = b"From: a@example.com\r\nSubject: hello\r\n\r\nsecret body\r\n";

    #[test]
    fn seal_then_open() {
        let mut rng = rng_from_seed([5; 32]);
        let pair = HpkeSealer::derive_keypair(&[1; 32]);
        let env = HpkeSealer
            .seal(
                &pair.public,
                b"quiet-otter-42@mail.nido.fyi",
                MAIL,
                &mut rng,
            )
            .unwrap();
        assert!(is_envelope(&env));
        // The envelope holds no plaintext.
        assert!(!env.windows(6).any(|w| w == b"secret"));
        assert!(!env.windows(5).any(|w| w == b"hello"));
        let opened = HpkeSealer
            .open(&pair.secret, b"quiet-otter-42@mail.nido.fyi", &env)
            .unwrap();
        assert_eq!(opened, MAIL);
    }

    #[test]
    fn wrong_key_or_alias_does_not_open() {
        let mut rng = rng_from_seed([6; 32]);
        let pair = HpkeSealer::derive_keypair(&[1; 32]);
        let other = HpkeSealer::derive_keypair(&[2; 32]);
        let env = HpkeSealer
            .seal(&pair.public, b"a@mail.nido.fyi", MAIL, &mut rng)
            .unwrap();
        assert_eq!(
            HpkeSealer.open(&other.secret, b"a@mail.nido.fyi", &env),
            Err(Error::Decrypt)
        );
        assert_eq!(
            HpkeSealer.open(&pair.secret, b"b@mail.nido.fyi", &env),
            Err(Error::Decrypt)
        );
        let mut tampered = env.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(
            HpkeSealer.open(&pair.secret, b"a@mail.nido.fyi", &tampered),
            Err(Error::Decrypt)
        );
        assert!(HpkeSealer
            .open(&pair.secret, b"a@mail.nido.fyi", b"NIB1")
            .is_err());
    }

    #[test]
    fn two_seals_of_the_same_mail_differ() {
        let mut rng = rng_from_seed([7; 32]);
        let pair = HpkeSealer::derive_keypair(&[1; 32]);
        let a = HpkeSealer.seal(&pair.public, b"x", MAIL, &mut rng).unwrap();
        let b = HpkeSealer.seal(&pair.public, b"x", MAIL, &mut rng).unwrap();
        assert_ne!(a, b);
    }
}
