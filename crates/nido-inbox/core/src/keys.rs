//! The root key and its custody.
//!
//! The passkey guards the key; it is not the key. A random 256-bit root key is
//! made once, then wrapped twice: under a key derived from the passkey's PRF
//! secret, and under a recovery key the user keeps offline. Losing the passkey
//! loses nothing: [`RootKeyCustody::recover`] opens the recovery copy, and a
//! new passkey re-wraps it with [`RootKeyCustody::wrap`].
//!
//! Every alias key, mailbox token and the local state key are derived from the
//! root key ([`crate::derive`]), never from the PRF secret directly.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::rng::{random_array, CryptoRng};
use crate::{Error, Result, PROTOCOL_LABEL};

/// The random root every inbox key is derived from.
#[derive(Clone, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct RootKey([u8; 32]);

impl RootKey {
    pub fn generate(rng: &mut impl CryptoRng) -> Self {
        Self(random_array(rng))
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RootKey(<redacted>)")
    }
}

/// The output of a passkey's PRF extension (WebAuthn `prf`, CTAP
/// `hmac-secret`) for this inbox's salt.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PrfSecret([u8; 32]);

impl PrfSecret {
    /// Wrap the 32 bytes an authenticator returned.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl std::fmt::Debug for PrfSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrfSecret(<redacted>)")
    }
}

/// The recovery key: 256 random bits, shown once to the user as 64 hex
/// characters in groups of four.
#[derive(Clone, Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub struct RecoveryKey([u8; 32]);

impl RecoveryKey {
    pub fn generate(rng: &mut impl CryptoRng) -> Self {
        Self(random_array(rng))
    }

    /// The form shown to the user: 16 groups of four hex characters.
    pub fn to_display(&self) -> String {
        let hex = hex::encode(self.0);
        hex.as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).expect("hex is ascii"))
            .collect::<Vec<_>>()
            .join("-")
    }

    /// Parse what the user typed back: hex, with any spaces or dashes.
    pub fn parse(input: &str) -> Result<Self> {
        let cleaned: String = input
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect();
        crate::hexser::decode_array::<32>(&cleaned)
            .map(Self)
            .ok_or(Error::Malformed("recovery key: expected 64 hex characters"))
    }
}

impl std::fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryKey(<redacted>)")
    }
}

/// One wrapped copy of the root key: an XChaCha20-Poly1305 ciphertext and its
/// random 192-bit nonce.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedKey {
    #[serde(with = "crate::hexser")]
    pub nonce: [u8; 24],
    #[serde(with = "crate::hexser")]
    pub ciphertext: Vec<u8>,
}

/// The root key wrapped both ways, plus the salt the passkey's PRF is
/// evaluated with. Safe to store anywhere the user's devices can fetch it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyBundle {
    pub version: u32,
    /// The WebAuthn `prf` extension's `eval.first` input for this bundle.
    #[serde(with = "crate::hexser")]
    pub prf_salt: [u8; 32],
    pub by_passkey: WrappedKey,
    pub by_recovery: WrappedKey,
}

impl KeyBundle {
    pub const VERSION: u32 = 1;

    /// A fresh PRF salt for a new bundle.
    pub fn new_prf_salt(rng: &mut impl CryptoRng) -> [u8; 32] {
        random_array(rng)
    }
}

/// Where a passkey's PRF secret comes from: a platform authenticator in the
/// apps, a virtual authenticator in browser tests, or the labelled
/// [`TestPrf`] stand-in.
pub trait PrfSource {
    /// Evaluate the PRF for `salt`. The same credential and salt must give the
    /// same secret every time.
    fn prf_secret(&self, salt: &[u8; 32]) -> Result<PrfSecret>;
}

/// Root-key custody: wrap the root key, unwrap it with the passkey, recover it
/// with the recovery key. Kept small on purpose so a passkey implementation
/// can be swapped in behind it.
pub trait RootKeyCustody {
    /// Wrap `root` under the passkey's PRF secret (evaluated with `prf_salt`)
    /// and under the recovery key.
    fn wrap(
        &self,
        root: &RootKey,
        prf_salt: [u8; 32],
        prf: &PrfSecret,
        recovery: &RecoveryKey,
        rng: &mut impl CryptoRng,
    ) -> Result<KeyBundle>;

    /// Open the passkey copy. Fails cleanly with [`Error::Decrypt`] for the
    /// wrong secret.
    fn unwrap(&self, bundle: &KeyBundle, prf: &PrfSecret) -> Result<RootKey>;

    /// Open the recovery copy. Fails cleanly with [`Error::Decrypt`] for the
    /// wrong recovery key.
    fn recover(&self, bundle: &KeyBundle, recovery: &RecoveryKey) -> Result<RootKey>;
}

/// [`RootKeyCustody`] with HKDF-SHA256 wrapping keys and XChaCha20-Poly1305.
///
/// Wrapping key = HKDF-SHA256(salt = [`PROTOCOL_LABEL`], ikm = secret,
/// info = `"nido-inbox/v1/root-wrap/<path>"`), with a distinct `<path>` for
/// the passkey and the recovery copy. The AEAD's associated data names the
/// path too, so a copy cannot be replayed as the other.
#[derive(Clone, Copy, Debug, Default)]
pub struct AeadCustody;

#[derive(Clone, Copy)]
enum WrapPath {
    Passkey,
    Recovery,
}

impl WrapPath {
    fn label(self) -> &'static str {
        match self {
            WrapPath::Passkey => "passkey",
            WrapPath::Recovery => "recovery",
        }
    }

    fn info(self) -> String {
        format!("{PROTOCOL_LABEL}/root-wrap/{}", self.label())
    }
}

fn wrapping_key(secret: &[u8; 32], path: WrapPath) -> XChaCha20Poly1305 {
    let hk = Hkdf::<Sha256>::new(Some(PROTOCOL_LABEL.as_bytes()), secret);
    let mut okm = [0u8; 32];
    hk.expand(path.info().as_bytes(), &mut okm)
        .expect("32 bytes is a valid HKDF-SHA256 length");
    let cipher = XChaCha20Poly1305::new_from_slice(&okm).expect("32-byte key");
    okm.zeroize();
    cipher
}

fn wrap_one(
    root: &RootKey,
    secret: &[u8; 32],
    path: WrapPath,
    rng: &mut impl CryptoRng,
) -> Result<WrappedKey> {
    let nonce: [u8; 24] = random_array(rng);
    let aad = path.info();
    let ciphertext = wrapping_key(secret, path)
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: root.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| Error::Encrypt)?;
    Ok(WrappedKey { nonce, ciphertext })
}

fn unwrap_one(wrapped: &WrappedKey, secret: &[u8; 32], path: WrapPath) -> Result<RootKey> {
    let aad = path.info();
    let mut plain = wrapping_key(secret, path)
        .decrypt(
            &XNonce::from(wrapped.nonce),
            Payload {
                msg: &wrapped.ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| Error::Decrypt)?;
    let bytes: [u8; 32] = plain
        .as_slice()
        .try_into()
        .map_err(|_| Error::Malformed("wrapped root key length"))?;
    plain.zeroize();
    Ok(RootKey(bytes))
}

impl RootKeyCustody for AeadCustody {
    fn wrap(
        &self,
        root: &RootKey,
        prf_salt: [u8; 32],
        prf: &PrfSecret,
        recovery: &RecoveryKey,
        rng: &mut impl CryptoRng,
    ) -> Result<KeyBundle> {
        Ok(KeyBundle {
            version: KeyBundle::VERSION,
            prf_salt,
            by_passkey: wrap_one(root, &prf.0, WrapPath::Passkey, rng)?,
            by_recovery: wrap_one(root, &recovery.0, WrapPath::Recovery, rng)?,
        })
    }

    fn unwrap(&self, bundle: &KeyBundle, prf: &PrfSecret) -> Result<RootKey> {
        check_version(bundle)?;
        unwrap_one(&bundle.by_passkey, &prf.0, WrapPath::Passkey)
    }

    fn recover(&self, bundle: &KeyBundle, recovery: &RecoveryKey) -> Result<RootKey> {
        check_version(bundle)?;
        unwrap_one(&bundle.by_recovery, &recovery.0, WrapPath::Recovery)
    }
}

fn check_version(bundle: &KeyBundle) -> Result<()> {
    if bundle.version == KeyBundle::VERSION {
        Ok(())
    } else {
        Err(Error::Malformed("key bundle version"))
    }
}

/// The label every [`TestPrf`] secret is derived from. Anything sealed under
/// it is readable by anyone who has this source code.
#[cfg(feature = "test-stand-ins")]
pub const TEST_PRF_LABEL: &str = "NIDO INBOX TEST KEY - NOT A PASSKEY - NEVER FOR REAL MAIL";

/// The banner every tool shows while the test key is in use.
#[cfg(feature = "test-stand-ins")]
pub const TEST_KEY_BANNER: &str =
    "*** TEST KEY: this inbox is unlocked by a labelled test key, not a passkey ***";

/// A labelled stand-in for a passkey's PRF: HKDF of a public label and the
/// salt. Deterministic, so a demo can be replayed, and worthless as a secret.
#[cfg(feature = "test-stand-ins")]
#[derive(Clone, Copy, Debug, Default)]
pub struct TestPrf;

#[cfg(feature = "test-stand-ins")]
impl PrfSource for TestPrf {
    fn prf_secret(&self, salt: &[u8; 32]) -> Result<PrfSecret> {
        let hk = Hkdf::<Sha256>::new(Some(salt), TEST_PRF_LABEL.as_bytes());
        let mut okm = [0u8; 32];
        hk.expand(format!("{PROTOCOL_LABEL}/test-prf").as_bytes(), &mut okm)
            .expect("32 bytes is a valid HKDF-SHA256 length");
        Ok(PrfSecret(okm))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::rng_from_seed;

    fn setup() -> (RootKey, [u8; 32], PrfSecret, RecoveryKey, KeyBundle) {
        let mut rng = rng_from_seed([7; 32]);
        let root = RootKey::generate(&mut rng);
        let salt = KeyBundle::new_prf_salt(&mut rng);
        let prf = TestPrf.prf_secret(&salt).unwrap();
        let recovery = RecoveryKey::generate(&mut rng);
        let bundle = AeadCustody
            .wrap(&root, salt, &prf, &recovery, &mut rng)
            .unwrap();
        (root, salt, prf, recovery, bundle)
    }

    #[test]
    fn passkey_unwraps_the_root() {
        let (root, _, prf, _, bundle) = setup();
        assert_eq!(AeadCustody.unwrap(&bundle, &prf).unwrap(), root);
    }

    #[test]
    fn wrong_prf_secret_fails_cleanly() {
        let (_, _, _, _, bundle) = setup();
        let wrong = PrfSecret::from_bytes([9; 32]);
        assert_eq!(AeadCustody.unwrap(&bundle, &wrong), Err(Error::Decrypt));
    }

    #[test]
    fn lost_passkey_is_recovered_with_the_recovery_key_and_rewrapped() {
        let (root, _, _, recovery, bundle) = setup();
        // The passkey is gone; the user types the recovery key back in.
        let typed = RecoveryKey::parse(&recovery.to_display()).unwrap();
        let recovered = AeadCustody.recover(&bundle, &typed).unwrap();
        assert_eq!(recovered, root);

        // A new passkey re-wraps the same root.
        let mut rng = rng_from_seed([8; 32]);
        let new_salt = KeyBundle::new_prf_salt(&mut rng);
        let new_prf = PrfSecret::from_bytes([42; 32]);
        let rewrapped = AeadCustody
            .wrap(&recovered, new_salt, &new_prf, &typed, &mut rng)
            .unwrap();
        assert_eq!(AeadCustody.unwrap(&rewrapped, &new_prf).unwrap(), root);
    }

    #[test]
    fn wrong_recovery_key_fails_cleanly() {
        let (_, _, _, _, bundle) = setup();
        let wrong = RecoveryKey::parse(&"ab".repeat(32)).unwrap();
        assert_eq!(AeadCustody.recover(&bundle, &wrong), Err(Error::Decrypt));
    }

    #[test]
    fn copies_are_not_interchangeable() {
        // The passkey copy offered as the recovery copy does not open, even
        // with the secret that sealed it: the paths are domain-separated.
        let (_, _, prf, _, mut bundle) = setup();
        bundle.by_recovery = bundle.by_passkey.clone();
        let as_recovery = RecoveryKey(prf.0);
        assert_eq!(
            AeadCustody.recover(&bundle, &as_recovery),
            Err(Error::Decrypt)
        );
    }

    #[test]
    fn tampered_bundle_fails_cleanly() {
        let (_, _, prf, _, mut bundle) = setup();
        bundle.by_passkey.ciphertext[0] ^= 1;
        assert_eq!(AeadCustody.unwrap(&bundle, &prf), Err(Error::Decrypt));
    }

    #[test]
    fn bundle_round_trips_through_json() {
        let (root, _, prf, _, bundle) = setup();
        let json = serde_json::to_string(&bundle).unwrap();
        let back: KeyBundle = serde_json::from_str(&json).unwrap();
        assert_eq!(AeadCustody.unwrap(&back, &prf).unwrap(), root);
    }

    #[test]
    fn test_prf_is_stable_per_salt() {
        let a = TestPrf.prf_secret(&[1; 32]).unwrap();
        let b = TestPrf.prf_secret(&[1; 32]).unwrap();
        let c = TestPrf.prf_secret(&[2; 32]).unwrap();
        assert_eq!(a.0, b.0);
        assert_ne!(a.0, c.0);
    }

    #[test]
    fn recovery_key_display_parses_back() {
        let mut rng = rng_from_seed([3; 32]);
        let k = RecoveryKey::generate(&mut rng);
        let shown = k.to_display();
        assert_eq!(shown.len(), 64 + 15);
        assert_eq!(RecoveryKey::parse(&shown).unwrap(), k);
        assert!(RecoveryKey::parse("not hex").is_err());
    }
}
