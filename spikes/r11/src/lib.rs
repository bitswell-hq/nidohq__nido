//! Spike R11: guardian recovery of the root key.
//!
//! Key custody wraps the root key once per unlock path. This adds a path
//! where no single party can unwrap: a random *guardian secret* wraps the
//! root, and the secret is split 2-of-3 among guardians with Pedersen
//! verifiable secret sharing (`vsss-rs`). Any two guardians' shares rebuild
//! it; one alone learns nothing.
//!
//! Why Pedersen and not Feldman: Feldman publishes `g^s`, so anyone who can
//! take one discrete log (a quantum attacker, later) gets the guardian
//! secret from public data. Pedersen commitments `g^s · h^r` hide `s`
//! information-theoretically. A quantum attacker could then break binding
//! (forge a share that verifies), but a forged share only makes the final
//! AEAD unwrap fail. It cannot reveal anything.
//!
//! A guardian releases its share only when the account's Perch recovery
//! attempt is authorized, and only to the new device's ephemeral key that
//! the attempt names. Guardians read attempts through [`AttemptReader`];
//! the only implementation here is a mock behind `test-stand-ins`. See
//! `spec/guardian-key-recovery.md` for how it maps onto Perch.
//!
//! Shares travel sealed with HPKE (X-Wing) both ways: dealer to guardian at
//! enrolment, guardian to new device at recovery.

#[cfg(all(feature = "test-stand-ins", not(debug_assertions)))]
compile_error!("`test-stand-ins` is for tests only and must not be on in a release build");

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use elliptic_curve::{ff::Field, ff::PrimeField, group::GroupEncoding};
use hkdf::Hkdf;
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::XWing, Deserializable, Kem as KemTrait, OpModeR,
    OpModeS, Serializable,
};
use p256::{FieldBytes, ProjectivePoint, Scalar};
use sha2::{Digest, Sha256};
use vsss_rs::{
    pedersen, DefaultShare, IdentifierPrimeField, PedersenResult, PedersenVerifierSet,
    ReadableShareSet, Share, ShareVerifierGroup,
};

type Field32 = IdentifierPrimeField<Scalar>;
type VShare = DefaultShare<Field32, Field32>;
type Verifier = ShareVerifierGroup<ProjectivePoint>;

const GUARDIAN_WRAP_LABEL: &[u8] = b"nido/root-wrap/guardians/v1";
const WRAP_AAD: &[u8] = b"nido/root-key/v1";
const SHARE_TO_GUARDIAN: &[u8] = b"nido/guardian-share/enrol/v1";
const SHARE_TO_DEVICE: &[u8] = b"nido/guardian-share/release/v1";

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The recovery attempt is not authorized, or its timelock has not run.
    NotAuthorized,
    /// The device key does not match the one the attempt names.
    WrongDevice,
    /// Fewer than `threshold` shares verified.
    NotEnoughShares { valid: usize, threshold: usize },
    /// A sealed share or the wrapped root failed to open.
    Crypto,
}

// ---------------------------------------------------------------- root key

/// Stand-in for the core crate's root key (Key custody). Must be unified
/// with the core's trait once that lands.
#[derive(Clone, PartialEq, Eq)]
pub struct RootKey(pub [u8; 32]);

impl RootKey {
    pub fn generate() -> Self {
        let mut k = [0u8; 32];
        getrandom::fill(&mut k).expect("OS RNG");
        RootKey(k)
    }
}

impl core::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RootKey(..)")
    }
}

#[derive(Clone)]
pub struct Wrapped {
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

fn guardian_kek(secret: &Scalar) -> XChaCha20Poly1305 {
    let hk = Hkdf::<Sha256>::new(Some(GUARDIAN_WRAP_LABEL), secret.to_repr().as_ref());
    let mut k = [0u8; 32];
    hk.expand(b"", &mut k).expect("valid length");
    XChaCha20Poly1305::new_from_slice(&k).expect("32-byte key")
}

fn wrap(kek: &XChaCha20Poly1305, root: &RootKey) -> Wrapped {
    let mut nonce = [0u8; 24];
    getrandom::fill(&mut nonce).expect("OS RNG");
    let ciphertext = kek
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

fn unwrap(kek: &XChaCha20Poly1305, w: &Wrapped) -> Result<RootKey, Error> {
    let pt = kek
        .decrypt(
            &XNonce::from(w.nonce),
            Payload {
                msg: &w.ciphertext,
                aad: WRAP_AAD,
            },
        )
        .map_err(|_| Error::Crypto)?;
    Ok(RootKey(pt.try_into().map_err(|_| Error::Crypto)?))
}

// ------------------------------------------------------------------ shares

/// One guardian's holding: its secret share and blinder share, which carry
/// the same identifier. 96 bytes: id ‖ share ‖ blinder.
struct Bundle {
    share: VShare,
    blinder: VShare,
}

fn scalar_from(bytes: &[u8]) -> Option<Scalar> {
    let fb = FieldBytes::try_from(bytes).ok()?;
    Option::from(Scalar::from_repr(fb))
}

impl Bundle {
    fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(96);
        v.extend_from_slice(self.share.identifier().0.to_repr().as_ref());
        v.extend_from_slice(self.share.value().0.to_repr().as_ref());
        v.extend_from_slice(self.blinder.value().0.to_repr().as_ref());
        v
    }

    fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != 96 {
            return None;
        }
        let id = IdentifierPrimeField(scalar_from(&b[..32])?);
        let s = IdentifierPrimeField(scalar_from(&b[32..64])?);
        let r = IdentifierPrimeField(scalar_from(&b[64..])?);
        Some(Bundle {
            share: VShare::with_identifier_and_value(id, s),
            blinder: VShare::with_identifier_and_value(id, r),
        })
    }

    fn verify(&self, verifiers: &Vec<Verifier>) -> bool {
        PedersenVerifierSet::<VShare, Verifier>::verify_share_and_blinder(
            verifiers,
            &self.share,
            &self.blinder,
        )
        .is_ok()
    }
}

fn hpke_seal(pk: &[u8], info: &[u8], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, Error> {
    let pk = <XWing as KemTrait>::PublicKey::from_bytes(pk).map_err(|_| Error::Crypto)?;
    let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeS::Base,
        &pk,
        info,
        pt,
        aad,
    )
    .map_err(|_| Error::Crypto)?;
    let mut out = enc.to_bytes().to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

fn hpke_open(
    sk: &<XWing as KemTrait>::PrivateKey,
    info: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, Error> {
    const ENC: usize = 1120;
    if sealed.len() < ENC {
        return Err(Error::Crypto);
    }
    let (enc, ct) = sealed.split_at(ENC);
    let enc = <XWing as KemTrait>::EncappedKey::from_bytes(enc).map_err(|_| Error::Crypto)?;
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        sk,
        &enc,
        info,
        ct,
        aad,
    )
    .map_err(|_| Error::Crypto)
}

/// An X-Wing keypair: a guardian's long-term key, or a recovering device's
/// ephemeral key.
pub struct HpkeKeys {
    sk: <XWing as KemTrait>::PrivateKey,
    pub public: Vec<u8>,
}

impl HpkeKeys {
    pub fn generate() -> Self {
        let (sk, pk) = XWing::gen_keypair();
        HpkeKeys {
            sk,
            public: pk.to_bytes().to_vec(),
        }
    }

    /// SHA-256 of the public key: what a recovery attempt commits to.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(&self.public).into()
    }
}

// --------------------------------------------------------------- enrolment

/// Public output of enrolment: stored next to the other wrapped copies of
/// the root key (the user's relay mailbox tonight). Nothing here is secret.
pub struct GuardianSetup {
    pub account: String,
    pub threshold: usize,
    pub wrapped_root: Wrapped,
    /// Pedersen verifier set `[g, h, C_0, …, C_{t-1}]`. Only the Pedersen
    /// set is kept; the Feldman set that `vsss-rs` also returns (`g^s`
    /// first) is dropped because it exposes the secret to a discrete log.
    pub verifiers: Vec<Verifier>,
    /// One sealed bundle per guardian, in guardian order, to hand out.
    pub sealed_for_guardians: Vec<Vec<u8>>,
}

impl GuardianSetup {
    /// Bytes of the published verifier set (compressed points).
    pub fn verifier_bytes(&self) -> usize {
        self.verifiers
            .iter()
            .map(|v| {
                let repr = v.0.to_bytes();
                AsRef::<[u8]>::as_ref(&repr).len()
            })
            .sum()
    }
}

fn enrol_aad(account: &str, index: usize) -> Vec<u8> {
    let mut v = account.as_bytes().to_vec();
    v.push(0);
    v.extend_from_slice(&(index as u32).to_be_bytes());
    v
}

/// The owner's device, holding the root key, enrols `guardians` with a
/// `threshold`-of-n split.
pub fn enrol(
    account: &str,
    root: &RootKey,
    guardian_keys: &[&[u8]],
    threshold: usize,
) -> Result<GuardianSetup, Error> {
    let mut rng = rand::rng();
    let secret = Scalar::random(&mut rng);
    let wrapped_root = wrap(&guardian_kek(&secret), root);

    let res = pedersen::split_secret::<VShare, Verifier>(
        threshold,
        guardian_keys.len(),
        &IdentifierPrimeField(secret),
        None,
        None,
        None,
        &mut rng,
    )
    .map_err(|_| Error::Crypto)?;

    let mut sealed_for_guardians = Vec::with_capacity(guardian_keys.len());
    for (i, pk) in guardian_keys.iter().enumerate() {
        let b = Bundle {
            share: res.secret_shares()[i],
            blinder: res.blinder_shares()[i],
        };
        sealed_for_guardians.push(hpke_seal(
            pk,
            SHARE_TO_GUARDIAN,
            &enrol_aad(account, i),
            &b.to_bytes(),
        )?);
    }

    Ok(GuardianSetup {
        account: account.into(),
        threshold,
        wrapped_root,
        verifiers: res.pedersen_verifier_set().clone(),
        sealed_for_guardians,
    })
}

// ------------------------------------------------------- the Perch gate

/// A recovery attempt as the guardian's wallet reads it from the account's
/// Perch recovery controller.
#[derive(Clone)]
pub struct Attempt {
    pub account: String,
    pub authorized: bool,
    pub executable_after: u64,
    /// SHA-256 of the recovering device's ephemeral X-Wing key, committed
    /// in the attempt (see the spec for where this lives in Perch).
    pub device_key_digest: [u8; 32],
}

/// What a guardian's wallet reads from the account's recovery controller.
pub trait AttemptReader {
    fn attempt(&self, attempt_id: u64) -> Option<Attempt>;
    /// Ledger time, in the units of `executable_after`.
    fn now(&self) -> u64;
}

/// In-memory controller. A mock grant check, so it exists only with the
/// `test-stand-ins` feature.
#[cfg(feature = "test-stand-ins")]
#[derive(Default)]
pub struct MockController {
    pub attempts: std::collections::HashMap<u64, Attempt>,
    pub now: u64,
}

#[cfg(feature = "test-stand-ins")]
impl AttemptReader for MockController {
    fn attempt(&self, attempt_id: u64) -> Option<Attempt> {
        self.attempts.get(&attempt_id).cloned()
    }
    fn now(&self) -> u64 {
        self.now
    }
}

// ----------------------------------------------------------------- guardian

pub struct Guardian {
    pub index: usize,
    pub keys: HpkeKeys,
    /// The sealed bundle received at enrolment, as stored by the guardian.
    pub held: Option<Vec<u8>>,
}

impl Guardian {
    pub fn new(index: usize) -> Self {
        Guardian {
            index,
            keys: HpkeKeys::generate(),
            held: None,
        }
    }

    fn open_held(&self, account: &str) -> Result<Bundle, Error> {
        let sealed = self.held.as_ref().ok_or(Error::Crypto)?;
        let pt = hpke_open(
            &self.keys.sk,
            SHARE_TO_GUARDIAN,
            &enrol_aad(account, self.index),
            sealed,
        )?;
        Bundle::from_bytes(&pt).ok_or(Error::Crypto)
    }

    /// At enrolment: check the share against the published verifiers before
    /// accepting the guardian role.
    pub fn check_enrolment(&self, setup: &GuardianSetup) -> bool {
        self.open_held(&setup.account)
            .map(|b| b.verify(&setup.verifiers))
            .unwrap_or(false)
    }

    /// At recovery: release this guardian's share to the device the attempt
    /// names, only once the attempt is authorized and its timelock has run.
    pub fn release(
        &self,
        controller: &impl AttemptReader,
        attempt_id: u64,
        device_public: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let a = controller.attempt(attempt_id).ok_or(Error::NotAuthorized)?;
        if !a.authorized || controller.now() < a.executable_after {
            return Err(Error::NotAuthorized);
        }
        let digest: [u8; 32] = Sha256::digest(device_public).into();
        if digest != a.device_key_digest {
            return Err(Error::WrongDevice);
        }
        let b = self.open_held(&a.account)?;
        hpke_seal(
            device_public,
            SHARE_TO_DEVICE,
            &release_aad(&a.account, attempt_id),
            &b.to_bytes(),
        )
    }

    /// A guardian that sends a wrong share, to test that the device catches
    /// it.
    #[cfg(feature = "test-stand-ins")]
    pub fn release_corrupted(
        &self,
        attempt_id: u64,
        device_public: &[u8],
        account: &str,
    ) -> Vec<u8> {
        let mut b = self.open_held(account).unwrap();
        b.share = VShare::with_identifier_and_value(
            *b.share.identifier(),
            IdentifierPrimeField(b.share.value().0 + Scalar::ONE),
        );
        hpke_seal(
            device_public,
            SHARE_TO_DEVICE,
            &release_aad(account, attempt_id),
            &b.to_bytes(),
        )
        .unwrap()
    }
}

fn release_aad(account: &str, attempt_id: u64) -> Vec<u8> {
    let mut v = account.as_bytes().to_vec();
    v.push(0);
    v.extend_from_slice(&attempt_id.to_be_bytes());
    v
}

// ---------------------------------------------------------- new device

/// The recovering device: opens released shares, drops any that fail the
/// Pedersen check, combines `threshold` good ones, unwraps the root key.
pub fn recover(
    device: &HpkeKeys,
    setup: &GuardianSetup,
    attempt_id: u64,
    released: &[Vec<u8>],
) -> Result<RootKey, Error> {
    let aad = release_aad(&setup.account, attempt_id);
    let good: Vec<VShare> = released
        .iter()
        .filter_map(|s| hpke_open(&device.sk, SHARE_TO_DEVICE, &aad, s).ok())
        .filter_map(|pt| Bundle::from_bytes(&pt))
        .filter(|b| b.verify(&setup.verifiers))
        .map(|b| b.share)
        .collect();
    if good.len() < setup.threshold {
        return Err(Error::NotEnoughShares {
            valid: good.len(),
            threshold: setup.threshold,
        });
    }
    let secret = good[..setup.threshold]
        .to_vec()
        .combine()
        .map_err(|_| Error::Crypto)?;
    unwrap(&guardian_kek(&secret.0), &setup.wrapped_root)
}
