//! Spike R6: sign Sign in with Nido ID tokens and Nido name records with
//! ML-DSA-65 (FIPS 204), using RustCrypto's `ml-dsa`.
//!
//! - ID tokens are compact JWS with `"alg": "ML-DSA-65"` and an `AKP` JWK
//!   carrying the public key, following the IETF JOSE/COSE ML-DSA draft.
//!   JWS signs with an empty FIPS 204 context string, as that draft does.
//! - Name records are a canonical byte encoding signed with the FIPS 204
//!   context string `"nido/name-record/v1"`, so a record signature can never
//!   be replayed as a token signature or the other way round.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, Seed, Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const ALG: &str = "ML-DSA-65";
pub const RECORD_CONTEXT: &[u8] = b"nido/name-record/v1";

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Malformed,
    WrongAlg,
    BadSignature,
}

/// A provider or registry signing key.
pub struct Signer {
    sk: SigningKey<MlDsa65>,
    pub kid: String,
}

impl Signer {
    /// From a 32-byte seed (FIPS 204 `KeyGen_internal`), so the key can be
    /// derived from a root secret and stored as 32 bytes.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let sk = SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed));
        let vk = sk.expanded_key().verifying_key().encode();
        // kid: base64url SHA-256 of the encoded public key (a thumbprint).
        let kid = B64.encode(Sha256::digest(vk.as_slice()));
        Signer { sk, kid }
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            vk: self.sk.expanded_key().verifying_key(),
            kid: self.kid.clone(),
        }
    }

    /// Raw FIPS 204 signature over `msg` with context string `ctx`.
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
        // Deterministic variant: no RNG needed, same input gives the same
        // signature. FIPS 204 allows either; hedged signing would add
        // fault-attack resistance on hardware that needs it.
        self.sk
            .expanded_key()
            .sign_deterministic(msg, ctx)
            .expect("context under 255 bytes")
            .encode()
            .to_vec()
    }
}

#[derive(Clone)]
pub struct PublicKey {
    vk: VerifyingKey<MlDsa65>,
    pub kid: String,
}

/// JWK for an ML-DSA public key ("Algorithm Key Pair" key type from the
/// draft): `{"kty":"AKP","alg":"ML-DSA-65","pub":"…","kid":"…"}`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AkpJwk {
    pub kty: String,
    pub alg: String,
    #[serde(rename = "pub")]
    pub public: String,
    pub kid: String,
}

impl PublicKey {
    pub fn to_jwk(&self) -> AkpJwk {
        AkpJwk {
            kty: "AKP".into(),
            alg: ALG.into(),
            public: B64.encode(self.vk.encode().as_slice()),
            kid: self.kid.clone(),
        }
    }

    pub fn from_jwk(jwk: &AkpJwk) -> Result<Self, Error> {
        if jwk.kty != "AKP" || jwk.alg != ALG {
            return Err(Error::WrongAlg);
        }
        let bytes = B64.decode(&jwk.public).map_err(|_| Error::Malformed)?;
        let enc = EncodedVerifyingKey::<MlDsa65>::try_from(bytes.as_slice())
            .map_err(|_| Error::Malformed)?;
        Ok(PublicKey {
            vk: VerifyingKey::decode(&enc),
            kid: jwk.kid.clone(),
        })
    }

    pub fn encoded_len(&self) -> usize {
        self.vk.encode().len()
    }

    /// Raw FIPS 204 verification with context string `ctx`.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
        let enc = EncodedSignature::<MlDsa65>::try_from(sig).map_err(|_| Error::Malformed)?;
        let sig = Signature::<MlDsa65>::decode(&enc).ok_or(Error::Malformed)?;
        if self.vk.verify_with_context(msg, ctx, &sig) {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }
}

pub mod id_token {
    //! Compact JWS ID tokens.

    use super::*;

    /// `header.payload.signature`, each base64url without padding.
    pub fn sign(signer: &Signer, claims: &Value) -> String {
        let header = serde_json::json!({ "alg": ALG, "typ": "JWT", "kid": signer.kid });
        let h = B64.encode(serde_json::to_vec(&header).expect("json"));
        let p = B64.encode(serde_json::to_vec(claims).expect("json"));
        let signing_input = format!("{h}.{p}");
        let sig = signer.sign(signing_input.as_bytes(), b"");
        format!("{signing_input}.{}", B64.encode(sig))
    }

    /// Verify and return the claims. Checks `alg` and `kid` from the header
    /// against the key, never trusting the header to pick the algorithm.
    pub fn verify(key: &PublicKey, token: &str) -> Result<Value, Error> {
        let mut parts = token.split('.');
        let (h, p, s) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(h), Some(p), Some(s), None) => (h, p, s),
            _ => return Err(Error::Malformed),
        };
        let header: Value = serde_json::from_slice(&B64.decode(h).map_err(|_| Error::Malformed)?)
            .map_err(|_| Error::Malformed)?;
        if header["alg"] != ALG || header["kid"] != key.kid.as_str() {
            return Err(Error::WrongAlg);
        }
        let sig = B64.decode(s).map_err(|_| Error::Malformed)?;
        key.verify(format!("{h}.{p}").as_bytes(), b"", &sig)?;
        serde_json::from_slice(&B64.decode(p).map_err(|_| Error::Malformed)?)
            .map_err(|_| Error::Malformed)
    }
}

pub mod name_record {
    //! A Nido name record and its signature.

    use super::*;

    /// What a name resolves to. Every field another party relies on is
    /// covered by the signature.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct NameRecord {
        /// e.g. `willem.nido.fyi`
        pub name: String,
        /// Monotonic; a resolver keeps the highest it has seen.
        pub sequence: u64,
        /// The account the name points to (a C… address).
        pub account: String,
        /// Messaging identity key, opaque bytes.
        pub identity_key: Vec<u8>,
        /// Relay endpoints, in preference order.
        pub relays: Vec<String>,
        /// Unix seconds after which the record must be refreshed.
        pub expires: u64,
    }

    fn put(out: &mut Vec<u8>, field: &[u8]) {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }

    impl NameRecord {
        /// Canonical encoding: version byte, then each field length-prefixed
        /// (u32 big-endian) in a fixed order. One record has one encoding.
        pub fn canonical(&self) -> Vec<u8> {
            let mut out = vec![1u8];
            put(&mut out, self.name.as_bytes());
            out.extend_from_slice(&self.sequence.to_be_bytes());
            put(&mut out, self.account.as_bytes());
            put(&mut out, &self.identity_key);
            out.extend_from_slice(&(self.relays.len() as u32).to_be_bytes());
            for r in &self.relays {
                put(&mut out, r.as_bytes());
            }
            out.extend_from_slice(&self.expires.to_be_bytes());
            out
        }
    }

    pub fn sign(signer: &Signer, record: &NameRecord) -> Vec<u8> {
        signer.sign(&record.canonical(), RECORD_CONTEXT)
    }

    pub fn verify(key: &PublicKey, record: &NameRecord, sig: &[u8]) -> Result<(), Error> {
        key.verify(&record.canonical(), RECORD_CONTEXT, sig)
    }
}
