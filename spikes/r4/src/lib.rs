//! Spike R4: per-app encryption keys through Sign in with Nido.
//!
//! An app that signs users in with Nido can ask for an *app data key*: a
//! 256-bit key that is the same every time this user signs in to this app,
//! different for every other app, and derived from the user's root key (not
//! the PRF secret), so it survives losing the passkey.
//!
//! The provider hands the key to the app's browser client only, sealed with
//! HPKE (X-Wing) to an ephemeral public key the client put in the
//! authorization request. The app's server stores ciphertext it cannot read.
//!
//! Three pieces:
//! - [`custody`]: a minimal mirror of the root key and its two wraps.
//! - [`app_key`] and [`delivery`]: what the provider does.
//! - [`notes`]: the Demo Notes app, client and server.

pub mod custody;

use custody::RootKey;

/// Which app a key is for. `generation` lets the user rotate one app's key
/// (cut off old ciphertext) without touching any other app's.
#[derive(Clone, Debug)]
pub struct AppContext<'a> {
    /// The OIDC issuer, e.g. `https://nido.fyi`.
    pub issuer: &'a str,
    /// The app's registered OIDC `client_id`.
    pub client_id: &'a str,
    pub generation: u32,
}

/// The app data key. 32 bytes, suitable for XChaCha20-Poly1305 or as HKDF
/// input for the app's own subkeys.
#[derive(Clone, PartialEq, Eq)]
pub struct AppKey(pub [u8; 32]);

impl core::fmt::Debug for AppKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AppKey(..)")
    }
}

/// Length-prefix each field so `("ab","c")` and `("a","bc")` never collide.
fn lp(s: &[u8]) -> [u8; 2] {
    u16::try_from(s.len())
        .expect("field under 64 KiB")
        .to_be_bytes()
}

pub mod app_key {
    use super::*;

    pub const LABEL: &[u8] = b"nido/app-data-key/v1";

    /// Derive this app's key from the user's root key.
    pub fn derive(root: &RootKey, app: &AppContext<'_>) -> AppKey {
        let iss = app.issuer.as_bytes();
        let cid = app.client_id.as_bytes();
        let generation = app.generation.to_be_bytes();
        AppKey(root.derive(&[LABEL, &lp(iss), iss, &lp(cid), cid, &generation]))
    }
}

pub mod delivery {
    //! The OIDC extension's key transport: provider seals, browser client
    //! opens. See `spec/oidc-app-data-key.md`.

    use super::*;
    use hpke::{
        aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::XWing, Deserializable, HpkeError,
        Kem as KemTrait, OpModeR, OpModeS, Serializable,
    };

    pub const INFO: &[u8] = b"nido/oidc-app-data-key/v1";

    /// Everything the sealed key is bound to. A sealed key opens only for the
    /// same app, user, authorization request and key generation.
    pub struct Binding<'a> {
        pub app: &'a AppContext<'a>,
        /// The ID token's `sub` for this user at this app.
        pub sub: &'a str,
        /// The OIDC `nonce` from the authorization request.
        pub nonce: &'a str,
    }

    fn aad(b: &Binding<'_>) -> Vec<u8> {
        let mut v = Vec::new();
        for f in [
            b.app.issuer.as_bytes(),
            b.app.client_id.as_bytes(),
            b.sub.as_bytes(),
            b.nonce.as_bytes(),
        ] {
            v.extend_from_slice(&lp(f));
            v.extend_from_slice(f);
        }
        v.extend_from_slice(&b.app.generation.to_be_bytes());
        v
    }

    /// The browser client's ephemeral keypair, made fresh per sign-in.
    pub struct ClientEphemeral {
        sk: <XWing as KemTrait>::PrivateKey,
        /// Goes in the authorization request as `nido_app_key_epk`
        /// (base64url).
        pub public: Vec<u8>,
    }

    impl ClientEphemeral {
        pub fn generate() -> Self {
            let (sk, pk) = XWing::gen_keypair();
            ClientEphemeral {
                sk,
                public: pk.to_bytes().to_vec(),
            }
        }

        /// Open the `nido_app_key` response parameter.
        pub fn open(&self, sealed: &[u8], b: &Binding<'_>) -> Result<AppKey, HpkeError> {
            const ENC: usize = 1120;
            if sealed.len() < ENC {
                return Err(HpkeError::DecapError);
            }
            let (enc, ct) = sealed.split_at(ENC);
            let enc = <XWing as KemTrait>::EncappedKey::from_bytes(enc)?;
            let pt = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
                &OpModeR::Base,
                &self.sk,
                &enc,
                INFO,
                ct,
                &aad(b),
            )?;
            let k: [u8; 32] = pt.try_into().map_err(|_| HpkeError::OpenError)?;
            Ok(AppKey(k))
        }
    }

    /// Provider side: seal the app key to the client's ephemeral key. The
    /// result goes in the authorization response *fragment*, so it reaches
    /// the browser client and never the app's server or the token endpoint.
    pub fn seal(epk: &[u8], key: &AppKey, b: &Binding<'_>) -> Result<Vec<u8>, HpkeError> {
        let pk = <XWing as KemTrait>::PublicKey::from_bytes(epk)?;
        let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, XWing>(
            &OpModeS::Base,
            &pk,
            INFO,
            &key.0,
            &aad(b),
        )?;
        let mut out = enc.to_bytes().to_vec();
        out.extend_from_slice(&ct);
        Ok(out)
    }
}

pub mod notes {
    //! Demo Notes. The server is a dumb row store keyed by (sub, note id);
    //! the client encrypts with the app key before upload.

    use super::*;
    use chacha20poly1305::{
        aead::{Aead, KeyInit, Payload},
        XChaCha20Poly1305, XNonce,
    };
    use std::collections::HashMap;

    #[derive(Default)]
    pub struct Server {
        pub rows: HashMap<(String, String), Vec<u8>>,
    }

    impl Server {
        pub fn put(&mut self, sub: &str, id: &str, blob: Vec<u8>) {
            self.rows.insert((sub.into(), id.into()), blob);
        }
        pub fn get(&self, sub: &str, id: &str) -> Option<&Vec<u8>> {
            self.rows.get(&(sub.into(), id.into()))
        }
    }

    fn aad(sub: &str, id: &str) -> Vec<u8> {
        let mut v = b"demo-notes/note/v1".to_vec();
        for f in [sub.as_bytes(), id.as_bytes()] {
            v.extend_from_slice(&lp(f));
            v.extend_from_slice(f);
        }
        v
    }

    /// The browser client, holding the app key for one signed-in user.
    pub struct Client {
        pub sub: String,
        key: AppKey,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub struct CannotOpen;

    impl Client {
        pub fn new(sub: &str, key: AppKey) -> Self {
            Client {
                sub: sub.into(),
                key,
            }
        }

        fn cipher(&self) -> XChaCha20Poly1305 {
            XChaCha20Poly1305::new_from_slice(&self.key.0).expect("32-byte key")
        }

        /// nonce (24) ‖ ciphertext+tag
        pub fn save(&self, server: &mut Server, id: &str, text: &str) {
            let mut nonce = [0u8; 24];
            getrandom::fill(&mut nonce).expect("OS RNG");
            let ct = self
                .cipher()
                .encrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: text.as_bytes(),
                        aad: &aad(&self.sub, id),
                    },
                )
                .expect("encrypt");
            let mut blob = nonce.to_vec();
            blob.extend_from_slice(&ct);
            server.put(&self.sub, id, blob);
        }

        pub fn open_blob(&self, id: &str, blob: &[u8]) -> Result<String, CannotOpen> {
            if blob.len() < 24 {
                return Err(CannotOpen);
            }
            let (nonce, ct) = blob.split_at(24);
            let nonce: [u8; 24] = nonce.try_into().map_err(|_| CannotOpen)?;
            let pt = self
                .cipher()
                .decrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: ct,
                        aad: &aad(&self.sub, id),
                    },
                )
                .map_err(|_| CannotOpen)?;
            String::from_utf8(pt).map_err(|_| CannotOpen)
        }

        pub fn load(&self, server: &Server, id: &str) -> Result<String, CannotOpen> {
            let blob = server.get(&self.sub, id).ok_or(CannotOpen)?;
            self.open_blob(id, blob)
        }
    }
}
