//! [`SessionCrypto`] with a post-quantum handshake secret: Olm, as in
//! [`crate::olm`], wrapped in a layer keyed from an X-Wing (X25519 +
//! ML-KEM-768) encapsulation made at session start, in the manner of PQXDH.
//!
//! - A card's one-time key becomes `Olm one-time key (32) ‖ X-Wing
//!   encapsulation key (1216)`. The identity key is Olm's, unchanged.
//! - Opening a session encapsulates to the card's X-Wing key. HKDF-SHA-256
//!   over the shared secret and the handshake (responder identity key, Olm
//!   one-time key, X-Wing ciphertext) gives one 32-byte key per direction.
//! - Every Olm message is sealed again under its direction's key
//!   (XChaCha20-Poly1305, random nonce). Olm's opening messages carry the
//!   Olm one-time key and the X-Wing ciphertext in front, so the responder
//!   can decapsulate.
//!
//! vodozemac takes no external secret into Olm's root key, so the X-Wing
//! secret is not mixed into Olm's key schedule as PQXDH mixes it into
//! X3DH's: the two are nested instead. Reading a message needs both the Olm
//! session's message key and the X-Wing-derived key, so an attacker who
//! records traffic and later breaks X25519 still faces ML-KEM-768. The
//! layer's keys are fixed for the session's life: there is no post-quantum
//! ratchet, so a later theft of session state exposes the layer for every
//! message (see `reports/post-quantum-sessions.md`).
//!
//! Wire form of a session message: `kind (1) ‖ [olm one-time key (32) ‖
//! X-Wing ciphertext (1120), kind 0 only] ‖ nonce (24) ‖ sealed Olm message`.

use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use nido_inbox_core::rng::os_rng;
use nido_inbox_core::PROTOCOL_LABEL;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x_wing::{Decapsulate, Decapsulator, Encapsulate, Generate, KeyExport};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{fill, hex32, Inbound, SessionCrypto};
use crate::olm::OlmCrypto;
use crate::{Error, Result};

/// Olm's one-time key size.
const OLM_KEY: usize = 32;
/// Size of the hybrid one-time key a card carries.
pub const ONE_TIME_KEY_SIZE: usize = OLM_KEY + x_wing::ENCAPSULATION_KEY_SIZE;
/// What an opening message carries ahead of the sealed Olm message.
const OPENER: usize = OLM_KEY + x_wing::CIPHERTEXT_SIZE;
const NONCE: usize = 24;
/// X-Wing secrets kept for cards not yet answered, oldest dropped first. A
/// hybrid card stops working once this many newer cards exist, a tighter
/// limit than vodozemac's own (5,000 Olm one-time keys); its answer then
/// fails as an unknown one-time key.
pub const MAX_PENDING: usize = 100;

fn err(what: &str) -> Error {
    Error::Session(what.into())
}

/// The layer's keys for one session.
#[derive(Clone, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
struct Link {
    #[serde(with = "hex32")]
    send: [u8; 32],
    #[serde(with = "hex32")]
    recv: [u8; 32],
    /// The initiator's opener (Olm one-time key ‖ X-Wing ciphertext), sent
    /// with each opening message until the peer replies.
    #[serde(with = "opt_b64")]
    opener: Option<Vec<u8>>,
}

/// An X-Wing secret issued with one card, named by the card's Olm one-time key.
#[derive(Clone, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
struct Pending {
    #[serde(with = "hex32")]
    olm_one_time_key: [u8; 32],
    #[serde(with = "hex32")]
    secret: [u8; 32],
}

pub struct HybridCrypto {
    olm: OlmCrypto,
    pending: Vec<Pending>,
    links: BTreeMap<String, Link>,
}

#[derive(Serialize, Deserialize)]
struct Pickle {
    /// [`OlmCrypto`]'s own pickle, base64.
    olm: String,
    pending: Vec<Pending>,
    links: BTreeMap<String, Link>,
}

/// One key per direction from the X-Wing secret and the handshake.
/// Returns (initiator → responder, responder → initiator).
fn derive(
    shared: &[u8],
    responder_identity: &[u8],
    olm_one_time_key: &[u8],
    ciphertext: &[u8],
) -> ([u8; 32], [u8; 32]) {
    let mut info = format!("{PROTOCOL_LABEL}/pq-session").into_bytes();
    for part in [responder_identity, olm_one_time_key, ciphertext] {
        info.extend_from_slice(&(part.len() as u32).to_be_bytes());
        info.extend_from_slice(part);
    }
    let mut okm = [0u8; 64];
    Hkdf::<Sha256>::new(None, shared)
        .expand(&info, &mut okm)
        .expect("64 bytes is a valid HKDF-SHA-256 length");
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    a.copy_from_slice(&okm[..32]);
    b.copy_from_slice(&okm[32..]);
    okm.zeroize();
    (a, b)
}

fn aad(kind: u8, opener: &[u8]) -> Vec<u8> {
    let mut aad = format!("{PROTOCOL_LABEL}/pq-msg").into_bytes();
    aad.push(kind);
    aad.extend_from_slice(opener);
    aad
}

fn seal(key: &[u8; 32], kind: u8, opener: &[u8], inner: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE];
    fill(&mut os_rng()?, &mut nonce);
    let ct = XChaCha20Poly1305::new_from_slice(key)
        .expect("32-byte key")
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: inner,
                aad: &aad(kind, opener),
            },
        )
        .map_err(|_| Error::Core(nido_inbox_core::Error::Encrypt))?;
    let mut out = Vec::with_capacity(1 + opener.len() + NONCE + ct.len());
    out.push(kind);
    out.extend_from_slice(opener);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// A parsed session message: its kind, opener (empty unless kind 0), nonce
/// and sealed Olm message.
struct Parsed<'a> {
    kind: u8,
    opener: &'a [u8],
    nonce: [u8; NONCE],
    sealed: &'a [u8],
}

fn parse(message: &[u8]) -> Result<Parsed<'_>> {
    let (&kind, rest) = message.split_first().ok_or_else(|| err("empty message"))?;
    let opener_len = if kind == 0 { OPENER } else { 0 };
    if rest.len() < opener_len + NONCE {
        return Err(err("message too short"));
    }
    let (opener, rest) = rest.split_at(opener_len);
    let (nonce, sealed) = rest.split_at(NONCE);
    Ok(Parsed {
        kind,
        opener,
        nonce: nonce.try_into().expect("24 bytes"),
        sealed,
    })
}

fn open(key: &[u8; 32], p: &Parsed<'_>) -> Result<Vec<u8>> {
    let inner = XChaCha20Poly1305::new_from_slice(key)
        .expect("32-byte key")
        .decrypt(
            &XNonce::from(p.nonce),
            Payload {
                msg: p.sealed,
                aad: &aad(p.kind, p.opener),
            },
        )
        .map_err(|_| Error::Core(nido_inbox_core::Error::Decrypt))?;
    // The sealed Olm message must be of the kind the outer byte states.
    if inner.first() != Some(&p.kind) {
        return Err(err("message kind mismatch"));
    }
    Ok(inner)
}

impl HybridCrypto {
    fn link(&self, peer: &str) -> Result<&Link> {
        self.links
            .get(peer)
            .ok_or_else(|| Error::Session(format!("no session with {peer}")))
    }
}

impl SessionCrypto for HybridCrypto {
    fn generate() -> Result<Self> {
        Ok(Self {
            olm: OlmCrypto::generate()?,
            pending: Vec::new(),
            links: BTreeMap::new(),
        })
    }

    fn restore(pickle: &[u8]) -> Result<Self> {
        let p: Pickle = serde_json::from_slice(pickle)
            .map_err(|e| Error::Storage(format!("session pickle: {e}")))?;
        let olm = B64
            .decode(&p.olm)
            .map_err(|_| Error::Storage("session pickle: olm".into()))?;
        Ok(Self {
            olm: OlmCrypto::restore(&olm)?,
            pending: p.pending,
            links: p.links,
        })
    }

    fn pickle(&self) -> Result<Vec<u8>> {
        let p = Pickle {
            olm: B64.encode(self.olm.pickle()?),
            pending: self.pending.clone(),
            links: self.links.clone(),
        };
        serde_json::to_vec(&p).map_err(|e| Error::Storage(e.to_string()))
    }

    fn identity_key(&self) -> Vec<u8> {
        self.olm.identity_key()
    }

    fn new_one_time_key(&mut self) -> Vec<u8> {
        let olm_key = self.olm.new_one_time_key();
        let mut rng = os_rng().expect("the OS random source is available");
        let dk = x_wing::DecapsulationKey::generate_from_rng(&mut rng);
        let ek = dk.encapsulation_key().to_bytes();
        self.pending.push(Pending {
            olm_one_time_key: olm_key.as_slice().try_into().expect("32-byte Olm key"),
            secret: *dk.as_bytes(),
        });
        if self.pending.len() > MAX_PENDING {
            self.pending.remove(0);
        }
        let mut out = olm_key;
        out.extend_from_slice(&ek);
        out
    }

    fn open_outbound(
        &mut self,
        peer: &str,
        identity_key: &[u8],
        one_time_key: &[u8],
    ) -> Result<()> {
        // No fallback to plain Olm: a card without the post-quantum key is
        // refused rather than silently downgraded.
        if one_time_key.len() != ONE_TIME_KEY_SIZE {
            return Err(err("card has no post-quantum one-time key"));
        }
        let (olm_key, kem_key) = one_time_key.split_at(OLM_KEY);
        let ek = x_wing::EncapsulationKey::try_from(kem_key)
            .map_err(|_| err("bad X-Wing encapsulation key"))?;
        self.olm.open_outbound(peer, identity_key, olm_key)?;
        let (ct, shared) = ek.encapsulate_with_rng(&mut os_rng()?);
        let (send, recv) = derive(&shared, identity_key, olm_key, &ct);
        let mut opener = olm_key.to_vec();
        opener.extend_from_slice(&ct);
        self.links.insert(
            peer.to_string(),
            Link {
                send,
                recv,
                opener: Some(opener),
            },
        );
        Ok(())
    }

    fn accept_inbound(&mut self, peer: &str, first: &[u8]) -> Result<Inbound> {
        let p = parse(first)?;
        if p.kind != 0 {
            return Err(err("a first message must open a session"));
        }
        let (olm_key, ct) = p.opener.split_at(OLM_KEY);
        let slot = self
            .pending
            .iter()
            .position(|k| k.olm_one_time_key == olm_key)
            .ok_or_else(|| err("unknown or spent one-time key"))?;
        let dk = x_wing::DecapsulationKey::from(self.pending[slot].secret);
        let ct = x_wing::Ciphertext::try_from(ct).map_err(|_| err("bad X-Wing ciphertext"))?;
        let shared = dk.decapsulate(&ct);
        let (theirs, ours) = derive(&shared, &self.olm.identity_key(), olm_key, &ct);
        let inner = open(&theirs, &p)?;
        let inbound = self.olm.accept_inbound(peer, &inner)?;
        // Spent, with Olm's one-time key.
        self.pending.remove(slot);
        self.links.insert(
            peer.to_string(),
            Link {
                send: ours,
                recv: theirs,
                opener: None,
            },
        );
        Ok(inbound)
    }

    fn encrypt(&mut self, peer: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.link(peer)?;
        let inner = self.olm.encrypt(peer, plaintext)?;
        let link = self.link(peer)?;
        let kind = inner[0];
        let opener: &[u8] = match (kind, &link.opener) {
            (0, Some(o)) => o,
            (0, None) => return Err(err("opening message without an opener")),
            _ => &[],
        };
        seal(&link.send, kind, opener, &inner)
    }

    fn decrypt(&mut self, peer: &str, message: &[u8]) -> Result<Vec<u8>> {
        let p = parse(message)?;
        let inner = open(&self.link(peer)?.recv, &p)?;
        let plaintext = self.olm.decrypt(peer, &inner)?;
        // A reply means the peer has the session: stop sending the opener.
        if let Some(link) = self.links.get_mut(peer) {
            link.opener = None;
        }
        Ok(plaintext)
    }

    fn forget(&mut self, peer: &str) {
        self.olm.forget(peer);
        self.links.remove(peer);
    }
}

mod opt_b64 {
    use super::B64;
    use base64::Engine;
    use serde::{de, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => s.serialize_some(&B64.encode(b)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| B64.decode(s).map_err(de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (HybridCrypto, HybridCrypto, Vec<u8>) {
        let mut alice = HybridCrypto::generate().unwrap();
        let mut bob = HybridCrypto::generate().unwrap();
        let otk = bob.new_one_time_key();
        assert_eq!(otk.len(), ONE_TIME_KEY_SIZE);
        alice
            .open_outbound("bob", &bob.identity_key(), &otk)
            .unwrap();
        (alice, bob, otk)
    }

    #[test]
    fn sessions_survive_a_pickle_round_trip_in_both_directions() {
        let (mut alice, mut bob, _) = pair();
        let first = alice.encrypt("bob", b"hello").unwrap();
        assert_eq!(first[0], 0, "the first message opens the session");
        assert!(first.len() > OPENER);
        let inbound = bob.accept_inbound("alice", &first).unwrap();
        assert_eq!(inbound.plaintext, b"hello");
        assert_eq!(inbound.identity_key, alice.identity_key());

        // The one-time keys, Olm's and X-Wing's, are spent.
        assert!(bob.accept_inbound("mallory", &first).is_err());

        let mut alice = HybridCrypto::restore(&alice.pickle().unwrap()).unwrap();
        let mut bob = HybridCrypto::restore(&bob.pickle().unwrap()).unwrap();
        let reply = bob.encrypt("alice", b"hi back").unwrap();
        assert_eq!(reply[0], 1);
        assert_eq!(alice.decrypt("bob", &reply).unwrap(), b"hi back");
        let next = alice.encrypt("bob", b"again").unwrap();
        assert_eq!(next[0], 1, "no opener once the peer has replied");
        assert_eq!(bob.decrypt("alice", &next).unwrap(), b"again");

        bob.forget("alice");
        assert!(bob.decrypt("alice", &next).is_err());
    }

    #[test]
    fn opening_messages_before_a_reply_all_carry_the_opener() {
        let (mut alice, mut bob, _) = pair();
        let a = alice.encrypt("bob", b"a").unwrap();
        let b = alice.encrypt("bob", b"b").unwrap();
        assert_eq!((a[0], b[0]), (0, 0));
        assert_eq!(a[1..1 + OPENER], b[1..1 + OPENER]);
        assert_eq!(bob.accept_inbound("alice", &a).unwrap().plaintext, b"a");
        assert_eq!(bob.decrypt("alice", &b).unwrap(), b"b");
    }

    #[test]
    fn any_change_to_the_post_quantum_part_is_rejected() {
        let (mut alice, mut bob, _) = pair();
        let first = alice.encrypt("bob", b"hello").unwrap();
        // A flipped bit in the X-Wing ciphertext, the sealed body, or the
        // kind byte.
        for pos in [1 + OLM_KEY + 10, first.len() - 5] {
            let mut m = first.clone();
            m[pos] ^= 1;
            assert!(bob.accept_inbound("alice", &m).is_err(), "byte {pos}");
        }
        let mut m = first.clone();
        m[0] = 1;
        assert!(bob.accept_inbound("alice", &m).is_err());
        // The untouched message still opens: failures spent nothing.
        assert_eq!(
            bob.accept_inbound("alice", &first).unwrap().plaintext,
            b"hello"
        );
    }

    #[test]
    fn a_bare_olm_message_is_not_accepted() {
        let (_, mut bob, otk) = pair();
        let mut olm_alice = OlmCrypto::generate().unwrap();
        olm_alice
            .open_outbound("bob", &bob.identity_key(), &otk[..OLM_KEY])
            .unwrap();
        let first = olm_alice.encrypt("bob", b"hello").unwrap();
        assert!(bob.accept_inbound("alice", &first).is_err());
    }

    #[test]
    fn the_oldest_unanswered_card_expires_after_max_pending_newer_ones() {
        let mut bob = HybridCrypto::generate().unwrap();
        let old = bob.new_one_time_key();
        let recent: Vec<Vec<u8>> = (0..MAX_PENDING).map(|_| bob.new_one_time_key()).collect();
        let answer = |key: &[u8]| {
            let mut alice = HybridCrypto::generate().unwrap();
            alice
                .open_outbound("bob", &bob.identity_key(), key)
                .unwrap();
            alice.encrypt("bob", b"hi").unwrap()
        };
        let (stale, fresh) = (answer(&old), answer(&recent[0]));
        assert!(bob.accept_inbound("old", &stale).is_err());
        assert_eq!(bob.accept_inbound("new", &fresh).unwrap().plaintext, b"hi");
    }

    #[test]
    fn a_classical_card_is_refused_not_downgraded() {
        let mut alice = HybridCrypto::generate().unwrap();
        let mut bob = OlmCrypto::generate().unwrap();
        let otk = bob.new_one_time_key();
        assert!(alice
            .open_outbound("bob", &bob.identity_key(), &otk)
            .is_err());
    }

    #[test]
    fn the_layer_key_differs_by_direction_and_session() {
        let (mut alice, mut bob, _) = pair();
        let first = alice.encrypt("bob", b"x").unwrap();
        bob.accept_inbound("alice", &first).unwrap();
        let (a, b) = (alice.link("bob").unwrap(), bob.link("alice").unwrap());
        assert_eq!(a.send, b.recv);
        assert_eq!(a.recv, b.send);
        assert_ne!(a.send, a.recv);

        let (alice2, _, _) = pair();
        assert_ne!(alice2.link("bob").unwrap().send, a.send);
    }
}
