//! [`SessionCrypto`] over vodozemac's Olm: a Curve25519 identity key, one-time
//! keys for cards, and one double-ratchet session per contact.
//!
//! Session messages travel as `type (1 byte) ‖ body`, the type being Olm's
//! (0 opening "pre-key" message, 1 normal message). The pickle is the JSON of
//! vodozemac's own serde pickles; the caller seals it.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use vodozemac::olm::{Account, AccountPickle, OlmMessage, Session, SessionConfig, SessionPickle};
use vodozemac::Curve25519PublicKey;

use crate::crypto::{Inbound, SessionCrypto};
use crate::{Error, Result};

pub struct OlmCrypto {
    account: Account,
    sessions: BTreeMap<String, Session>,
}

#[derive(Serialize, Deserialize)]
struct Pickle {
    account: AccountPickle,
    sessions: BTreeMap<String, SessionPickle>,
}

fn session_err(e: impl std::fmt::Display) -> Error {
    Error::Session(e.to_string())
}

fn public_key(bytes: &[u8], what: &str) -> Result<Curve25519PublicKey> {
    Curve25519PublicKey::from_slice(bytes).map_err(|e| Error::Session(format!("{what}: {e}")))
}

fn encode(message: &OlmMessage) -> Vec<u8> {
    let (kind, body) = message.to_parts();
    let mut out = Vec::with_capacity(body.len() + 1);
    out.push(kind as u8);
    out.extend_from_slice(&body);
    out
}

fn decode(bytes: &[u8]) -> Result<OlmMessage> {
    let (kind, body) = bytes
        .split_first()
        .ok_or_else(|| Error::Session("empty message".into()))?;
    OlmMessage::from_parts(*kind as usize, body).map_err(session_err)
}

impl OlmCrypto {
    fn session(&mut self, peer: &str) -> Result<&mut Session> {
        self.sessions
            .get_mut(peer)
            .ok_or_else(|| Error::Session(format!("no session with {peer}")))
    }
}

impl SessionCrypto for OlmCrypto {
    fn generate() -> Result<Self> {
        Ok(Self {
            account: Account::new(),
            sessions: BTreeMap::new(),
        })
    }

    fn restore(pickle: &[u8]) -> Result<Self> {
        let p: Pickle = serde_json::from_slice(pickle)
            .map_err(|e| Error::Storage(format!("session pickle: {e}")))?;
        Ok(Self {
            account: Account::from_pickle(p.account),
            sessions: p
                .sessions
                .into_iter()
                .map(|(k, v)| (k, Session::from_pickle(v)))
                .collect(),
        })
    }

    fn pickle(&self) -> Result<Vec<u8>> {
        let p = Pickle {
            account: self.account.pickle(),
            sessions: self
                .sessions
                .iter()
                .map(|(k, s)| (k.clone(), s.pickle()))
                .collect(),
        };
        serde_json::to_vec(&p).map_err(|e| Error::Storage(e.to_string()))
    }

    fn identity_key(&self) -> Vec<u8> {
        self.account.curve25519_key().to_vec()
    }

    fn new_one_time_key(&mut self) -> Vec<u8> {
        let created = self.account.generate_one_time_keys(1).created;
        self.account.mark_keys_as_published();
        created
            .first()
            .expect("generating one key yields one key")
            .to_vec()
    }

    fn open_outbound(
        &mut self,
        peer: &str,
        identity_key: &[u8],
        one_time_key: &[u8],
    ) -> Result<()> {
        let session = self
            .account
            .create_outbound_session(
                SessionConfig::version_1(),
                public_key(identity_key, "identity key")?,
                public_key(one_time_key, "one-time key")?,
            )
            .map_err(session_err)?;
        self.sessions.insert(peer.to_string(), session);
        Ok(())
    }

    fn accept_inbound(&mut self, peer: &str, first: &[u8]) -> Result<Inbound> {
        let OlmMessage::PreKey(m) = decode(first)? else {
            return Err(Error::Session("a first message must open a session".into()));
        };
        let identity = m.identity_key();
        let created = self
            .account
            .create_inbound_session(SessionConfig::version_1(), identity, &m)
            .map_err(session_err)?;
        self.sessions.insert(peer.to_string(), created.session);
        Ok(Inbound {
            identity_key: identity.to_vec(),
            plaintext: created.plaintext,
        })
    }

    fn encrypt(&mut self, peer: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        let message = self
            .session(peer)?
            .encrypt(plaintext)
            .map_err(session_err)?;
        Ok(encode(&message))
    }

    fn decrypt(&mut self, peer: &str, message: &[u8]) -> Result<Vec<u8>> {
        let message = decode(message)?;
        self.session(peer)?.decrypt(&message).map_err(session_err)
    }

    fn forget(&mut self, peer: &str) {
        self.sessions.remove(peer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_survive_a_pickle_round_trip_in_both_directions() {
        let mut alice = OlmCrypto::generate().unwrap();
        let mut bob = OlmCrypto::generate().unwrap();
        let otk = bob.new_one_time_key();
        alice
            .open_outbound("bob", &bob.identity_key(), &otk)
            .unwrap();
        let first = alice.encrypt("bob", b"hello").unwrap();
        assert_eq!(first[0], 0, "the first message opens the session");
        let inbound = bob.accept_inbound("alice", &first).unwrap();
        assert_eq!(inbound.plaintext, b"hello");
        assert_eq!(inbound.identity_key, alice.identity_key());

        // The one-time key is spent: the same opening message cannot start a
        // second session.
        assert!(bob.accept_inbound("mallory", &first).is_err());

        let mut alice = OlmCrypto::restore(&alice.pickle().unwrap()).unwrap();
        let mut bob = OlmCrypto::restore(&bob.pickle().unwrap()).unwrap();
        let reply = bob.encrypt("alice", b"hi back").unwrap();
        assert_eq!(alice.decrypt("bob", &reply).unwrap(), b"hi back");
        let next = alice.encrypt("bob", b"again").unwrap();
        assert_eq!(bob.decrypt("alice", &next).unwrap(), b"again");

        bob.forget("alice");
        assert!(bob.decrypt("alice", &next).is_err());
    }
}
