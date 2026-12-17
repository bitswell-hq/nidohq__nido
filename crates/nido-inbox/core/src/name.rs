//! Name records: where to write to someone, published next to their Nido name.
//!
//! A name record is public. It names a relay, a mailbox on it, the key mail to
//! that mailbox is sealed to, and how to get to write: either a write token
//! anyone holding the record may use (an open mailbox), or the contract that
//! holds the mailbox's write grants (a gated mailbox: the owner hands each
//! contact a token of their own, grants it on chain, and can revoke it). The account publishes it on chain (`contracts/inbox-record`), so a
//! sender who knows only the name can look it up and write, with no card
//! exchanged first.
//!
//! Each name gets its own mailbox (random id, kept in the local state). Its
//! keys come from the root key like an alias's: the HPKE key pair and the read
//! token use the alias labels with the mailbox id, and the write token uses
//! `nido-inbox/v1/name-write` ‖ mailbox id. Publishing a new mailbox replaces
//! the old record; the old write token then reaches a mailbox nobody reads.
//!
//! Mail to a name is sealed with associated data `nido-inbox/v1/name/` ‖ name,
//! so an envelope written to one name does not open as mail to another.

use serde::{Deserialize, Serialize};

use crate::alias::AliasStatus;
use crate::derive::{alias_keypair, expand_for};
use crate::keys::RootKey;
use crate::mailbox::{MailboxId, Token, TokenHash};
use crate::seal::AliasPublicKey;
use crate::{Error, Result, PROTOCOL_LABEL};

/// The record format version.
pub const NAME_RECORD_VERSION: u32 = 1;

/// The most a record may hold, as the contract enforces.
pub const MAX_RECORD_BYTES: usize = 1024;

/// Nido names: 1 to 15 of a-z and 0-9, starting with a letter (the name
/// registry's rule).
pub fn is_valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    (1..=15).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

/// What a name publishes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NameRecord {
    pub v: u32,
    pub name: String,
    pub relay: String,
    pub mailbox: MailboxId,
    pub public_key: AliasPublicKey,
    /// An open mailbox: lets anyone holding the record write (never read).
    #[serde(default, skip_serializing_if = "Option::is_none", with = "token_hex")]
    pub write_token: Option<Token>,
    /// A gated mailbox: the contract (`C...`) holding its write grants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<String>,
}

// Token is a secret and has no PartialEq of its own; records compare by bytes.
impl PartialEq for NameRecord {
    fn eq(&self, other: &Self) -> bool {
        self.v == other.v
            && self.name == other.name
            && self.relay == other.relay
            && self.mailbox == other.mailbox
            && self.public_key == other.public_key
            && self.write_token.as_ref().map(Token::as_bytes)
                == other.write_token.as_ref().map(Token::as_bytes)
            && self.grants == other.grants
    }
}

impl Eq for NameRecord {}

mod token_hex {
    use serde::{de::Error as _, Deserialize, Deserializer, Serializer};

    use crate::mailbox::Token;

    pub fn serialize<S: Serializer>(t: &Option<Token>, s: S) -> Result<S::Ok, S::Error> {
        match t {
            Some(t) => s.serialize_str(&t.to_hex()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Token>, D::Error> {
        let s = String::deserialize(d)?;
        Token::from_hex(&s)
            .map(Some)
            .map_err(|_| D::Error::custom("write token"))
    }
}

impl NameRecord {
    /// The record for `name`'s open mailbox.
    pub fn new(root: &RootKey, name: &str, relay: &str, mailbox: &MailboxId) -> Result<Self> {
        if !is_valid_name(name) {
            return Err(Error::Malformed("name"));
        }
        Ok(Self {
            v: NAME_RECORD_VERSION,
            name: name.into(),
            relay: relay.into(),
            mailbox: *mailbox,
            public_key: alias_keypair(root, mailbox).public,
            write_token: Some(name_write_token(root, mailbox)),
            grants: None,
        })
    }

    /// The record for `name`'s gated mailbox, whose write grants live in
    /// `grants` (a contract address).
    pub fn gated(
        root: &RootKey,
        name: &str,
        relay: &str,
        mailbox: &MailboxId,
        grants: &str,
    ) -> Result<Self> {
        let mut record = Self::new(root, name, relay, mailbox)?;
        record.write_token = None;
        record.grants = Some(grants.into());
        Ok(record)
    }

    /// The bytes published on chain: compact JSON, fields in the order above.
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("a record serialises")
    }

    /// Parse and check a published record.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(Error::Malformed("name record too large"));
        }
        let record: Self =
            serde_json::from_slice(bytes).map_err(|_| Error::Malformed("name record"))?;
        if record.v != NAME_RECORD_VERSION {
            return Err(Error::Malformed("name record version"));
        }
        if !is_valid_name(&record.name) {
            return Err(Error::Malformed("name"));
        }
        if record.write_token.is_some() == record.grants.is_some() {
            return Err(Error::Malformed(
                "name record: needs a write token or grants, not both",
            ));
        }
        Ok(record)
    }

    /// The associated data mail to this name is sealed with.
    pub fn aad(&self) -> Vec<u8> {
        name_aad(&self.name)
    }
}

/// The associated data mail to `name` is sealed with.
pub fn name_aad(name: &str) -> Vec<u8> {
    format!("{PROTOCOL_LABEL}/name/{name}").into_bytes()
}

/// The write token a name's record publishes.
pub fn name_write_token(root: &RootKey, mailbox: &MailboxId) -> Token {
    Token::from_bytes(expand_for(root, "name-write", mailbox.as_bytes()))
}

/// A name this device publishes a mailbox for. Kept in the local state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameMailbox {
    pub name: String,
    pub mailbox_id: MailboxId,
    pub relay: String,
    pub created_at: u64,
    pub status: AliasStatus,
    #[serde(default)]
    pub read_up_to: u64,
    /// A gated mailbox: the contract holding its write grants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<String>,
    /// The writers granted so far (gated mailboxes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub writers: Vec<GrantedWriter>,
}

/// A contact handed a write token for a gated mailbox. The token itself is
/// not kept: only its hash, which is what the grant on chain names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantedWriter {
    pub label: String,
    pub token_hash: TokenHash,
    pub created_at: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::derive::mailbox_read_token;
    use crate::rng::rng_from_seed;
    use crate::seal::{HpkeSealer, MailSealer};

    fn fixture() -> (RootKey, MailboxId, NameRecord) {
        let mut rng = rng_from_seed([9; 32]);
        let root = RootKey::generate(&mut rng);
        let mailbox = MailboxId::generate(&mut rng);
        let record = NameRecord::new(&root, "willem", "http://relay", &mailbox).unwrap();
        (root, mailbox, record)
    }

    #[test]
    fn a_record_round_trips_and_seals_to_the_owner() {
        let (root, mailbox, record) = fixture();
        let parsed = NameRecord::from_bytes(&record.to_bytes()).unwrap();
        assert_eq!(parsed, record);

        let mut rng = rng_from_seed([3; 32]);
        let sealed = HpkeSealer
            .seal(&parsed.public_key, &parsed.aad(), b"hi", &mut rng)
            .unwrap();
        let pair = alias_keypair(&root, &mailbox);
        assert_eq!(
            HpkeSealer
                .open(&pair.secret, &name_aad("willem"), &sealed)
                .unwrap(),
            b"hi"
        );
        // Bound to the name: the same envelope does not open as mail to another.
        assert!(HpkeSealer
            .open(&pair.secret, &name_aad("someone"), &sealed)
            .is_err());
    }

    #[test]
    fn the_write_token_is_not_the_read_token() {
        let (root, mailbox, record) = fixture();
        assert_ne!(
            record.write_token.unwrap().as_bytes(),
            mailbox_read_token(&root, &mailbox).as_bytes()
        );
    }

    #[test]
    fn bad_records_are_refused() {
        let (_, _, record) = fixture();
        let mut v2 = record.clone();
        v2.v = 2;
        assert!(NameRecord::from_bytes(&v2.to_bytes()).is_err());
        let mut bad = record.clone();
        bad.name = "Willem".into();
        assert!(NameRecord::from_bytes(&bad.to_bytes()).is_err());
        assert!(NameRecord::from_bytes(b"not json").is_err());
        assert!(NameRecord::from_bytes(&[b' '; MAX_RECORD_BYTES + 1]).is_err());
    }

    #[test]
    fn a_gated_record_names_its_grants_and_no_token() {
        let (root, mailbox, open) = fixture();
        let c = "CA5WWZA4DQPGP7QZC4SEV6RLORMCNLEFUOR3JZ2EWNNZBIKTVLX4JG6Q";
        let gated = NameRecord::gated(&root, "willem", "http://relay", &mailbox, c).unwrap();
        let text = String::from_utf8(gated.to_bytes()).unwrap();
        assert!(text.contains(c) && !text.contains("write_token"), "{text}");
        assert_eq!(NameRecord::from_bytes(&gated.to_bytes()).unwrap(), gated);
        assert_eq!(gated.public_key, open.public_key);
        let mut both = gated.clone();
        both.write_token = open.write_token.clone();
        assert!(NameRecord::from_bytes(&both.to_bytes()).is_err());
        let mut neither = gated;
        neither.grants = None;
        assert!(NameRecord::from_bytes(&neither.to_bytes()).is_err());
    }

    #[test]
    fn names_follow_the_registry_rule() {
        for ok in ["a", "willem", "alice42", "abcdefghijklmno"] {
            assert!(is_valid_name(ok), "{ok}");
        }
        for bad in ["", "1alice", "Alice", "alice-bob", "abcdefghijklmnop", "é"] {
            assert!(!is_valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn a_record_fits_the_contract_limit() {
        let (_, _, record) = fixture();
        assert!(record.to_bytes().len() < MAX_RECORD_BYTES / 2);
    }
}
