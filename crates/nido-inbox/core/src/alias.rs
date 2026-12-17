//! Alias addresses, the gateway's routing table, and the client's alias
//! records.
//!
//! An alias is `<adjective>-<animal>-<NN>@<mail domain>`, e.g.
//! `quiet-otter-42@mail.nido.fyi`. Every user's aliases share one mail domain,
//! so aliases cannot be linked to each other or to a name by their shape.
//!
//! The gateway's routing table maps an alias's local part to a [`Route`]: the
//! mailbox id and the public key, nothing else. It never holds the Nido name,
//! so a leak of the table cannot tie aliases to people.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::mailbox::MailboxId;
use crate::rng::CryptoRng;
use crate::seal::AliasPublicKey;
use crate::{Error, Result};

const ADJECTIVES: [&str; 64] = [
    "amber", "brave", "bright", "calm", "clever", "cosy", "crisp", "curly", "dapper", "eager",
    "early", "fair", "fancy", "fond", "gentle", "glad", "golden", "grand", "happy", "hazel",
    "honest", "humble", "jolly", "keen", "kind", "lively", "lucky", "mellow", "merry", "misty",
    "modest", "neat", "nimble", "noble", "patient", "plucky", "polite", "proud", "quick", "quiet",
    "rapid", "rosy", "rustic", "sandy", "shiny", "silent", "silver", "simple", "sleepy", "smooth",
    "snowy", "sunny", "swift", "tidy", "tiny", "upbeat", "velvet", "vivid", "warm", "wild",
    "windy", "wise", "witty", "zesty",
];

const ANIMALS: [&str; 64] = [
    "alpaca", "badger", "beaver", "bison", "bobcat", "camel", "cheetah", "condor", "corgi",
    "coyote", "crane", "dingo", "dolphin", "donkey", "eagle", "egret", "falcon", "ferret", "finch",
    "fox", "gecko", "gibbon", "gopher", "heron", "hippo", "ibex", "iguana", "jackal", "koala",
    "lemur", "lynx", "magpie", "marmot", "mink", "moose", "newt", "ocelot", "orca", "osprey",
    "otter", "owl", "panda", "pelican", "penguin", "puffin", "quail", "rabbit", "raven", "robin",
    "salmon", "seal", "sparrow", "stoat", "swan", "tapir", "tiger", "toucan", "turtle", "walrus",
    "weasel", "whale", "wombat", "wren", "yak",
];

/// The longest local part the gateway accepts.
pub const MAX_LOCAL_LEN: usize = 64;

/// A normalised `local@domain` address on the shared mail domain.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AliasAddress {
    local: String,
    domain: String,
}

impl AliasAddress {
    /// Parse and normalise an envelope recipient, requiring `mail_domain`.
    /// Lower-cases, drops surrounding angle brackets and whitespace, and
    /// refuses plus-addressing, quoting, and anything but `[a-z0-9-]` in the
    /// local part.
    pub fn parse(address: &str, mail_domain: &str) -> Result<Self> {
        let cleaned = address
            .trim()
            .trim_start_matches('<')
            .trim_end_matches('>')
            .to_ascii_lowercase();
        let invalid = || Error::InvalidAddress(cleaned.clone());
        let (local, domain) = cleaned.rsplit_once('@').ok_or_else(invalid)?;
        if domain != mail_domain.to_ascii_lowercase() {
            return Err(invalid());
        }
        if !is_valid_local(local) {
            return Err(invalid());
        }
        Ok(Self {
            local: local.to_string(),
            domain: domain.to_string(),
        })
    }

    /// A new random alias on `mail_domain`.
    pub fn generate(rng: &mut impl CryptoRng, mail_domain: &str) -> Self {
        let mut pick = |n: u32| -> u32 {
            // Rejection sampling keeps the choice uniform.
            let zone = u32::MAX - (u32::MAX % n);
            loop {
                let v = rng.next_u32();
                if v < zone {
                    return v % n;
                }
            }
        };
        let adjective = ADJECTIVES[pick(ADJECTIVES.len() as u32) as usize];
        let animal = ANIMALS[pick(ANIMALS.len() as u32) as usize];
        let number = 10 + pick(90);
        Self {
            local: format!("{adjective}-{animal}-{number}"),
            domain: mail_domain.to_ascii_lowercase(),
        }
    }

    pub fn local(&self) -> &str {
        &self.local
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The bytes sealed envelopes bind as associated data.
    pub fn aad(&self) -> Vec<u8> {
        self.to_string().into_bytes()
    }
}

impl std::fmt::Display for AliasAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}@{}", self.local, self.domain)
    }
}

/// A local part the gateway will route: 1 to 64 of `[a-z0-9-]`, not starting
/// or ending with a dash.
pub fn is_valid_local(local: &str) -> bool {
    !local.is_empty()
        && local.len() <= MAX_LOCAL_LEN
        && !local.starts_with('-')
        && !local.ends_with('-')
        && local
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AliasStatus {
    Active,
    Revoked,
}

/// One row of the gateway's routing table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    pub mailbox_id: MailboxId,
    pub public_key: AliasPublicKey,
    pub status: AliasStatus,
}

/// The gateway's routing table. In the Worker it is a Durable Object; here an
/// in-memory map for tests and the offline demo.
pub trait RouteTable {
    fn lookup(&self, local: &str) -> Option<Route>;
    /// Add an alias. An existing alias, active or revoked, is
    /// [`Error::Conflict`]: revoked names are never reissued.
    fn insert(&mut self, local: &str, route: Route) -> Result<()>;
    /// Mark an alias revoked; its mail bounces from now on.
    fn revoke(&mut self, local: &str) -> Result<()>;
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct MemoryRouteTable {
    routes: HashMap<String, Route>,
}

impl RouteTable for MemoryRouteTable {
    fn lookup(&self, local: &str) -> Option<Route> {
        self.routes.get(local).cloned()
    }

    fn insert(&mut self, local: &str, route: Route) -> Result<()> {
        if !is_valid_local(local) {
            return Err(Error::InvalidAddress(local.to_string()));
        }
        if self.routes.contains_key(local) {
            return Err(Error::Conflict);
        }
        self.routes.insert(local.to_string(), route);
        Ok(())
    }

    fn revoke(&mut self, local: &str) -> Result<()> {
        let route = self.routes.get_mut(local).ok_or(Error::UnknownAlias)?;
        route.status = AliasStatus::Revoked;
        Ok(())
    }
}

/// What the user's own devices remember about an alias. Kept in the sealed
/// local state ([`crate::state`]), never on the gateway.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasRecord {
    pub address: AliasAddress,
    pub mailbox_id: MailboxId,
    /// Optional note: who this alias was given to.
    #[serde(default)]
    pub label: Option<String>,
    pub created_at: u64,
    pub status: AliasStatus,
    /// The highest sequence number already read from the relay.
    #[serde(default)]
    pub read_up_to: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::rng_from_seed;

    #[test]
    fn generated_aliases_have_the_word_shape() {
        let mut rng = rng_from_seed([9; 32]);
        for _ in 0..200 {
            let a = AliasAddress::generate(&mut rng, "mail.nido.fyi");
            let parts: Vec<_> = a.local().split('-').collect();
            assert_eq!(parts.len(), 3, "{a}");
            assert!(ADJECTIVES.contains(&parts[0]));
            assert!(ANIMALS.contains(&parts[1]));
            let n: u32 = parts[2].parse().unwrap();
            assert!((10..100).contains(&n));
            assert_eq!(
                AliasAddress::parse(&a.to_string(), "mail.nido.fyi").unwrap(),
                a
            );
        }
    }

    #[test]
    fn parse_normalises_and_refuses_foreign_domains() {
        let a = AliasAddress::parse(" <Quiet-Otter-42@MAIL.nido.fyi> ", "mail.nido.fyi").unwrap();
        assert_eq!(a.to_string(), "quiet-otter-42@mail.nido.fyi");
        for bad in [
            "quiet-otter-42@nido.fyi",
            "quiet-otter-42@mail.nido.fyi.evil.com",
            "quiet+otter@mail.nido.fyi",
            "\"q\"@mail.nido.fyi",
            "@mail.nido.fyi",
            "-x@mail.nido.fyi",
            "no-at-sign",
        ] {
            assert!(AliasAddress::parse(bad, "mail.nido.fyi").is_err(), "{bad}");
        }
    }

    #[test]
    fn route_table_never_reissues_a_revoked_alias() {
        let mut t = MemoryRouteTable::default();
        let route = Route {
            mailbox_id: MailboxId::from_bytes([1; 32]),
            public_key: AliasPublicKey([2; 32]),
            status: AliasStatus::Active,
        };
        t.insert("quiet-otter-42", route.clone()).unwrap();
        assert_eq!(
            t.insert("quiet-otter-42", route.clone()),
            Err(Error::Conflict)
        );
        t.revoke("quiet-otter-42").unwrap();
        assert_eq!(
            t.lookup("quiet-otter-42").unwrap().status,
            AliasStatus::Revoked
        );
        assert_eq!(t.insert("quiet-otter-42", route), Err(Error::Conflict));
        assert_eq!(t.revoke("nobody"), Err(Error::UnknownAlias));
    }

    #[test]
    fn route_serialises_to_mailbox_and_key_only() {
        let route = Route {
            mailbox_id: MailboxId::from_bytes([1; 32]),
            public_key: AliasPublicKey([2; 32]),
            status: AliasStatus::Active,
        };
        let v: serde_json::Value = serde_json::to_value(&route).unwrap();
        let mut keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["mailbox_id", "public_key", "status"]);
    }
}
