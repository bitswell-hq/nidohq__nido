#![no_std]
//! Inbox records next to Nido names.
//!
//! An account publishes one small record (opaque bytes; the inbox's
//! `NameRecord` JSON, see `spec/inbox-records.md`, "Name records") saying where its contact
//! mailbox is and which key to seal to. Anyone can then look a contact up by
//! Nido name: [`Contract::lookup`] asks the name registry pinned at
//! construction who owns the name and returns that owner's record.
//!
//! The record is keyed by the owner's address, not by the name, so it follows
//! the account: transferring or releasing a name changes what the name
//! resolves to, never whose record is returned for an address.
//!
//! **Write grants.** A gated mailbox takes mail only from writers its owner
//! has granted. The owner gives each contact their own write token and
//! records `sha256(token)` here with [`Contract::grant`]; the relay accepts a
//! write only while that grant's ledger entry exists
//! (`Key::Grant(mailbox, token_hash)`, persistent storage), and
//! [`Contract::revoke`] removes it, which stops that contact's delivery and
//! nobody else's. The first grant binds the mailbox to its owner, so nobody
//! else can grant themselves into it.

use soroban_sdk::{
    contract, contractclient, contractimpl, contracttype, Address, Bytes, BytesN, Env, String,
};

/// The most a record may hold. A v1 record is about 300 bytes.
pub const MAX_RECORD_BYTES: u32 = 1024;

/// About 30 days of 5-second ledgers.
const TTL_THRESHOLD: u32 = 518_400;
const TTL_EXTEND_TO: u32 = 518_400;

/// The one call this contract makes on the name registry
/// (`contracts/name-registry`).
#[contractclient(name = "NameRegistryClient")]
pub trait NameRegistry {
    fn resolve(e: Env, name: String) -> Option<Address>;
}

#[contracttype]
#[derive(Clone)]
pub enum Key {
    Registry,
    Record(Address),
    /// Who grants writes to a mailbox: set by its first grant.
    MailboxOwner(BytesN<32>),
    /// A live write grant: `(mailbox id, sha256 of the writer's token)`.
    /// The relay reads this entry directly; its value is the owner.
    Grant(BytesN<32>, BytesN<32>),
}

fn bump(e: &Env, key: &Key) {
    e.storage()
        .persistent()
        .extend_ttl(key, TTL_THRESHOLD, TTL_EXTEND_TO);
}

fn check_mailbox_owner(e: &Env, owner: &Address, mailbox: &BytesN<32>) {
    let key = Key::MailboxOwner(mailbox.clone());
    match e.storage().persistent().get::<_, Address>(&key) {
        Some(bound) => assert!(bound == *owner, "mailbox belongs to another owner"),
        None => e.storage().persistent().set(&key, owner),
    }
    bump(e, &key);
}

#[contract]
pub struct Contract;

#[contractimpl]
impl Contract {
    /// Pin the name registry that [`Contract::lookup`] trusts. There is no
    /// admin: a different registry means a new deployment.
    pub fn __constructor(e: Env, registry: Address) {
        e.storage().instance().set(&Key::Registry, &registry);
    }

    /// The name registry this contract resolves names with.
    pub fn registry(e: Env) -> Address {
        e.storage()
            .instance()
            .get(&Key::Registry)
            .expect("constructed with a registry")
    }

    /// Publish or replace `owner`'s record. The owner must authorize.
    pub fn set(e: Env, owner: Address, record: Bytes) {
        owner.require_auth();
        let len = record.len();
        assert!(
            (1..=MAX_RECORD_BYTES).contains(&len),
            "record must be 1 to 1024 bytes"
        );
        let key = Key::Record(owner);
        e.storage().persistent().set(&key, &record);
        e.storage()
            .persistent()
            .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
        e.storage()
            .instance()
            .extend_ttl(TTL_THRESHOLD, TTL_EXTEND_TO);
    }

    /// Remove `owner`'s record. The owner must authorize.
    pub fn clear(e: Env, owner: Address) {
        owner.require_auth();
        e.storage().persistent().remove(&Key::Record(owner));
    }

    /// `owner`'s record, if it published one.
    pub fn get(e: Env, owner: Address) -> Option<Bytes> {
        e.storage().persistent().get(&Key::Record(owner))
    }

    /// Look a contact up by Nido name: the name's owner and its record.
    /// `None` when the name is not registered or its owner has no record.
    pub fn lookup(e: Env, name: String) -> Option<(Address, Bytes)> {
        let registry = Self::registry(e.clone());
        let owner = NameRegistryClient::new(&e, &registry).resolve(&name)?;
        let record = Self::get(e, owner.clone())?;
        Some((owner, record))
    }

    /// Let the holder of the token hashing to `token_hash` write to
    /// `mailbox`. The owner must authorize; the first grant binds the mailbox
    /// to them.
    pub fn grant(e: Env, owner: Address, mailbox: BytesN<32>, token_hash: BytesN<32>) {
        owner.require_auth();
        check_mailbox_owner(&e, &owner, &mailbox);
        let key = Key::Grant(mailbox, token_hash);
        e.storage().persistent().set(&key, &owner);
        bump(&e, &key);
    }

    /// Withdraw a grant: the relay refuses that token from now on. The owner
    /// must authorize.
    pub fn revoke(e: Env, owner: Address, mailbox: BytesN<32>, token_hash: BytesN<32>) {
        owner.require_auth();
        let bound: Option<Address> = e
            .storage()
            .persistent()
            .get(&Key::MailboxOwner(mailbox.clone()));
        assert!(bound == Some(owner), "not the mailbox's owner");
        e.storage()
            .persistent()
            .remove(&Key::Grant(mailbox, token_hash));
    }

    /// Whether the token hashing to `token_hash` may write to `mailbox`.
    pub fn is_granted(e: Env, mailbox: BytesN<32>, token_hash: BytesN<32>) -> bool {
        e.storage()
            .persistent()
            .has(&Key::Grant(mailbox, token_hash))
    }

    /// Keep `owner`'s record alive. Anyone may pay for it.
    pub fn extend_ttl(e: Env, owner: Address) {
        let key = Key::Record(owner);
        if e.storage().persistent().has(&key) {
            e.storage()
                .persistent()
                .extend_ttl(&key, TTL_THRESHOLD, TTL_EXTEND_TO);
        }
    }
}

#[cfg(test)]
mod test {
    extern crate std;

    use super::*;
    use soroban_sdk::testutils::{Address as _, AuthorizedFunction, AuthorizedInvocation};
    use soroban_sdk::{contract, contractimpl, IntoVal, Map, Symbol};

    /// A stand-in for the name registry: `resolve` only.
    #[contract]
    struct MockRegistry;

    #[contractimpl]
    impl MockRegistry {
        pub fn add(e: Env, name: String, owner: Address) {
            let mut names: Map<String, Address> = e
                .storage()
                .instance()
                .get(&Symbol::new(&e, "names"))
                .unwrap_or(Map::new(&e));
            names.set(name, owner);
            e.storage()
                .instance()
                .set(&Symbol::new(&e, "names"), &names);
        }

        pub fn resolve(e: Env, name: String) -> Option<Address> {
            let names: Map<String, Address> = e
                .storage()
                .instance()
                .get(&Symbol::new(&e, "names"))
                .unwrap_or(Map::new(&e));
            names.get(name)
        }
    }

    fn setup() -> (Env, ContractClient<'static>, MockRegistryClient<'static>) {
        let e = Env::default();
        let registry_id = e.register(MockRegistry, ());
        let id = e.register(Contract, (registry_id.clone(),));
        let client = ContractClient::new(&e, &id);
        let registry = MockRegistryClient::new(&e, &registry_id);
        (e, client, registry)
    }

    fn record(e: &Env, s: &str) -> Bytes {
        Bytes::from_slice(e, s.as_bytes())
    }

    #[test]
    fn publish_then_look_up_by_name() {
        let (e, client, registry) = setup();
        e.mock_all_auths();
        let owner = Address::generate(&e);
        registry.add(&String::from_str(&e, "willem"), &owner);
        client.set(&owner, &record(&e, r#"{"v":1}"#));

        assert_eq!(client.get(&owner), Some(record(&e, r#"{"v":1}"#)));
        assert_eq!(
            client.lookup(&String::from_str(&e, "willem")),
            Some((owner, record(&e, r#"{"v":1}"#)))
        );
    }

    #[test]
    fn set_needs_the_owners_authorization() {
        let (e, client, _) = setup();
        e.mock_all_auths();
        let owner = Address::generate(&e);
        let r = record(&e, "x");
        client.set(&owner, &r);
        assert_eq!(
            e.auths(),
            std::vec![(
                owner.clone(),
                AuthorizedInvocation {
                    function: AuthorizedFunction::Contract((
                        client.address.clone(),
                        Symbol::new(&e, "set"),
                        (owner.clone(), r).into_val(&e),
                    )),
                    sub_invocations: std::vec![],
                }
            )]
        );
    }

    #[test]
    #[should_panic]
    fn set_without_authorization_fails() {
        let (e, client, _) = setup();
        let owner = Address::generate(&e);
        client.set(&owner, &record(&e, "x"));
    }

    #[test]
    fn unknown_name_or_no_record_is_none() {
        let (e, client, registry) = setup();
        e.mock_all_auths();
        assert_eq!(client.lookup(&String::from_str(&e, "nobody")), None);
        let owner = Address::generate(&e);
        registry.add(&String::from_str(&e, "quiet"), &owner);
        assert_eq!(client.lookup(&String::from_str(&e, "quiet")), None);
    }

    #[test]
    fn the_record_follows_the_owner_not_the_name() {
        let (e, client, registry) = setup();
        e.mock_all_auths();
        let alice = Address::generate(&e);
        let bob = Address::generate(&e);
        let name = String::from_str(&e, "willem");
        registry.add(&name, &alice);
        client.set(&alice, &record(&e, "alice"));
        client.set(&bob, &record(&e, "bob"));
        // The name moves to bob: the lookup now returns bob's record.
        registry.add(&name, &bob);
        assert_eq!(client.lookup(&name), Some((bob, record(&e, "bob"))));
    }

    #[test]
    fn clear_removes_the_record() {
        let (e, client, registry) = setup();
        e.mock_all_auths();
        let owner = Address::generate(&e);
        registry.add(&String::from_str(&e, "willem"), &owner);
        client.set(&owner, &record(&e, "x"));
        client.clear(&owner);
        assert_eq!(client.get(&owner), None);
        assert_eq!(client.lookup(&String::from_str(&e, "willem")), None);
    }

    #[test]
    #[should_panic(expected = "record must be 1 to 1024 bytes")]
    fn oversized_record_is_refused() {
        let (e, client, _) = setup();
        e.mock_all_auths();
        let big = Bytes::from_slice(&e, &[b'x'; 1025]);
        client.set(&Address::generate(&e), &big);
    }

    #[test]
    #[should_panic(expected = "record must be 1 to 1024 bytes")]
    fn empty_record_is_refused() {
        let (e, client, _) = setup();
        e.mock_all_auths();
        client.set(&Address::generate(&e), &Bytes::new(&e));
    }

    fn h(e: &Env, b: u8) -> BytesN<32> {
        BytesN::from_array(e, &[b; 32])
    }

    #[test]
    fn grant_then_revoke_one_writer() {
        let (e, client, _) = setup();
        e.mock_all_auths();
        let owner = Address::generate(&e);
        let (mailbox, alice, bob) = (h(&e, 1), h(&e, 2), h(&e, 3));
        assert!(!client.is_granted(&mailbox, &alice));
        client.grant(&owner, &mailbox, &alice);
        client.grant(&owner, &mailbox, &bob);
        assert!(client.is_granted(&mailbox, &alice));
        client.revoke(&owner, &mailbox, &alice);
        assert!(!client.is_granted(&mailbox, &alice));
        assert!(client.is_granted(&mailbox, &bob), "only that writer stops");
    }

    #[test]
    #[should_panic(expected = "mailbox belongs to another owner")]
    fn nobody_else_can_grant_into_a_mailbox() {
        let (e, client, _) = setup();
        e.mock_all_auths();
        let mailbox = h(&e, 1);
        client.grant(&Address::generate(&e), &mailbox, &h(&e, 2));
        client.grant(&Address::generate(&e), &mailbox, &h(&e, 9));
    }

    #[test]
    #[should_panic(expected = "not the mailbox's owner")]
    fn nobody_else_can_revoke() {
        let (e, client, _) = setup();
        e.mock_all_auths();
        let mailbox = h(&e, 1);
        client.grant(&Address::generate(&e), &mailbox, &h(&e, 2));
        client.revoke(&Address::generate(&e), &mailbox, &h(&e, 2));
    }

    #[test]
    #[should_panic]
    fn granting_needs_the_owners_authorization() {
        let (e, client, _) = setup();
        client.grant(&Address::generate(&e), &h(&e, 1), &h(&e, 2));
    }

    #[test]
    fn registry_is_pinned() {
        let (_, client, registry) = setup();
        assert_eq!(client.registry(), registry.address);
    }
}
