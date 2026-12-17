//! The post-quantum hybrid behind the same Messenger: cards, offline
//! delivery, restarts, and no mixing with classical cards.

use std::path::PathBuf;
use std::sync::Arc;

use nido_inbox_core::mailbox::LocalMailbox;
use nido_inbox_core::relay::MemoryRelayStore;
use nido_inbox_messaging::card::ContactCard;
use nido_inbox_messaging::messenger::Relay;
use nido_inbox_messaging::olm::OlmCrypto;
use nido_inbox_messaging::pq::{HybridCrypto, ONE_TIME_KEY_SIZE};
use nido_inbox_messaging::Messenger;

const RELAY_URL: &str = "http://127.0.0.1:8790";

struct World {
    dir: tempfile::TempDir,
    relay: Arc<LocalMailbox<MemoryRelayStore>>,
}

impl World {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            relay: Arc::new(LocalMailbox::new(MemoryRelayStore::new(), || 1_800_000_000)),
        }
    }

    fn open<C: nido_inbox_messaging::crypto::SessionCrypto>(&self, who: &str) -> Messenger<C> {
        let relay: Relay = self.relay.clone();
        let mut key = [0u8; 32];
        key[..who.len()].copy_from_slice(who.as_bytes());
        let path: PathBuf = self.dir.path().join(format!("{who}.sealed"));
        Messenger::<C>::open(&path, key, RELAY_URL, relay).unwrap()
    }

    fn relay_bytes(&self) -> Vec<u8> {
        self.relay.with_store(|s| {
            s.all_blobs()
                .flat_map(|(id, m)| [id.as_bytes().to_vec(), m.blob.clone()].concat())
                .collect()
        })
    }
}

fn texts(inbox: &nido_inbox_messaging::messenger::Inbox) -> Vec<String> {
    inbox.messages.iter().map(|m| m.text.clone()).collect()
}

#[test]
fn hybrid_sessions_deliver_offline_and_survive_restarts() {
    let w = World::new();
    let mut alice = w.open::<HybridCrypto>("alice");
    alice.set_name(Some("Alice")).unwrap();
    let mut bob = w.open::<HybridCrypto>("bob");
    let card = bob.create_card().unwrap();
    assert_eq!(card.one_time_key.len(), ONE_TIME_KEY_SIZE);
    let card = ContactCard::parse(&card.to_text()).unwrap();
    alice.add_contact(&card, "bob").unwrap();
    assert_eq!(bob.poll().unwrap().new_contacts, ["Alice"]);
    drop(bob);

    for t in ["one", "two", "three"] {
        alice.send("bob", t).unwrap();
    }
    let held = w.relay_bytes();
    for secret in [&b"three"[..], b"Alice"] {
        assert!(!held.windows(secret.len()).any(|x| x == secret));
    }

    let mut bob = w.open::<HybridCrypto>("bob");
    assert_eq!(texts(&bob.poll().unwrap()), ["one", "two", "three"]);
    bob.send("Alice", "back").unwrap();

    drop((alice, bob));
    let mut alice = w.open::<HybridCrypto>("alice");
    let mut bob = w.open::<HybridCrypto>("bob");
    assert_eq!(texts(&alice.poll().unwrap()), ["back"]);
    alice.send("bob", "after restart").unwrap();
    assert_eq!(texts(&bob.poll().unwrap()), ["after restart"]);
}

#[test]
fn hybrid_and_classical_cards_do_not_mix() {
    let w = World::new();

    // A classical card cannot start a hybrid session: no silent downgrade.
    let mut olm_bob = w.open::<OlmCrypto>("olmbob");
    let classical = olm_bob.create_card().unwrap();
    let mut alice = w.open::<HybridCrypto>("alice");
    assert!(alice.add_contact(&classical, "bob").is_err());
    assert!(alice.contacts().is_empty());

    // A classical device cannot use a hybrid card either.
    let mut pq_bob = w.open::<HybridCrypto>("pqbob");
    let hybrid = pq_bob.create_card().unwrap();
    let mut carol = w.open::<OlmCrypto>("carol");
    assert!(carol.add_contact(&hybrid, "bob").is_err());
}
